// Real Concordium implementation of the gate's chain interface:
//   anchorChallenge, verifyPresentation, anchorAudit, verifyAccountSignature,
//   facilitator.{extra, verify, prepare, submit, status}
// Tests use an in-memory fake with the same shape (test/fakes.mjs).
import {
  AccountAddress, CcdAmount, IdentityProviderDID, TransactionHash, VerifiablePresentationV1, VerificationAuditRecordV1,
  VerificationRequestV1, verifyMessageSignature,
} from '@concordium/web-sdk';
import { createHash } from 'node:crypto';
import { Transaction } from '@concordium/web-sdk/transactions';
import { ExactConcordiumScheme as Facilitator } from '@x402/concordium/exact/facilitator';
import { CONCORDIUM_TESTNET_CAIP2, toConcordiumFacilitatorSigner } from '@x402/concordium';
import { GRPC_HOST, GRPC_PORT, NETWORK } from '../lib/config.mjs';
import { JSONBig, registerData, retry } from '../lib/concordium.mjs';
import { isTransient } from '../lib/retry.mjs';
import { canonicalSignature, DEDUPE_ATTRIBUTES, MIN_AGE } from '../lib/protocol.mjs';

export function buildClaims() {
  return VerificationRequestV1.claimsBuilder()
    .addAccountOrIdentityClaims([new IdentityProviderDID(NETWORK, 0)], (b) => {
      b.addMinimumAge(MIN_AGE);
      for (const a of DEDUPE_ATTRIBUTES) b.revealAttribute(a);
    })
    .getClaims();
}

/** Pull the revealed attribute values out of a presentation's JSON form (use the verified one). */
export function revealedAttributes(presentationJson) {
  const out = {};
  for (const cred of presentationJson?.verifiableCredential ?? []) {
    for (const st of cred?.credentialSubject?.statement ?? []) {
      if (st.type === 'AttributeValue' && DEDUPE_ATTRIBUTES.includes(st.attributeTag)) out[st.attributeTag] = String(st.attributeValue);
    }
  }
  return out;
}

// Lossless storage of SDK transaction JSON, which contains BigInts (types round-trip exactly).
export const storeJson = (v) => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? { $bigint: x.toString() } : x));
export const loadJson = (s) => JSON.parse(s, (k, x) => (x && typeof x === 'object' && !Array.isArray(x)
  && Object.keys(x).length === 1 && typeof x.$bigint === 'string' ? BigInt(x.$bigint) : x));

/**
 * Hash of a finalized transaction as lowercase hex, as the node computes it. For version-1 (sponsored)
 * transactions that is sha256 over the whole block item, including the block-item-kind byte;
 * web-sdk 12.0.3's AccountTransactionV1.getAccountTransactionHash omits that byte and does not match the
 * node (verified on testnet: node b6933bf8..., SDK 84d6ad5d... for the same bytes).
 */
export function txHashHex(finalized) {
  if (finalized.version === 1) return createHash('sha256').update(Transaction.serializeBlockItem(finalized)).digest('hex');
  return Buffer.from(Transaction.getAccountTransactionHash(finalized)).toString('hex');
}

const plainJson = (v) => JSON.parse(JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? x.toString() : x)));
const isNotFound = (e) => /not found|NOT_FOUND/i.test(String(e?.message ?? e)) || e?.code === 5;

/** Header fields of the client-signed x402 transaction (JSON form inside the payment payload). */
export function payoutHeader(payload) {
  const h = payload?.payload?.signedTransaction?.header;
  if (!h || typeof h.sender !== 'string' || typeof h.expiry !== 'number') throw new Error('payment payload has no transaction header');
  return { sender: h.sender, nonce: String(BigInt(h.nonce)), expiry: h.expiry };
}

export function createConcordiumChain({ grpc, gateAddress, gateKeyHex }) {
  const facSigner = toConcordiumFacilitatorSigner(gateAddress, gateKeyHex, { host: GRPC_HOST, port: GRPC_PORT, useTls: true });
  const facilitator = new Facilitator({ signer: facSigner });

  async function finalizedView(sender) {
    const cs = await retry(() => grpc.getConsensusStatus(), 'consensus');
    const block = cs.lastFinalizedBlock;
    const bi = await retry(() => grpc.getBlockInfo(block), 'blockInfo');
    const acc = await retry(() => grpc.getAccountInfo(AccountAddress.fromBase58(sender), block), 'accountInfoFinal');
    return { finalizedTimeMs: new Date(bi.blockSlotTime).getTime(), finalizedNonce: String(acc.accountNonce.value ?? acc.accountNonce) };
  }

  /** One look at the chain: paid | failed | mismatch | pending | absent | unknown. */
  async function lookOnce(hash, req, sender) {
    let st;
    try {
      st = await grpc.getBlockItemStatus(TransactionHash.fromHexString(hash));
    } catch (e) {
      if (!isNotFound(e)) return { state: 'unknown', error: String(e?.message ?? e).slice(0, 200) };
      try {
        return { state: 'absent', ...(await finalizedView(sender)) };
      } catch (e2) {
        return { state: 'unknown', error: String(e2?.message ?? e2).slice(0, 200) };
      }
    }
    if (st?.status !== 'finalized') return { state: 'pending', chainStatus: st?.status };
    const s = st.outcome?.summary;
    if (!s) return { state: 'mismatch', reason: 'no summary' };
    if (s.transactionType === 'failed') return { state: 'failed', reason: plainJson(s.rejectReason ?? null) };
    if ((s.transactionType === 'transfer' || s.transactionType === 'transferWithMemo') && s.transfer) {
      const to = s.transfer.to?.address ?? String(s.transfer.to ?? '');
      const amount = s.transfer.amount ? CcdAmount.toMicroCcd(s.transfer.amount).toString() : '0';
      if (to === req.payTo && amount === String(req.amount)) return { state: 'paid' };
    }
    // A finalized transaction with this hash that is not the expected transfer cannot happen after verify;
    // never unlock a retry for it.
    return { state: 'mismatch', reason: `finalized ${s.transactionType}` };
  }

  return {
    async anchorChallenge({ nonceHex, connectionId, resourceId }) {
      const context = VerificationRequestV1.createSimpleContext(Buffer.from(nonceHex, 'hex'), connectionId, resourceId, 'security report intake');
      const claims = buildClaims();
      const bytes = VerificationRequestV1.createAnchor(context, claims, { info: 'bounty-gate intake' });
      const tx = await registerData(grpc, { sender: gateAddress, signingKeyHex: gateKeyHex, bytes });
      const request = VerificationRequestV1.create(context, claims, TransactionHash.fromHexString(tx));
      return { requestJson: JSONBig.stringify(request), requestTx: tx };
    },

    async verifyPresentation({ requestJson, presentationJson, recordId }) {
      let request, presentation;
      try {
        request = VerificationRequestV1.fromJSON(JSONBig.parse(requestJson));
        presentation = VerifiablePresentationV1.fromJSON(JSONBig.parse(presentationJson));
      } catch {
        return { ok: false, error: 'presentation could not be parsed' };
      }
      let res;
      for (let i = 0; i < 5; i++) {
        try {
          res = await VerificationAuditRecordV1.createChecked(recordId, request, presentation, grpc, NETWORK);
        } catch (e) {
          res = { type: 'failed', error: e };
        }
        if (res.type === 'success' || !isTransient(res.error)) break;
        await new Promise((r) => setTimeout(r, 1000 * 2 ** i));
      }
      if (res.type !== 'success') {
        return { ok: false, transient: isTransient(res.error), error: `presentation rejected: ${res.error?.message ?? 'invalid'}` };
      }
      // Revealed values come from the verified audit record's presentation, not from the raw input.
      return { ok: true, revealed: revealedAttributes(plainJson(res.result.presentation.toJSON())), handle: res.result };
    },

    async anchorAudit(handle, info) {
      const bytes = VerificationAuditRecordV1.createAnchor(handle, info);
      return registerData(grpc, { sender: gateAddress, signingKeyHex: gateKeyHex, bytes });
    },

    async verifyAccountSignature(address, message, signature) {
      const sig = canonicalSignature(signature);
      if (!sig) return false;
      let info;
      try {
        info = await retry(() => grpc.getAccountInfo(AccountAddress.fromBase58(address)), 'getAccountInfo');
      } catch (e) {
        if (isTransient(e)) throw e; // node trouble is a server-side failure, not a bad signature
        return false;
      }
      try {
        return await verifyMessageSignature(message, sig, info);
      } catch {
        return false;
      }
    },

    facilitator: {
      extra: () => facilitator.getExtra(CONCORDIUM_TESTNET_CAIP2) ?? {},
      verify: (payload, req) => facilitator.verify(payload, req),

      /**
       * Add the gate's sponsor signature and compute the final transaction hash locally, before anything
       * is sent. Ed25519 is deterministic, so the same payload always yields the same bytes and hash.
       */
      async prepare(payload) {
        const header = payoutHeader(payload);
        const signedJson = await facSigner.addSponsorSignature(payload.payload.signedTransaction);
        const finalized = Transaction.finalize(Transaction.signableFromJSON(signedJson));
        const hash = txHashHex(finalized);
        const stored = storeJson(signedJson);
        // The stored form must reproduce exactly these bytes, or a later resend would not be the same transaction.
        const again = txHashHex(Transaction.finalize(Transaction.signableFromJSON(loadJson(stored))));
        if (again !== hash) throw new Error('signed transaction does not round-trip through storage');
        return { ...header, hash, signedJson: stored };
      },

      /** Send the exact prepared bytes. Resending the same bytes is harmless (same hash, same nonce). */
      async submit(signedJsonStr, expectedHash) {
        const finalized = Transaction.finalize(Transaction.signableFromJSON(loadJson(signedJsonStr)));
        const local = txHashHex(finalized);
        if (expectedHash && local !== expectedHash) throw new Error('prepared transaction hash mismatch');
        const sentRef = await grpc.sendTransaction(finalized);
        const sent = typeof sentRef === 'string' ? sentRef : TransactionHash.toHexString(sentRef);
        if (sent !== local) throw new Error(`node returned hash ${sent}, computed ${local}`);
        return sent;
      },

      /**
       * What the chain says about a payout attempt, from finalized state only.
       *   paid      finalized transfer of the required amount to payTo
       *   failed    finalized but rejected (the nonce is spent; the payload can never land)
       *   mismatch  finalized but not the expected transfer (needs a human)
       *   pending   known to the node, not finalized
       *   absent    unknown to the node; carries { finalizedTimeMs, finalizedNonce } of the last finalized block
       *   unknown   node error (never treated as proof of anything)
       * waitMs > 0 polls until finalized or the deadline. pollAbsent (set right after a successful send)
       * also keeps polling through "absent", since a public node can lag behind its own acceptance.
       */
      async status(hash, req, { sender, waitMs = 0, pollAbsent = false } = {}) {
        const deadline = Date.now() + waitMs;
        const keepPolling = new Set(pollAbsent ? ['pending', 'unknown', 'absent'] : ['pending', 'unknown']);
        for (;;) {
          const r = await lookOnce(hash, req, sender);
          if (!keepPolling.has(r.state) || Date.now() >= deadline) return r;
          await new Promise((res) => setTimeout(res, 2000));
        }
      },
    },
  };
}
