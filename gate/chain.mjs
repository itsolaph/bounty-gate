// Real Concordium implementation of the gate's chain interface:
//   anchorChallenge, verifyPresentation, anchorAudit, verifyAccountSignature, facilitator.{extra,verify,settle}
// Tests use an in-memory fake with the same shape (test/fakes.mjs).
import {
  AccountAddress, IdentityProviderDID, TransactionHash, VerifiablePresentationV1, VerificationAuditRecordV1,
  VerificationRequestV1, verifyMessageSignature,
} from '@concordium/web-sdk';
import { ExactConcordiumScheme as Facilitator } from '@x402/concordium/exact/facilitator';
import { CONCORDIUM_TESTNET_CAIP2, toConcordiumFacilitatorSigner } from '@x402/concordium';
import { GRPC_HOST, GRPC_PORT, NETWORK } from '../lib/config.mjs';
import { JSONBig, registerData, retry } from '../lib/concordium.mjs';
import { isTransient } from '../lib/retry.mjs';
import { DEDUPE_ATTRIBUTES, MIN_AGE } from '../lib/protocol.mjs';

export function buildClaims() {
  return VerificationRequestV1.claimsBuilder()
    .addAccountOrIdentityClaims([new IdentityProviderDID(NETWORK, 0)], (b) => {
      b.addMinimumAge(MIN_AGE);
      for (const a of DEDUPE_ATTRIBUTES) b.revealAttribute(a);
    })
    .getClaims();
}

/** Pull the revealed (and, after createChecked, proven) attribute values out of a presentation. */
export function revealedAttributes(presentationJson) {
  const out = {};
  for (const cred of presentationJson?.verifiableCredential ?? []) {
    for (const st of cred?.credentialSubject?.statement ?? []) {
      if (st.type === 'AttributeValue' && DEDUPE_ATTRIBUTES.includes(st.attributeTag)) out[st.attributeTag] = String(st.attributeValue);
    }
  }
  return out;
}

export function createConcordiumChain({ grpc, gateAddress, gateKeyHex }) {
  const facSigner = toConcordiumFacilitatorSigner(gateAddress, gateKeyHex, { host: GRPC_HOST, port: GRPC_PORT, useTls: true });
  const facilitator = new Facilitator({ signer: facSigner });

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
      let request, presentation, parsed;
      try {
        request = VerificationRequestV1.fromJSON(JSONBig.parse(requestJson));
        parsed = JSONBig.parse(presentationJson);
        presentation = VerifiablePresentationV1.fromJSON(parsed);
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
      if (res.type !== 'success') return { ok: false, error: `presentation rejected: ${res.error?.message ?? 'invalid'}` };
      return { ok: true, revealed: revealedAttributes(JSON.parse(JSON.stringify(parsed, (k, v) => (typeof v === 'bigint' ? v.toString() : v)))), handle: res.result };
    },

    async anchorAudit(handle, info) {
      const bytes = VerificationAuditRecordV1.createAnchor(handle, info);
      return registerData(grpc, { sender: gateAddress, signingKeyHex: gateKeyHex, bytes });
    },

    async verifyAccountSignature(address, message, signature) {
      try {
        const info = await retry(() => grpc.getAccountInfo(AccountAddress.fromBase58(address)), 'getAccountInfo');
        return await verifyMessageSignature(message, signature, info);
      } catch {
        return false;
      }
    },

    facilitator: {
      extra: () => facilitator.getExtra(CONCORDIUM_TESTNET_CAIP2) ?? {},
      verify: (payload, req) => facilitator.verify(payload, req),
      settle: (payload, req) => facilitator.settle(payload, req),
      /**
       * Settle can fail after the transaction was already submitted (e.g. a 502 while waiting for
       * finalization). Then the gate must find out what happened on chain instead of retrying the payment.
       * Returns { state: 'paid' | 'failed' | 'unknown' }.
       */
      async confirm(txHash, req) {
        try {
          const info = await retry(() => facSigner.waitForFinalization(txHash, 120_000), 'confirmPayout');
          if (info.status !== 'finalized' || !info.recipient) return { state: 'unknown', info };
          // A finalized transfer to someone else / of another amount cannot happen after verify; never unlock a retry for it.
          const ok = info.recipient === req.payTo && info.amount === String(req.amount);
          return { state: ok ? 'paid' : 'unknown', info };
        } catch (e) {
          return { state: /failed on-chain/.test(e.message) ? 'failed' : 'unknown', error: e.message };
        }
      },
    },
  };
}
