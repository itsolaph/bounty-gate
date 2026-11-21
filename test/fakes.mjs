// Offline stand-ins for the chain and registry. Message signatures use the real SDK
// (signMessage / verifyMessageSignature) against fake on-chain account keys.
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { AccountAddress, buildBasicAccountSigner, signMessage, verifyMessageSignature } from '@concordium/web-sdk';
import { openStore } from '../gate/store.mjs';
import { createService } from '../gate/service.mjs';
import { generateKey } from '../gate/attestation.mjs';
import { canonicalSignature, challengeMessage, challengeRequestMessage, reportDigest } from '../lib/protocol.mjs';

function keyPair() {
  const sk = randomBytes(32);
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), sk]), format: 'der', type: 'pkcs8' });
  const pk = createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  return { skHex: sk.toString('hex'), pk };
}

/** A fake on-chain account. keys > 1 makes a single credential with a `threshold`-of-`keys` key set. */
export async function makeAccount({ keys = 1, threshold = 1 } = {}) {
  const pairs = Array.from({ length: keys }, keyPair);
  const address = AccountAddress.fromBuffer(randomBytes(32)).address;
  const keyMap = Object.fromEntries(pairs.map((p, i) => [i, { schemeId: 'Ed25519', verifyKey: p.pk }]));
  const info = {
    accountAddress: AccountAddress.fromBase58(address), accountThreshold: 1,
    accountCredentials: { 0: { value: { contents: { credentialPublicKeys: { threshold, keys: keyMap } } } } },
  };
  return { address, skHex: pairs[0].skHex, skHexes: pairs.map((p) => p.skHex), info };
}

export function fakeChain(accounts) {
  const calls = { anchorChallenge: 0, verifyPresentation: 0, anchorAudit: 0, verifyAccountSignature: 0, submit: 0, prepare: 0 };
  let n = 0;
  const hash = () => (++n).toString(16).padStart(64, '0');
  const chain = {
    calls,
    accounts,
    anchorDelayMs: 0,
    failAnchorAudit: null, // Error to throw from anchorAudit once
    // payout knobs
    verifyResult: null, // { isValid:false, invalidReason } to reject
    submitError: null, // Error thrown by submit (the transaction may still have landed)
    statusResult: { state: 'paid' }, // object or (hash, req, opts) => object
    submitted: [], // hashes sent (resends included)
    async anchorChallenge({ nonceHex }) {
      calls.anchorChallenge++;
      if (chain.anchorDelayMs) await new Promise((r) => setTimeout(r, chain.anchorDelayMs));
      return { requestJson: JSON.stringify({ fakeRequest: true, nonce: nonceHex }), requestTx: hash() };
    },
    async verifyPresentation({ requestJson, presentationJson }) {
      calls.verifyPresentation++;
      const req = JSON.parse(requestJson);
      let p;
      try { p = JSON.parse(presentationJson); } catch { return { ok: false, error: 'unparseable' }; }
      if (p.transientFailure) return { ok: false, transient: true, error: 'presentation rejected: 502 Bad Gateway' };
      if (!p.valid || p.nonce !== req.nonce) return { ok: false, error: 'presentation rejected: proof invalid' };
      const revealed = {};
      if (p.idDocIssuer) revealed.idDocIssuer = p.idDocIssuer;
      if (p.idDocNo) revealed.idDocNo = p.idDocNo;
      return { ok: true, revealed, handle: { fake: true } };
    },
    async anchorAudit() {
      calls.anchorAudit++;
      if (chain.anchorDelayMs) await new Promise((r) => setTimeout(r, chain.anchorDelayMs));
      if (chain.failAnchorAudit) {
        const e = chain.failAnchorAudit;
        chain.failAnchorAudit = null;
        throw e;
      }
      return hash();
    },
    async verifyAccountSignature(address, message, signature) {
      calls.verifyAccountSignature++;
      const sig = canonicalSignature(signature);
      const acc = accounts.find((a) => a.address === address);
      if (!acc || !sig) return false;
      try { return await verifyMessageSignature(message, sig, acc.info); } catch { return false; }
    },
    facilitator: {
      extra: () => ({ feePayer: 'GATE' }),
      verify: async () => chain.verifyResult ?? { isValid: true, payer: 'MAINT' },
      async prepare(payload) {
        calls.prepare++;
        const h = payload.payload?.signedTransaction?.header ?? {};
        return { hash: hash(), signedJson: JSON.stringify({ fake: true }), sender: h.sender ?? 'MAINT', nonce: String(h.nonce ?? 7), expiry: h.expiry ?? 2_000_000_000 };
      },
      async submit(signedJson, expectedHash) {
        calls.submit++;
        chain.submitted.push(expectedHash);
        if (chain.submitError) throw chain.submitError;
        return expectedHash;
      },
      async status(h, req, opts) {
        return typeof chain.statusResult === 'function' ? chain.statusResult(h, req, opts) : chain.statusResult;
      },
    },
  };
  return chain;
}

export function fakeRegistry(agents) {
  return {
    calls: 0,
    agents,
    async getAgent(token) {
      this.calls++;
      const a = agents[String(token)];
      return a ? { exists: true, active: a.active !== false, owner: a.wallet, wallet: a.wallet } : { exists: false, active: false };
    },
  };
}

/** Builds a service with two humans and three agents: A1/A2 belong to human 1, B1 to human 2. */
export async function setup({ storeFile, config, now } = {}) {
  const accA1 = await makeAccount(), accA2 = await makeAccount(), accB1 = await makeAccount();
  const chain = fakeChain([accA1, accA2, accB1]);
  const registry = fakeRegistry({ 101: { wallet: accA1.address }, 102: { wallet: accA2.address }, 201: { wallet: accB1.address }, 999: { wallet: accB1.address, active: false } });
  const store = openStore(storeFile ?? ':memory:');
  const attestationKey = generateKey();
  const service = createService({ store, chain, registry, masterKey: randomBytes(32), attestationKey, config, now, log: () => {} });
  return { service, chain, registry, store, attestationKey, accounts: { 101: accA1, 102: accA2, 201: accB1 } };
}

export const HUMAN_1 = { idDocIssuer: 'DK', idDocNo: 'TEST-DOC-1111' };
export const HUMAN_2 = { idDocIssuer: 'DK', idDocNo: 'TEST-DOC-2222' };
export const REPORT = { title: 'SQL injection in search', severity: 'high', body: 'The q parameter is concatenated into SQL; PoC attached below.', githubLogin: 'octo-reporter' };

export function fakePresentation(nonce, human, valid = true, extra = {}) {
  return JSON.stringify({ fake: true, valid, nonce, ...human, ...extra, pad: 'x'.repeat(120) });
}

const sign = (acc, message) => signMessage(AccountAddress.fromBase58(acc.address), message, buildBasicAccountSigner(acc.skHex));

let lastTs = 0;
/** The signed body an agent sends to POST /programs/:id/challenge. */
export async function challengeRequest(ctx, programId, agentToken, { signer, ts } = {}) {
  const acc = signer ?? ctx.accounts[agentToken];
  const t = ts ?? (lastTs = Math.max(Date.now(), lastTs + 1)); // signed requests are single-use per (agent, ts)
  return { agentToken: String(agentToken), ts: t, signature: await sign(acc, challengeRequestMessage({ programId, agentToken: String(agentToken), ts: t })) };
}

export async function issue(ctx, programId, agentToken, opts = {}) {
  return ctx.service.issueChallenge(programId, await challengeRequest(ctx, programId, agentToken, opts), { ip: opts.ip ?? '127.0.0.1' });
}

/** Runs the honest agent flow against the service; returns the body it submitted. */
export async function buildSubmission(ctx, programId, agentToken, human, { report = REPORT, signer, ts, ip } = {}) {
  const ch = await issue(ctx, programId, agentToken, { ts, ip });
  const acc = signer ?? ctx.accounts[agentToken];
  const message = challengeMessage({ programId, agentToken: String(agentToken), nonce: ch.nonce, digest: reportDigest(report) });
  return { agentToken: String(agentToken), nonce: ch.nonce, presentation: fakePresentation(ch.nonce, human), signature: await sign(acc, message), report };
}
