// Offline stand-ins for the chain and registry. Message signatures use the real SDK
// (signMessage / verifyMessageSignature) against fake on-chain account keys.
import { createPrivateKey, createPublicKey, randomBytes } from 'node:crypto';
import { AccountAddress, buildBasicAccountSigner, signMessage, verifyMessageSignature } from '@concordium/web-sdk';
import { openStore } from '../gate/store.mjs';
import { createService } from '../gate/service.mjs';
import { generateKey } from '../gate/attestation.mjs';
import { challengeMessage, reportDigest } from '../lib/protocol.mjs';

export async function makeAccount() {
  const sk = randomBytes(32);
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), sk]), format: 'der', type: 'pkcs8' });
  const pk = createPublicKey(priv).export({ type: 'spki', format: 'der' }).subarray(-32).toString('hex');
  const address = AccountAddress.fromBuffer(randomBytes(32)).address;
  const info = {
    accountAddress: AccountAddress.fromBase58(address), accountThreshold: 1,
    accountCredentials: { 0: { value: { contents: { credentialPublicKeys: { threshold: 1, keys: { 0: { schemeId: 'Ed25519', verifyKey: pk } } } } } } },
  };
  return { address, skHex: sk.toString('hex'), info };
}

export function fakeChain(accounts) {
  const calls = { anchorChallenge: 0, verifyPresentation: 0, anchorAudit: 0, verifyAccountSignature: 0, settle: 0 };
  let n = 0;
  const hash = () => (++n).toString(16).padStart(64, '0');
  const chain = {
    calls,
    settleResult: null,
    confirmResult: { state: 'paid' },
    async anchorChallenge({ nonceHex }) {
      calls.anchorChallenge++;
      return { requestJson: JSON.stringify({ fakeRequest: true, nonce: nonceHex }), requestTx: hash() };
    },
    async verifyPresentation({ requestJson, presentationJson }) {
      calls.verifyPresentation++;
      const req = JSON.parse(requestJson);
      let p;
      try { p = JSON.parse(presentationJson); } catch { return { ok: false, error: 'unparseable' }; }
      if (!p.valid || p.nonce !== req.nonce) return { ok: false, error: 'presentation rejected: proof invalid' };
      const revealed = {};
      if (p.idDocIssuer) revealed.idDocIssuer = p.idDocIssuer;
      if (p.idDocNo) revealed.idDocNo = p.idDocNo;
      return { ok: true, revealed, handle: { fake: true } };
    },
    async anchorAudit() {
      calls.anchorAudit++;
      return hash();
    },
    async verifyAccountSignature(address, message, signature) {
      calls.verifyAccountSignature++;
      const acc = accounts.find((a) => a.address === address);
      if (!acc) return false;
      try { return await verifyMessageSignature(message, signature, acc.info); } catch { return false; }
    },
    facilitator: {
      extra: () => ({ feePayer: 'GATE' }),
      verify: async () => ({ isValid: true, payer: 'MAINT' }),
      settle: async () => {
        calls.settle++;
        return chain.settleResult ?? { success: true, transaction: hash(), network: 'ccd:test', payer: 'MAINT' };
      },
      confirm: async () => chain.confirmResult,
    },
  };
  return chain;
}

export function fakeRegistry(agents) {
  return {
    calls: 0,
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
  const service = createService({ store, chain, registry, masterKey: randomBytes(32), attestationKey, config, now });
  return { service, chain, registry, store, attestationKey, accounts: { 101: accA1, 102: accA2, 201: accB1 } };
}

export const HUMAN_1 = { idDocIssuer: 'DK', idDocNo: 'TEST-DOC-1111' };
export const HUMAN_2 = { idDocIssuer: 'DK', idDocNo: 'TEST-DOC-2222' };
export const REPORT = { title: 'SQL injection in search', severity: 'high', body: 'The q parameter is concatenated into SQL; PoC attached below.' };

export function fakePresentation(nonce, human, valid = true) {
  return JSON.stringify({ fake: true, valid, nonce, ...human, pad: 'x'.repeat(120) });
}

/** Runs the honest agent flow against the service; returns the body it submitted. */
export async function buildSubmission(ctx, programId, agentToken, human, { report = REPORT, signer } = {}) {
  const ch = await ctx.service.issueChallenge(programId, agentToken);
  const acc = signer ?? ctx.accounts[agentToken];
  const message = challengeMessage({ programId, agentToken: String(agentToken), nonce: ch.nonce, digest: reportDigest(report) });
  const signature = await signMessage(AccountAddress.fromBase58(acc.address), message, buildBasicAccountSigner(acc.skHex));
  return { agentToken: String(agentToken), nonce: ch.nonce, presentation: fakePresentation(ch.nonce, human), signature, report };
}
