import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodePaymentSignatureHeader } from '@x402/core/http';
import { acceptedMatches, buildRequirements } from '../gate/x402.mjs';
import { checkRequirements } from '../maintainer-cli/index.mjs';
import { buildSubmission, HUMAN_1, makeAccount, setup } from './fakes.mjs';

test('x402 requirements: exact scheme, asset CCD, testnet CAIP-2, positive amount', () => {
  const r = buildRequirements({ payTo: 'AGENT', amountMicroCcd: '2000000', extra: { feePayer: 'GATE' } });
  assert.equal(r.scheme, 'exact');
  assert.equal(r.asset, 'CCD');
  assert.equal(r.amount, '2000000');
  assert.equal(r.payTo, 'AGENT');
  assert.match(r.network, /^ccd:/);
  assert.deepEqual(r.extra, { feePayer: 'GATE' });
  assert.throws(() => buildRequirements({ payTo: 'A', amountMicroCcd: 0 }));
  assert.throws(() => buildRequirements({ amountMicroCcd: 1 }));
  assert.equal(acceptedMatches(r, { ...r }), true);
  assert.equal(acceptedMatches(r, { ...r, payTo: 'EVIL' }), false);
  assert.equal(acceptedMatches(r, { ...r, amount: '1' }), false);
  assert.equal(acceptedMatches(r, { ...r, asset: '' }), false);
});

async function validReport(ctx) {
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', bountiesCcd: { high: 2 } });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  ctx.service.decide(r.reportId, 'valid', maintainerToken);
  const req = (await ctx.service.payout(r.reportId, maintainerToken, undefined, 'u')).body.accepts[0];
  return { programId, maintainerToken, reportId: r.reportId, req };
}

let nonceSeq = 10;
const header = (requirements, overrides = {}, tx = {}) => encodePaymentSignatureHeader({
  x402Version: 2,
  payload: { signedTransaction: { version: 1, header: { sender: 'MAINT', nonce: tx.nonce ?? nonceSeq++, expiry: tx.expiry ?? 1_800_000_000 } } },
  accepted: { ...requirements, ...overrides },
});

test('payout: 402 to the wallet that signed the report, then settle once', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', bountiesCcd: { high: 2 } });
  const s = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  await assert.rejects(ctx.service.payout(s.reportId, maintainerToken, undefined, 'u'), (e) => e.code === 'not_payable');
  ctx.service.decide(s.reportId, 'valid', maintainerToken);
  const first = await ctx.service.payout(s.reportId, maintainerToken, undefined, 'u');
  assert.equal(first.status, 402);
  const req = first.body.accepts[0];
  assert.equal(req.payTo, ctx.accounts[101].address);
  assert.equal(req.amount, '2000000');
  assert.equal(req.asset, 'CCD');
  assert.ok(first.headers['payment-required']);

  const mismatched = await ctx.service.payout(s.reportId, maintainerToken, header(req, { payTo: 'EVIL' }), 'u');
  assert.equal(mismatched.status, 402);
  assert.equal(ctx.chain.calls.submit, 0);

  const paid = await ctx.service.payout(s.reportId, maintainerToken, header(req), 'u');
  assert.equal(paid.status, 200);
  assert.equal(paid.body.status, 'paid');
  const again = await ctx.service.payout(s.reportId, maintainerToken, header(req), 'u');
  assert.equal(again.body.payoutTx, paid.body.payoutTx);
  assert.equal(ctx.chain.calls.submit, 1, 'never submits twice');
});

test('payout: the attempt (hash, nonce, expiry) is stored in the same step that enters paying', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  ctx.chain.statusResult = (h) => {
    const r = ctx.store.getReport(reportId);
    assert.equal(r.status, 'paying');
    assert.equal(r.payout_tx, h, 'hash persisted before the chain is asked');
    assert.ok(r.payout_signed && r.payout_nonce && r.payout_expiry);
    return { state: 'paid' };
  };
  const r = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
  assert.equal(r.body.status, 'paid');
});

test('payout: ambiguous submit error never reopens the report (no double pay)', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  ctx.chain.submitError = new Error('14 UNAVAILABLE: 502 Bad Gateway'); // the node may still have accepted it
  ctx.chain.statusResult = { state: 'pending' };
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'settlement_unconfirmed');
  assert.equal(ctx.store.getReport(reportId).status, 'paying');
  // A retried POST with a fresh payment (e.g. gateFetch retrying on 502) only reconciles.
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'settlement_unconfirmed');
  assert.equal(ctx.chain.calls.prepare, 1, 'no second attempt while paying');
  ctx.chain.statusResult = { state: 'paid' };
  const r = await ctx.service.payout(reportId, maintainerToken, undefined, 'u');
  assert.equal(r.body.status, 'paid');
  assert.equal(ctx.chain.calls.prepare, 1);
});

test('payout: crash after storing the attempt is recovered by resending the same bytes', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  ctx.chain.submitError = new Error('connection reset');
  ctx.chain.statusResult = { state: 'absent', finalizedTimeMs: 1_700_000_000_000, finalizedNonce: '0' }; // before expiry
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'settlement_unconfirmed');
  const hash = ctx.store.getReport(reportId).payout_tx;
  ctx.chain.submitError = null;
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, undefined, 'u'), (e) => e.code === 'settlement_unconfirmed');
  assert.deepEqual(ctx.chain.submitted, [hash, hash, hash], 'only ever the one prepared transaction');
  assert.equal(ctx.store.getReport(reportId).status, 'paying');
});

test('payout: release only on chain proof (failed on chain, or expired with the nonce unused)', async () => {
  // failed on chain -> valid, then a new payment works
  {
    const ctx = await setup();
    const { maintainerToken, reportId, req } = await validReport(ctx);
    ctx.chain.statusResult = { state: 'failed' };
    const r = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
    assert.equal(r.status, 402);
    assert.match(r.body.error, /failed on chain/);
    assert.equal(ctx.store.getReport(reportId).status, 'valid');
    ctx.chain.statusResult = { state: 'paid' };
    assert.equal((await ctx.service.payout(reportId, maintainerToken, header(req), 'u')).body.status, 'paid');
  }
  // expired by finalized chain time, sender's finalized nonce <= attempt nonce -> valid
  {
    const ctx = await setup();
    const { maintainerToken, reportId, req } = await validReport(ctx);
    ctx.chain.submitError = new Error('timeout');
    ctx.chain.statusResult = { state: 'absent', finalizedTimeMs: 1_800_000_001_000, finalizedNonce: '42' };
    const r = await ctx.service.payout(reportId, maintainerToken, header(req, {}, { nonce: 42, expiry: 1_800_000_000 }), 'u');
    assert.equal(r.status, 402);
    assert.equal(ctx.store.getReport(reportId).status, 'valid');
  }
  // expired, but the nonce was used by some transaction and the hash is unknown -> stays paying, needs review
  {
    const ctx = await setup();
    const { maintainerToken, reportId, req } = await validReport(ctx);
    ctx.chain.submitError = new Error('timeout');
    ctx.chain.statusResult = { state: 'absent', finalizedTimeMs: 1_800_000_001_000, finalizedNonce: '43' };
    await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req, {}, { nonce: 42, expiry: 1_800_000_000 }), 'u'),
      (e) => e.code === 'payout_needs_review');
    assert.equal(ctx.store.getReport(reportId).status, 'paying');
    const hash = ctx.store.getReport(reportId).payout_tx;
    await assert.rejects(ctx.service.releasePayout(reportId, 'ff'.repeat(32), maintainerToken), (e) => e.code === 'attempt_mismatch');
    const v = await ctx.service.releasePayout(reportId, hash, maintainerToken); // explicit maintainer decision
    assert.equal(v.status, 'valid');
  }
  // not expired yet: never released, even if the node does not know the hash
  {
    const ctx = await setup();
    const { maintainerToken, reportId, req } = await validReport(ctx);
    ctx.chain.statusResult = { state: 'absent', finalizedTimeMs: 1_799_999_000_000, finalizedNonce: '0' };
    await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req, {}, { expiry: 1_800_000_000 }), 'u'), (e) => e.code === 'settlement_unconfirmed');
    const hash = ctx.store.getReport(reportId).payout_tx;
    await assert.rejects(ctx.service.releasePayout(reportId, hash, maintainerToken), (e) => e.code === 'not_releasable');
    assert.equal(ctx.store.getReport(reportId).status, 'paying');
  }
  // node errors or a finalized non-matching transfer are never proof
  for (const st of [{ state: 'unknown' }, { state: 'mismatch', reason: 'x' }]) {
    const ctx = await setup();
    const { maintainerToken, reportId, req } = await validReport(ctx);
    ctx.chain.statusResult = st;
    await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'));
    assert.equal(ctx.store.getReport(reportId).status, 'paying', st.state);
  }
});

test('payout: settlement writes are conditioned on the attempt hash (stale results cannot touch a newer attempt)', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  ctx.chain.statusResult = { state: 'failed' };
  await ctx.service.payout(reportId, maintainerToken, header(req), 'u'); // attempt 1 failed -> valid
  const old = ctx.chain.submitted[0];
  ctx.chain.statusResult = { state: 'pending' };
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u')); // attempt 2 in flight
  const current = ctx.store.getReport(reportId).payout_tx;
  assert.notEqual(current, old);
  assert.equal(ctx.store.releasePayout(reportId, old), false, 'a late "failed" for attempt 1 does not reopen attempt 2');
  assert.equal(ctx.store.markPaid(reportId, old), false);
  assert.equal(ctx.store.getReport(reportId).status, 'paying');
  assert.equal(ctx.store.markPaid(reportId, current), true);
});

test('payout: verify failure or prepare failure never leaves valid; concurrent pays submit once', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  ctx.chain.verifyResult = { isValid: false, invalidReason: 'preflight_nonce_mismatch' };
  const r = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
  assert.equal(r.status, 402);
  assert.equal(ctx.store.getReport(reportId).status, 'valid');
  ctx.chain.verifyResult = null;
  const realPrepare = ctx.chain.facilitator.prepare;
  ctx.chain.facilitator.prepare = async () => { throw new Error('sponsor key unavailable'); };
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'settlement_error');
  assert.equal(ctx.store.getReport(reportId).status, 'valid');
  ctx.chain.facilitator.prepare = realPrepare;
  const results = await Promise.allSettled([1, 2, 3].map(() => ctx.service.payout(reportId, maintainerToken, header(req), 'u')));
  assert.equal(ctx.chain.calls.submit, 1);
  assert.equal(results.filter((x) => x.status === 'fulfilled' && x.value.body.status === 'paid').length, 1);
});

test('payout: payee is the signing wallet; a registry change needs explicit maintainer approval', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', bountiesCcd: { high: 2 } });
  const s = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  ctx.service.decide(s.reportId, 'valid', maintainerToken);
  const signer = ctx.accounts[101].address;
  const buyer = await makeAccount();
  ctx.registry.agents[101] = { wallet: buyer.address }; // token sold / wallet changed after acceptance
  await assert.rejects(ctx.service.payout(s.reportId, maintainerToken, undefined, 'u'), (e) => e.code === 'payee_changed' && e.extra.signerWallet === signer);
  await assert.rejects(ctx.service.approvePayee(s.reportId, 'SOMEONE_ELSE', maintainerToken), (e) => e.code === 'payee_not_allowed');
  await ctx.service.approvePayee(s.reportId, signer, maintainerToken);
  const r = await ctx.service.payout(s.reportId, maintainerToken, undefined, 'u');
  assert.equal(r.body.accepts[0].payTo, signer);
  // revoked agent: same rule
  ctx.registry.agents[101] = { wallet: signer, active: false };
  const s2 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, HUMAN_1));
  ctx.service.decide(s2.reportId, 'valid', maintainerToken);
  ctx.registry.agents[102] = { wallet: ctx.accounts[102].address, active: false };
  await assert.rejects(ctx.service.payout(s2.reportId, maintainerToken, undefined, 'u'), (e) => e.code === 'payee_changed');
});

test('payout: a payee change racing a payment never enters paying with stale requirements', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId, req } = await validReport(ctx);
  const realVerify = ctx.chain.facilitator.verify;
  ctx.chain.facilitator.verify = async (...a) => {
    ctx.store.setPayeeOverride(reportId, ctx.accounts[101].address); // maintainer's own payee call lands mid-payment
    return realVerify(...a);
  };
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'payout_state_changed');
  const r = ctx.store.getReport(reportId);
  assert.equal(r.status, 'valid');
  assert.equal(ctx.chain.calls.submit, 0, 'nothing sent');
  ctx.chain.facilitator.verify = realVerify;
  const again = await ctx.service.payout(reportId, maintainerToken, undefined, 'u');
  assert.equal(again.status, 402, 'fresh requirements are issued');
});

test('maintainer client: refuses to sign a 402 with another payee or amount', () => {
  const report = { agentWallet: 'AGENT', payTo: 'AGENT', severity: 'high' };
  const program = { bountiesMicroCcd: { high: '2000000' } };
  const req = { scheme: 'exact', asset: 'CCD', payTo: 'AGENT', amount: '2000000' };
  checkRequirements(req, { report, program });
  assert.throws(() => checkRequirements({ ...req, payTo: 'EVIL' }, { report, program }), /signed by AGENT/);
  assert.throws(() => checkRequirements({ ...req, amount: '9000000' }, { report, program }), /bounty is 2000000/);
  assert.throws(() => checkRequirements(req, { report: { ...report, severity: 'low' }, program }));
  assert.throws(() => checkRequirements({ ...req, payTo: 'NEW' }, { report: { ...report, payTo: 'NEW' }, program }));
  checkRequirements({ ...req, payTo: 'NEW' }, { report: { ...report, payTo: 'NEW' }, program, allowPayee: 'NEW' });
});
