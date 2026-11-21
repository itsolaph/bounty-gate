import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodePaymentSignatureHeader } from '@x402/core/http';
import { acceptedMatches, buildRequirements } from '../gate/x402.mjs';
import { buildSubmission, HUMAN_1, setup } from './fakes.mjs';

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
  return { programId, maintainerToken, reportId: r.reportId };
}

const header = (requirements, overrides = {}) =>
  encodePaymentSignatureHeader({ x402Version: 2, payload: { signedTransaction: {} }, accepted: { ...requirements, ...overrides } });

test('payout: 402 to the agent registry wallet, then settle once', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId } = await validReport(ctx);
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, undefined, 'u'), (e) => e.code === 'not_payable');
  ctx.service.decide(reportId, 'valid', maintainerToken);
  const first = await ctx.service.payout(reportId, maintainerToken, undefined, 'u');
  assert.equal(first.status, 402);
  const req = first.body.accepts[0];
  assert.equal(req.payTo, ctx.accounts[101].address);
  assert.equal(req.amount, '2000000');
  assert.equal(req.asset, 'CCD');
  assert.ok(first.headers['payment-required']);

  const mismatched = await ctx.service.payout(reportId, maintainerToken, header(req, { payTo: 'EVIL' }), 'u');
  assert.equal(mismatched.status, 402);
  assert.equal(ctx.chain.calls.settle, 0);

  const paid = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
  assert.equal(paid.status, 200);
  assert.equal(paid.body.status, 'paid');
  const again = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
  assert.equal(again.body.payoutTx, paid.body.payoutTx);
  assert.equal(ctx.chain.calls.settle, 1, 'never settles twice');
});

test('payout: settlement submitted but unconfirmed is not reverted (no double pay)', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId } = await validReport(ctx);
  ctx.service.decide(reportId, 'valid', maintainerToken);
  const req = (await ctx.service.payout(reportId, maintainerToken, undefined, 'u')).body.accepts[0];
  ctx.chain.settleResult = { success: false, transaction: 'ab'.repeat(32), errorReason: 'finalization_failed' };
  ctx.chain.confirmResult = { state: 'unknown' };
  await assert.rejects(ctx.service.payout(reportId, maintainerToken, header(req), 'u'), (e) => e.code === 'settlement_unconfirmed');
  assert.equal(ctx.store.getReport(reportId).status, 'paying');
  // A retry only re-checks the chain; it never settles again.
  ctx.chain.confirmResult = { state: 'paid' };
  const r = await ctx.service.payout(reportId, maintainerToken, undefined, 'u');
  assert.equal(r.body.status, 'paid');
  assert.equal(r.body.payoutTx, 'ab'.repeat(32));
  assert.equal(ctx.chain.calls.settle, 1);
});

test('payout: failure before submission lets the maintainer retry', async () => {
  const ctx = await setup();
  const { maintainerToken, reportId } = await validReport(ctx);
  ctx.service.decide(reportId, 'valid', maintainerToken);
  const req = (await ctx.service.payout(reportId, maintainerToken, undefined, 'u')).body.accepts[0];
  ctx.chain.settleResult = { success: false, transaction: '', errorReason: 'submission_failed' };
  const r = await ctx.service.payout(reportId, maintainerToken, header(req), 'u');
  assert.equal(r.status, 402);
  assert.equal(ctx.store.getReport(reportId).status, 'valid');
});
