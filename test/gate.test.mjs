import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { derivePseudonym, programSecret } from '../gate/pseudonym.mjs';
import { GateError } from '../gate/service.mjs';
import { buildSubmission, fakePresentation, HUMAN_1, HUMAN_2, REPORT, setup } from './fakes.mjs';

const rejects = (p, code) => assert.rejects(p, (e) => e instanceof GateError && e.code === code, `expected ${code}`);

test('pseudonym: deterministic per program, differs across programs and humans', () => {
  const master = randomBytes(32);
  const s1 = programSecret(master, 'prg_a'), s2 = programSecret(master, 'prg_b');
  assert.equal(derivePseudonym(s1, 'DK', 'X1'), derivePseudonym(s1, 'DK', 'X1'));
  assert.notEqual(derivePseudonym(s1, 'DK', 'X1'), derivePseudonym(s2, 'DK', 'X1'));
  assert.notEqual(derivePseudonym(s1, 'DK', 'X1'), derivePseudonym(s1, 'DK', 'X2'));
  assert.notEqual(derivePseudonym(s1, 'DK', 'X1'), derivePseudonym(s1, 'SE', 'X1'));
  assert.match(derivePseudonym(s1, 'DK', 'X1'), /^[0-9a-f]{64}$/);
  assert.throws(() => derivePseudonym(s1, 'DK', undefined));
});

test('accepted report: same human gets the same pseudonym across accounts and agents', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', maxOpen: 5 });
  const r1 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  const r2 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, HUMAN_1));
  const r3 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 201, HUMAN_2));
  const list = ctx.service.listReports(programId, maintainerToken);
  const p = Object.fromEntries(list.map((r) => [r.reportId, r.pseudonymPrefix]));
  assert.equal(p[r1.reportId], p[r2.reportId]);
  assert.notEqual(p[r1.reportId], p[r3.reportId]);
  assert.equal(ctx.chain.calls.anchorAudit, 3);
});

test('raw identity attributes are never stored', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-test-'));
  const file = path.join(dir, 'gate.sqlite');
  const ctx = await setup({ storeFile: file });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  ctx.store.db.exec('PRAGMA wal_checkpoint(TRUNCATE);');
  ctx.store.close();
  for (const f of fs.readdirSync(dir)) {
    const bytes = fs.readFileSync(path.join(dir, f));
    assert.equal(bytes.includes(Buffer.from(HUMAN_1.idDocNo)), false, `doc number found in ${f}`);
  }
  fs.rmSync(dir, { recursive: true });
});

test('ban follows the human across accounts and agents', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p' });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  ctx.service.decide(r.reportId, 'ban', maintainerToken);
  const audits = ctx.chain.calls.anchorAudit;
  await rejects(ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, HUMAN_1)), 'banned');
  assert.equal(ctx.chain.calls.anchorAudit, audits, 'no audit anchored for a banned human');
  // A different human with the agent of the same kind still gets in.
  await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 201, HUMAN_2));
});

test('rate limit: max open reports per human', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', maxOpen: 2 });
  const a = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, HUMAN_1));
  await rejects(ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1)), 'too_many_open');
  ctx.service.decide(a.reportId, 'invalid', maintainerToken);
  await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
});

test('challenge nonce is single use', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const body = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await ctx.service.submitReport(programId, body);
  const before = { ...ctx.chain.calls };
  await rejects(ctx.service.submitReport(programId, body), 'challenge_replayed');
  assert.deepEqual(ctx.chain.calls, before, 'replay rejected before any chain call');
});

test('challenge expires', async () => {
  let t = 1_000_000;
  const ctx = await setup({ now: () => t, config: { challengeTtlMs: 1000 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const body = await buildSubmission(ctx, programId, 101, HUMAN_1);
  t += 1001;
  await rejects(ctx.service.submitReport(programId, body), 'challenge_expired');
});

test('challenge is bound to program and agent token', async () => {
  const ctx = await setup();
  const p1 = ctx.service.createProgram({ name: 'p1' }).programId;
  const p2 = ctx.service.createProgram({ name: 'p2' }).programId;
  const body = await buildSubmission(ctx, p1, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(p2, body), 'challenge_mismatch');
  await rejects(ctx.service.submitReport(p1, { ...body, agentToken: '102' }), 'challenge_mismatch');
});

test('signature binding: wrong wallet or altered report is rejected', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  // Agent 101's challenge signed by agent 201's wallet.
  const wrong = await buildSubmission(ctx, programId, 101, HUMAN_1, { signer: ctx.accounts[201] });
  await rejects(ctx.service.submitReport(programId, wrong), 'signature_mismatch');
  // Correct wallet, but the report was changed after signing.
  const good = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(programId, { ...good, report: { ...REPORT, severity: 'critical' } }), 'signature_mismatch');
  assert.equal(ctx.chain.calls.verifyPresentation, 0, 'proof is not even checked without a valid binding');
});

test('invalid or incomplete proofs are rejected without an audit anchor', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const bad = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(programId, { ...bad, presentation: fakePresentation(bad.nonce, HUMAN_1, false) }), 'proof_invalid');
  const noReveal = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(programId, { ...noReveal, presentation: fakePresentation(noReveal.nonce, { idDocIssuer: 'DK' }) }), 'proof_incomplete');
  assert.equal(ctx.chain.calls.anchorAudit, 0);
});

test('slop without proof is rejected locally: no chain or registry call', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const slop = [
    { report: REPORT },
    { agentToken: '101', report: REPORT },
    { agentToken: '101', nonce: 'ab'.repeat(32), report: REPORT },
    { agentToken: '101', nonce: 'ab'.repeat(32), presentation: 'x'.repeat(200), signature: {}, report: REPORT },
    { agentToken: '101', nonce: 'zz', presentation: '{}', signature: {}, report: REPORT },
  ];
  for (let i = 0; i < 50; i++) await assert.rejects(ctx.service.submitReport(programId, slop[i % slop.length]));
  assert.deepEqual(ctx.chain.calls, { anchorChallenge: 0, verifyPresentation: 0, anchorAudit: 0, verifyAccountSignature: 0, settle: 0 });
  assert.equal(ctx.registry.calls, 0);
});

test('challenges require an Active registered agent and are rate limited', async () => {
  const ctx = await setup({ config: { challengesPerWindow: 2 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  await rejects(ctx.service.issueChallenge(programId, '555'), 'agent_not_registered');
  await rejects(ctx.service.issueChallenge(programId, '999'), 'agent_not_active');
  await ctx.service.issueChallenge(programId, '101');
  await ctx.service.issueChallenge(programId, '101');
  await rejects(ctx.service.issueChallenge(programId, '101'), 'challenge_rate_limited');
  // A fresh program does not reset the per-agent budget.
  const other = ctx.service.createProgram({ name: 'other' }).programId;
  await rejects(ctx.service.issueChallenge(other, '101'), 'challenge_rate_limited');
  assert.equal(ctx.chain.calls.anchorChallenge, 2);
});

test('challenge rate limit holds under concurrent requests', async () => {
  const ctx = await setup({ config: { challengesPerWindow: 2 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const results = await Promise.allSettled(Array.from({ length: 6 }, () => ctx.service.issueChallenge(programId, '102')));
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
  assert.equal(ctx.chain.calls.anchorChallenge, 2);
});

test('maintainer endpoints require the program token', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const other = ctx.service.createProgram({ name: 'q' });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  assert.throws(() => ctx.service.listReports(programId, undefined), (e) => e.code === 'unauthorized');
  assert.throws(() => ctx.service.decide(r.reportId, 'valid', other.maintainerToken), (e) => e.code === 'unauthorized');
  const pub = ctx.service.publicReport(r.reportId);
  assert.equal(pub.body, undefined, 'public view does not leak the report body');
  assert.equal(pub.pseudonym, undefined);
});
