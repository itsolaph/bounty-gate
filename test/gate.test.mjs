import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { AccountAddress, buildBasicAccountSigner, signMessage, verifyMessageSignature } from '@concordium/web-sdk';
import { derivePseudonym, normalizeDocNo, programSecret } from '../gate/pseudonym.mjs';
import { GateError } from '../gate/service.mjs';
import { verifyAttestation, publicKeyB64 } from '../gate/attestation.mjs';
import { bodySha256, canonicalSignature, challengeMessage, parseAgentToken, reportDigest } from '../lib/protocol.mjs';
import { buildSubmission, challengeRequest, fakePresentation, HUMAN_1, HUMAN_2, issue, makeAccount, REPORT, setup } from './fakes.mjs';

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
  assert.throws(() => derivePseudonym(s1, 'DK', ' - '), 'separators only is not a document number');
});

test('pseudonym: document numbers are normalised (NFKC, case, spaces, dashes) before the HMAC', () => {
  const s = programSecret(randomBytes(32), 'prg_a');
  const p = derivePseudonym(s, 'DK', 'AB1234567');
  for (const v of ['ab1234567', 'AB 123 4567', 'AB-123-4567', 'ab–1234—567', 'ＡＢ１２３４５６７', ' AB\t1234567 ']) {
    assert.equal(derivePseudonym(s, 'DK', v), p, `variant ${JSON.stringify(v)}`);
  }
  assert.equal(derivePseudonym(s, ' dk ', 'AB1234567'), p, 'issuer normalised too');
  assert.equal(normalizeDocNo('x-y z'), 'XYZ');
});

test('accepted report: same human gets the same pseudonym across accounts and agents', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', maxOpen: 5 });
  const r1 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  const r2 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, { ...HUMAN_1, idDocNo: 'test doc 1111' }));
  const r3 = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 201, HUMAN_2));
  const list = ctx.service.listReports(programId, maintainerToken);
  const p = Object.fromEntries(list.map((r) => [r.reportId, r.pseudonymPrefix]));
  assert.equal(p[r1.reportId], p[r2.reportId], 'differently formatted document number, same human');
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

test('banned agent token gets no new challenge in that program (no anchor paid)', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p' });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  ctx.service.decide(r.reportId, 'ban', maintainerToken);
  const anchors = ctx.chain.calls.anchorChallenge;
  await rejects(issue(ctx, programId, 101), 'agent_banned');
  assert.equal(ctx.chain.calls.anchorChallenge, anchors);
  const other = ctx.service.createProgram({ name: 'other' }).programId;
  await issue(ctx, other, 101); // the ban is per program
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

test('race: concurrent submissions of one human cannot exceed max open', async () => {
  const ctx = await setup({ config: { challengesPerWindow: 20 } });
  const { programId } = ctx.service.createProgram({ name: 'p', maxOpen: 2 });
  const bodies = [];
  for (let i = 0; i < 5; i++) bodies.push(await buildSubmission(ctx, programId, i % 2 ? 102 : 101, HUMAN_1));
  ctx.chain.anchorDelayMs = 30;
  const results = await Promise.allSettled(bodies.map((b) => ctx.service.submitReport(programId, b)));
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
  assert.ok(results.filter((r) => r.status === 'rejected').every((r) => r.reason.code === 'too_many_open'));
});

test('race: a ban issued while the audit anchor is in flight still keeps the report out', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', maxOpen: 5 });
  const first = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  const body = await buildSubmission(ctx, programId, 102, HUMAN_1);
  ctx.chain.anchorDelayMs = 50;
  const pending = ctx.service.submitReport(programId, body);
  await new Promise((r) => setTimeout(r, 10));
  ctx.service.decide(first.reportId, 'ban', maintainerToken);
  await rejects(pending, 'banned');
  assert.equal(ctx.service.listReports(programId, maintainerToken).length, 1);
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

test('server-side failures release the challenge; a bad proof burns it', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const body = await buildSubmission(ctx, programId, 101, HUMAN_1);
  ctx.chain.failAnchorAudit = new Error('14 UNAVAILABLE: 502 Bad Gateway');
  await assert.rejects(ctx.service.submitReport(programId, body));
  const r = await ctx.service.submitReport(programId, body); // same challenge works after the outage
  assert.match(r.reportId, /^rpt_/);

  const flaky = await buildSubmission(ctx, programId, 102, HUMAN_2);
  await rejects(ctx.service.submitReport(programId, { ...flaky, presentation: fakePresentation(flaky.nonce, HUMAN_2, true, { transientFailure: true }) }), 'verifier_unavailable');
  await ctx.service.submitReport(programId, flaky);

  const bad = await buildSubmission(ctx, programId, 201, HUMAN_2);
  await rejects(ctx.service.submitReport(programId, { ...bad, presentation: fakePresentation(bad.nonce, HUMAN_2, false) }), 'proof_invalid');
  await rejects(ctx.service.submitReport(programId, bad), 'challenge_replayed');
});

test('challenge expires', async () => {
  let t = Date.now();
  const ctx = await setup({ now: () => t, config: { challengeTtlMs: 1000 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const body = await buildSubmission(ctx, programId, 101, HUMAN_1, { ts: t });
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

test('signature binding: wrong wallet, altered report or altered GitHub login is rejected', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  // Agent 101's challenge signed by agent 201's wallet.
  const ch = await issue(ctx, programId, 101);
  const acc = ctx.accounts[201];
  const signature = await signMessage(AccountAddress.fromBase58(acc.address),
    challengeMessage({ programId, agentToken: '101', nonce: ch.nonce, digest: reportDigest(REPORT) }), buildBasicAccountSigner(acc.skHex));
  await rejects(ctx.service.submitReport(programId, { agentToken: '101', nonce: ch.nonce, presentation: fakePresentation(ch.nonce, HUMAN_1), signature, report: REPORT }), 'signature_mismatch');
  // Correct wallet, but the report was changed after signing.
  const good = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(programId, { ...good, report: { ...REPORT, severity: 'critical' } }), 'signature_mismatch');
  const good2 = await buildSubmission(ctx, programId, 101, HUMAN_1);
  await rejects(ctx.service.submitReport(programId, { ...good2, report: { ...REPORT, githubLogin: 'attacker' } }), 'signature_mismatch');
  assert.equal(ctx.chain.calls.verifyPresentation, 0, 'proof is not even checked without a valid binding');
});

test('multisig wallet: duplicate numeric keys ("0"/"00") cannot fake a 2-of-2 threshold', async () => {
  const ctx = await setup();
  const multi = await makeAccount({ keys: 2, threshold: 2 });
  ctx.chain.accounts.push(multi);
  ctx.registry.agents[301] = { wallet: multi.address };
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const one = (msg) => signMessage(AccountAddress.fromBase58(multi.address), msg, buildBasicAccountSigner(multi.skHexes[0]));
  // The forged object passes the raw SDK check: it counts "0" and "00" as two keys but checks key 0 twice.
  const probe = (await one('probe'))[0][0];
  const forgedProbe = { 0: { 0: probe, '00': probe } };
  assert.equal(await verifyMessageSignature('probe', forgedProbe, multi.info), true, 'premise: the SDK alone is fooled');
  assert.equal(canonicalSignature(forgedProbe), null);
  assert.equal(canonicalSignature({ '00': { 0: probe } }), null);
  assert.equal(canonicalSignature({ 0: { 0: 'ab' } }), null, 'signature values must be 128 hex');
  assert.deepEqual(canonicalSignature({ 0: { 1: probe.toUpperCase() } }), { 0: { 1: probe } });

  // Challenge request with a forged signature: rejected before any anchor.
  const ts = Date.now();
  const { challengeRequestMessage } = await import('../lib/protocol.mjs');
  const s = (await one(challengeRequestMessage({ programId, agentToken: '301', ts })))[0][0];
  await rejects(ctx.service.issueChallenge(programId, { agentToken: '301', ts, signature: { 0: { 0: s, '00': s } } }, { ip: 'x' }), 'no_signature');
  // Only one real key: rejected by the threshold.
  await rejects(ctx.service.issueChallenge(programId, { agentToken: '301', ts, signature: { 0: { 0: s } } }, { ip: 'x' }), 'signature_mismatch');
  assert.equal(ctx.chain.calls.anchorChallenge, 0);
});

test('challenge requests must be signed by the agent wallet, fresh and single-use', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  await rejects(ctx.service.issueChallenge(programId, { agentToken: '101', ts: Date.now() }, { ip: 'x' }), 'no_signature');
  await rejects(ctx.service.issueChallenge(programId, await challengeRequest(ctx, programId, 101, { signer: ctx.accounts[201] }), { ip: 'x' }), 'signature_mismatch');
  await rejects(ctx.service.issueChallenge(programId, await challengeRequest(ctx, programId, 101, { ts: Date.now() - 10 * 60_000 }), { ip: 'x' }), 'stale_request');
  const other = ctx.service.createProgram({ name: 'q' }).programId;
  await rejects(ctx.service.issueChallenge(other, await challengeRequest(ctx, programId, 101), { ip: 'x' }), 'signature_mismatch');
  assert.equal(ctx.chain.calls.anchorChallenge, 0, 'nothing anchored for unauthenticated requests');
  const req = await challengeRequest(ctx, programId, 101);
  await ctx.service.issueChallenge(programId, req, { ip: 'x' });
  await rejects(ctx.service.issueChallenge(programId, req, { ip: 'x' }), 'challenge_request_replayed');
  assert.equal(ctx.chain.calls.anchorChallenge, 1);
});

test('a failed anchor does not burn the signed challenge request (client retries are safe)', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const req = await challengeRequest(ctx, programId, 101);
  const real = ctx.chain.anchorChallenge;
  ctx.chain.anchorChallenge = async () => { throw new Error('14 UNAVAILABLE: 502'); };
  await assert.rejects(ctx.service.issueChallenge(programId, req, { ip: 'x' }));
  ctx.chain.anchorChallenge = real;
  const ch = await ctx.service.issueChallenge(programId, req, { ip: 'x' });
  assert.match(ch.nonce, /^[0-9a-f]{64}$/);
});

test('challenges require an Active registered agent and are rate limited', async () => {
  const ctx = await setup({ config: { challengesPerWindow: 2 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  ctx.chain.accounts.push(await makeAccount());
  await rejects(ctx.service.issueChallenge(programId, await challengeRequest(ctx, programId, 555, { signer: ctx.accounts[101] }), { ip: 'x' }), 'agent_not_registered');
  await rejects(ctx.service.issueChallenge(programId, await challengeRequest(ctx, programId, 999, { signer: ctx.accounts[201] }), { ip: 'x' }), 'agent_not_active');
  await issue(ctx, programId, 101);
  await issue(ctx, programId, 101);
  await rejects(issue(ctx, programId, 101), 'challenge_rate_limited');
  // A fresh program does not reset the per-agent budget.
  const other = ctx.service.createProgram({ name: 'other' }).programId;
  await rejects(issue(ctx, other, 101), 'challenge_rate_limited');
  assert.equal(ctx.chain.calls.anchorChallenge, 2);
});

test('agent token ids must fit a u64 (400, not a crash)', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  assert.equal(parseAgentToken('18446744073709551615'), '18446744073709551615');
  assert.equal(parseAgentToken('18446744073709551616'), null);
  assert.equal(parseAgentToken('0101'), null);
  await rejects(ctx.service.issueChallenge(programId, { agentToken: '99999999999999999999', ts: Date.now(), signature: {} }, { ip: 'x' }), 'bad_request');
  await rejects(ctx.service.submitReport(programId, { agentToken: '99999999999999999999' }), 'no_agent');
});

test('per-IP and gate-wide daily anchor budgets, reserved before the await', async () => {
  const ctx = await setup({ config: { challengesPerIpPerDay: 2, challengesPerDay: 3, challengesPerWindow: 10 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  await issue(ctx, programId, 101, { ip: 'client-a' });
  await issue(ctx, programId, 102, { ip: 'client-a' });
  await rejects(issue(ctx, programId, 201, { ip: 'client-a' }), 'ip_budget_exhausted');
  await issue(ctx, programId, 201, { ip: 'client-b' });
  await rejects(issue(ctx, programId, 201, { ip: 'client-c' }), 'gate_budget_exhausted');
  assert.equal(ctx.chain.calls.anchorChallenge, 3);

  const ctx2 = await setup({ config: { challengesPerIpPerDay: 2, challengesPerWindow: 10 } });
  const p2 = ctx2.service.createProgram({ name: 'p' }).programId;
  ctx2.chain.anchorDelayMs = 20;
  const reqs = await Promise.all([101, 102, 201, 101, 102, 201].map((a) => challengeRequest(ctx2, p2, a)));
  const res = await Promise.allSettled(reqs.map((r) => ctx2.service.issueChallenge(p2, r, { ip: 'client-z' })));
  assert.equal(res.filter((r) => r.status === 'fulfilled').length, 2);
});

test('challenge rate limit holds under concurrent requests', async () => {
  const ctx = await setup({ config: { challengesPerWindow: 2 } });
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const reqs = await Promise.all(Array.from({ length: 6 }, () => challengeRequest(ctx, programId, 102)));
  const results = await Promise.allSettled(reqs.map((r) => ctx.service.issueChallenge(programId, r, { ip: '127.0.0.1' })));
  assert.equal(results.filter((r) => r.status === 'fulfilled').length, 2);
  assert.equal(ctx.chain.calls.anchorChallenge, 2);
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
    { agentToken: '101', nonce: 'ab'.repeat(32), presentation: 'x'.repeat(200), signature: { 0: { 0: 'ab'.repeat(64) } }, report: REPORT },
    { agentToken: '101', nonce: 'zz', presentation: '{}', signature: {}, report: REPORT },
  ];
  for (let i = 0; i < 50; i++) await assert.rejects(ctx.service.submitReport(programId, slop[i % slop.length]));
  assert.deepEqual(ctx.chain.calls, { anchorChallenge: 0, verifyPresentation: 0, anchorAudit: 0, verifyAccountSignature: 0, submit: 0, prepare: 0 });
  assert.equal(ctx.registry.calls, 0);
});

test('program input validation: whole microCCD >= 1, repo string <= 200, maxOpen integer', () => {
  const svc = (async () => (await setup()).service)();
  return svc.then((s) => {
    const bad = (input) => assert.throws(() => s.createProgram({ name: 'p', ...input }), (e) => e.code === 'bad_request', JSON.stringify(input));
    bad({ bountiesCcd: { low: 0.0000004 } }); // would round to 0 microCCD
    bad({ bountiesCcd: { low: 0.0000015 } }); // sub-microCCD precision
    bad({ bountiesCcd: { low: -1 } });
    bad({ bountiesCcd: { low: 'abc' } });
    bad({ repo: { evil: true } });
    bad({ repo: 'x'.repeat(201) });
    bad({ maxOpen: 1.5 });
    const ok = s.createProgram({ name: 'p', repo: 'org/repo', bountiesCcd: { low: 0.000001, medium: 0.5 } });
    assert.equal(ok.bountiesMicroCcd.low, '1');
    assert.equal(ok.bountiesMicroCcd.medium, '500000');
  });
});

test('attestation: carries status, GitHub login and body digest; none for invalid or banned reports', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p', maxOpen: 5 });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  const a = ctx.service.attest(r.reportId);
  assert.equal(verifyAttestation(a, publicKeyB64(ctx.attestationKey)), true);
  const p = JSON.parse(a.payload);
  assert.equal(p.v, 2);
  assert.equal(p.status, 'pending');
  assert.equal(p.githubLogin, 'octo-reporter');
  assert.equal(p.bodySha256, bodySha256(REPORT.body));
  assert.equal(p.reportDigest, reportDigest(REPORT));
  ctx.service.decide(r.reportId, 'valid', maintainerToken);
  assert.equal(JSON.parse(ctx.service.attest(r.reportId).payload).status, 'valid');

  const inv = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 102, HUMAN_1));
  ctx.service.decide(inv.reportId, 'invalid', maintainerToken);
  assert.throws(() => ctx.service.attest(inv.reportId), (e) => e.code === 'not_attestable');
  const ban = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 201, HUMAN_2));
  ctx.service.decide(ban.reportId, 'ban', maintainerToken);
  assert.throws(() => ctx.service.attest(ban.reportId), (e) => e.code === 'not_attestable');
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

test('public board: read-only, no body, wallet or GitHub login, and no token needed', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p', repo: 'demo-org/demo-repo' });
  const r = await ctx.service.submitReport(programId, await buildSubmission(ctx, programId, 101, HUMAN_1));
  const board = ctx.service.publicBoard(programId);
  assert.equal(board.programId, programId);
  assert.equal(board.reports.length, 1);
  const row = board.reports[0];
  assert.equal(row.reportId, r.reportId);
  assert.equal(row.status, 'pending');
  assert.match(row.auditTx, /^[0-9a-f]{64}$/);
  for (const k of ['body', 'agentWallet', 'githubLogin', 'payTo', 'pseudonym', 'tokenHash']) {
    assert.equal(row[k], undefined, `public board must not expose ${k}`);
  }
  assert.equal(row.pseudonymPrefix.length, 12);
  const programs = ctx.service.publicPrograms();
  assert.equal(programs.length, 1);
  assert.equal(programs[0].tokenHash, undefined, 'public program list must not expose the token hash');
  assert.throws(() => ctx.service.publicBoard('prg_missing'), (e) => e.code === 'program_not_found');
});
