import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { classify, COMMENT_MARKER, judge, LABELS, plan, rejectComment } from '../action/decide.mjs';
import { generateKey, publicKeyB64, signAttestation } from '../gate/attestation.mjs';

const key = generateKey();
const cfg = { gateUrl: 'https://gate.test', programId: 'prg_aaaaaaaaaaaaaaaa', gatePublicKey: publicKeyB64(key), securityLabel: 'security', marker: '<!-- security-report -->' };
const RID = 'rpt_0123456789abcdef';
const att = (o = {}) => signAttestation(key, {
  reportId: RID, programId: cfg.programId, agentToken: '1335', githubLogin: 'octo-reporter', status: 'pending',
  bodySha256: 'cd'.repeat(32), reportDigest: 'ef'.repeat(32), auditTx: 'ab'.repeat(32), ts: 1, issuedAt: 2, ...o,
});
const ok = (o) => ({ status: 200, body: att(o) });

test('classify: non-security issues are ignored', () => {
  assert.equal(classify({ title: 'Typo in README', body: 'fix', labels: [] }, cfg).kind, 'ignore');
  assert.equal(classify(undefined, cfg).kind, 'ignore');
});

test('classify: security reports detected by label, template marker or title', () => {
  assert.equal(classify({ title: 'x', body: 'y', labels: [{ name: 'Security' }] }, cfg).kind, 'reject');
  assert.equal(classify({ title: 'x', body: '<!-- security-report -->\nhi', labels: [] }, cfg).kind, 'reject');
  assert.equal(classify({ title: '[SECURITY] RCE', body: '', labels: [] }, cfg).kind, 'reject');
  assert.deepEqual(classify({ title: '[security] RCE', body: `see bounty-gate:${RID}`, labels: [], user: { login: 'Octo-Reporter' } }, cfg),
    { kind: 'check', reportId: RID, author: 'Octo-Reporter' });
});

test('classify: malformed stamps are not accepted', () => {
  assert.equal(classify({ title: '[security] x', body: 'bounty-gate:rpt_XYZ', labels: [] }, cfg).kind, 'reject');
  assert.equal(classify({ title: '[security] x', body: 'bounty-gate:rpt_0123456789abcdef0', labels: [] }, cfg).kind, 'reject');
});

test('judge: valid attestation accepted only for the GitHub login the agent signed (case-insensitive)', () => {
  const r = judge(RID, ok(), cfg, 'Octo-Reporter');
  assert.equal(r.kind, 'accept');
  assert.equal(r.agentToken, '1335');
  assert.equal(judge(RID, ok({ status: 'paid' }), cfg, 'octo-reporter').kind, 'accept');
});

test('judge: a copied stamp on someone else\'s issue is rejected', () => {
  assert.equal(judge(RID, ok(), cfg, 'copycat').reason, 'stamp belongs to a different GitHub account');
  assert.equal(judge(RID, ok({ githubLogin: null }), cfg, 'octo-reporter').reason, 'stamp is not bound to a GitHub account');
  assert.equal(judge(RID, ok(), cfg, '').kind, 'reject');
});

test('judge: forged, foreign, rejected or old-format attestations are rejected', () => {
  assert.equal(judge(RID, { status: 404, body: { error: 'report_not_found' } }, cfg, 'octo-reporter').kind, 'reject');
  assert.equal(judge(RID, { status: 403, body: { error: 'not_attestable' } }, cfg, 'octo-reporter').kind, 'reject');
  assert.equal(judge(RID, ok({ status: 'banned' }), cfg, 'octo-reporter').kind, 'reject');
  const forged = signAttestation(generateKey(), { reportId: RID, programId: cfg.programId, agentToken: '1', githubLogin: 'octo-reporter', status: 'pending', auditTx: 'x', ts: 1 });
  assert.equal(judge(RID, { status: 200, body: forged }, cfg, 'octo-reporter').reason, 'attestation signature invalid');
  const a = att();
  assert.equal(judge(RID, { status: 200, body: { ...a, payload: a.payload.replace('octo-reporter', 'copycat') } }, cfg, 'copycat').reason, 'attestation signature invalid');
  assert.equal(judge(RID, ok({ programId: 'prg_other' }), cfg, 'octo-reporter').reason, 'attestation is for a different program');
  assert.equal(judge('rpt_ffffffffffffffff', ok(), cfg, 'octo-reporter').reason, 'attestation is for a different report');
});

test('judge: gate outages and garbled answers are neutral (never a close)', () => {
  for (const f of [{ status: 0, body: null }, { status: 502, body: null }, { status: 503, body: { error: 'x' } }, { status: 429, body: {} }, { status: 200, body: null }, { status: 200, body: { nope: 1 } }]) {
    assert.equal(judge(RID, f, cfg, 'octo-reporter').kind, 'neutral', JSON.stringify(f));
  }
});

test('plan: labels follow the latest check; neutral removes "verified"; only reject closes', () => {
  const accept = plan({ kind: 'accept', reportId: RID, agentToken: '1', auditTx: 'a' }, { labels: [{ name: LABELS.needs }] });
  assert.deepEqual(accept.addLabels, [LABELS.verified]);
  assert.deepEqual(accept.removeLabels, [LABELS.needs]);
  assert.equal(accept.close, false);
  assert.ok(accept.comment.startsWith(COMMENT_MARKER));
  // Edited after acceptance: the stamp no longer checks out.
  const reject = plan({ kind: 'reject', reason: 'x' }, { labels: [{ name: LABELS.verified }], cfg, closeRejected: true });
  assert.deepEqual(reject.removeLabels, [LABELS.verified]);
  assert.deepEqual(reject.addLabels, [LABELS.needs]);
  assert.equal(reject.close, true);
  const noClose = plan({ kind: 'reject', reason: 'x' }, { labels: [], cfg, closeRejected: false });
  assert.equal(noClose.close, false);
  const neutral = plan({ kind: 'neutral', reason: 'gate unavailable' }, { labels: [LABELS.verified] });
  assert.deepEqual(neutral.removeLabels, [LABELS.verified]);
  assert.deepEqual(neutral.addLabels, [LABELS.unchecked]);
  assert.equal(neutral.close, false);
  // Re-runs with the label already present do not add it again.
  assert.deepEqual(plan({ kind: 'accept', reportId: RID, agentToken: '1', auditTx: 'a' }, { labels: [LABELS.verified] }).addLabels, []);
});

test('action entrypoint runs: non-security issue is ignored without any network call', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-action-'));
  const eventPath = path.join(dir, 'event.json');
  const outPath = path.join(dir, 'out.txt');
  fs.writeFileSync(eventPath, JSON.stringify({ issue: { number: 7, title: 'Docs typo', body: 'fix', labels: [], user: { login: 'someone' } } }));
  const out = execFileSync(process.execPath, [fileURLToPath(new URL('../action/index.mjs', import.meta.url))], {
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH, GITHUB_EVENT_PATH: eventPath, GITHUB_REPOSITORY: 'org/repo', GITHUB_OUTPUT: outPath,
      'INPUT_GATE-URL': 'http://127.0.0.1:9', 'INPUT_PROGRAM-ID': cfg.programId, 'INPUT_GATE-PUBLIC-KEY': cfg.gatePublicKey,
      'INPUT_GITHUB-TOKEN': 'unused',
    },
  });
  assert.match(out, /#7 -> ignore/);
  assert.equal(fs.readFileSync(outPath, 'utf8'), 'decision=ignore\n');
  fs.rmSync(dir, { recursive: true });
});

test('example workflow pins the action to a commit SHA placeholder', () => {
  const wf = fs.readFileSync(fileURLToPath(new URL('../action/example-workflow.yml', import.meta.url)), 'utf8');
  assert.match(wf, /uses: [^\s]+@[0-9a-f]{40}\b/);
  assert.doesNotMatch(wf, /@main\b/);
});

test('reject comment contains instructions and no untrusted text', () => {
  const c = rejectComment('missing bounty-gate stamp', cfg);
  assert.match(c, /bounty-gate:<reportId>/);
  assert.match(c, /https:\/\/gate\.test\/programs\/prg_/);
});
