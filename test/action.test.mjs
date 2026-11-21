import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { classify, judge, rejectComment } from '../action/decide.mjs';
import { generateKey, publicKeyB64, signAttestation } from '../gate/attestation.mjs';

const key = generateKey();
const cfg = { gateUrl: 'https://gate.test', programId: 'prg_aaaaaaaaaaaaaaaa', gatePublicKey: publicKeyB64(key), securityLabel: 'security', marker: '<!-- security-report -->' };
const RID = 'rpt_0123456789abcdef';
const att = (o = {}) => signAttestation(key, { reportId: RID, programId: cfg.programId, agentToken: '1335', auditTx: 'ab'.repeat(32), ts: 1, ...o });

test('classify: non-security issues are ignored', () => {
  assert.equal(classify({ title: 'Typo in README', body: 'fix', labels: [] }, cfg).kind, 'ignore');
  assert.equal(classify(undefined, cfg).kind, 'ignore');
});

test('classify: security reports detected by label, template marker or title', () => {
  assert.equal(classify({ title: 'x', body: 'y', labels: [{ name: 'Security' }] }, cfg).kind, 'reject');
  assert.equal(classify({ title: 'x', body: '<!-- security-report -->\nhi', labels: [] }, cfg).kind, 'reject');
  assert.equal(classify({ title: '[SECURITY] RCE', body: '', labels: [] }, cfg).kind, 'reject');
  assert.deepEqual(classify({ title: '[security] RCE', body: `see bounty-gate:${RID}`, labels: [] }, cfg), { kind: 'check', reportId: RID });
});

test('classify: malformed stamps are not accepted', () => {
  assert.equal(classify({ title: '[security] x', body: 'bounty-gate:rpt_XYZ', labels: [] }, cfg).kind, 'reject');
  assert.equal(classify({ title: '[security] x', body: 'bounty-gate:rpt_0123456789abcdef0', labels: [] }, cfg).kind, 'reject');
});

test('judge: valid attestation accepted', () => {
  const r = judge(RID, { status: 200, body: att() }, cfg);
  assert.equal(r.kind, 'accept');
  assert.equal(r.agentToken, '1335');
});

test('judge: forged, foreign or missing attestations rejected', () => {
  assert.equal(judge(RID, { status: 404, body: { error: 'report_not_found' } }, cfg).kind, 'reject');
  assert.equal(judge(RID, { status: 0, body: null }, cfg).kind, 'reject');
  const forged = signAttestation(generateKey(), { reportId: RID, programId: cfg.programId, agentToken: '1', auditTx: 'x', ts: 1 });
  assert.equal(judge(RID, { status: 200, body: forged }, cfg).reason, 'attestation signature invalid');
  const a = att();
  assert.equal(judge(RID, { status: 200, body: { ...a, payload: a.payload.replace('1335', '9999') } }, cfg).reason, 'attestation signature invalid');
  assert.equal(judge(RID, { status: 200, body: att({ programId: 'prg_other' }) }, cfg).reason, 'attestation is for a different program');
  assert.equal(judge('rpt_ffffffffffffffff', { status: 200, body: att() }, cfg).reason, 'attestation is for a different report');
});

test('action entrypoint runs: non-security issue is ignored without any network call', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-action-'));
  const eventPath = path.join(dir, 'event.json');
  const outPath = path.join(dir, 'out.txt');
  fs.writeFileSync(eventPath, JSON.stringify({ issue: { number: 7, title: 'Docs typo', body: 'fix', labels: [] } }));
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

test('reject comment contains instructions and no untrusted text', () => {
  const c = rejectComment('missing bounty-gate stamp', cfg);
  assert.match(c, /bounty-gate:<reportId>/);
  assert.match(c, /https:\/\/gate\.test\/programs\/prg_/);
});
