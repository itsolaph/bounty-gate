// Entry points and side effects: the GitHub Action against a local mock GitHub API + gate, the CLIs'
// usage exits, and the pseudonym master key location.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import { generateKey, publicKeyB64, signAttestation } from '../gate/attestation.mjs';
import { loadOrCreateMasterKey } from '../gate/server.mjs';
import { masterKeyFile } from '../lib/config.mjs';
import { GITHUB_LOGIN_RE } from '../lib/protocol.mjs';

const run = promisify(execFile);
const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const RID = 'rpt_0123456789abcdef';
const PROGRAM = 'prg_aaaaaaaaaaaaaaaa';

/** One local server playing both the gate (/attest) and the GitHub REST API (/repos/org/repo/...). */
async function mockServer({ gateStatus }) {
  const key = generateKey();
  const calls = [];
  const comments = [];
  const server = http.createServer(async (req, res) => {
    let body = '';
    for await (const c of req) body += c;
    calls.push({ method: req.method, url: req.url, body: body ? JSON.parse(body) : null });
    const json = (status, obj) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(obj === undefined ? '' : JSON.stringify(obj)); };
    if (req.url.startsWith('/attest/')) {
      if (gateStatus !== 200) return json(gateStatus, { error: 'unavailable' });
      return json(200, signAttestation(key, {
        reportId: RID, programId: PROGRAM, agentToken: '1335', githubLogin: 'octo-reporter', status: 'pending',
        bodySha256: 'cd'.repeat(32), reportDigest: 'ef'.repeat(32), auditTx: 'ab'.repeat(32), ts: 1, issuedAt: 2,
      }));
    }
    if (req.method === 'GET' && req.url.startsWith('/repos/org/repo/issues/7/comments')) return json(200, comments);
    if (req.method === 'POST' && req.url === '/repos/org/repo/issues/7/comments') {
      const c = { id: comments.length + 1, user: { type: 'Bot', login: 'github-actions[bot]' }, body: JSON.parse(body).body };
      comments.push(c);
      return json(201, c);
    }
    if (req.method === 'PATCH' && req.url.startsWith('/repos/org/repo/issues/comments/')) return json(200, {});
    if (req.method === 'DELETE' && req.url.startsWith('/repos/org/repo/issues/7/labels/')) return json(200, []);
    if (req.method === 'POST' && req.url === '/repos/org/repo/issues/7/labels') return json(200, []);
    if (req.method === 'PATCH' && req.url === '/repos/org/repo/issues/7') return json(200, {});
    return json(404, { message: 'not found' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, calls, comments, base: `http://127.0.0.1:${server.address().port}`, publicKey: publicKeyB64(key) };
}

async function runAction(mock, issue) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-action-'));
  const eventPath = path.join(dir, 'event.json');
  fs.writeFileSync(eventPath, JSON.stringify({ issue }));
  const { stdout } = await run(process.execPath, [here('../action/index.mjs')], {
    env: {
      PATH: process.env.PATH, GITHUB_EVENT_PATH: eventPath, GITHUB_REPOSITORY: 'org/repo', GITHUB_OUTPUT: path.join(dir, 'out'),
      GITHUB_API_URL: mock.base, 'INPUT_GATE-URL': mock.base, 'INPUT_PROGRAM-ID': PROGRAM, 'INPUT_GATE-PUBLIC-KEY': mock.publicKey,
      'INPUT_GITHUB-TOKEN': 'test-token',
    },
  });
  fs.rmSync(dir, { recursive: true });
  return stdout;
}

const issueBy = (login, labels = []) => ({
  number: 7, state: 'open', title: '[security] RCE in parser', body: `details at the gate\nbounty-gate:${RID}`, labels, user: { login },
});

test('action: a copied stamp is rejected and closed; a re-run updates nothing and posts no second comment', async () => {
  const mock = await mockServer({ gateStatus: 200 });
  try {
    const out1 = await runAction(mock, issueBy('copycat', [{ name: 'bounty-gate-verified' }]));
    assert.match(out1, /#7 -> reject \(stamp belongs to a different GitHub account\)/);
    const first = mock.calls.filter((c) => !c.url.startsWith('/attest'));
    assert.ok(first.some((c) => c.method === 'DELETE' && c.url.endsWith('/labels/bounty-gate-verified')));
    assert.ok(first.some((c) => c.method === 'POST' && c.url.endsWith('/labels') && c.body.labels.includes('needs-bounty-gate')));
    assert.ok(first.some((c) => c.method === 'PATCH' && c.url === '/repos/org/repo/issues/7' && c.body.state === 'closed'));
    assert.equal(mock.comments.length, 1);
    mock.calls.length = 0;
    await runAction(mock, issueBy('copycat', [{ name: 'needs-bounty-gate' }]));
    assert.equal(mock.comments.length, 1, 'no duplicate comment');
    assert.ok(!mock.calls.some((c) => c.method === 'PATCH' && c.url.includes('/issues/comments/')), 'same text: not even an edit');
  } finally {
    mock.server.close();
  }
});

test('action: the stamp owner\'s issue is accepted', async () => {
  const mock = await mockServer({ gateStatus: 200 });
  try {
    const out = await runAction(mock, issueBy('Octo-Reporter'));
    assert.match(out, /#7 -> accept/);
    assert.ok(mock.calls.some((c) => c.method === 'POST' && c.url.endsWith('/labels') && c.body.labels.includes('bounty-gate-verified')));
    assert.ok(!mock.calls.some((c) => c.method === 'PATCH' && c.url === '/repos/org/repo/issues/7'));
  } finally {
    mock.server.close();
  }
});

test('action: a gate outage is neutral: no close, "verified" removed, "unchecked" added', async () => {
  const mock = await mockServer({ gateStatus: 502 });
  try {
    const out = await runAction(mock, issueBy('octo-reporter', [{ name: 'bounty-gate-verified' }]));
    assert.match(out, /#7 -> neutral/);
    assert.ok(mock.calls.some((c) => c.method === 'DELETE' && c.url.endsWith('/labels/bounty-gate-verified')));
    assert.ok(mock.calls.some((c) => c.method === 'POST' && c.url.endsWith('/labels') && c.body.labels.includes('bounty-gate-unchecked')));
    assert.ok(!mock.calls.some((c) => c.method === 'PATCH' && c.url === '/repos/org/repo/issues/7'), 'never closed on an outage');
  } finally {
    mock.server.close();
  }
});

test('CLIs print usage and exit 2 without required arguments', async () => {
  const env = { PATH: process.env.PATH, HOME: os.tmpdir() };
  await assert.rejects(run(process.execPath, [here('../agent-sdk/cli.mjs')], { env }), (e) => e.code === 2 && /usage: bounty-agent submit/.test(e.stderr));
  await assert.rejects(run(process.execPath, [here('../maintainer-cli/cli.mjs'), 'list'], { env }), (e) => e.code === 2 && /BOUNTY_GATE_TOKEN/.test(e.stderr));
  await assert.rejects(run(process.execPath, [here('../maintainer-cli/cli.mjs'), 'nope'], { env: { ...env, BOUNTY_GATE_TOKEN: 'x' } }), (e) => e.code === 2 && /commands:/.test(e.stderr));
  await assert.rejects(run(process.execPath, [here('../maintainer-cli/cli.mjs'), 'list', '--gate', 'http://gate.example.org'], { env: { ...env, BOUNTY_GATE_TOKEN: 'x' } }),
    (e) => e.code === 1 && /https is required/.test(e.stderr));
});

test('master key: configurable path, default outside the data dir, legacy key refused, existing key loaded', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-key-'));
  const saved = { f: process.env.BOUNTY_GATE_MASTER_KEY_FILE, x: process.env.XDG_CONFIG_HOME };
  try {
    process.env.BOUNTY_GATE_MASTER_KEY_FILE = path.join(tmp, 'custom', 'k.key');
    assert.equal(masterKeyFile(), path.join(tmp, 'custom', 'k.key'));
    delete process.env.BOUNTY_GATE_MASTER_KEY_FILE;
    process.env.XDG_CONFIG_HOME = path.join(tmp, 'cfg');
    assert.equal(masterKeyFile(), path.join(tmp, 'cfg', 'bounty-gate', 'gate-master.key'));
    const dataDir = path.join(tmp, 'data');
    fs.mkdirSync(dataDir);
    assert.ok(path.relative(dataDir, masterKeyFile()).startsWith('..'), 'default is outside the data dir');

    const k1 = loadOrCreateMasterKey(masterKeyFile(), dataDir);
    assert.equal(k1.length, 32);
    assert.equal(fs.statSync(masterKeyFile()).mode & 0o777, 0o600);
    assert.deepEqual(loadOrCreateMasterKey(masterKeyFile(), dataDir), k1, 'existing key is loaded, not replaced');

    const data2 = path.join(tmp, 'data2');
    fs.mkdirSync(data2);
    fs.writeFileSync(path.join(data2, 'gate-master.key'), 'ab'.repeat(32));
    assert.throws(() => loadOrCreateMasterKey(path.join(tmp, 'fresh', 'gate-master.key'), data2), /differs/);
    assert.throws(() => loadOrCreateMasterKey(masterKeyFile(), data2), /differs/, 'two different keys: refuse, never pick one silently');
    fs.writeFileSync(path.join(data2, 'gate-master.key'), fs.readFileSync(masterKeyFile()));
    assert.deepEqual(loadOrCreateMasterKey(masterKeyFile(), data2), k1, 'identical copy: allowed');
  } finally {
    if (saved.f === undefined) delete process.env.BOUNTY_GATE_MASTER_KEY_FILE; else process.env.BOUNTY_GATE_MASTER_KEY_FILE = saved.f;
    if (saved.x === undefined) delete process.env.XDG_CONFIG_HOME; else process.env.XDG_CONFIG_HOME = saved.x;
    fs.rmSync(tmp, { recursive: true });
  }
});

test('GitHub logins: users and GitHub App bots', () => {
  for (const ok of ['octo', 'octo-reporter', 'a', 'my-app[bot]', 'A1-b2']) assert.ok(GITHUB_LOGIN_RE.test(ok), ok);
  for (const bad of ['-octo', 'octo-', 'oc--to', 'x'.repeat(40), 'octo[bot]x', 'octo reporter', '']) assert.ok(!GITHUB_LOGIN_RE.test(bad), bad);
});
