// /judge: every named attack points at a test that exists, the page keeps the /board privacy rules, and the
// cost table comes from the recorded run and the fee read-back, not from typed-in numbers.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { createHandler } from '../gate/app.mjs';
import { ATTACKS, buildJudge } from '../gate/judge.mjs';
import { REPO_ROOT } from '../lib/config.mjs';
import { setup } from './fakes.mjs';

const read = (p) => fs.readFileSync(path.join(REPO_ROOT, p), 'utf8');

test('judge: every attack names a test that exists in the suite', () => {
  assert.ok(ATTACKS.length >= 10);
  const ids = new Set();
  for (const a of ATTACKS) {
    assert.ok(!ids.has(a.id), `duplicate id ${a.id}`);
    ids.add(a.id);
    assert.ok(a.responses.length && a.tests.length, a.id);
    for (const t of a.tests) {
      const src = read(t.file);
      const quoted = [`test('${t.name.replace(/'/g, "\\'")}'`, `test("${t.name}"`];
      assert.ok(quoted.some((q) => src.includes(q)), `${a.id}: no test named ${JSON.stringify(t.name)} in ${t.file}`);
    }
  }
});

test('judge: every listed error code is one the gate can actually return', () => {
  const src = ['gate/service.mjs', 'gate/app.mjs', 'gate/x402.mjs'].map(read).join('\n');
  for (const a of ATTACKS) {
    for (const [status, code] of a.responses) {
      if (status === null || /\s/.test(code)) continue; // descriptive outcomes (Action verdicts, client refusals)
      assert.ok(src.includes(`'${code}'`), `${a.id}: ${code} not found in the gate source`);
    }
  }
});

test('judge.json: recorded run numbers, real fees, CCDExplorer links, no wallets, addresses or logins', () => {
  const run = JSON.parse(read('demo/last-run.json'));
  const fees = JSON.parse(read('demo/fees-2026-12-01.json'));
  const j = buildJudge();
  assert.equal(j.run.programId, run.steps.a.programId);
  assert.equal(j.run.checksPassed, Object.values(run.checks).filter(Boolean).length);
  const junk = j.costs[0];
  assert.equal(junk.transactions, 0);
  assert.equal(junk.gateFeeMicroCcd, run.steps.b.gateFeesMicroCcd);
  const accepted = j.costs.find((c) => c.scenario.startsWith('Accepted report'));
  const fee = (h) => BigInt(fees.transactions.find((t) => t.hash === h).senderFeeMicroCcd);
  assert.equal(accepted.gateFeeMicroCcd, String(fee(run.steps.c.requestTx) + fee(run.steps.c.auditTx)));
  const paid = j.costs.find((c) => c.scenario.startsWith('Valid report paid'));
  assert.equal(paid.maintainerMicroCcd, run.steps.d.amountMicroCcd);
  assert.equal(BigInt(paid.gateFeeMicroCcd), -BigInt(run.steps.d.deltasMicroCcd.gate), 'sponsor fee read back = gate balance delta in the run');

  const text = JSON.stringify(j);
  const links = text.match(/https:\/\/[^"]+/g) ?? [];
  assert.ok(links.length >= 5);
  for (const l of links) assert.match(l, /^https:\/\/ccdexplorer\.io\/testnet\/transaction\/[0-9a-f]{64}$/);
  const secrets = [run.agents.A.wallet, run.agents.B.wallet, run.steps.d.payTo, 'demo-reporter', ...fees.transactions.flatMap((t) => [t.sender, t.sponsor])];
  for (const s of secrets.filter(Boolean)) assert.ok(!text.includes(s), `judge.json leaks ${s.slice(0, 6)}…`);
  assert.doesNotMatch(text, /"(attestation|presentation|body|agentWallet|githubLogin|payTo|signature|sender|sponsor)":/);
});

test('judge page: served with the dashboard hardening headers, renders from /judge.json with textContent only', async () => {
  const ctx = await setup();
  const server = http.createServer(createHandler({ service: ctx.service, attestationKey: ctx.attestationKey, publicUrl: 'http://x' }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const page = await fetch(`${base}/judge`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /script-src 'self'/);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(await page.text(), /what it stops/);
    const js = await (await fetch(`${base}/judge.js`)).text();
    assert.doesNotMatch(js, /innerHTML|insertAdjacentHTML|document\.write/);
    const data = await (await fetch(`${base}/judge.json`)).json();
    assert.equal(data.attacks.length, ATTACKS.length);
    assert.match(read('web/index.html'), /href="\/judge"/, 'the board links to the judge page');
  } finally {
    server.close();
  }
});

test('explorer links: dashboard, action and config use CCDExplorer, not CCDScan', () => {
  for (const f of ['lib/config.mjs', 'web/app.js', 'web/judge.js', 'action/index.mjs', 'README.md']) {
    assert.doesNotMatch(read(f), /ccdscan/i, f);
  }
});
