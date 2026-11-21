import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { generateKey, publicKeyB64, signAttestation, verifyAttestation } from '../gate/attestation.mjs';
import { createHandler } from '../gate/app.mjs';
import { buildSubmission, HUMAN_1, setup } from './fakes.mjs';

const fields = { reportId: 'rpt_1', programId: 'prg_1', agentToken: '101', auditTx: 'aa'.repeat(32), ts: 1 };

test('attestation signs exact bytes and verifies against the public key', () => {
  const key = generateKey();
  const a = signAttestation(key, fields);
  assert.equal(verifyAttestation(a, publicKeyB64(key)), true);
  assert.equal(JSON.parse(a.payload).reportId, 'rpt_1');
  assert.equal(verifyAttestation({ ...a, payload: a.payload.replace('rpt_1', 'rpt_2') }, publicKeyB64(key)), false);
  assert.equal(verifyAttestation(a, publicKeyB64(generateKey())), false);
  assert.equal(verifyAttestation({ ...a, signature: 'garbage' }, publicKeyB64(key)), false);
});

test('HTTP: well-known key, attestation endpoint, errors as JSON', async () => {
  const ctx = await setup();
  const server = http.createServer(createHandler({ service: ctx.service, attestationKey: ctx.attestationKey, publicUrl: 'http://x' }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /Bounty Gate/);
    assert.equal((await fetch(`${base}/app.js`)).status, 200);
    const wk = await (await fetch(`${base}/.well-known/bounty-gate.json`)).json();
    const prog = await (await fetch(`${base}/programs`, { method: 'POST', body: JSON.stringify({ name: 'p' }) })).json();
    const body = await buildSubmission(ctx, prog.programId, 101, HUMAN_1);
    const res = await fetch(`${base}/programs/${prog.programId}/reports`, { method: 'POST', body: JSON.stringify(body) });
    assert.equal(res.status, 201);
    const { reportId } = await res.json();
    const att = await (await fetch(`${base}/attest/${reportId}`)).json();
    assert.equal(verifyAttestation(att, wk.attestationKey.publicKey), true);
    const slop = await fetch(`${base}/programs/${prog.programId}/reports`, { method: 'POST', body: '{"report":{}}' });
    assert.equal(slop.status, 400);
    assert.equal((await slop.json()).error, 'no_agent');
    const unauth = await fetch(`${base}/programs/${prog.programId}/reports`);
    assert.equal(unauth.status, 401);
    const list = await fetch(`${base}/programs/${prog.programId}/reports`, { headers: { authorization: `Bearer ${prog.maintainerToken}` } });
    assert.equal((await list.json()).reports.length, 1);
    const payout = await fetch(`${base}/reports/${reportId}/decision`, { method: 'POST', headers: { authorization: `Bearer ${prog.maintainerToken}` }, body: '{"decision":"valid"}' });
    assert.equal(payout.status, 200);
    const pr = await fetch(`${base}/reports/${reportId}/payout`, { method: 'POST', headers: { authorization: `Bearer ${prog.maintainerToken}` } });
    assert.equal(pr.status, 402);
    assert.ok(pr.headers.get('payment-required'));
  } finally {
    server.close();
  }
});
