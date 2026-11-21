import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { generateKey, publicKeyB64, signAttestation, verifyAttestation } from '../gate/attestation.mjs';
import { createHandler } from '../gate/app.mjs';
import { challengeMessage, reportDigest } from '../lib/protocol.mjs';
import { AccountAddress, buildBasicAccountSigner, signMessage } from '@concordium/web-sdk';
import { challengeRequest, fakePresentation, HUMAN_1, REPORT, setup } from './fakes.mjs';

const fields = { reportId: 'rpt_1', programId: 'prg_1', agentToken: '101', githubLogin: 'octo', status: 'pending', bodySha256: 'aa', reportDigest: 'bb', auditTx: 'aa'.repeat(32), ts: 1, issuedAt: 2 };

test('attestation signs exact bytes and verifies against the public key', () => {
  const key = generateKey();
  const a = signAttestation(key, fields);
  assert.equal(verifyAttestation(a, publicKeyB64(key)), true);
  assert.equal(JSON.parse(a.payload).reportId, 'rpt_1');
  assert.equal(verifyAttestation({ ...a, payload: a.payload.replace('rpt_1', 'rpt_2') }, publicKeyB64(key)), false);
  assert.equal(verifyAttestation({ ...a, payload: a.payload.replace('"pending"', '"paid"') }, publicKeyB64(key)), false);
  assert.equal(verifyAttestation(a, publicKeyB64(generateKey())), false);
  assert.equal(verifyAttestation({ ...a, signature: 'garbage' }, publicKeyB64(key)), false);
});

/** Send a raw HTTP request line (fetch normalises targets, so malformed ones need a socket). */
function rawRequest(port, text) {
  return new Promise((resolve) => {
    const s = net.connect(port, '127.0.0.1', () => s.end(text));
    let out = '';
    s.on('data', (d) => { out += d; });
    s.on('close', () => resolve(out));
    s.on('error', () => resolve(out));
  });
}

test('HTTP: well-known key, signed challenge, attestation, errors as JSON, hardening headers', async () => {
  const ctx = await setup();
  const server = http.createServer(createHandler({ service: ctx.service, attestationKey: ctx.attestationKey, publicUrl: 'http://x' }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');
    assert.match(await page.text(), /Bounty Gate/);
    assert.equal((await fetch(`${base}/app.js`)).status, 200);
    const wk = await (await fetch(`${base}/.well-known/bounty-gate.json`)).json();
    const prog = await (await fetch(`${base}/programs`, { method: 'POST', body: JSON.stringify({ name: 'p' }) })).json();

    assert.equal((await fetch(`${base}/programs/${prog.programId}/challenge?agent=101`)).status, 405, 'unsigned GET challenge is gone');
    const chRes = await fetch(`${base}/programs/${prog.programId}/challenge`, { method: 'POST', body: JSON.stringify(await challengeRequest(ctx, prog.programId, 101)) });
    assert.equal(chRes.status, 201);
    const ch = await chRes.json();
    const acc = ctx.accounts[101];
    const signature = await signMessage(AccountAddress.fromBase58(acc.address),
      challengeMessage({ programId: prog.programId, agentToken: '101', nonce: ch.nonce, digest: reportDigest(REPORT) }), buildBasicAccountSigner(acc.skHex));
    const body = { agentToken: '101', nonce: ch.nonce, presentation: fakePresentation(ch.nonce, HUMAN_1), signature, report: REPORT };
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
    const dec = await fetch(`${base}/reports/${reportId}/decision`, { method: 'POST', headers: { authorization: `Bearer ${prog.maintainerToken}` }, body: '{"decision":"valid"}' });
    assert.equal(dec.status, 200);
    const pr = await fetch(`${base}/reports/${reportId}/payout`, { method: 'POST', headers: { authorization: `Bearer ${prog.maintainerToken}` } });
    assert.equal(pr.status, 402);
    assert.ok(pr.headers.get('payment-required'));
    const bad = await fetch(`${base}/programs`, { method: 'POST', body: JSON.stringify({ name: 'p', repo: { x: 1 } }) });
    assert.equal(bad.status, 400);

    // Malformed absolute-form target: answered with 400, and the server keeps serving.
    const raw = await rawRequest(port, 'GET http://a:99999/ HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n');
    assert.match(raw, /^HTTP\/1\.1 400/);
    assert.equal((await fetch(`${base}/health`)).status, 200);

    // Same target straight into the handler (in case node's parser answered the raw request itself).
    const handler = createHandler({ service: ctx.service, attestationKey: ctx.attestationKey, publicUrl: 'http://x' });
    const mock = { headersSent: false, status: 0, writeHead(s) { this.status = s; this.headersSent = true; }, end(b) { this.body = b; } };
    await handler({ url: 'http://a:99999/', method: 'GET', headers: {}, socket: {} }, mock);
    await new Promise((r) => setImmediate(r));
    assert.equal(mock.status, 400);
    assert.equal(JSON.parse(mock.body).error, 'bad_request');
  } finally {
    server.close();
  }
});
