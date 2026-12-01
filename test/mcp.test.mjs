// MCP adapter: every tool over the in-process routes, the streamable HTTP endpoint, the stdio transport and
// the agent card. Chain and registry are the offline fakes, so every chain call is counted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { PassThrough } from 'node:stream';
import { AccountAddress, buildBasicAccountSigner, signMessage } from '@concordium/web-sdk';
import { createHandler } from '../gate/app.mjs';
import { createMcpServer, TOOLS } from '../gate/mcp.mjs';
import { httpCaller, serveStdio } from '../gate/mcp-stdio.mjs';
import { publicKeyB64, verifyAttestation } from '../gate/attestation.mjs';
import { fakePresentation, HUMAN_1, REPORT, setup } from './fakes.mjs';

const signAs = (acc, message) => signMessage(AccountAddress.fromBase58(acc.address), message, buildBasicAccountSigner(acc.skHex));

async function startGate(ctx, opts = {}) {
  const server = http.createServer(createHandler({
    service: ctx.service, attestationKey: ctx.attestationKey, publicUrl: 'https://gate.example.org', info: { gateAccount: 'GATE_ACCOUNT' }, ...opts,
  }));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { server, base: `http://127.0.0.1:${server.address().port}` };
}

/** A minimal MCP client over the streamable HTTP endpoint. */
function httpClient(base) {
  let id = 0;
  const post = (msg, headers = {}) => fetch(`${base}/mcp`, {
    method: 'POST', headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers }, body: JSON.stringify(msg),
  });
  return {
    post,
    async rpc(method, params) {
      const res = await post({ jsonrpc: '2.0', id: ++id, method, params });
      assert.equal(res.status, 200);
      assert.match(res.headers.get('content-type'), /application\/json/);
      return res.json();
    },
    async tool(name, args) {
      const r = await this.rpc('tools/call', { name, arguments: args });
      assert.ok(r.result, JSON.stringify(r));
      return r.result;
    },
  };
}

test('MCP: initialize, tools/list (4 tools with schemas), ping, unknown method and tool', async () => {
  const ctx = await setup();
  const { server, base } = await startGate(ctx);
  try {
    const c = httpClient(base);
    const init = await c.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '1' } });
    assert.equal(init.result.protocolVersion, '2025-06-18');
    assert.deepEqual(init.result.capabilities, { tools: { listChanged: false } });
    assert.equal(init.result.serverInfo.name, 'bounty-gate');
    assert.match(init.result.instructions, /request_challenge/);
    const old = await c.rpc('initialize', { protocolVersion: '1999-01-01' });
    assert.equal(old.result.protocolVersion, '2025-06-18', 'unknown version: the server answers with its latest');

    const list = await c.rpc('tools/list', {});
    assert.deepEqual(list.result.tools.map((t) => t.name), ['get_program', 'request_challenge', 'submit_report', 'report_status']);
    for (const t of list.result.tools) {
      assert.equal(t.inputSchema.type, 'object', t.name);
      assert.ok(t.description.length > 40, t.name);
    }
    assert.deepEqual((await c.rpc('ping')).result, {});
    assert.equal((await c.rpc('resources/list')).error.code, -32601);
    assert.equal((await c.rpc('tools/call', { name: 'pay_me', arguments: {} })).error.code, -32602);
  } finally {
    server.close();
  }
});

test('MCP get_program: lists programs, reads one, unknown id is a tool error (404)', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'demo', repo: 'org/repo', bountiesCcd: { high: 5 } });
  const { server, base } = await startGate(ctx);
  try {
    const c = httpClient(base);
    const all = await c.tool('get_program', {});
    assert.equal(all.isError, false);
    assert.equal(all.structuredContent.programs[0].programId, programId);
    assert.equal(all.structuredContent.programs[0].tokenHash, undefined);
    const one = await c.tool('get_program', { programId });
    assert.equal(one.structuredContent.bountiesMicroCcd.high, '5000000');
    assert.equal(JSON.parse(one.content[0].text).programId, programId, 'text content mirrors the structured result');
    const none = await c.tool('get_program', { programId: 'prg_missing' });
    assert.equal(none.isError, true);
    assert.equal(none.structuredContent.httpStatus, 404);
    assert.equal(none.structuredContent.error, 'program_not_found');
  } finally {
    server.close();
  }
});

test('MCP request_challenge: unsigned -> 401 with the exact text to sign; signed -> anchored challenge', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'p' });
  const { server, base } = await startGate(ctx);
  try {
    const c = httpClient(base);
    const ts = Date.now();
    const first = await c.tool('request_challenge', { programId, agentToken: '101', ts });
    assert.equal(first.isError, true);
    assert.equal(first.structuredContent.httpStatus, 401);
    assert.equal(first.structuredContent.error, 'no_signature');
    assert.equal(first.structuredContent.messageToSign, `bounty-gate/v1\nchallenge-request\nprogram:${programId}\nagent:101\nts:${ts}`);
    assert.equal(ctx.chain.calls.anchorChallenge, 0, 'nothing anchored for an unsigned request');

    const signature = await signAs(ctx.accounts[101], first.structuredContent.messageToSign);
    const wrong = await c.tool('request_challenge', { programId, agentToken: '101', ts, signature: await signAs(ctx.accounts[201], first.structuredContent.messageToSign) });
    assert.equal(wrong.structuredContent.error, 'signature_mismatch');
    const ok = await c.tool('request_challenge', { programId, agentToken: '101', ts, signature });
    assert.equal(ok.isError, false);
    assert.equal(ok.structuredContent.httpStatus, 201);
    assert.match(ok.structuredContent.nonce, /^[0-9a-f]{64}$/);
    assert.match(ok.structuredContent.explorer.requestTx, /^https:\/\/ccdexplorer\.io\/testnet\/transaction\/[0-9a-f]{64}$/);
    assert.equal(ctx.chain.calls.anchorChallenge, 1);

    const unknown = await c.tool('request_challenge', { programId, agentToken: '555', ts: Date.now(), signature });
    assert.equal(unknown.structuredContent.httpStatus, 403);
    assert.equal(unknown.structuredContent.error, 'agent_not_registered');
    const missing = await c.tool('request_challenge', { programId });
    assert.equal(missing.structuredContent.httpStatus, 400);
  } finally {
    server.close();
  }
});

test('MCP submit_report + report_status: slop costs nothing, a proven report is accepted, stamped and not replayable', async () => {
  const ctx = await setup();
  const { programId, maintainerToken } = ctx.service.createProgram({ name: 'p' });
  const { server, base } = await startGate(ctx);
  try {
    const c = httpClient(base);
    // Slop through MCP: no challenge, no proof, no signature.
    for (const args of [
      { programId, agentToken: '101', report: REPORT },
      { programId, agentToken: '101', nonce: 'ab'.repeat(32), report: REPORT },
      { programId, agentToken: '101', nonce: 'ab'.repeat(32), presentation: 'x'.repeat(200), report: REPORT },
    ]) {
      const r = await c.tool('submit_report', args);
      assert.equal(r.isError, true);
      assert.equal(r.structuredContent.httpStatus, 401);
    }
    const noProof = await c.tool('submit_report', { programId, agentToken: '101', nonce: 'ab'.repeat(32), report: REPORT });
    assert.equal(noProof.structuredContent.error, 'no_proof');
    assert.deepEqual(ctx.chain.calls, { anchorChallenge: 0, verifyPresentation: 0, anchorAudit: 0, verifyAccountSignature: 0, submit: 0, prepare: 0 });
    assert.equal(ctx.registry.calls, 0, 'no registry read for slop');

    // Honest flow: challenge -> proof -> sign messageToSign -> submit.
    const ts = Date.now();
    const unsigned = await c.tool('request_challenge', { programId, agentToken: '101', ts });
    const ch = (await c.tool('request_challenge', { programId, agentToken: '101', ts, signature: await signAs(ctx.accounts[101], unsigned.structuredContent.messageToSign) })).structuredContent;
    const presentation = fakePresentation(ch.nonce, HUMAN_1);
    const ask = await c.tool('submit_report', { programId, agentToken: '101', nonce: ch.nonce, presentation, report: REPORT });
    assert.equal(ask.structuredContent.error, 'no_signature');
    assert.match(ask.structuredContent.messageToSign, new RegExp(`^bounty-gate/v1\\nprogram:${programId}\\nagent:101\\nnonce:${ch.nonce}\\nreport:[0-9a-f]{64}$`));
    const signature = await signAs(ctx.accounts[101], ask.structuredContent.messageToSign);
    const ok = await c.tool('submit_report', { programId, agentToken: '101', nonce: ch.nonce, presentation, signature, report: REPORT });
    assert.equal(ok.isError, false, JSON.stringify(ok.structuredContent));
    assert.equal(ok.structuredContent.httpStatus, 201);
    assert.equal(ok.structuredContent.status, 'pending');
    assert.match(ok.structuredContent.explorer.auditTx, /^https:\/\/ccdexplorer\.io\/testnet\/transaction\//);
    const { reportId } = ok.structuredContent;

    const replay = await c.tool('submit_report', { programId, agentToken: '101', nonce: ch.nonce, presentation, signature, report: REPORT });
    assert.equal(replay.structuredContent.error, 'challenge_replayed');

    const st = await c.tool('report_status', { reportId });
    assert.equal(st.isError, false);
    assert.equal(st.structuredContent.status, 'pending');
    assert.equal(st.structuredContent.body, undefined, 'never the report body');
    assert.equal(st.structuredContent.agentWallet, undefined);
    assert.equal(verifyAttestation(st.structuredContent.attestation, publicKeyB64(ctx.attestationKey)), true);
    assert.ok(st.structuredContent.explorer.auditTx);

    ctx.service.decide(reportId, 'ban', maintainerToken);
    const banned = await c.tool('report_status', { reportId });
    assert.equal(banned.structuredContent.status, 'banned');
    assert.equal(banned.structuredContent.attestation, undefined, 'a banned report has no stamp');
    const unknown = await c.tool('report_status', { reportId: 'rpt_missing' });
    assert.equal(unknown.structuredContent.httpStatus, 404);
  } finally {
    server.close();
  }
});

test('MCP over HTTP: notifications get 202, GET is 405, bad JSON and batches are refused, foreign origins get 403', async () => {
  const ctx = await setup();
  const { server, base } = await startGate(ctx);
  try {
    const c = httpClient(base);
    const note = await c.post({ jsonrpc: '2.0', method: 'notifications/initialized' });
    assert.equal(note.status, 202);
    assert.equal(await note.text(), '');
    const get = await fetch(`${base}/mcp`);
    assert.equal(get.status, 405);
    assert.equal(get.headers.get('allow'), 'POST');
    const bad = await fetch(`${base}/mcp`, { method: 'POST', body: '{nope' });
    assert.equal(bad.status, 400);
    assert.equal((await bad.json()).error.code, -32700);
    const batch = await c.post([{ jsonrpc: '2.0', id: 1, method: 'ping' }]);
    assert.equal(batch.status, 400);
    const invalid = await c.post({ id: 1, method: 'ping' });
    assert.equal((await invalid.json()).error.code, -32600);
    const evil = await c.post({ jsonrpc: '2.0', id: 1, method: 'ping' }, { origin: 'https://evil.example' });
    assert.equal(evil.status, 403);
    const same = await c.post({ jsonrpc: '2.0', id: 1, method: 'ping' }, { origin: 'https://gate.example.org' });
    assert.equal(same.status, 200);
  } finally {
    server.close();
  }
});

test('MCP over stdio: newline-delimited JSON-RPC forwarded to a gate over HTTP', async () => {
  const ctx = await setup();
  const { programId } = ctx.service.createProgram({ name: 'stdio-demo' });
  const { server, base } = await startGate(ctx);
  try {
    assert.throws(() => httpCaller('http://gate.example.org'), /https is required/);
    const input = new PassThrough();
    const output = new PassThrough();
    const lines = [];
    output.on('data', (d) => lines.push(...d.toString().split('\n').filter(Boolean)));
    const done = serveStdio({ call: httpCaller(base), input, output });
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    input.write('not json\n');
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'get_program', arguments: { programId } } })}\n`);
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'submit_report', arguments: { programId, agentToken: '101', report: REPORT } } })}\n`);
    input.end();
    await done;
    const msgs = lines.map((l) => JSON.parse(l));
    assert.equal(msgs.length, 4, 'one reply per request, none for the notification');
    const byId = Object.fromEntries(msgs.filter((m) => m.id !== null).map((m) => [m.id, m]));
    assert.equal(byId[1].result.protocolVersion, '2025-03-26');
    assert.equal(byId[2].result.structuredContent.name, 'stdio-demo');
    assert.equal(byId[3].result.isError, true);
    assert.equal(byId[3].result.structuredContent.error, 'no_challenge');
    assert.ok(msgs.some((m) => m.id === null && m.error.code === -32700));
    assert.equal(ctx.chain.calls.anchorChallenge + ctx.chain.calls.anchorAudit, 0);
  } finally {
    server.close();
  }
});

test('MCP: an unreachable gate is a tool error, and the arguments (identity proof) are never echoed', async () => {
  const mcp = createMcpServer({ call: async () => { throw new Error('ECONNREFUSED gate.internal:8402'); } });
  const r = await mcp.handle({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'submit_report', arguments: { programId: 'p', agentToken: '1', presentation: 'SECRET-PROOF', report: REPORT } } });
  assert.equal(r.result.isError, true);
  assert.equal(r.result.structuredContent.error, 'gate_unreachable');
  assert.doesNotMatch(JSON.stringify(r), /SECRET-PROOF|ECONNREFUSED|gate\.internal/);
});

test('agent card: A2A-style card at /.well-known/agent-card.json names the MCP endpoint, tools and attestation key', async () => {
  const ctx = await setup();
  const { server, base } = await startGate(ctx, { gateAgentToken: '1333' });
  try {
    const res = await fetch(`${base}/.well-known/agent-card.json`);
    assert.equal(res.status, 200);
    const card = await res.json();
    for (const k of ['protocolVersion', 'name', 'description', 'url', 'version', 'capabilities', 'defaultInputModes', 'defaultOutputModes', 'skills']) {
      assert.ok(card[k] !== undefined, `card.${k}`);
    }
    assert.equal(card.url, 'https://gate.example.org/mcp');
    assert.deepEqual(card.skills.map((s) => s.id), TOOLS.map((t) => t.name));
    const ext = card.capabilities.extensions[0].params;
    assert.equal(ext.gateAccount, 'GATE_ACCOUNT');
    assert.equal(ext.gateAgentToken, '1333');
    assert.equal(ext.agentRegistry.contract, '<12802,0>');
    const wk = await (await fetch(`${base}/.well-known/bounty-gate.json`)).json();
    assert.equal(ext.attestationKey.publicKey, wk.attestationKey.publicKey);
    assert.ok(ext.interfaces.some((i) => i.protocol === 'mcp' && i.transport === 'streamable-http' && i.url === card.url));
    assert.match(wk.explorerTx, /^https:\/\/ccdexplorer\.io\/testnet\/transaction\/\{hash\}$/);
  } finally {
    server.close();
  }
});
