#!/usr/bin/env node
// MCP over stdio: newline-delimited JSON-RPC on stdin/stdout, forwarded to a running gate over HTTP(S).
//   BOUNTY_GATE_URL  the gate to talk to (default http://localhost:8402; https required for other hosts)
// No keys are read here: the agent signs with its own wallet and passes signatures in tool arguments.
// Logs go to stderr only; stdout carries protocol messages and nothing else.
import fs from 'node:fs';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';
import { assertSecureGateUrl } from '../agent-sdk/index.mjs';
import { createMcpServer } from './mcp.mjs';

/** call(method, path, body) against a gate base URL; returns { status, body } and never throws on HTTP errors. */
export function httpCaller(gateUrl, { fetchImpl = fetch, timeoutMs = 180_000 } = {}) {
  assertSecureGateUrl(gateUrl);
  const base = gateUrl.replace(/\/$/, '');
  return async (method, path, body) => {
    const res = await fetchImpl(`${base}${path}`, {
      method,
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
    return { status: res.status, body: await res.json().catch(() => ({})) };
  };
}

/** Serves one MCP session over the given streams; resolves when input ends. */
export function serveStdio({ call, input = process.stdin, output = process.stdout }) {
  const server = createMcpServer({ call });
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  const pending = new Set();
  const write = (obj) => output.write(`${JSON.stringify(obj)}\n`);
  rl.on('line', (line) => {
    if (!line.trim()) return;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      write({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      return;
    }
    const p = server.handle(msg).then((reply) => reply && write(reply));
    pending.add(p);
    p.finally(() => pending.delete(p));
  });
  return new Promise((resolve) => rl.on('close', () => Promise.allSettled([...pending]).then(resolve)));
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
if (isMain) {
  const gateUrl = process.env.BOUNTY_GATE_URL ?? 'http://localhost:8402';
  try {
    const call = httpCaller(gateUrl);
    console.error(`bounty-gate MCP (stdio) -> ${new URL(gateUrl).origin}`);
    await serveStdio({ call });
  } catch (e) {
    console.error(String(e?.message ?? e));
    process.exit(1);
  }
}
