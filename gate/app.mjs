// HTTP layer (node:http, no framework). Maps routes onto the service.
import fs from 'node:fs';
import path from 'node:path';
import { GateError } from './service.mjs';
import { publicKeyB64 } from './attestation.mjs';
import { PAYMENT_HEADER, encodeSettlement } from './x402.mjs';
import { EXPLORER_TX_URL, REPO_ROOT } from '../lib/config.mjs';

const MAX_BODY = 300_000;
const WEB_DIR = path.join(REPO_ROOT, 'web');
const STATIC = { '/': 'index.html', '/app.js': 'app.js', '/style.css': 'style.css' };
const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8' };

/** Client address for the per-IP challenge budget. X-Forwarded-For is honoured only behind a trusted proxy. */
function clientIp(req, trustProxy) {
  if (trustProxy) {
    const xff = String(req.headers['x-forwarded-for'] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
    if (xff.length) return xff[xff.length - 1];
  }
  return req.socket?.remoteAddress ?? 'unknown';
}

export function createHandler({ service, attestationKey, publicUrl, info = {}, trustProxy = process.env.TRUST_PROXY === '1' }) {
  const routes = [
    ['GET', /^\/health$/, () => ({ body: { ok: true, ...info } })],
    ['GET', /^\/\.well-known\/bounty-gate\.json$/, () => ({
      body: {
        protocol: 'bounty-gate/v1', attestationKey: { alg: 'Ed25519', publicKey: publicKeyB64(attestationKey) },
        network: 'concordium:testnet', explorerTx: EXPLORER_TX_URL('{hash}'), ...info,
      },
    })],
    ['POST', /^\/programs$/, ({ body }) => ({ status: 201, body: service.createProgram(body) })],
    ['GET', /^\/programs\/([\w-]+)$/, ({ m }) => ({ body: service.publicProgram(m[1]) })],
    ['GET', /^\/board$/, () => ({ body: { programs: service.publicPrograms() } })],
    ['GET', /^\/programs\/([\w-]+)\/board$/, ({ m }) => ({ body: service.publicBoard(m[1]) })],
    ['GET', /^\/programs\/([\w-]+)\/challenge$/, () => {
      throw new GateError(405, 'signature_required', 'POST { agentToken, ts, signature } signed by the agent registry wallet');
    }],
    ['POST', /^\/programs\/([\w-]+)\/challenge$/, async ({ m, body, req }) => ({
      status: 201, body: await service.issueChallenge(m[1], body, { ip: clientIp(req, trustProxy) }),
    })],
    ['POST', /^\/programs\/([\w-]+)\/reports$/, async ({ m, body }) => ({ status: 201, body: await service.submitReport(m[1], body) })],
    ['GET', /^\/programs\/([\w-]+)\/reports$/, ({ m, bearer }) => ({ body: { reports: service.listReports(m[1], bearer) } })],
    ['GET', /^\/reports\/([\w-]+)$/, ({ m, bearer }) => ({ body: bearer ? service.getReportForMaintainer(m[1], bearer) : service.publicReport(m[1]) })],
    ['POST', /^\/reports\/([\w-]+)\/decision$/, ({ m, body, bearer }) => ({ body: service.decide(m[1], body?.decision, bearer) })],
    ['POST', /^\/reports\/([\w-]+)\/payee$/, async ({ m, body, bearer }) => ({ body: await service.approvePayee(m[1], body?.payTo, bearer) })],
    ['POST', /^\/reports\/([\w-]+)\/payout$/, async ({ m, bearer, req }) => {
      const r = await service.payout(m[1], bearer, req.headers[PAYMENT_HEADER], `${publicUrl}/reports/${m[1]}/payout`);
      const headers = { ...(r.headers ?? {}) };
      if (r.settlement) headers['payment-response'] = encodeSettlement(r.settlement);
      return { status: r.status, body: r.body, headers };
    }],
    ['POST', /^\/reports\/([\w-]+)\/payout\/release$/, async ({ m, body, bearer }) => ({ body: await service.releasePayout(m[1], body?.payoutTx, bearer) })],
    ['GET', /^\/attest\/([\w-]+)$/, ({ m }) => ({ body: service.attest(m[1]) })],
  ];

  async function handle(req, res) {
    let url;
    try {
      url = new URL(req.url, 'http://gate.local');
    } catch {
      return send(res, 400, { error: 'bad_request', message: 'invalid request target' });
    }
    try {
      if (req.method === 'GET' && STATIC[url.pathname]) return serveStatic(res, STATIC[url.pathname]);
      const route = routes.find(([method, re]) => method === req.method && re.test(url.pathname));
      if (!route) throw new GateError(404, 'not_found', 'no such route');
      const m = url.pathname.match(route[1]);
      const body = req.method === 'POST' ? await readJson(req) : undefined;
      const auth = req.headers.authorization ?? '';
      const bearer = auth.startsWith('Bearer ') ? auth.slice(7) : undefined;
      const out = await route[2]({ m, url, body, bearer, req });
      send(res, out.status ?? 200, out.body, out.headers);
    } catch (err) {
      if (err instanceof GateError) return send(res, err.status, { error: err.code, message: err.message, ...(err.extra ?? {}) });
      // Never echo request bodies or internal details: they can contain identity data.
      console.error('internal error on', req.method, url.pathname, '-', String(err?.message ?? err).slice(0, 200));
      send(res, 500, { error: 'internal', message: 'internal error' });
    }
  }

  // node:http does not await the handler; never let a rejection escape (the process would exit).
  return function handler(req, res) {
    handle(req, res).catch(() => {
      try {
        if (!res.headersSent) send(res, 400, { error: 'bad_request', message: 'bad request' });
        else res.destroy();
      } catch {
        /* socket already gone */
      }
    });
  };
}

function send(res, status, body, headers = {}) {
  const exposed = Object.keys(headers).join(', ');
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store',
    ...(exposed ? { 'access-control-expose-headers': exposed } : {}), ...headers,
  });
  res.end(JSON.stringify(body));
}

function serveStatic(res, file) {
  const full = path.join(WEB_DIR, file);
  res.writeHead(200, {
    'content-type': MIME[path.extname(file)], 'cache-control': 'no-store', 'x-frame-options': 'DENY',
    'content-security-policy': "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'",
  });
  res.end(fs.readFileSync(full));
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > MAX_BODY) throw new GateError(413, 'too_large', 'request body too large');
    chunks.push(c);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new GateError(400, 'bad_json', 'body must be JSON');
  }
}
