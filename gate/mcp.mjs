// MCP adapter: a thin JSON-RPC layer over the gate's HTTP routes. No MCP SDK; the protocol surface used
// here (initialize, ping, tools/list, tools/call) is small enough to implement directly.
//   createMcpServer({ call, info })  call(method, path, body) -> { status, body }
// The same server object backs the streamable HTTP endpoint (POST /mcp, in-process routes) and the stdio
// transport (gate/mcp-stdio.mjs, which forwards to a remote gate over https).
import { challengeMessage, challengeRequestMessage, parseAgentToken, reportDigest, validateReport } from '../lib/protocol.mjs';
import { EXPLORER_TX_URL } from '../lib/config.mjs';

export const MCP_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const SERVER_INFO = { name: 'bounty-gate', title: 'Bounty Gate', version: '0.2.0' };

const ATTESTABLE = new Set(['pending', 'valid', 'paying', 'paid']);
const str = { type: 'string' };
const signatureSchema = {
  type: 'object',
  description: 'Concordium AccountTransactionSignature from signMessage: { "0": { "0": "<128 hex>" } }',
};

export const TOOLS = [
  {
    name: 'get_program',
    title: 'Get a bounty program',
    description: 'Read a bounty program: bounty per severity in microCCD and the open-report limit per human. '
      + 'Without programId, lists the programs on this gate. Read-only, no chain call.',
    inputSchema: { type: 'object', properties: { programId: { ...str, description: 'prg_… id; omit to list programs' } }, additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
  {
    name: 'request_challenge',
    title: 'Request a challenge (gate pays one anchor)',
    description: 'Ask the gate for a single-use challenge. The agent\'s CIS-8004 registry wallet must sign the text in '
      + '`messageToSign` (Concordium signMessage). Call once without `signature` to get that text for a given ts. '
      + 'The gate checks the agent is Active in the Agent Registry, verifies the signature, then anchors a '
      + 'VerificationRequestV1 on Concordium testnet and returns its nonce and request JSON for the ZK proof.',
    inputSchema: {
      type: 'object',
      properties: {
        programId: str,
        agentToken: { ...str, description: 'CIS-8004 agent token id (decimal u64)' },
        ts: { type: 'integer', description: 'milliseconds since epoch; within 5 minutes of gate time' },
        signature: signatureSchema,
      },
      required: ['programId', 'agentToken'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'submit_report',
    title: 'Submit a security report',
    description: 'Submit a report against a challenge. Needs the challenge nonce, a Concordium ID verifiable '
      + 'presentation for the challenge request (age >= 18, reveals idDocIssuer + idDocNo, which the gate turns into a '
      + 'per-program HMAC and drops) and the agent wallet\'s signature over `messageToSign`. Without proof or signature '
      + 'the gate rejects it locally, with no chain call. Call without `signature` to get `messageToSign`.',
    inputSchema: {
      type: 'object',
      properties: {
        programId: str,
        agentToken: str,
        nonce: { ...str, description: '64 hex characters, from request_challenge' },
        presentation: { ...str, description: 'VerifiablePresentationV1 JSON (string)' },
        signature: signatureSchema,
        report: {
          type: 'object',
          properties: {
            title: str, severity: { type: 'string', enum: ['low', 'medium', 'high', 'critical'] }, body: str,
            githubLogin: { ...str, description: 'GitHub account that will open the issue carrying the stamp' },
          },
          required: ['title', 'severity', 'body'],
        },
      },
      required: ['programId', 'agentToken', 'report'],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: 'report_status',
    title: 'Report status and stamp',
    description: 'Public status of a report (pending, valid, invalid, banned, paying, paid), its on-chain anchors with '
      + 'explorer links and, while the report is pending/valid/paying/paid, the gate\'s signed Ed25519 attestation. '
      + 'Never returns the report body.',
    inputSchema: { type: 'object', properties: { reportId: { ...str, description: 'rpt_… id' } }, required: ['reportId'], additionalProperties: false },
    annotations: { readOnlyHint: true, openWorldHint: false },
  },
];

const enc = encodeURIComponent;

function toolResult(status, body, extra = {}) {
  const structured = { httpStatus: status, ...(body && typeof body === 'object' && !Array.isArray(body) ? body : { value: body }), ...extra };
  return { content: [{ type: 'text', text: JSON.stringify(structured, null, 2) }], structuredContent: structured, isError: status >= 400 };
}

const missing = (args, keys) => keys.filter((k) => args[k] === undefined || args[k] === null || args[k] === '');
const links = (b) => {
  const out = {};
  for (const k of ['requestTx', 'auditTx', 'payoutTx']) if (b?.[k]) out[k] = EXPLORER_TX_URL(b[k]);
  return out;
};

const handlers = {
  async get_program(args, call) {
    if (!args.programId) {
      const r = await call('GET', '/board');
      return toolResult(r.status, r.body);
    }
    const r = await call('GET', `/programs/${enc(args.programId)}`);
    return toolResult(r.status, r.body);
  },

  async request_challenge(args, call) {
    const gap = missing(args, ['programId', 'agentToken']);
    if (gap.length) return toolResult(400, { error: 'bad_request', message: `missing ${gap.join(', ')}` });
    const agentToken = parseAgentToken(args.agentToken);
    const ts = Number.isSafeInteger(args.ts) ? args.ts : Date.now();
    const messageToSign = agentToken === null ? undefined : challengeRequestMessage({ programId: args.programId, agentToken, ts });
    const r = await call('POST', `/programs/${enc(args.programId)}/challenge`, { agentToken: args.agentToken, ts, signature: args.signature });
    if (r.status >= 400 && messageToSign) return toolResult(r.status, r.body, { ts, messageToSign });
    return toolResult(r.status, r.body, r.body?.requestTx ? { explorer: links(r.body) } : {});
  },

  async submit_report(args, call) {
    const gap = missing(args, ['programId', 'agentToken', 'report']);
    if (gap.length) return toolResult(400, { error: 'bad_request', message: `missing ${gap.join(', ')}` });
    const r = await call('POST', `/programs/${enc(args.programId)}/reports`, {
      agentToken: args.agentToken, nonce: args.nonce, presentation: args.presentation, signature: args.signature, report: args.report,
    });
    const agentToken = parseAgentToken(args.agentToken);
    if (r.status >= 400 && agentToken !== null && /^[0-9a-f]{64}$/.test(String(args.nonce ?? '')) && !validateReport(args.report)) {
      const messageToSign = challengeMessage({ programId: args.programId, agentToken, nonce: args.nonce, digest: reportDigest(args.report) });
      return toolResult(r.status, r.body, { messageToSign });
    }
    return toolResult(r.status, r.body, r.status < 400 ? { explorer: links(r.body) } : {});
  },

  async report_status(args, call) {
    if (!args.reportId) return toolResult(400, { error: 'bad_request', message: 'missing reportId' });
    const r = await call('GET', `/reports/${enc(args.reportId)}`);
    if (r.status >= 400) return toolResult(r.status, r.body);
    const extra = { explorer: links(r.body) };
    if (ATTESTABLE.has(r.body.status)) {
      const a = await call('GET', `/attest/${enc(args.reportId)}`);
      if (a.status === 200) extra.attestation = a.body;
    }
    return toolResult(r.status, r.body, extra);
  },
};

const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });

/**
 * One JSON-RPC message in, one response out (null for notifications and responses).
 * Tool failures are tool results with isError (MCP convention); protocol misuse is a JSON-RPC error.
 */
export function createMcpServer({ call, info = {}, instructions } = {}) {
  const text = instructions ?? [
    'Bounty Gate: security-report intake on Concordium testnet.',
    'Flow: get_program -> request_challenge (agent registry wallet signs messageToSign) -> build a Concordium ID',
    'presentation for the returned requestJson -> submit_report (wallet signs messageToSign) -> report_status.',
    'Reports without a registered agent, wallet signature and ZK proof are rejected before any chain call.',
  ].join(' ');

  async function handle(msg) {
    if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0') return rpcError(msg?.id, -32600, 'invalid request');
    const isRequest = typeof msg.method === 'string' && msg.id !== undefined && msg.id !== null;
    if (!isRequest) return null; // notification (e.g. notifications/initialized) or a response: nothing to send
    const { id, method, params = {} } = msg;
    switch (method) {
      case 'initialize': {
        const asked = params?.protocolVersion;
        return {
          jsonrpc: '2.0', id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSIONS.includes(asked) ? asked : MCP_PROTOCOL_VERSIONS[0],
            capabilities: { tools: { listChanged: false } },
            serverInfo: { ...SERVER_INFO, ...info },
            instructions: text,
          },
        };
      }
      case 'ping':
        return { jsonrpc: '2.0', id, result: {} };
      case 'tools/list':
        return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
      case 'tools/call': {
        const fn = handlers[params?.name];
        if (!fn) return rpcError(id, -32602, `unknown tool: ${String(params?.name).slice(0, 60)}`);
        const args = params.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? params.arguments : {};
        try {
          return { jsonrpc: '2.0', id, result: await fn(args, call) };
        } catch {
          // Never echo arguments: they can hold an identity presentation.
          return { jsonrpc: '2.0', id, result: toolResult(502, { error: 'gate_unreachable', message: 'the gate could not be reached; retry later' }) };
        }
      }
      default:
        return rpcError(id, -32601, `method not found: ${String(method).slice(0, 60)}`);
    }
  }

  return { handle };
}
