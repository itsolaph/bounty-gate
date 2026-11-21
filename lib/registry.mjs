// Client for the hosted Concordium Agent Registry MCP (JSON-RPC over HTTP, stateless tools/call).
import { REGISTRY_MCP_URL, REGISTRY_NETWORK } from './config.mjs';
import { withRetry } from './retry.mjs';

let rpcId = 0;

export async function callTool(name, args, { url = REGISTRY_MCP_URL, network = REGISTRY_NETWORK } = {}) {
  const body = JSON.stringify({ jsonrpc: '2.0', id: ++rpcId, method: 'tools/call', params: { name, arguments: { network, ...args } } });
  return withRetry(async () => {
    const res = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
      body,
      signal: AbortSignal.timeout(30000),
    });
    if (res.status >= 500 || res.status === 429) throw new Error(`registry MCP HTTP ${res.status === 429 ? 503 : res.status}`);
    const text = await res.text();
    const json = parseRpc(text);
    if (json.error) throw new Error(`registry MCP error: ${json.error.message}`);
    const result = json.result;
    const payload = result?.content?.[0]?.text;
    if (result?.isError) throw new Error(`registry MCP tool error: ${payload}`);
    return payload === undefined ? null : JSON.parse(payload);
  }, { label: `mcp:${name}` });
}

// Responses come as plain JSON or as a single SSE "data:" event.
function parseRpc(text) {
  const t = text.trim();
  if (t.startsWith('{')) return JSON.parse(t);
  const line = t.split('\n').find((l) => l.startsWith('data:'));
  if (!line) throw new Error('registry MCP: unexpected response');
  return JSON.parse(line.slice(5));
}

/**
 * The registry view the gate needs: is the agent Active, and which account must sign for it.
 * The signer is the registry's agent wallet, falling back to the token owner when no wallet is set.
 */
export async function getAgent(tokenId) {
  const rec = await callTool('agent_of', { token_id: String(tokenId) });
  if (!rec) return { exists: false, active: false };
  return {
    exists: true,
    active: rec.status === 'Active',
    owner: rec.owner_account,
    wallet: rec.agent_wallet ?? rec.owner_account,
    tokenAddress: rec.token_address,
  };
}

export const registry = { getAgent };
