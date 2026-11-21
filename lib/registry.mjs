// Concordium Agent Registry (CIS-8004).
//  - getAgent: the trust decision (status, signing wallet) is read from the contract itself with a
//    fee-free gRPC invokeContract of `CIS-8004.agentOf` on REGISTRY_CONTRACT. The return value is decoded
//    with the schema embedded in the contract's own on-chain module. No off-chain service is trusted.
//  - callTool: the hosted registry MCP, used only as a payload builder (build_register etc.).
import {
  CcdAmount, ContractAddress, ContractName, Energy, EntrypointName, Parameter, ReceiveName, deserializeReceiveReturnValue,
} from '@concordium/web-sdk';
import { REGISTRY_CONTRACT, REGISTRY_MCP_URL, REGISTRY_NETWORK } from './config.mjs';
import { withRetry } from './retry.mjs';
import { parseAgentToken } from './protocol.mjs';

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

const CONTRACT_NAME = 'CIS-8004';

/** CIS-8004 token ids are u64, serialised as a CIS-2 TokenId: u8 length (8) + little-endian bytes. */
export function tokenIdParameter(tokenId) {
  const canon = parseAgentToken(String(tokenId));
  if (canon === null) throw new RangeError('agent token id must be a u64');
  const b = Buffer.alloc(9);
  b[0] = 8;
  b.writeBigUInt64LE(BigInt(canon), 1);
  return b;
}

/** Map the decoded `agentOf` return value (Option<AgentRecord>) to the gate's view. */
export function agentFromRecord(tokenId, value) {
  if (!value || 'None' in value) return { exists: false, active: false };
  const rec = value.Some?.[0];
  if (!rec) throw new Error('registry: unexpected agentOf return value');
  if (String(rec.token_id).toLowerCase() !== tokenIdParameter(tokenId).subarray(1).toString('hex')) {
    throw new Error('registry: agentOf returned a different token');
  }
  const opt = (o) => (o && 'Some' in o ? o.Some[0] : null);
  const wallet = opt(rec.agent_wallet) ?? rec.owner_account;
  return {
    exists: true,
    active: Boolean(rec.status && 'Active' in rec.status),
    owner: rec.owner_account,
    wallet: wallet ? String(wallet) : null,
  };
}

/** Chain-backed registry client. grpc: ConcordiumGRPCNodeClient (or a lazy factory returning one). */
export function createRegistry(grpcOrFactory, { contract = REGISTRY_CONTRACT } = {}) {
  let grpc = typeof grpcOrFactory === 'function' ? null : grpcOrFactory;
  const client = () => (grpc ??= grpcOrFactory());
  const address = ContractAddress.create(contract.index, contract.subindex);
  let schemaPromise;
  const schema = () => {
    schemaPromise ??= (async () => {
      const info = await withRetry(() => client().getInstanceInfo(address), { label: 'registry:instance' });
      const name = info.name?.value ?? String(info.name);
      if (name !== `init_${CONTRACT_NAME}`) throw new Error(`registry contract is ${name}, expected init_${CONTRACT_NAME}`);
      const raw = await withRetry(() => client().getEmbeddedSchema(info.sourceModule), { label: 'registry:schema' });
      return Buffer.from(raw.buffer ?? raw);
    })().catch((e) => {
      schemaPromise = undefined;
      throw e;
    });
    return schemaPromise;
  };

  return {
    async getAgent(tokenId) {
      const param = tokenIdParameter(tokenId);
      const moduleSchema = await schema();
      const res = await withRetry(() => client().invokeContract({
        contract: address, method: ReceiveName.fromString(`${CONTRACT_NAME}.agentOf`), parameter: Parameter.fromBuffer(param),
        energy: Energy.create(100_000), amount: CcdAmount.zero(),
      }), { label: 'registry:agentOf' });
      if (res.tag !== 'success') throw new Error('registry: agentOf invocation failed');
      const value = deserializeReceiveReturnValue(
        Buffer.from(res.returnValue.buffer), moduleSchema, ContractName.fromString(CONTRACT_NAME), EntrypointName.fromString('agentOf'),
      );
      return agentFromRecord(tokenId, value);
    },
  };
}

let defaultRegistry;
async function lazyGrpc() {
  const { createGrpc } = await import('./concordium.mjs');
  return createGrpc();
}
let grpcSingleton;
/** Default registry over the configured node (lazily connected). */
export async function getAgent(tokenId) {
  grpcSingleton ??= await lazyGrpc();
  defaultRegistry ??= createRegistry(grpcSingleton);
  return defaultRegistry.getAgent(tokenId);
}

export const registry = { getAgent };
