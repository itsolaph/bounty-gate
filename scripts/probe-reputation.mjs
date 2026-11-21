// Fee-free probe: can a third party (the gate) write reputation metadata onto an agent it does not own?
// Builds CIS-8004 setMetadata via the registry MCP and simulates it with invokeContract (no transaction sent).
import { AccountAddress, CcdAmount, ContractAddress, Energy, Parameter, ReceiveName } from '@concordium/web-sdk';
import { accountAddress, ROLES } from '../lib/config.mjs';
import { createGrpc, retry } from '../lib/concordium.mjs';
import { callTool } from '../lib/registry.mjs';
import { knownAgents } from './register-agent.mjs';

const grpc = createGrpc();
const token = knownAgents()[ROLES.agent];
const valueHex = Buffer.from('bounty-gate:valid-report').toString('hex');
for (const [who, role] of [['gate (not owner)', ROLES.gate], ['agent owner', ROLES.agent]]) {
  const sender = accountAddress(role);
  let b;
  try {
    b = await callTool('build_set_metadata', { token_id: token, key: 'bounty-gate', value_hex: valueHex, sender });
  } catch (e) {
    console.log(who, 'build failed:', e.message.slice(0, 200));
    continue;
  }
  const r = await retry(() => grpc.invokeContract({
    invoker: AccountAddress.fromBase58(sender),
    contract: ContractAddress.create(b.contract_address.index, b.contract_address.subindex),
    method: ReceiveName.fromString(b.receive_name), parameter: Parameter.fromHexString(b.parameter_hex),
    amount: CcdAmount.zero(), energy: Energy.create(b.suggested_energy ?? 30000),
  }), 'invoke');
  console.log(who, '->', r.tag, r.tag === 'failure' ? JSON.stringify(r.reason, (k, v) => (typeof v === 'bigint' ? v.toString() : v)) : '');
}
process.exit(0);
