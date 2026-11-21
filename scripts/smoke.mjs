// Live smoke test: one proven report through a fresh in-process gate on testnet.
import { startGate } from '../gate/server.mjs';
import { accountAddress, accountSigningKey, hdWallet, identityObject } from '../lib/config.mjs';
import { createGrpc } from '../lib/concordium.mjs';
import { createAgentClient, gateFetch } from '../agent-sdk/index.mjs';
import { knownAgents } from './register-agent.mjs';

process.env.BOUNTY_GATE_DATA ??= new URL('../data/smoke', import.meta.url).pathname;
const { server, url } = await startGate({ port: 8799 });
const prog = (await gateFetch(`${url}/programs`, { method: 'POST', body: { name: 'smoke' } })).body;
console.log('program', prog.programId);
const client = createAgentClient({
  gateUrl: url, agentToken: knownAgents()[2], grpc: createGrpc(),
  wallet: { address: accountAddress(2), signingKeyHex: await accountSigningKey(2) },
  holder: { idObject: identityObject(), hdWallet: await hdWallet() },
});
const t0 = Date.now();
try {
  const r = await client.submitReport(prog.programId, { title: 'Smoke test report', severity: 'low', body: 'This is a smoke test report body with enough text.' });
  console.log('accepted', r.reportId, r.auditTx, `${Date.now() - t0}ms`);
} catch (e) {
  console.log('FAILED', e.message);
}
server.close();
process.exit(0);
