#!/usr/bin/env node
// bounty-maintainer list   --program ID
// bounty-maintainer show   --report ID
// bounty-maintainer decide --report ID --decision valid|invalid|ban
// bounty-maintainer pay    --report ID [--account N]     (x402; account N is the maintainer's paying account)
// Auth: BOUNTY_GATE_TOKEN (maintainer token from POST /programs). Gate: BOUNTY_GATE_URL or --gate.
import { parseArgs } from 'node:util';
import { accountAddress, accountSigningKey, EXPLORER_TX_URL, ROLES } from '../lib/config.mjs';
import { createMaintainerClient } from './index.mjs';

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    gate: { type: 'string', default: process.env.BOUNTY_GATE_URL ?? 'http://localhost:8402' },
    token: { type: 'string', default: process.env.BOUNTY_GATE_TOKEN },
    program: { type: 'string' }, report: { type: 'string' }, decision: { type: 'string' },
    account: { type: 'string', default: String(ROLES.maintainer) },
  },
});
const cmd = positionals[0];
if (!values.token) {
  console.error('set BOUNTY_GATE_TOKEN or pass --token');
  process.exit(2);
}
const n = Number(values.account);
const client = createMaintainerClient({
  gateUrl: values.gate, token: values.token,
  payer: cmd === 'pay' ? { address: accountAddress(n), signingKeyHex: await accountSigningKey(n) } : undefined,
});

try {
  if (cmd === 'list') {
    for (const r of await client.list(values.program)) {
      console.log(`${r.reportId}  ${r.status.padEnd(8)} ${r.severity.padEnd(8)} agent ${r.agentToken.padEnd(6)} human ${r.pseudonymPrefix}  ${r.title}`);
    }
  } else if (cmd === 'show') {
    console.log(JSON.stringify(await client.get(values.report), null, 2));
  } else if (cmd === 'decide') {
    const r = await client.decide(values.report, values.decision);
    console.log(`${r.reportId} -> ${r.status}`);
  } else if (cmd === 'pay') {
    const r = await client.pay(values.report, { onRequirements: (q) => console.log(`402: pay ${Number(q.amount) / 1e6} CCD to ${q.payTo}`) });
    console.log(`paid: ${EXPLORER_TX_URL(r.payoutTx)}`);
  } else {
    console.error('commands: list | show | decide | pay');
    process.exit(2);
  }
  process.exit(0);
} catch (e) {
  console.error(e.message);
  process.exit(1);
}
