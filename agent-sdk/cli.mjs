#!/usr/bin/env node
// bounty-agent submit --gate URL --program ID --agent TOKEN --account N --title T --severity S --body-file F [--github-login L]
// Uses the local test identity (BOUNTY_GATE_SECRETS) as the human and account N as the agent's wallet.
// --github-login binds the gate stamp to the GitHub account that will open the issue or pull request.
import fs from 'node:fs';
import { parseArgs } from 'node:util';
import { accountAddress, accountSigningKey, hdWallet, identityObject } from '../lib/config.mjs';
import { createGrpc } from '../lib/concordium.mjs';
import { createAgentClient, GateHttpError } from './index.mjs';

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    gate: { type: 'string', default: process.env.BOUNTY_GATE_URL ?? 'http://localhost:8402' },
    program: { type: 'string' }, agent: { type: 'string' }, account: { type: 'string', default: '2' },
    title: { type: 'string' }, severity: { type: 'string', default: 'medium' }, 'body-file': { type: 'string' }, body: { type: 'string' },
    'github-login': { type: 'string' },
  },
});

if (positionals[0] !== 'submit' || !values.program || !values.agent || !values.title) {
  console.error('usage: bounty-agent submit --program ID --agent TOKEN [--account N] --title T [--severity S] (--body-file F | --body TEXT) [--github-login L] [--gate URL]');
  process.exit(2);
}
const n = Number(values.account);
try {
  const client = createAgentClient({
    gateUrl: values.gate, agentToken: values.agent, grpc: createGrpc(),
    wallet: { address: accountAddress(n), signingKeyHex: await accountSigningKey(n) },
    holder: { idObject: identityObject(), hdWallet: await hdWallet() },
  });
  const body = values['body-file'] ? fs.readFileSync(values['body-file'], 'utf8') : values.body ?? '';
  const report = { title: values.title, severity: values.severity, body, ...(values['github-login'] ? { githubLogin: values['github-login'] } : {}) };
  const r = await client.submitReport(values.program, report);
  console.log(JSON.stringify({ reportId: r.reportId, status: r.status, auditTx: r.auditTx, requestTx: r.requestTx, attestation: r.attestation }, null, 2));
  process.exit(0);
} catch (e) {
  console.error(e instanceof GateHttpError ? `rejected: ${e.message}` : `error: ${e.message}`);
  process.exit(1);
}
