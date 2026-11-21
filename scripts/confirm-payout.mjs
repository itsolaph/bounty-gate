// Read-only: run the gate's real payout confirmation against the payout recorded in demo/last-run.json.
import fs from 'node:fs';
import path from 'node:path';
import { accountAddress, accountSigningKey, REPO_ROOT, ROLES } from '../lib/config.mjs';
import { createGrpc, ignoreTransientUnhandled } from '../lib/concordium.mjs';
import { createConcordiumChain } from '../gate/chain.mjs';

ignoreTransientUnhandled();
const run = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'demo', 'last-run.json'), 'utf8'));
const chain = createConcordiumChain({ grpc: createGrpc(), gateAddress: accountAddress(ROLES.gate), gateKeyHex: await accountSigningKey(ROLES.gate) });
const { payoutTx, payTo, amountMicroCcd } = run.steps.d;
const good = await chain.facilitator.confirm(payoutTx, { payTo, amount: amountMicroCcd });
const wrong = await chain.facilitator.confirm(payoutTx, { payTo, amount: '1' });
console.log('matching requirements ->', good.state);
console.log('mismatching amount    ->', wrong.state);
process.exit(good.state === 'paid' && wrong.state === 'unknown' ? 0 : 1);
