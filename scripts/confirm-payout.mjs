// Read-only: run the gate's real payout status check against the payout recorded in demo/last-run.json.
import fs from 'node:fs';
import path from 'node:path';
import { accountAddress, accountSigningKey, REPO_ROOT, ROLES } from '../lib/config.mjs';
import { createGrpc, ignoreTransientUnhandled } from '../lib/concordium.mjs';
import { createConcordiumChain } from '../gate/chain.mjs';

ignoreTransientUnhandled();
const run = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'demo', 'last-run.json'), 'utf8'));
const chain = createConcordiumChain({ grpc: createGrpc(), gateAddress: accountAddress(ROLES.gate), gateKeyHex: await accountSigningKey(ROLES.gate) });
const { payoutTx, payTo, amountMicroCcd } = run.steps.d;
const sender = accountAddress(ROLES.maintainer);
const good = await chain.facilitator.status(payoutTx, { payTo, amount: amountMicroCcd }, { sender });
const wrong = await chain.facilitator.status(payoutTx, { payTo, amount: '1' }, { sender });
const absent = await chain.facilitator.status('00'.repeat(32), { payTo, amount: amountMicroCcd }, { sender });
console.log('matching requirements ->', good.state);
console.log('mismatching amount    ->', wrong.state);
console.log('unknown hash          ->', absent.state, absent.finalizedNonce ? `(payer finalized nonce ${absent.finalizedNonce})` : '');
process.exit(good.state === 'paid' && wrong.state === 'mismatch' && absent.state === 'absent' ? 0 : 1);
