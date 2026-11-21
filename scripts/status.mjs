// Prints the demo accounts (public addresses only) and their testnet balances.
import { accountAddress, hasAccount } from '../lib/config.mjs';
import { balanceMicroCcd, ccd, createGrpc, nextNonce } from '../lib/concordium.mjs';

const grpc = createGrpc();
for (let n = 0; n < 8; n++) {
  if (!hasAccount(n)) continue;
  const addr = accountAddress(n);
  try {
    console.log(`account${n} ${addr} balance ${ccd(await balanceMicroCcd(grpc, addr))} CCD nonce ${await nextNonce(grpc, addr)}`);
  } catch (e) {
    console.log(`account${n} ${addr} not on chain (${e.message.slice(0, 80)})`);
  }
}
process.exit(0);
