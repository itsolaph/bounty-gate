// Read-only: print the finalized outcome, fee and sponsor of transactions (no keys needed).
//   node scripts/tx-costs.mjs <hash> [<hash> ...]      -> JSON lines
import { createGrpc, ignoreTransientUnhandled, waitFinal } from '../lib/concordium.mjs';

ignoreTransientUnhandled();
const grpc = createGrpc();
const micro = (a) => (a == null ? null : String(a.microCcdAmount ?? a));
for (const hash of process.argv.slice(2)) {
  const { blockHash, summary } = await waitFinal(grpc, hash, { timeoutMs: 60_000 });
  console.log(JSON.stringify({
    hash,
    block: blockHash.toString?.() ?? String(blockHash),
    type: summary.transactionType ?? summary.type,
    sender: summary.sender?.address ?? String(summary.sender ?? ''),
    senderFeeMicroCcd: micro(summary.cost),
    sponsor: summary.sponsor?.sponsor?.address ?? summary.sponsor?.sponsor ?? null,
    sponsorFeeMicroCcd: micro(summary.sponsor?.cost ?? summary.sponsor?.sponsorCost ?? null),
    energy: String(summary.energyCost?.value ?? summary.energyCost ?? ''),
    ok: summary.type === 'accountTransaction' ? !summary.failureReason && summary.transactionType !== 'failed' : true,
  }));
}
process.exit(0);
