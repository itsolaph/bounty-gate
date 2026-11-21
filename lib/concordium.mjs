// Thin Concordium helpers shared by the gate, the agent SDK, the maintainer CLI and the demo.
// Every node call goes through withRetry; every transaction from one sender goes through one queue.
import _JB from 'json-bigint';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  AccountAddress, AccountTransactionType, CcdAmount, DataBlob, TransactionExpiry, TransactionHash,
  buildBasicAccountSigner, getAccountTransactionHash, signTransaction,
} from '@concordium/web-sdk';
import { GRPC_HOST, GRPC_PORT } from './config.mjs';
import { isTransient, serialQueue, withRetry } from './retry.mjs';

export const JSONBig = _JB({ alwaysParseAsBig: true, useNativeBigInt: true });

export function createGrpc({ host = GRPC_HOST, port = GRPC_PORT, timeout = 60000 } = {}) {
  return new ConcordiumGRPCNodeClient(host, port, credentials.createSsl(), { timeout });
}

const quiet = () => {};
export const retry = (fn, label, onRetry = quiet) => withRetry(fn, { label, onRetry });

export async function balanceMicroCcd(grpc, address) {
  const info = await retry(() => grpc.getAccountInfo(AccountAddress.fromBase58(address)), 'getAccountInfo');
  return info.accountAmount.microCcdAmount;
}

async function nextSequenceNumber(grpc, address) {
  const r = await retry(() => grpc.getNextAccountNonce(AccountAddress.fromBase58(address)), 'getNextAccountNonce');
  return r.nonce;
}

/** Next account nonce as a bigint (comparable with ===). */
export async function nextNonce(grpc, address) {
  return BigInt((await nextSequenceNumber(grpc, address)).value);
}

/**
 * Poll until finalized. (The SDK's waitForTransactionFinalization uses a block stream whose
 * transient 502s can surface as unhandled rejections, so we poll getBlockItemStatus instead.)
 * Returns { blockHash, summary } like the SDK helper.
 */
export async function waitFinal(grpc, hash, { timeoutMs = 300_000 } = {}) {
  const ref = typeof hash === 'string' ? TransactionHash.fromHexString(hash) : hash;
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    let st;
    try {
      st = await grpc.getBlockItemStatus(ref);
    } catch (e) {
      if (!isTransient(e) && !/not found/i.test(e.message)) throw e;
    }
    if (st?.status === 'finalized') return st.outcome;
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`transaction ${ref.toString()} not finalized within ${timeoutMs} ms`);
}

/** Last-resort guard: the SDK's internal streams can reject in the background on transient node errors. */
export function ignoreTransientUnhandled() {
  process.on('unhandledRejection', (err) => {
    if (isTransient(err)) return;
    console.error('unhandled rejection:', err?.message ?? err);
    process.exit(1);
  });
}

const queues = new Map();
function queueFor(address) {
  if (!queues.has(address)) queues.set(address, serialQueue());
  return queues.get(address);
}

/**
 * Sign and send an account transaction. Idempotent under retries: the signed transaction
 * (and therefore its hash) is fixed before the first send, and after an ambiguous failure we
 * ask the node whether it already knows the hash before resending the same bytes.
 */
export function sendAccountTx(grpc, { sender, signingKeyHex, type, payload, expiryMinutes = 10 }) {
  return queueFor(sender)(async () => {
    const senderAddr = AccountAddress.fromBase58(sender);
    const nonce = await nextSequenceNumber(grpc, sender);
    const tx = { type, header: { sender: senderAddr, nonce, expiry: TransactionExpiry.futureMinutes(expiryMinutes) }, payload };
    const sig = await signTransaction(tx, buildBasicAccountSigner(signingKeyHex));
    const hash = getAccountTransactionHash(tx, sig);
    for (let i = 0; i < 6; i++) {
      try {
        await grpc.sendAccountTransaction(tx, sig);
        return hash;
      } catch (err) {
        if (await knownToNode(grpc, hash)) return hash;
        if (!isTransient(err) && !/duplicate/i.test(String(err?.message))) throw err;
        await new Promise((r) => setTimeout(r, 800 * 2 ** i));
      }
    }
    if (await knownToNode(grpc, hash)) return hash;
    throw new Error('transaction could not be submitted after retries');
  });
}

async function knownToNode(grpc, hash) {
  try {
    await grpc.getBlockItemStatus(TransactionHash.fromHexString(hash));
    return true;
  } catch {
    return false;
  }
}

export function registerData(grpc, { sender, signingKeyHex, bytes }) {
  return sendAccountTx(grpc, {
    sender, signingKeyHex, type: AccountTransactionType.RegisterData, payload: { data: new DataBlob(Buffer.from(bytes)) },
  });
}

export function transferCcd(grpc, { sender, signingKeyHex, to, microCcd }) {
  return sendAccountTx(grpc, {
    sender, signingKeyHex, type: AccountTransactionType.Transfer,
    payload: { amount: CcdAmount.fromMicroCcd(microCcd), toAddress: AccountAddress.fromBase58(to) },
  });
}

export function outcomeOk(final) {
  const s = final?.summary;
  if (!s) return false;
  if (s.type === 'accountTransaction') return s.transactionType !== 'failed';
  return true;
}

export const ccd = (micro) => (Number(micro) / 1e6).toFixed(6);
