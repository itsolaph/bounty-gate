// Spike 004: bounty payout as an x402 "exact" sponsored CCD transfer, headless.
// payer = maintainer account (cred 1), sponsor/facilitator = gate account (cred 0), payTo = agent wallet.
import fs from 'node:fs';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  AccountAddress, AccountTransactionType, CcdAmount, ConcordiumHdWallet, TransactionExpiry,
  buildBasicAccountSigner, signTransaction,
} from '@concordium/web-sdk';
import { ExactConcordiumScheme as Client } from '@x402/concordium/exact/client';
import { ExactConcordiumScheme as Facilitator } from '@x402/concordium/exact/facilitator';
import { CONCORDIUM_TESTNET_CAIP2, toConcordiumFacilitatorSigner } from '@x402/concordium';

const seed = fs.readFileSync('.secrets/seed.txt', 'utf8').trim();
const w = ConcordiumHdWallet.fromSeedPhrase(seed, 'Testnet');
const key = (c) => w.getAccountSigningKey(0, 0, c).toString('hex');
const gate = fs.readFileSync('.secrets/account0.txt', 'utf8').trim();
const maint = fs.readFileSync('.secrets/account1.txt', 'utf8').trim();
const agentWallet = process.env.PAYTO ?? gate;
const grpc = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 60000 });
const bal = async (a) => (await grpc.getAccountInfo(AccountAddress.fromBase58(a))).accountAmount.microCcdAmount;

if ((await bal(maint)) < 20_000_000n) {
  const sender = AccountAddress.fromBase58(gate);
  const tx = { type: AccountTransactionType.Transfer, header: { sender, nonce: (await grpc.getNextAccountNonce(sender)).nonce, expiry: TransactionExpiry.futureMinutes(10) },
    payload: { amount: CcdAmount.fromCcd(50), toAddress: AccountAddress.fromBase58(maint) } };
  const h = await grpc.sendAccountTransaction(tx, await signTransaction(tx, buildBasicAccountSigner(key(0))));
  await grpc.waitForTransactionFinalization(h); console.log('funded maintainer', h.toString());
}

const facSigner = toConcordiumFacilitatorSigner(gate, key(0), { host: 'grpc.testnet.concordium.com', port: 20000, useTls: true });
const fac = new Facilitator({ signer: facSigner });
const req = {
  scheme: 'exact', network: CONCORDIUM_TESTNET_CAIP2, asset: 'CCD', amount: '5000000', payTo: agentWallet, maxTimeoutSeconds: 300,
  extra: { ...(fac.getExtra(CONCORDIUM_TESTNET_CAIP2) ?? {}) },
};
console.log('requirements', JSON.stringify(req));
const before = { m: await bal(maint), a: await bal(agentWallet) };
const client = new Client({ accountAddress: AccountAddress.fromBase58(maint), signer: buildBasicAccountSigner(key(1)) },
  { grpcUrl: 'grpc.testnet.concordium.com:20000', useTls: true });
const partial = await client.createPaymentPayload(2, req);
const payload = { ...partial, accepted: req, resource: { url: 'bounty-gate://report/demo-1', description: 'bounty payout', mimeType: 'application/json' } };
const v = await fac.verify(payload, req);
console.log('verify', JSON.stringify(v));
if (!v.isValid) process.exit(0);
const s = await fac.settle(payload, req);
console.log('settle', JSON.stringify(s));
const after = { m: await bal(maint), a: await bal(agentWallet) };
console.log('maintainer delta', Number(after.m - before.m) / 1e6, 'CCD; payee delta', Number(after.a - before.a) / 1e6, 'CCD');
