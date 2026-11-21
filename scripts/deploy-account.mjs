// Deploy another account credential from the test identity (same human, new account) and ask
// the testnet faucet to fund it. Usage: node scripts/deploy-account.mjs <credNumber>
// The new public address is stored in data/accounts.json (no secrets are written).
import fs from 'node:fs';
import path from 'node:path';
import {
  AttributesKeys, createCredentialPayloadNoSeed, getAccountAddress, serializeCredentialDeploymentPayload,
  signCredentialTransaction, streamToList, TransactionExpiry,
} from '@concordium/web-sdk';
import { setupDir as dataDir, hdWallet, identityObject } from '../lib/config.mjs';
import { balanceMicroCcd, ccd, createGrpc, retry } from '../lib/concordium.mjs';

const credNumber = Number(process.argv[2]);
if (!Number.isInteger(credNumber) || credNumber < 1) throw new Error('usage: deploy-account.mjs <credNumber>');

const grpc = createGrpc();
const w = await hdWallet();
const idObject = identityObject();
const global = await retry(() => grpc.getCryptographicParameters(), 'params');
const ipInfo = (await retry(() => streamToList(grpc.getIdentityProviders()), 'ips')).find((x) => x.ipIdentity === 0);
const ars = await retry(() => streamToList(grpc.getAnonymityRevokers()), 'ars');
const arsInfos = Object.fromEntries(ars.filter((a) => idObject.preIdentityObject.choiceArData.arIdentities.includes(a.arIdentity)).map((a) => [a.arIdentity, a]));

const attributeRandomness = {};
for (const k of Object.keys(AttributesKeys).filter((k) => isNaN(Number(k))))
  attributeRandomness[k] = w.getAttributeCommitmentRandomness(0, 0, credNumber, k).toString('hex');
const expiry = TransactionExpiry.futureMinutes(10);
const credTx = createCredentialPayloadNoSeed({
  ipInfo, globalContext: global, arsInfos, idObject, revealedAttributes: [], credNumber,
  idCredSec: w.getIdCredSec(0, 0).toString('hex'),
  prfKey: w.getPrfKey(0, 0).toString('hex'),
  sigRetrievelRandomness: w.getSignatureBlindingRandomness(0, 0).toString('hex'),
  credentialPublicKeys: { keys: { 0: { schemeId: 'Ed25519', verifyKey: w.getAccountPublicKey(0, 0, credNumber).toString('hex') } }, threshold: 1 },
  attributeRandomness,
}, expiry);
const sig = await signCredentialTransaction(credTx, w.getAccountSigningKey(0, 0, credNumber).toString('hex'));
const addr = getAccountAddress(credTx.unsignedCdi.credId).address;
console.log('account', addr);
try {
  await grpc.sendCredentialDeploymentTransaction(serializeCredentialDeploymentPayload([sig], credTx), expiry);
} catch (e) {
  console.log('send:', e.message.slice(0, 120));
}
let onChain = false;
for (let i = 0; i < 40 && !onChain; i++) {
  try { await balanceMicroCcd(grpc, addr); onChain = true; } catch { await new Promise((r) => setTimeout(r, 4000)); }
}
if (!onChain) throw new Error('account did not appear on chain');

const file = path.join(dataDir(), 'accounts.json');
const accounts = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
accounts[credNumber] = addr;
fs.writeFileSync(file, JSON.stringify(accounts, null, 2));

const drop = await fetch(`https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/${addr}`, { method: 'PUT' });
console.log('faucet', drop.status);
for (let i = 0; i < 30; i++) {
  const b = await balanceMicroCcd(grpc, addr);
  if (b > 0n) { console.log('balance', ccd(b), 'CCD'); break; }
  await new Promise((r) => setTimeout(r, 4000));
}
process.exit(0);
