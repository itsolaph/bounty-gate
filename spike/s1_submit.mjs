// Spike 001b: submit the TEST identity provider form (fictional attributes), poll identity object, deploy account.
import fs from 'node:fs';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  ConcordiumHdWallet, createCredentialPayloadNoSeed, getAccountAddress, signCredentialTransaction,
  serializeCredentialDeploymentPayload, TransactionExpiry, AttributesKeys, AccountAddress,
} from '@concordium/web-sdk';

const seed = fs.readFileSync(new URL('./.secrets/seed.txt', import.meta.url), 'utf8').trim();
const client = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 30000 });
const global = await client.getCryptographicParameters();
const ips = await (await fetch('https://wallet-proxy.testnet.concordium.com/v1/ip_info')).json();
const ip = ips.find((x) => x.ipInfo.ipIdentity === 0);
const ipIndex = 0, idIndex = 0, credNumber = Number(process.env.CRED ?? 0);
const w = ConcordiumHdWallet.fromSeedPhrase(seed, 'Testnet');
const idFile = './.secrets/identity.json';

if (!fs.existsSync(idFile)) {
  const verifyUrl = process.argv[2];
  const page = await (await fetch(verifyUrl)).text();
  const hidden = Object.fromEntries([...page.matchAll(/type="hidden"[^>]*name="([^"]+)" value="([^"]+)"/g)].map((m) => [m[1], m[2]]));
  const d = new Date();
  const form = new URLSearchParams({
    ...hidden, fail_delay: '10',
    expiry: `${d.getFullYear() + 1}-${String(d.getMonth() + 1).padStart(2, '0')}`,
    firstName: 'Agent', lastName: 'Owner', sex: '0', dob: '19900101', countryOfResidence: 'DK', nationality: 'DK',
    idDocType: '1', idDocNo: 'BG-' + Date.now(), idDocIssuer: 'DK', idDocIssuedAt: '20200101', idDocExpiresAt: '20300101',
    nationalIdNo: 'N-BG1', taxIdNo: 'T-BG1',
  });
  let r = await fetch(new URL('/api/submit', verifyUrl), { method: 'POST', body: form, redirect: 'manual' });
  let loc = r.headers.get('location');
  console.log('submit', r.status, loc?.slice(0, 200));
  for (let i = 0; i < 5 && loc && !loc.includes('code_uri='); i++) {
    r = await fetch(new URL(loc, verifyUrl), { redirect: 'manual' });
    loc = r.headers.get('location');
    console.log('hop', r.status, loc?.slice(0, 200));
  }
  const codeUri = decodeURIComponent(loc.split('#code_uri=')[1]);
  for (;;) {
    const j = await (await fetch(codeUri)).json();
    console.log('poll', j.status);
    if (j.status === 'done') { fs.writeFileSync(idFile, JSON.stringify(j.token.identityObject.value), { mode: 0o600 }); break; }
    if (j.status === 'error') throw new Error(j.detail);
    await new Promise((s) => setTimeout(s, 5000));
  }
}
const idObject = JSON.parse(fs.readFileSync(idFile, 'utf8'));
console.log('identity attributes revealed-to-IdP:', Object.keys(idObject.attributeList.chosenAttributes));

// Deploy account credential
const publicKey = w.getAccountPublicKey(ipIndex, idIndex, credNumber).toString('hex');
const attributeRandomness = {};
for (const k of Object.keys(AttributesKeys).filter((k) => isNaN(Number(k))))
  attributeRandomness[k] = w.getAttributeCommitmentRandomness(ipIndex, idIndex, credNumber, k).toString('hex');
const expiry = TransactionExpiry.futureMinutes(10);
const credTx = createCredentialPayloadNoSeed({
  ipInfo: ip.ipInfo, globalContext: global, arsInfos: ip.arsInfos, idObject,
  revealedAttributes: [], credNumber,
  idCredSec: w.getIdCredSec(ipIndex, idIndex).toString('hex'),
  prfKey: w.getPrfKey(ipIndex, idIndex).toString('hex'),
  sigRetrievelRandomness: w.getSignatureBlindingRandomness(ipIndex, idIndex).toString('hex'),
  credentialPublicKeys: { keys: { 0: { schemeId: 'Ed25519', verifyKey: publicKey } }, threshold: 1 },
  attributeRandomness,
}, expiry);
const signingKey = w.getAccountSigningKey(ipIndex, idIndex, credNumber).toString('hex');
const sig = await signCredentialTransaction(credTx, signingKey);
const payload = serializeCredentialDeploymentPayload([sig], credTx);
const addr = getAccountAddress(credTx.unsignedCdi.credId);
console.log('account', addr.address);
try {
  const ok = await client.sendCredentialDeploymentTransaction(payload, expiry);
  console.log('sent', ok);
} catch (e) { console.log('send err', e.message); }
for (let i = 0; i < 30; i++) {
  try { const a = await client.getAccountInfo(addr); console.log('on-chain', a.accountAddress.address, 'bal', a.accountAmount.toString()); break; }
  catch { await new Promise((s) => setTimeout(s, 4000)); }
}
fs.writeFileSync('./.secrets/account' + credNumber + '.txt', addr.address);
