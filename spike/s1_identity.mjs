// Spike 001: create a Concordium TESTNET identity headlessly (no wallet app).
import fs from 'node:fs';
import { generateMnemonic } from '@scure/bip39';
import { wordlist } from '@scure/bip39/wordlists/english.js';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import { ConcordiumHdWallet, createIdentityRequestWithKeys } from '@concordium/web-sdk';

const SECRETS = new URL('./.secrets/', import.meta.url);
fs.mkdirSync(SECRETS, { recursive: true, mode: 0o700 });
const seedFile = new URL('seed.txt', SECRETS);
if (!fs.existsSync(seedFile)) fs.writeFileSync(seedFile, generateMnemonic(wordlist, 256), { mode: 0o600 });
const seed = fs.readFileSync(seedFile, 'utf8').trim();

const client = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 30000 });
const global = await client.getCryptographicParameters();
const ips = await (await fetch('https://wallet-proxy.testnet.concordium.com/v1/ip_info')).json();
const ip = ips.find((x) => x.ipInfo.ipIdentity === Number(process.env.IP ?? 0));
const ipIndex = ip.ipInfo.ipIdentity, idIndex = 0;
const w = ConcordiumHdWallet.fromSeedPhrase(seed, 'Testnet');
const req = createIdentityRequestWithKeys({
  arsInfos: ip.arsInfos,
  arThreshold: Math.min(Object.keys(ip.arsInfos).length - 1, 255),
  ipInfo: ip.ipInfo,
  globalContext: global,
  idCredSec: w.getIdCredSec(ipIndex, idIndex).toString('hex'),
  prfKey: w.getPrfKey(ipIndex, idIndex).toString('hex'),
  blindingRandomness: w.getSignatureBlindingRandomness(ipIndex, idIndex).toString('hex'),
});
const redirect = 'http://localhost:4173/confirm-identity';
const url = ip.metadata.issuanceStart + '?' + new URLSearchParams({
  scope: 'identity', response_type: 'code', redirect_uri: redirect, state: JSON.stringify({ idObjectRequest: req }),
});
fs.writeFileSync('s1_start_url.txt', url);
let r = await fetch(url, { redirect: 'manual' });
console.log('status', r.status, 'location', r.headers.get('location')?.slice(0, 300));
const body = await r.text();
fs.writeFileSync('s1_page.html', body);
console.log('body', body.length, body.slice(0, 1500));
