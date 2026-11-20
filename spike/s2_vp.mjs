// Spike 002: server-side ZK presentation (Verify & Access V1) from a headless identity, verified + anchored on testnet.
import fs from 'node:fs';
import { randomUUID } from 'node:crypto';
import _JB from 'json-bigint';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  AccountAddress, ConcordiumHdWallet, IdentityProviderDID, VerifiablePresentationV1, VerificationAuditRecordV1,
  VerificationRequestV1, buildBasicAccountSigner, createIdentityCommitmentInputWithHdWallet, sha256, streamToList,
} from '@concordium/web-sdk';

const JSONBig = _JB({ alwaysParseAsBig: true, useNativeBigInt: true });
const network = 'Testnet';
const seed = fs.readFileSync('.secrets/seed.txt', 'utf8').trim();
const wallet = ConcordiumHdWallet.fromSeedPhrase(seed, network);
const grpc = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 60000 });
const sender = AccountAddress.fromBase58(fs.readFileSync('.secrets/account0.txt', 'utf8').trim());
const signer = buildBasicAccountSigner(wallet.getAccountSigningKey(0, 0, 0).toString('hex'));
const info = await grpc.getAccountInfo(sender);
console.log('verifier account balance', info.accountAmount.toString());

const MIN_AGE = Number(process.env.MIN_AGE ?? 18);
const t0 = Date.now();
// --- verifier: build + anchor request ---
const ctx = VerificationRequestV1.createSimpleContext(sha256([Buffer.from(Date.now().toString())]), randomUUID(), 'bounty-gate spike', 'intake check');
const claims = VerificationRequestV1.claimsBuilder()
  .addAccountOrIdentityClaims([new IdentityProviderDID(network, 0)], (b) => { b.addMinimumAge(MIN_AGE); if (process.env.REVEAL) { b.revealAttribute('idDocIssuer'); b.revealAttribute('idDocNo'); } })
  .getClaims();
const vreq = await VerificationRequestV1.createAndAnchor(grpc, { sender, signer }, ctx, claims, { info: 'bounty-gate intake' });
const reqJson = JSONBig.stringify(vreq);
console.log('request anchored tx', vreq.transactionRef.toString(), `${Date.now() - t0}ms`);

// --- holder (agent owner side, headless) ---
const idObject = JSON.parse(fs.readFileSync('.secrets/identity.json', 'utf8'));
const ipInfo = (await streamToList(grpc.getIdentityProviders()))[0];
const ars = await streamToList(grpc.getAnonymityRevokers());
const arsInfos = Object.fromEntries(ars.filter((a) => idObject.preIdentityObject.choiceArData.arIdentities.includes(a.arIdentity)).map((a) => [a.arIdentity, a]));
const idp = { ipInfo, arsInfos };
const reqParsed = VerificationRequestV1.fromJSON(JSONBig.parse(reqJson));
const proofInput = createIdentityCommitmentInputWithHdWallet(idObject, idp, 0, wallet);
const idClaims = reqParsed.subjectClaims.find((s) => s.type === 'identity');
const stmts = VerifiablePresentationV1.revealRequestedStatements(idClaims.statements, idObject.attributeList.chosenAttributes);
const proofClaims = VerifiablePresentationV1.createIdentityClaims(network, idp.ipInfo.ipIdentity, stmts);
await grpc.waitForTransactionFinalization(reqParsed.transactionRef);
console.log('request finalized', `${Date.now() - t0}ms`);
let presentation;
try {
  presentation = await VerifiablePresentationV1.createFromAnchor(grpc, reqParsed, [proofClaims], [proofInput], []);
} catch (e) { console.log('HOLDER CANNOT PROVE:', e.message); process.exit(0); }
const presJson = JSONBig.stringify(presentation);
{ const pj = JSON.parse(presJson); const cs = pj.verifiableCredential[0].credentialSubject; console.log('subject.id', cs.id.slice(0, 60));
  const rev = cs.statement.filter((x) => x.type === 'AttributeValue' || x.value !== undefined || x.attributeValue !== undefined); console.log('revealed', JSON.stringify(rev));
  const { createHmac } = await import('node:crypto'); const vals = rev.map((x) => x.attributeTag + '=' + (x.value ?? x.attributeValue)).sort().join('|');
  if (vals) console.log('PSEUDONYM(program=demo-repo)', createHmac('sha256', 'program-secret-demo-repo').update(vals).digest('hex').slice(0, 16)); }
fs.writeFileSync('s2_presentation.json', presJson);
console.log('presentation bytes', presJson.length, `${Date.now() - t0}ms`);

// --- verifier: verify + anchor audit record ---
const tamper = process.env.TAMPER === '1';
let parsed = JSONBig.parse(presJson);
if (tamper) { let s = presJson; const m = s.match(/"([0-9a-f]{200,})"/); const h = m[1]; const i = 100; const t = h.slice(0, i) + (h[i] === '0' ? '1' : '0') + h.slice(i + 1); s = s.replace(h, t); parsed = JSONBig.parse(s); console.log('tampered 1 hex char'); }
const reg = await VerificationAuditRecordV1.createAndAnchor(randomUUID(), vreq, VerifiablePresentationV1.fromJSON(parsed), grpc, { metadata: { sender, signer } }, { network });
if (reg.type === 'failed') { console.log('VERIFY FAILED:', reg.error); process.exit(0); }
await grpc.waitForTransactionFinalization(reg.result.anchorTransactionRef);
console.log('VERIFIED + audit anchored tx', reg.result.anchorTransactionRef.toString(), `${Date.now() - t0}ms`);
