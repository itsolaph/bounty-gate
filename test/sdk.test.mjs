import { test } from 'node:test';
import assert from 'node:assert/strict';
import { IdentityProviderDID, TransactionHash, VerificationRequestV1 } from '@concordium/web-sdk';
import { assertSecureGateUrl, checkProofRequest } from '../agent-sdk/index.mjs';
import fs from 'node:fs';
import { Transaction } from '@concordium/web-sdk/transactions';
import { buildClaims, loadJson, storeJson, txHashHex } from '../gate/chain.mjs';
import { JSONBig } from '../lib/concordium.mjs';
import { agentFromRecord, tokenIdParameter } from '../lib/registry.mjs';

const NONCE = 'ab'.repeat(32);
const ctxFor = (resourceId = 'bounty-gate:prg_x:agent:1335', nonce = NONCE) =>
  VerificationRequestV1.createSimpleContext(Buffer.from(nonce, 'hex'), 'conn', resourceId, 'security report intake');
const requestJson = (claims = buildClaims(), context = ctxFor()) =>
  JSONBig.stringify(VerificationRequestV1.create(context, claims, TransactionHash.fromHexString('cd'.repeat(32))));
const opts = { nonce: NONCE, programId: 'prg_x', agentToken: '1335' };

test('agent SDK proves the gate request the gate actually builds', () => {
  checkProofRequest(requestJson(), opts);
});

test('agent SDK refuses requests for more identity data than age + document dedupe', () => {
  const extra = VerificationRequestV1.claimsBuilder()
    .addAccountOrIdentityClaims([new IdentityProviderDID('Testnet', 0)], (b) => {
      b.addMinimumAge(18);
      b.revealAttribute('idDocIssuer');
      b.revealAttribute('idDocNo');
      b.revealAttribute('firstName');
    }).getClaims();
  assert.throws(() => checkProofRequest(requestJson(extra), opts), /refusing to prove/);
  const swapped = VerificationRequestV1.claimsBuilder()
    .addAccountOrIdentityClaims([new IdentityProviderDID('Testnet', 0)], (b) => {
      b.addMinimumAge(18);
      b.revealAttribute('idDocIssuer');
      b.revealAttribute('nationality');
    }).getClaims();
  assert.throws(() => checkProofRequest(requestJson(swapped), opts), /other than idDocIssuer and idDocNo/);
  const narrow = VerificationRequestV1.claimsBuilder()
    .addAccountOrIdentityClaims([new IdentityProviderDID('Testnet', 0)], (b) => {
      b.addMinimumAge(40); // narrower age bound: leaks more about the date of birth
      b.revealAttribute('idDocIssuer');
      b.revealAttribute('idDocNo');
    }).getClaims();
  assert.throws(() => checkProofRequest(requestJson(narrow), opts), /age >= 18/);
  const raw = JSON.parse(requestJson());
  raw.subjectClaims[0].statements[0].lower = '19900101';
  assert.throws(() => checkProofRequest(raw, opts), /lower bound/);
  const two = JSON.parse(requestJson());
  two.subjectClaims.push(two.subjectClaims[0]);
  assert.throws(() => checkProofRequest(two, opts), /exactly one subject claim/);
});

test('agent SDK checks the context nonce and resource id against its own challenge', () => {
  assert.throws(() => checkProofRequest(requestJson(buildClaims(), ctxFor(undefined, 'ef'.repeat(32))), opts), /nonce/);
  assert.throws(() => checkProofRequest(requestJson(buildClaims(), ctxFor('bounty-gate:prg_other:agent:1335')), opts), /resource id/);
  assert.throws(() => checkProofRequest(requestJson(), { ...opts, agentToken: '9' }), /resource id/);
});

test('clients require https for non-localhost gates', () => {
  assertSecureGateUrl('https://gate.example.org');
  assertSecureGateUrl('http://localhost:8402');
  assertSecureGateUrl('http://127.0.0.1:8788/');
  assert.throws(() => assertSecureGateUrl('http://gate.example.org'), /https is required/);
  assert.throws(() => assertSecureGateUrl('http://gate.internal:8402'), /https is required/);
  assert.throws(() => assertSecureGateUrl('ftp://localhost'), /https is required/);
});

test('payout attempt storage keeps BigInts exact', () => {
  const v = { version: 1, header: { nonce: 9n, expiry: 1795226453, sponsor: { account: 'X' } }, amount: 12345678901234567890n, list: [1n, 'a'] };
  const back = loadJson(storeJson(v));
  assert.deepEqual(back, v);
  assert.equal(typeof back.header.nonce, 'bigint');
  assert.equal(typeof back.header.expiry, 'number');
});

test('payout hash: the locally computed hash equals the node hash for a real sponsored transfer', () => {
  const fx = JSON.parse(fs.readFileSync(new URL('./fixtures/sponsored-payout.json', import.meta.url), 'utf8'));
  const fin = Transaction.finalize(Transaction.signableFromJSON(loadJson(fx.signed)));
  assert.equal(fin.version, 1);
  assert.equal(txHashHex(fin), fx.nodeHash);
});

test('registry: token id encoding and agentOf record mapping', () => {
  assert.equal(tokenIdParameter('1335').toString('hex'), '083705000000000000');
  assert.throws(() => tokenIdParameter('18446744073709551616'), RangeError);
  const rec = (o = {}) => ({ Some: [{ token_id: '3705000000000000', owner_account: 'OWNER', agent_wallet: { None: [] }, status: { Active: [] }, ...o }] });
  assert.deepEqual(agentFromRecord('1335', { None: [] }), { exists: false, active: false });
  assert.deepEqual(agentFromRecord('1335', rec()), { exists: true, active: true, owner: 'OWNER', wallet: 'OWNER' });
  assert.equal(agentFromRecord('1335', rec({ agent_wallet: { Some: ['WALLET'] } })).wallet, 'WALLET');
  assert.equal(agentFromRecord('1335', rec({ status: { Revoked: [] } })).active, false);
  assert.throws(() => agentFromRecord('1336', rec()), /different token/);
});
