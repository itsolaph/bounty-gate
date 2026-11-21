// Gate attestation: an ed25519 signature over an exact byte string, so verifiers never re-canonicalise.
import fs from 'node:fs';
import path from 'node:path';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';

export function loadOrCreateKey(dir) {
  const file = path.join(dir, 'gate-attestation-key.pem');
  if (!fs.existsSync(file)) {
    const { privateKey } = generateKeyPairSync('ed25519');
    fs.writeFileSync(file, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  }
  return createPrivateKey(fs.readFileSync(file));
}

export function generateKey() {
  return generateKeyPairSync('ed25519').privateKey;
}

/** Raw 32-byte public key, base64url. */
export function publicKeyB64(privateKey) {
  const der = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
  return der.subarray(der.length - 32).toString('base64url');
}

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
function publicKeyFromB64(b64) {
  return createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(b64, 'base64url')]), format: 'der', type: 'spki' });
}

export function attestationPayload({ reportId, programId, agentToken, auditTx, ts }) {
  // Fixed key order; this string is what gets signed and what is returned to verifiers.
  return JSON.stringify({ v: 1, type: 'bounty-gate-attestation', reportId, programId, agentToken: String(agentToken), auditTx, ts });
}

export function signAttestation(privateKey, fields) {
  const payload = attestationPayload(fields);
  return { payload, signature: sign(null, Buffer.from(payload), privateKey).toString('base64url'), publicKey: publicKeyB64(privateKey) };
}

export function verifyAttestation({ payload, signature }, publicKeyB64Str) {
  try {
    return verify(null, Buffer.from(payload), publicKeyFromB64(publicKeyB64Str), Buffer.from(signature, 'base64url'));
  } catch {
    return false;
  }
}
