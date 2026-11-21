// Per-program pseudonym for the human behind a report.
// pseudonym = HMAC-SHA256(program_secret, norm(idDocIssuer) + "|" + norm(idDocNo))
// program_secret = HMAC-SHA256(master_key, "program:" + programId), so the database never holds it.
// The raw document values exist only inside derivePseudonym's arguments and are never stored or logged.
import { createHmac, timingSafeEqual } from 'node:crypto';

export function programSecret(masterKey, programId) {
  return createHmac('sha256', masterKey).update(`program:${programId}`).digest();
}

/** Issuer code: NFKC, trimmed, uppercase. */
export function normalizeIssuer(v) {
  return String(v).normalize('NFKC').trim().toUpperCase();
}

/**
 * Document number: NFKC, uppercase, without whitespace or dashes, so the same passport written
 * differently by two identity providers ("ab 12-34" vs "AB1234") maps to one pseudonym.
 */
export function normalizeDocNo(v) {
  return String(v).normalize('NFKC').toUpperCase().replace(/[\s\p{Pd}]+/gu, '');
}

export function derivePseudonym(secret, idDocIssuer, idDocNo) {
  if (typeof idDocIssuer !== 'string' || typeof idDocNo !== 'string') throw new Error('dedupe attributes missing');
  const issuer = normalizeIssuer(idDocIssuer);
  const docNo = normalizeDocNo(idDocNo);
  if (!issuer || !docNo) throw new Error('dedupe attributes missing');
  return createHmac('sha256', secret).update(`${issuer}|${docNo}`).digest('hex');
}

export function samePseudonym(a, b) {
  const x = Buffer.from(a, 'hex'), y = Buffer.from(b, 'hex');
  return x.length === y.length && timingSafeEqual(x, y);
}
