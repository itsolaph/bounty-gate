// Per-program pseudonym for the human behind a report.
// pseudonym = HMAC-SHA256(program_secret, idDocIssuer + "|" + idDocNo)
// program_secret = HMAC-SHA256(master_key, "program:" + programId), so the database never holds it.
// The raw document values exist only inside derivePseudonym's arguments and are never stored or logged.
import { createHmac, timingSafeEqual } from 'node:crypto';

export function programSecret(masterKey, programId) {
  return createHmac('sha256', masterKey).update(`program:${programId}`).digest();
}

export function derivePseudonym(secret, idDocIssuer, idDocNo) {
  if (typeof idDocIssuer !== 'string' || typeof idDocNo !== 'string' || !idDocIssuer || !idDocNo) {
    throw new Error('dedupe attributes missing');
  }
  return createHmac('sha256', secret).update(`${idDocIssuer}|${idDocNo}`).digest('hex');
}

export function samePseudonym(a, b) {
  const x = Buffer.from(a, 'hex'), y = Buffer.from(b, 'hex');
  return x.length === y.length && timingSafeEqual(x, y);
}
