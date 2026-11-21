// Wire-level definitions shared by the gate and its clients.
import { createHash } from 'node:crypto';

export const PROTOCOL = 'bounty-gate/v1';
export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const MIN_AGE = 18;
// Attributes revealed to the gate for dedupe only; the gate turns them into an HMAC and drops them.
export const DEDUPE_ATTRIBUTES = ['idDocIssuer', 'idDocNo'];
// GitHub user names: alphanumerics and single hyphens, at most 39 characters; GitHub App bots end in "[bot]".
export const GITHUB_LOGIN_RE = /^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}(?:\[bot\])?$/;
// Signed challenge requests must be fresh: |gate clock - ts| <= this.
export const CHALLENGE_REQUEST_SKEW_MS = 5 * 60_000;

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

/** sha256 of the report body as UTF-8 with CRLF/CR normalised to LF (informational, carried in attestations). */
export function bodySha256(body) {
  return sha256Hex(String(body).replace(/\r\n?/g, '\n'));
}

/**
 * Canonical digest of the report content, so the wallet signature also covers what was reported
 * and which GitHub account may carry the stamp. Reports without a login keep the original v1 form.
 */
export function reportDigest({ title, severity, body, githubLogin }) {
  const base = { title: String(title), severity: String(severity), body: String(body) };
  if (githubLogin !== undefined && githubLogin !== null) base.githubLogin = String(githubLogin).toLowerCase();
  return sha256Hex(JSON.stringify(base));
}

/** The exact text the agent's registry wallet signs (Concordium account message signing). */
export function challengeMessage({ programId, agentToken, nonce, digest }) {
  return [PROTOCOL, `program:${programId}`, `agent:${agentToken}`, `nonce:${nonce}`, `report:${digest}`].join('\n');
}

/** What the agent wallet signs to ask for a challenge (the gate pays a fee to anchor one). */
export function challengeRequestMessage({ programId, agentToken, ts }) {
  return [PROTOCOL, 'challenge-request', `program:${programId}`, `agent:${agentToken}`, `ts:${ts}`].join('\n');
}

export function validateReport(report) {
  if (!report || typeof report !== 'object') return 'report missing';
  const { title, severity, body, githubLogin } = report;
  if (typeof title !== 'string' || title.trim().length < 3 || title.length > 200) return 'title must be 3-200 characters';
  if (!SEVERITIES.includes(severity)) return `severity must be one of ${SEVERITIES.join(', ')}`;
  if (typeof body !== 'string' || body.trim().length < 20 || body.length > 50_000) return 'body must be 20-50000 characters';
  if (githubLogin !== undefined && githubLogin !== null && (typeof githubLogin !== 'string' || !GITHUB_LOGIN_RE.test(githubLogin))) {
    return 'githubLogin must be a GitHub user name';
  }
  return null;
}

const U64_MAX = (1n << 64n) - 1n;
/** CIS-8004 token ids are u64. Returns the canonical decimal string, or null. */
export function parseAgentToken(v) {
  const s = typeof v === 'number' && Number.isSafeInteger(v) ? String(v) : v;
  if (typeof s !== 'string' || !/^(0|[1-9][0-9]{0,19})$/.test(s)) return null;
  return BigInt(s) <= U64_MAX ? s : null;
}

const INDEX_RE = /^(0|[1-9][0-9]{0,2})$/;
const SIG_RE = /^[0-9a-fA-F]{128}$/;

/**
 * Rebuild an AccountTransactionSignature ({ credIndex: { keyIndex: ed25519HexSig } }) canonically.
 * The SDK counts Object.keys() but indexes with Number(key), so "0" and "00" would be counted as two
 * credentials or keys while checking the same one twice. Returns null for anything non-canonical.
 */
export function canonicalSignature(sig) {
  const plain = (o) => o !== null && typeof o === 'object' && !Array.isArray(o) && Object.getPrototypeOf(o) === Object.prototype;
  if (!plain(sig)) return null;
  const credKeys = Object.keys(sig);
  if (credKeys.length < 1 || credKeys.length > 255) return null;
  const out = {};
  for (const c of credKeys) {
    if (!INDEX_RE.test(c) || Number(c) > 255 || out[Number(c)]) return null;
    const keys = sig[c];
    if (!plain(keys)) return null;
    const keyIdx = Object.keys(keys);
    if (keyIdx.length < 1 || keyIdx.length > 255) return null;
    const inner = {};
    for (const k of keyIdx) {
      if (!INDEX_RE.test(k) || Number(k) > 255 || inner[Number(k)]) return null;
      if (typeof keys[k] !== 'string' || !SIG_RE.test(keys[k])) return null;
      inner[Number(k)] = keys[k].toLowerCase();
    }
    out[Number(c)] = inner;
  }
  return out;
}
