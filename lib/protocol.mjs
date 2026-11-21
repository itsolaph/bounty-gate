// Wire-level definitions shared by the gate and its clients.
import { createHash } from 'node:crypto';

export const PROTOCOL = 'bounty-gate/v1';
export const SEVERITIES = ['low', 'medium', 'high', 'critical'];
export const MIN_AGE = 18;
// Attributes revealed to the gate for dedupe only; the gate turns them into an HMAC and drops them.
export const DEDUPE_ATTRIBUTES = ['idDocIssuer', 'idDocNo'];

export function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

/** Canonical digest of the report content, so the wallet signature also covers what was reported. */
export function reportDigest({ title, severity, body }) {
  return sha256Hex(JSON.stringify({ title: String(title), severity: String(severity), body: String(body) }));
}

/** The exact text the agent's registry wallet signs (Concordium account message signing). */
export function challengeMessage({ programId, agentToken, nonce, digest }) {
  return [PROTOCOL, `program:${programId}`, `agent:${agentToken}`, `nonce:${nonce}`, `report:${digest}`].join('\n');
}

export function validateReport(report) {
  if (!report || typeof report !== 'object') return 'report missing';
  const { title, severity, body } = report;
  if (typeof title !== 'string' || title.trim().length < 3 || title.length > 200) return 'title must be 3-200 characters';
  if (!SEVERITIES.includes(severity)) return `severity must be one of ${SEVERITIES.join(', ')}`;
  if (typeof body !== 'string' || body.trim().length < 20 || body.length > 50_000) return 'body must be 20-50000 characters';
  return null;
}
