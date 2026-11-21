// Pure decision logic for the Bounty Gate GitHub Action (no I/O, unit-tested offline).
import { createPublicKey, verify } from 'node:crypto';

export const STAMP_RE = /bounty-gate:(rpt_[0-9a-f]{16})\b/;

/**
 * Step 1: does this issue / pull request need a gate stamp, and which report does it claim?
 * item = { title, body, labels: [{name}] } from the event payload (untrusted text, used only as data).
 */
export function classify(item, cfg) {
  if (!item) return { kind: 'ignore', reason: 'no issue or pull request in event' };
  const labels = (item.labels ?? []).map((l) => (typeof l === 'string' ? l : l?.name ?? '').toLowerCase());
  const body = String(item.body ?? '');
  const title = String(item.title ?? '');
  const isSecurity = labels.includes(cfg.securityLabel.toLowerCase())
    || body.includes(cfg.marker)
    || /^\s*\[security\]/i.test(title);
  if (!isSecurity) return { kind: 'ignore', reason: 'not a security report' };
  const m = body.match(STAMP_RE);
  if (!m) return { kind: 'reject', reason: 'missing bounty-gate stamp' };
  return { kind: 'check', reportId: m[1] };
}

const SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

export function verifySignature(attestation, publicKeyB64) {
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyB64, 'base64url')]), format: 'der', type: 'spki' });
    return verify(null, Buffer.from(attestation.payload), key, Buffer.from(attestation.signature, 'base64url'));
  } catch {
    return false;
  }
}

/**
 * Step 2: judge the attestation the gate returned for the claimed report.
 * fetched = { status, body } from GET {gate}/attest/{reportId}
 */
export function judge(reportId, fetched, cfg) {
  if (!fetched || fetched.status !== 200 || !fetched.body?.payload) return { kind: 'reject', reason: 'report not found on the gate' };
  if (!verifySignature(fetched.body, cfg.gatePublicKey)) return { kind: 'reject', reason: 'attestation signature invalid' };
  let p;
  try { p = JSON.parse(fetched.body.payload); } catch { return { kind: 'reject', reason: 'attestation unreadable' }; }
  if (p.type !== 'bounty-gate-attestation' || p.reportId !== reportId) return { kind: 'reject', reason: 'attestation is for a different report' };
  if (p.programId !== cfg.programId) return { kind: 'reject', reason: 'attestation is for a different program' };
  return { kind: 'accept', reportId, auditTx: p.auditTx, agentToken: p.agentToken };
}

export function rejectComment(reason, cfg) {
  return [
    `This looks like a security report, but it does not carry a valid Bounty Gate stamp (${reason}).`,
    '',
    `Security reports for this repository go through Bounty Gate first: ${cfg.gateUrl}/programs/${cfg.programId}`,
    'A report gets in only when a verified human stands behind the submitting agent, and accepted reports are eligible for a bounty.',
    'After the gate accepts your report, open a new issue that contains the line `bounty-gate:<reportId>`.',
    '',
    'This issue has been closed automatically.',
  ].join('\n');
}

export function acceptComment(result, explorerTx) {
  return `Bounty Gate stamp verified for \`${result.reportId}\` (agent ${result.agentToken}). On-chain audit record: ${explorerTx(result.auditTx)}`;
}
