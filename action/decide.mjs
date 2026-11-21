// Pure decision logic for the Bounty Gate GitHub Action (no I/O, unit-tested offline).
//
// Stamp binding: the agent's registry wallet signs the report together with a GitHub login (report.githubLogin).
// The gate's signed attestation carries that login, and the action accepts a stamp only on an issue or pull
// request opened by that login (case-insensitive). A copied stamp on someone else's issue is rejected.
// Residual: the same login can reuse its own stamp on several items (documented in the README).
import { createPublicKey, verify } from 'node:crypto';

export const STAMP_RE = /bounty-gate:(rpt_[0-9a-f]{16})\b/;
export const COMMENT_MARKER = '<!-- bounty-gate-action -->';
export const LABELS = { verified: 'bounty-gate-verified', needs: 'needs-bounty-gate', unchecked: 'bounty-gate-unchecked' };
const ATTESTABLE = new Set(['pending', 'valid', 'paying', 'paid']);

/**
 * Step 1: does this issue / pull request need a gate stamp, and which report does it claim?
 * item = { title, body, labels: [{name}], user: { login } } from the event payload (untrusted text, used only as data).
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
  return { kind: 'check', reportId: m[1], author: String(item.user?.login ?? '') };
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
 * Step 2: judge the gate's answer for the claimed report.
 * fetched = { status, body } from GET {gate}/attest/{reportId}; status 0 = network error.
 * Only definitive answers reject; outages and garbled answers are neutral (never close on those).
 */
export function judge(reportId, fetched, cfg, author = '') {
  const status = fetched?.status ?? 0;
  const body = fetched?.body;
  if (status === 0 || status === 429 || status >= 500 || body === null || typeof body !== 'object') {
    return { kind: 'neutral', reason: `gate unavailable (${status || 'no response'})` };
  }
  if (status === 404) return { kind: 'reject', reason: 'report not found on the gate' };
  if (status === 403 && body.error === 'not_attestable') return { kind: 'reject', reason: 'the gate no longer vouches for this report' };
  if (status !== 200) return { kind: 'reject', reason: `the gate refused the stamp (${status})` };
  if (typeof body.payload !== 'string' || typeof body.signature !== 'string') return { kind: 'neutral', reason: 'gate answer unreadable' };
  if (!verifySignature(body, cfg.gatePublicKey)) return { kind: 'reject', reason: 'attestation signature invalid' };
  let p;
  try { p = JSON.parse(body.payload); } catch { return { kind: 'reject', reason: 'attestation unreadable' }; }
  if (p.type !== 'bounty-gate-attestation' || p.reportId !== reportId) return { kind: 'reject', reason: 'attestation is for a different report' };
  if (p.programId !== cfg.programId) return { kind: 'reject', reason: 'attestation is for a different program' };
  if (p.v !== 2) return { kind: 'reject', reason: 'unsupported attestation version' };
  if (!ATTESTABLE.has(p.status)) return { kind: 'reject', reason: `report is ${p.status}` };
  if (!p.githubLogin) return { kind: 'reject', reason: 'stamp is not bound to a GitHub account' };
  if (String(p.githubLogin).toLowerCase() !== String(author).toLowerCase()) {
    return { kind: 'reject', reason: 'stamp belongs to a different GitHub account' };
  }
  return { kind: 'accept', reportId, auditTx: p.auditTx, agentToken: p.agentToken, status: p.status };
}

export function rejectComment(reason, cfg) {
  return [
    COMMENT_MARKER,
    `This looks like a security report, but it does not carry a valid Bounty Gate stamp (${reason}).`,
    '',
    `Security reports for this repository go through Bounty Gate first: ${cfg.gateUrl}/programs/${cfg.programId}`,
    'A report gets in only when a verified human stands behind the submitting agent, and accepted reports are eligible for a bounty.',
    'After the gate accepts your report, open an issue from the GitHub account named in the report that contains the line `bounty-gate:<reportId>`.',
    '',
    cfg.closeRejected === false ? 'A maintainer will look at it.' : 'This item has been closed automatically.',
  ].join('\n');
}

export function acceptComment(result, explorerTx) {
  return `${COMMENT_MARKER}\nBounty Gate stamp verified for \`${result.reportId}\` (agent ${result.agentToken}). On-chain audit record: ${explorerTx(result.auditTx)}`;
}

export function neutralComment(reason) {
  return `${COMMENT_MARKER}\nBounty Gate could not check the stamp right now (${reason}). The item stays open; the check runs again on the next edit, or a maintainer can re-run the workflow.`;
}

/**
 * Step 3: the side effects for a decision. labels = label names currently on the item.
 * Returns { addLabels, removeLabels, comment, close }; comment is upserted (one bot comment per item).
 */
export function plan(decision, { labels = [], closeRejected = true, cfg = {}, explorerTx = (h) => h } = {}) {
  const have = new Set(labels.map((l) => (typeof l === 'string' ? l : l?.name ?? '')));
  const add = (names) => names.filter((n) => !have.has(n));
  const remove = (names) => names.filter((n) => have.has(n));
  switch (decision.kind) {
    case 'accept':
      return { addLabels: add([LABELS.verified]), removeLabels: remove([LABELS.needs, LABELS.unchecked]), comment: acceptComment(decision, explorerTx), close: false };
    case 'reject':
      return {
        addLabels: add([LABELS.needs]), removeLabels: remove([LABELS.verified, LABELS.unchecked]),
        comment: rejectComment(decision.reason, { ...cfg, closeRejected }), close: Boolean(closeRejected),
      };
    case 'neutral':
      // Never leave "verified" on content that could not be checked (e.g. after an edit during an outage).
      return { addLabels: add([LABELS.unchecked]), removeLabels: remove([LABELS.verified]), comment: neutralComment(decision.reason), close: false };
    default:
      return { addLabels: [], removeLabels: remove([LABELS.verified]), comment: null, close: false };
  }
}
