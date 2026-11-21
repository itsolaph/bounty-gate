// Bounty Gate GitHub Action entrypoint. Zero dependencies (global fetch + node:crypto).
// Safe under pull_request_target: it only reads the event JSON and calls the GitHub REST API;
// it never checks out, builds or runs code from the pull request.
// Runs on opened / edited / labeled / reopened: every run re-checks the current body, so an edit that
// swaps or breaks the stamp removes the verified label.
import fs from 'node:fs';
import { classify, COMMENT_MARKER, judge, plan } from './decide.mjs';

const input = (name, def) => process.env[`INPUT_${name.toUpperCase().replace(/ /g, '_')}`]?.trim() || def;
const explorerTx = (h) => `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${h}`;

const cfg = {
  gateUrl: input('gate-url').replace(/\/$/, ''),
  programId: input('program-id'),
  gatePublicKey: input('gate-public-key'),
  securityLabel: input('security-label', 'security'),
  marker: input('marker', '<!-- security-report -->'),
  closeRejected: input('close-rejected', 'true') === 'true',
};
const token = input('github-token');
const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, 'utf8'));
const [owner, repo] = process.env.GITHUB_REPOSITORY.split('/');
const item = event.issue ?? event.pull_request;
const isPr = Boolean(event.pull_request);
const number = item?.number;
const API = (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/$/, ''); // set by Actions (also on GHES)

async function gh(method, path, body, { allow404 = false } = {}) {
  const res = await fetch(`${API}/repos/${owner}/${repo}${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (allow404 && res.status === 404) return null;
  if (!res.ok) throw new Error(`GitHub API ${method} ${path}: ${res.status}`);
  return res.status === 204 ? null : res.json();
}

async function fetchAttestation(reportId) {
  try {
    const res = await fetch(`${cfg.gateUrl}/attest/${reportId}`, { signal: AbortSignal.timeout(20000) });
    return { status: res.status, body: await res.json().catch(() => null) };
  } catch {
    return { status: 0, body: null };
  }
}

/** One bot comment per item: update it in place instead of posting duplicates on every edit/label event. */
async function upsertComment(bodyText) {
  const comments = (await gh('GET', `/issues/${number}/comments?per_page=100`)) ?? [];
  const mine = comments.find((c) => c?.user?.type === 'Bot' && String(c.body ?? '').includes(COMMENT_MARKER));
  if (!mine) return gh('POST', `/issues/${number}/comments`, { body: bodyText });
  if (mine.body !== bodyText) return gh('PATCH', `/issues/comments/${mine.id}`, { body: bodyText });
  return null;
}

let decision = classify(item, cfg);
if (decision.kind === 'check') decision = judge(decision.reportId, await fetchAttestation(decision.reportId), cfg, decision.author);
console.log(`bounty-gate: #${number} -> ${decision.kind}${decision.reason ? ` (${decision.reason})` : ''}`);

const todo = plan(decision, { labels: item?.labels ?? [], closeRejected: cfg.closeRejected, cfg, explorerTx });
if (number) {
  for (const name of todo.removeLabels) await gh('DELETE', `/issues/${number}/labels/${encodeURIComponent(name)}`, undefined, { allow404: true });
  if (todo.addLabels.length) await gh('POST', `/issues/${number}/labels`, { labels: todo.addLabels });
  if (todo.comment) await upsertComment(todo.comment);
  if (todo.close && item.state !== 'closed') await gh('PATCH', isPr ? `/pulls/${number}` : `/issues/${number}`, { state: 'closed' });
}
fs.appendFileSync(process.env.GITHUB_OUTPUT ?? '/dev/null', `decision=${decision.kind}\n`);
