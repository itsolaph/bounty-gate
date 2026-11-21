// Bounty Gate GitHub Action entrypoint. Zero dependencies (global fetch + node:crypto).
// Safe under pull_request_target: it only reads the event JSON and calls the GitHub REST API;
// it never checks out, builds or runs code from the pull request.
import fs from 'node:fs';
import { acceptComment, classify, judge, rejectComment } from './decide.mjs';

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

async function gh(method, path, body) {
  const res = await fetch(`https://api.github.com/repos/${owner}/${repo}${path}`, {
    method,
    headers: { authorization: `Bearer ${token}`, accept: 'application/vnd.github+json', 'x-github-api-version': '2022-11-28', 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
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

let decision = classify(item, cfg);
if (decision.kind === 'check') decision = judge(decision.reportId, await fetchAttestation(decision.reportId), cfg);
console.log(`bounty-gate: #${number} -> ${decision.kind}${decision.reason ? ` (${decision.reason})` : ''}`);

if (decision.kind === 'accept') {
  await gh('POST', `/issues/${number}/labels`, { labels: ['bounty-gate-verified'] });
  await gh('POST', `/issues/${number}/comments`, { body: acceptComment(decision, explorerTx) });
} else if (decision.kind === 'reject') {
  await gh('POST', `/issues/${number}/comments`, { body: rejectComment(decision.reason, cfg) });
  await gh('POST', `/issues/${number}/labels`, { labels: ['needs-bounty-gate'] });
  if (cfg.closeRejected) await gh('PATCH', isPr ? `/pulls/${number}` : `/issues/${number}`, { state: 'closed' });
}
fs.appendFileSync(process.env.GITHUB_OUTPUT ?? '/dev/null', `decision=${decision.kind}\n`);
