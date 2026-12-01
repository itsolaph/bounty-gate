// Read-only: check that every ccdexplorer.io testnet link in the given files resolves to a real page for
// that transaction or account (ccdexplorer answers 200 even for unknown hashes, so the page text is checked).
//   node scripts/check-explorer-links.mjs README.md docs/*.md ...
// Transaction pages must not say "Can't find" and must show "Success" plus the block hash prefix read from
// the node (scripts/tx-costs.mjs output kept in demo/*.json evidence files, when the hash is listed there).
import fs from 'node:fs';
import path from 'node:path';
import { REPO_ROOT } from '../lib/config.mjs';

const files = process.argv.slice(2);
if (!files.length) {
  console.error('usage: node scripts/check-explorer-links.mjs <file> [...]');
  process.exit(2);
}
const re = /https:\/\/ccdexplorer\.io\/testnet\/(transaction|account)\/([0-9A-Za-z]+)/g;
const links = new Map();
for (const f of files) {
  for (const m of fs.readFileSync(f, 'utf8').matchAll(re)) links.set(m[0], { kind: m[1], id: m[2], file: f });
}
const blocks = {};
for (const f of fs.readdirSync(path.join(REPO_ROOT, 'demo')).filter((x) => x.endsWith('.json'))) {
  for (const t of JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'demo', f), 'utf8')).transactions ?? []) if (t.block) blocks[t.hash] = t.block;
}
const text = (html) => html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
let bad = 0;
for (const [url, { kind, id, file }] of links) {
  let ok = false;
  let why = '';
  try {
    const res = await fetch(url, { headers: { 'user-agent': 'Mozilla/5.0 (link check)' }, signal: AbortSignal.timeout(60_000) });
    const t = text(await res.text());
    if (res.status !== 200) why = `HTTP ${res.status}`;
    else if (/can't find/i.test(t)) why = 'explorer cannot find it';
    else if (kind === 'transaction' && !/Success/.test(t)) why = 'no "Success" on the page';
    else if (kind === 'transaction' && blocks[id] && !t.includes(blocks[id].slice(0, 4))) why = 'block hash prefix not on the page';
    else ok = true;
  } catch (e) {
    why = String(e?.message ?? e);
  }
  if (!ok) bad++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${kind} ${id.slice(0, 12)}… (${file})${ok ? '' : ' - ' + why}`);
}
console.log(`${links.size - bad}/${links.size} explorer links verified`);
process.exit(bad ? 1 : 0);
