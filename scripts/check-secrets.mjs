// Scan files that would be committed for secrets and personal data. Prints file + kind only, never values.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import { accountSigningKey, identityObject, REPO_ROOT, secretsDir } from '../lib/config.mjs';

const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard'], { cwd: REPO_ROOT, encoding: 'utf8' })
  .split('\n').filter(Boolean);

let hits = 0;
const needles = [];
const seedFile = path.join(secretsDir(), 'seed.txt');
if (fs.existsSync(seedFile)) {
  const words = fs.readFileSync(seedFile, 'utf8').trim().split(/\s+/);
  for (let i = 0; i + 4 <= words.length; i += 4) needles.push(['mnemonic fragment', words.slice(i, i + 4).join(' ')]);
}
for (let n = 0; n < 6; n++) needles.push([`account ${n} private key`, await accountSigningKey(n)]);
const docNo = identityObject().attributeList.chosenAttributes.idDocNo;
needles.push(['identity document number', docNo]);
needles.push(['host name', os.hostname()]);

// Live gate databases (gitignored) must not contain the raw document number either.
let dbFiles = 0;
const walk = (dir) => {
  if (!fs.existsSync(dir)) return;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, e.name);
    if (e.isDirectory()) walk(full);
    else if (/\.sqlite(-wal|-shm)?$/.test(e.name)) {
      dbFiles++;
      if (fs.readFileSync(full).includes(Buffer.from(docNo))) { console.log(`${path.relative(REPO_ROOT, full)}: identity document number in gate database`); hits++; }
    }
  }
};

const patterns = [
  ['absolute home path', /\/home\/[a-z]/i],
  ['users path', /\/Users\/[A-Za-z]/],
  ['email address', /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(com|org|net|io|dev)\b/],
  ['IPv4 address', /\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b/],
  ['private key block', /-----BEGIN [A-Z ]*PRIVATE KEY-----/],
];

walk(path.join(REPO_ROOT, 'data'));
for (const f of files) {
  if (f.startsWith('spike/')) continue; // read-only reference from the previous commit
  const full = path.join(REPO_ROOT, f);
  if (!fs.existsSync(full) || fs.statSync(full).size > 2_000_000) continue;
  const text = fs.readFileSync(full, 'utf8');
  for (const [kind, s] of needles) if (text.includes(s)) { console.log(`${f}: ${kind}`); hits++; }
  for (const [kind, re] of patterns) if (re.test(text)) { console.log(`${f}: ${kind}`); hits++; }
}
console.log(`${files.length} files and ${dbFiles} gate database files scanned, ${hits} finding(s)`);
process.exit(hits ? 1 : 0);
