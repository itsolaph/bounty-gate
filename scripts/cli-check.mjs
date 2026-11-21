// Runs the real agent and maintainer CLIs as child processes against a running gate:
// submit -> list -> decide valid -> pay. Reads the program created by POST /programs from a JSON file.
// Usage: node scripts/cli-check.mjs <program.json> [gateUrl]
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { REPO_ROOT, ROLES } from '../lib/config.mjs';
import { knownAgents } from './register-agent.mjs';

const prog = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const gate = process.argv[3] ?? 'http://localhost:8402';
const env = { ...process.env, BOUNTY_GATE_URL: gate, BOUNTY_GATE_TOKEN: prog.maintainerToken };
const run = (script, args) => {
  console.log(`$ ${script} ${args.join(' ')}`);
  const out = execFileSync(process.execPath, [path.join(REPO_ROOT, script), ...args], { env, encoding: 'utf8', timeout: 600_000 });
  console.log(out.trim());
  return out;
};

const body = path.join(REPO_ROOT, 'data', 'cli-report.md');
fs.writeFileSync(body, 'The upload handler trusts the client-supplied Content-Type and stores HTML under the public origin (stored XSS). PoC in attachment.\n');
const submitted = JSON.parse(run('agent-sdk/cli.mjs', [
  'submit', '--program', prog.programId, '--agent', knownAgents()[ROLES.agent], '--account', String(ROLES.agent),
  '--title', 'Stored XSS via upload Content-Type', '--severity', 'low', '--body-file', body,
]));
run('maintainer-cli/cli.mjs', ['list', '--program', prog.programId]);
run('maintainer-cli/cli.mjs', ['decide', '--report', submitted.reportId, '--decision', 'valid']);
run('maintainer-cli/cli.mjs', ['pay', '--report', submitted.reportId]);
run('maintainer-cli/cli.mjs', ['list', '--program', prog.programId]);
