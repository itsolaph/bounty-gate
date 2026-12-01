// Data behind the public /judge page: the attacks the gate stops, the response each one gets, the unit
// test that proves it, and the recorded testnet run with its explorer links and real fees.
// Same privacy rules as /board: no report bodies, no wallets or account addresses, no GitHub logins.
import fs from 'node:fs';
import path from 'node:path';
import { EXPLORER_TX_URL, REPO_ROOT } from '../lib/config.mjs';

const T = (file, name) => ({ file, name });

/** Every entry maps to code that enforces it; test names are checked against the test files by a unit test. */
export const ATTACKS = [
  {
    id: 'slop-flood',
    name: 'Slop flood',
    attempt: 'Fifty AI-written reports sent with no challenge, no wallet signature or no identity proof.',
    responses: [[401, 'no_challenge'], [401, 'no_signature'], [400, 'no_agent'], [401, 'no_proof']],
    stoppedBy: 'Shape and nonce checks that run locally, before any registry read or chain call.',
    chainCost: 'none',
    tests: [T('test/gate.test.mjs', 'slop without proof is rejected locally: no chain or registry call')],
    run: 'b',
  },
  {
    id: 'challenge-drain',
    name: 'Draining the gate with challenge requests',
    attempt: 'Ask for challenges (each one costs the gate an anchor) unsigned, signed by another wallet, stale or replayed, or in bulk.',
    responses: [[401, 'no_signature'], [401, 'signature_mismatch'], [401, 'stale_request'], [401, 'challenge_request_replayed'],
      [429, 'challenge_rate_limited'], [429, 'ip_budget_exhausted'], [429, 'gate_budget_exhausted']],
    stoppedBy: "The agent's registry wallet must sign (program, agent, ts); budgets per agent, per IP and gate-wide are reserved before any await.",
    chainCost: 'none',
    tests: [
      T('test/gate.test.mjs', 'challenge requests must be signed by the agent wallet, fresh and single-use'),
      T('test/gate.test.mjs', 'per-IP and gate-wide daily anchor budgets, reserved before the await'),
      T('test/gate.test.mjs', 'challenge rate limit holds under concurrent requests'),
    ],
    run: 'b2',
  },
  {
    id: 'unregistered-agent',
    name: 'Unregistered or revoked agent',
    attempt: 'An agent token that is not in the CIS-8004 Agent Registry, or is no longer Active, asks for a challenge.',
    responses: [[403, 'agent_not_registered'], [403, 'agent_not_active'], [403, 'agent_no_wallet']],
    stoppedBy: 'CIS-8004 agentOf read straight from contract <12802,0> (fee-free invokeContract).',
    chainCost: 'one fee-free contract read, no transaction',
    tests: [T('test/gate.test.mjs', 'challenges require an Active registered agent and are rate limited')],
  },
  {
    id: 'unattested-agent',
    name: 'Registered agent, no verified human',
    attempt: 'A registered agent submits without a Concordium ID presentation, with an invalid one, or with one that hides the dedupe attributes.',
    responses: [[401, 'no_proof'], [401, 'proof_invalid'], [401, 'proof_incomplete']],
    stoppedBy: 'Zero-knowledge presentation verified against the anchored request (age >= 18, idDocIssuer + idDocNo revealed).',
    chainCost: 'the challenge anchor already paid; no audit anchor',
    tests: [T('test/gate.test.mjs', 'invalid or incomplete proofs are rejected without an audit anchor')],
  },
  {
    id: 'banned-comeback',
    name: 'Banned reporter returns on a new account and a new agent',
    attempt: 'The human behind a banned report comes back through a second account and a second agent token.',
    responses: [[403, 'banned'], [403, 'agent_banned']],
    stoppedBy: 'Per-program pseudonym HMAC(program secret, issuer|docNo) matches the ban; the banned agent itself gets no challenge.',
    chainCost: 'one challenge anchor for the new agent; no audit anchor; the banned agent gets nothing',
    tests: [
      T('test/gate.test.mjs', 'ban follows the human across accounts and agents'),
      T('test/gate.test.mjs', 'banned agent token gets no new challenge in that program (no anchor paid)'),
      T('test/gate.test.mjs', 'race: a ban issued while the audit anchor is in flight still keeps the report out'),
    ],
    run: 'e',
  },
  {
    id: 'forged-attribute',
    name: 'Edited document number to dodge the ban',
    attempt: 'A real presentation whose revealed document number was edited after proving.',
    responses: [[401, 'proof_invalid']],
    stoppedBy: 'The revealed value is bound into the proof; verification fails.',
    chainCost: 'the challenge anchor already paid; no audit anchor',
    tests: [T('test/gate.test.mjs', 'invalid or incomplete proofs are rejected without an audit anchor')],
    run: 'g',
  },
  {
    id: 'replayed-challenge',
    name: 'Replayed stamp or challenge',
    attempt: 'Re-submit an accepted report with its used challenge, or use a challenge for another program or agent.',
    responses: [[401, 'challenge_replayed'], [401, 'challenge_mismatch'], [401, 'challenge_expired']],
    stoppedBy: 'Challenges are single-use, expire after 15 minutes and are bound to (program, agent token).',
    chainCost: 'none',
    tests: [
      T('test/gate.test.mjs', 'challenge nonce is single use'),
      T('test/gate.test.mjs', 'challenge is bound to program and agent token'),
      T('test/gate.test.mjs', 'challenge expires'),
    ],
    run: 'f',
  },
  {
    id: 'tampered-report',
    name: 'Report swapped after signing',
    attempt: "Change the severity, body or GitHub login after the agent's wallet signed, or sign with another agent's wallet.",
    responses: [[401, 'signature_mismatch']],
    stoppedBy: "The registry wallet signs program | agent | nonce | sha256(report + githubLogin); checked before the proof.",
    chainCost: 'none (the proof is not even checked)',
    tests: [T('test/gate.test.mjs', 'signature binding: wrong wallet, altered report or altered GitHub login is rejected')],
  },
  {
    id: 'multisig-forgery',
    name: 'Duplicate-key signature',
    attempt: 'One real key listed twice ("0" and "00") to fake a 2-of-2 multisig threshold.',
    responses: [[401, 'no_signature'], [401, 'signature_mismatch']],
    stoppedBy: 'Signature objects are rebuilt canonically before the SDK sees them.',
    chainCost: 'none',
    tests: [T('test/gate.test.mjs', 'multisig wallet: duplicate numeric keys ("0"/"00") cannot fake a 2-of-2 threshold')],
  },
  {
    id: 'queue-flood',
    name: 'One human floods the queue',
    attempt: 'A verified human opens more reports than the program allows, in sequence or concurrently, across several agents.',
    responses: [[429, 'too_many_open']],
    stoppedBy: 'Open-report limit per (program, pseudonym), reserved before the audit anchor and re-checked before insert.',
    chainCost: 'the challenge anchor already paid; no audit anchor',
    tests: [
      T('test/gate.test.mjs', 'rate limit: max open reports per human'),
      T('test/gate.test.mjs', 'race: concurrent submissions of one human cannot exceed max open'),
    ],
  },
  {
    id: 'copied-stamp',
    name: 'Stamp pasted on someone else\'s issue',
    attempt: 'Copy an accepted report\'s bounty-gate stamp onto an issue opened by another GitHub account.',
    responses: [[null, 'action: reject, label needs-bounty-gate, close']],
    stoppedBy: 'The signed attestation carries the GitHub login the agent wallet signed; the Action compares it with the issue author.',
    chainCost: 'none',
    tests: [
      T('test/action.test.mjs', "judge: a copied stamp on someone else's issue is rejected"),
      T('test/entrypoints.test.mjs', 'action: a copied stamp is rejected and closed; a re-run updates nothing and posts no second comment'),
    ],
  },
  {
    id: 'banned-stamp',
    name: 'Banned report keeps its stamp',
    attempt: 'Keep using the stamp of a report the maintainer marked invalid or banned.',
    responses: [[403, 'not_attestable']],
    stoppedBy: 'GET /attest signs fresh on every request and refuses invalid and banned reports.',
    chainCost: 'none',
    tests: [T('test/gate.test.mjs', 'attestation: carries status, GitHub login and body digest; none for invalid or banned reports')],
    run: 'e',
  },
  {
    id: 'forged-payout',
    name: 'Forged or redirected payout',
    attempt: 'A payment that does not match the 402 requirements, a payee other than the wallet that signed the report, or a 402 with another payee or amount.',
    responses: [[402, 'payment does not match requirements'], [409, 'payee_changed'], [400, 'payee_not_allowed'], [null, 'maintainer client refuses to sign']],
    stoppedBy: 'payTo is the wallet that signed the report; a registry change needs explicit maintainer approval; the client checks payee and amount before signing.',
    chainCost: 'none until a matching, verified payment',
    tests: [
      T('test/payout.test.mjs', 'payout: payee is the signing wallet; a registry change needs explicit maintainer approval'),
      T('test/payout.test.mjs', 'maintainer client: refuses to sign a 402 with another payee or amount'),
    ],
    run: 'd',
  },
  {
    id: 'double-pay',
    name: 'Double payout by retrying',
    attempt: 'Retry or race the payout call, or crash the gate mid-payment, hoping the bounty goes out twice.',
    responses: [[200, 'paid (same tx hash)'], [502, 'settlement_unconfirmed'], [409, 'payout_needs_review']],
    stoppedBy: 'valid -> paying stores the tx hash, signed bytes and payer nonce in one SQL step; paying is left only on finalized chain evidence.',
    chainCost: 'one transfer at most',
    tests: [
      T('test/payout.test.mjs', 'payout: ambiguous submit error never reopens the report (no double pay)'),
      T('test/payout.test.mjs', 'payout: verify failure or prepare failure never leaves valid; concurrent pays submit once'),
      T('test/payout.test.mjs', 'payout: crash after storing the attempt is recovered by resending the same bytes'),
    ],
  },
];

const readJson = (file) => {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
};

const txLink = (label, hash) => (hash ? { label, tx: hash, url: EXPLORER_TX_URL(hash) } : null);

/**
 * Builds the /judge.json document from the recorded run (demo/last-run.json) and the fee read-back
 * (demo/fees-2026-12-01.json). Only counts, error codes, tx hashes and fees leave this function.
 */
export function buildJudge({
  runFile = path.join(REPO_ROOT, 'demo', 'last-run.json'),
  feesFile = path.join(REPO_ROOT, 'demo', 'fees-2026-12-01.json'),
} = {}) {
  const run = readJson(runFile);
  const fees = readJson(feesFile);
  const fee = (hash) => fees?.transactions?.find((t) => t.hash === hash) ?? null;
  const s = run?.steps ?? {};
  const evidence = {
    b: [],
    b2: [],
    d: [txLink('payout, 2.000000 CCD to the agent, fee sponsored', s.d?.payoutTx)],
    e: [txLink('audit anchor of the report that was later banned', s.e?.junkAuditTx)],
    f: [txLink('the challenge that was replayed (request anchor)', s.c?.requestTx)],
    g: [txLink('challenge anchor of the forged attempt (no audit anchor followed)', s.g?.challengeTx)],
  };
  const notes = {
    b: s.b ? `${s.b.rejected} reports rejected (${Object.entries(s.b.reasons ?? {}).map(([k, v]) => `${v} ${k}`).join(', ')}); `
      + `gate nonce ${s.b.gateNonceBefore} -> ${s.b.gateNonceAfter}, fees ${s.b.gateFeesMicroCcd} microCCD` : null,
    b2: s.b ? `${s.b.challengeSpamRejected} challenge requests rejected (${Object.entries(s.b.challengeSpamReasons ?? {}).map(([k, v]) => `${v} ${k}`).join(', ')}); `
      + 'nothing anchored' : null,
    d: s.d ? `maintainer ${s.d.deltasMicroCcd?.maintainer} microCCD, agent +${s.d.deltasMicroCcd?.agent} microCCD, gate ${s.d.deltasMicroCcd?.gate} microCCD (sponsor fee only)` : null,
    e: s.e ? `comeback through a second account and agent token: ${s.e.comeback}` : null,
    f: s.f ? `${s.f.status} ${s.f.error}` : null,
    g: s.g ? `${s.g.status} ${s.g.error}` : null,
  };
  const micro = (h, k = 'senderFeeMicroCcd') => fee(h)?.[k] ?? null;
  const sum = (...xs) => (xs.every((x) => x !== null) ? String(xs.reduce((a, x) => a + BigInt(x), 0n)) : null);

  const costs = run ? [
    {
      scenario: `${s.b?.rejected ?? 50} junk reports (no challenge, signature or proof)`,
      transactions: 0, chainCalls: 0, gateFeeMicroCcd: s.b?.gateFeesMicroCcd ?? '0', maintainerMicroCcd: '0',
      note: `gate account nonce ${s.b?.gateNonceBefore} -> ${s.b?.gateNonceAfter}, balance unchanged`,
      evidence: [],
    },
    {
      scenario: `${s.b?.challengeSpamRejected ?? 10} unsigned or wrong-wallet challenge requests`,
      transactions: 0, chainCalls: 0, gateFeeMicroCcd: '0', maintainerMicroCcd: '0',
      note: 'rejected before any anchor (counted in the same nonce window)', evidence: [],
    },
    {
      scenario: 'Forged presentation (edited document number)',
      transactions: 1, gateFeeMicroCcd: micro(s.g?.challengeTx), maintainerMicroCcd: '0',
      note: 'the challenge anchor only; no audit anchor', evidence: [txLink('challenge anchor', s.g?.challengeTx)].filter(Boolean),
    },
    {
      scenario: 'Accepted report (registered agent + verified human)',
      transactions: 2, gateFeeMicroCcd: sum(micro(s.c?.requestTx), micro(s.c?.auditTx)), maintainerMicroCcd: '0',
      note: 'VerificationRequestV1 anchor + VerificationAuditRecordV1 anchor, both paid by the gate',
      evidence: [txLink('request anchor', s.c?.requestTx), txLink('audit anchor', s.c?.auditTx)].filter(Boolean),
    },
    {
      scenario: 'Valid report paid over x402',
      transactions: 1, gateFeeMicroCcd: micro(s.d?.payoutTx, 'sponsorFeeMicroCcd'), maintainerMicroCcd: s.d?.amountMicroCcd ?? null,
      note: 'maintainer signs the transfer to the agent wallet (sender fee 0); the gate pays the fee as sponsor and never holds the bounty',
      evidence: [txLink('sponsored payout', s.d?.payoutTx)].filter(Boolean),
    },
  ] : [];

  const checks = Object.values(run?.checks ?? {});
  return {
    protocol: 'bounty-gate/v1',
    network: 'concordium:testnet',
    run: run ? {
      startedAt: run.startedAt, finishedAt: run.finishedAt, programId: s.a?.programId ?? null, result: run.result,
      checksPassed: checks.filter(Boolean).length, checksTotal: checks.length,
    } : null,
    attacks: ATTACKS.map((a) => ({
      id: a.id, name: a.name, attempt: a.attempt, stoppedBy: a.stoppedBy, chainCost: a.chainCost,
      responses: a.responses.map(([status, code]) => ({ status, code })),
      tests: a.tests,
      recorded: a.run && run ? { step: a.run.slice(0, 1), note: notes[a.run] ?? null, evidence: (evidence[a.run] ?? []).filter(Boolean) } : null,
    })),
    costs,
    feesSource: fees ? 'finalized transaction summaries read back from the testnet node (scripts/tx-costs.mjs)' : null,
  };
}
