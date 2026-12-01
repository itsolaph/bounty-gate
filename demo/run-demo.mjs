// End-to-end Bounty Gate scenario on Concordium testnet. Prints a story with explorer links and
// writes demo/last-run.json (transaction hashes and outcomes only, no secrets).
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { startGate } from '../gate/server.mjs';
import { verifyAttestation } from '../gate/attestation.mjs';
import { judge } from '../action/decide.mjs';
import { challengeRequestMessage } from '../lib/protocol.mjs';
import { AccountAddress, buildBasicAccountSigner, signMessage } from '@concordium/web-sdk';
import {
  accountAddress, accountSigningKey, EXPLORER_ACCOUNT_URL, EXPLORER_TX_URL, hdWallet, identityObject, REPO_ROOT, ROLES,
} from '../lib/config.mjs';
import {
  balanceMicroCcd, ccd, createGrpc, ignoreTransientUnhandled, JSONBig, nextNonce, outcomeOk, transferCcd, waitFinal,
} from '../lib/concordium.mjs';
import { getAgent } from '../lib/registry.mjs';
import { createAgentClient, gateFetch, GateHttpError } from '../agent-sdk/index.mjs';
import { createMaintainerClient } from '../maintainer-cli/index.mjs';
import { ensureAgent } from '../scripts/register-agent.mjs';

// A fresh gate state per run (the per-agent challenge budget would otherwise carry over between runs).
process.env.BOUNTY_GATE_DATA ??= path.join(REPO_ROOT, 'data', 'demo-gate', `run-${Date.now()}`);
ignoreTransientUnhandled();
const OUT = process.env.DEMO_OUT ? path.resolve(process.env.DEMO_OUT) : path.join(path.dirname(fileURLToPath(import.meta.url)), 'last-run.json');
const grpc = createGrpc();
const run = { startedAt: new Date().toISOString(), network: 'concordium:testnet', steps: {}, checks: {} };
let failures = 0;

const say = (s = '') => console.log(s);
const step = (t) => say(`\n=== ${t}`);
const tx = (label, hash) => say(`    ${label}: ${EXPLORER_TX_URL(hash)}`);
function check(name, cond, detail = '') {
  run.checks[name] = Boolean(cond);
  if (!cond) failures++;
  say(`    [${cond ? 'PASS' : 'FAIL'}] ${name}${detail ? ' - ' + detail : ''}`);
}
async function expectReject(promise) {
  try {
    await promise;
    return null;
  } catch (e) {
    if (e instanceof GateHttpError) return e.body;
    throw e;
  }
}

const gateAddr = accountAddress(ROLES.gate);
const maintAddr = accountAddress(ROLES.maintainer);

// ---------------------------------------------------------------- setup
step('Setup: agents in the Concordium Agent Registry (CIS-8004 <12802,0>)');
const agentA = await ensureAgent(grpc, ROLES.agent);
const agentB = await ensureAgent(grpc, ROLES.agentAlt);
const regA = await getAgent(agentA.tokenId);
const regB = await getAgent(agentB.tokenId);
say(`    agent A token ${agentA.tokenId}: ${regA.active ? 'Active' : 'not active'}, wallet ${regA.wallet}`);
say(`    agent B token ${agentB.tokenId}: ${regB.active ? 'Active' : 'not active'}, wallet ${regB.wallet}`);
say('    Both agents are run by the same human (one test identity, two accounts).');
if ((await balanceMicroCcd(grpc, maintAddr)) < 10_000_000n) {
  // Testnet logistics only: top up the maintainer's own wallet from a spare test account (not the gate).
  const h = await transferCcd(grpc, { sender: accountAddress(ROLES.agentAlt), signingKeyHex: await accountSigningKey(ROLES.agentAlt), to: maintAddr, microCcd: 30_000_000n });
  await waitFinal(grpc, h);
  say(`    topped up maintainer test wallet: ${EXPLORER_TX_URL(h)}`);
}
run.agents = { A: { tokenId: agentA.tokenId, wallet: regA.wallet }, B: { tokenId: agentB.tokenId, wallet: regB.wallet } };

const { server, url } = await startGate({ port: Number(process.env.DEMO_PORT ?? 8788) });
say(`    gate running at ${url} (gate account ${gateAddr})`);
const wk = (await gateFetch(`${url}/.well-known/bounty-gate.json`)).body;

const holder = { idObject: identityObject(), hdWallet: await hdWallet() };
const agentClient = async (tokenId, role) => createAgentClient({
  gateUrl: url, agentToken: tokenId, grpc, holder,
  wallet: { address: accountAddress(role), signingKeyHex: await accountSigningKey(role) },
});
const clientA = await agentClient(agentA.tokenId, ROLES.agent);
const clientB = await agentClient(agentB.tokenId, ROLES.agentAlt);

try {
  // ---------------------------------------------------------------- a
  step('a) Maintainer creates a bounty program for demo-org/demo-repo');
  const prog = (await gateFetch(`${url}/programs`, {
    method: 'POST', body: { name: 'demo-repo security', repo: 'demo-org/demo-repo', bountiesCcd: { low: 0.5, medium: 1, high: 2, critical: 3 }, maxOpen: 3 },
  })).body;
  const programId = prog.programId;
  const maint = createMaintainerClient({
    gateUrl: url, token: prog.maintainerToken,
    payer: { address: maintAddr, signingKeyHex: await accountSigningKey(ROLES.maintainer) },
  });
  say(`    program ${programId}; bounties (microCCD) ${JSON.stringify(prog.bountiesMicroCcd)}`);
  run.steps.a = { programId };

  // ---------------------------------------------------------------- b
  step('b) 50 AI-slop reports with no valid proof');
  const nonceBefore = await nextNonce(grpc, gateAddr);
  const balBefore = await balanceMicroCcd(grpc, gateAddr);
  const slopReport = { title: 'CRITICAL: Possible buffer overflow!!!', severity: 'critical', body: 'As an AI language model I found a potential vulnerability in your code base.' };
  const variants = [
    () => ({ agentToken: agentA.tokenId, report: slopReport }),
    () => ({ agentToken: agentA.tokenId, nonce: 'ab'.repeat(32), presentation: 'x'.repeat(500), signature: { 0: { 0: '00' } }, report: slopReport }),
    () => ({ report: slopReport }),
    () => ({ agentToken: '999999', nonce: 'cd'.repeat(32), report: slopReport }),
    () => ({ agentToken: agentA.tokenId, nonce: 'not-a-nonce', presentation: '{}', report: slopReport }),
  ];
  const reasons = {};
  let rejected = 0;
  const t0 = Date.now();
  for (let i = 0; i < 50; i++) {
    const r = await clientA.submitRaw(programId, variants[i % variants.length]());
    if (r.status >= 400) rejected++;
    reasons[r.body.error] = (reasons[r.body.error] ?? 0) + 1;
  }
  // Challenge spam: asking the gate to anchor a challenge for agent A without A's wallet signature.
  const chReasons = {};
  let chRejected = 0;
  const wrongSigner = buildBasicAccountSigner(await accountSigningKey(ROLES.agentAlt));
  for (let i = 0; i < 10; i++) {
    const ts = Date.now() + i;
    const body = i % 2
      ? { agentToken: String(agentA.tokenId), ts }
      : { agentToken: String(agentA.tokenId), ts, signature: await signMessage(AccountAddress.fromBase58(accountAddress(ROLES.agentAlt)), challengeRequestMessage({ programId, agentToken: String(agentA.tokenId), ts }), wrongSigner) };
    const r = await gateFetch(`${url}/programs/${programId}/challenge`, { method: 'POST', body });
    if (r.status >= 400) chRejected++;
    chReasons[r.body.error] = (chReasons[r.body.error] ?? 0) + 1;
  }
  const nonceAfter = await nextNonce(grpc, gateAddr);
  const balAfter = await balanceMicroCcd(grpc, gateAddr);
  say(`    rejected ${rejected}/50 in ${Date.now() - t0} ms; reasons ${JSON.stringify(reasons)}`);
  say(`    unsigned or wrongly signed challenge requests for agent ${agentA.tokenId}: rejected ${chRejected}/10 ${JSON.stringify(chReasons)}`);
  check('challenge requests without the agent wallet signature anchor nothing', chRejected === 10);
  say(`    gate account nonce ${nonceBefore} -> ${nonceAfter}, balance ${ccd(balBefore)} -> ${ccd(balAfter)} CCD`);
  check('50 slop reports rejected', rejected === 50);
  check('slop cost zero chain fees', nonceBefore === nonceAfter && balBefore === balAfter);
  run.steps.b = { rejected, reasons, challengeSpamRejected: chRejected, challengeSpamReasons: chReasons, gateNonceBefore: String(nonceBefore), gateNonceAfter: String(nonceAfter), gateFeesMicroCcd: String(balBefore - balAfter) };

  // ---------------------------------------------------------------- c
  step(`c) Agent ${agentA.tokenId}, backed by a verified human, submits a proven report`);
  const goodReport = {
    title: 'Path traversal in archive extraction', severity: 'high', githubLogin: 'demo-reporter',
    body: 'extract() joins entry names without normalising "..", so a crafted archive writes outside the target directory. PoC archive and patch attached.',
  };
  const c = await clientA.submitReport(programId, goodReport);
  say(`    accepted ${c.reportId}`);
  tx('challenge anchored (VerificationRequestV1)', c.requestTx);
  tx('audit anchored (VerificationAuditRecordV1)', c.auditTx);
  const att = (await gateFetch(`${url}/attest/${c.reportId}`)).body;
  check('report accepted with on-chain audit record', outcomeOk(await waitFinal(grpc, c.auditTx)));
  check('gate attestation verifies against /.well-known key', verifyAttestation(att, wk.attestationKey.publicKey));
  const attP = JSON.parse(att.payload);
  check('attestation carries status, signed GitHub login and body digest', attP.status === 'pending' && attP.githubLogin === 'demo-reporter' && /^[0-9a-f]{64}$/.test(attP.bodySha256));
  say(`    GitHub stamp for the issue: bounty-gate:${c.reportId} (valid only on an issue or PR opened by GitHub login demo-reporter)`);
  const actionCfg = { programId, gatePublicKey: wk.attestationKey.publicKey };
  const own = judge(c.reportId, { status: 200, body: att }, actionCfg, 'Demo-Reporter');
  const copied = judge(c.reportId, { status: 200, body: att }, actionCfg, 'copycat');
  say(`    GitHub Action on the reporter's own issue -> ${own.kind}; same stamp pasted by another account -> ${copied.kind} (${copied.reason})`);
  check('stamp accepted only on an item opened by the signed GitHub login', own.kind === 'accept' && copied.kind === 'reject');
  run.steps.c = { reportId: c.reportId, requestTx: c.requestTx, auditTx: c.auditTx, attestation: att };

  // ---------------------------------------------------------------- d
  step('d) Maintainer marks it valid and pays the bounty over x402 (no escrow)');
  await maint.decide(c.reportId, 'valid');
  const before = { maintainer: await balanceMicroCcd(grpc, maintAddr), agent: await balanceMicroCcd(grpc, regA.wallet), gate: await balanceMicroCcd(grpc, gateAddr) };
  let required;
  const paid = await maint.pay(c.reportId, { onRequirements: (q) => { required = q; } });
  say(`    gate answered 402: pay ${ccd(required.amount)} ${required.asset} to ${required.payTo} on ${required.network}`);
  const payoutFinal = await waitFinal(grpc, paid.payoutTx);
  const after = { maintainer: await balanceMicroCcd(grpc, maintAddr), agent: await balanceMicroCcd(grpc, regA.wallet), gate: await balanceMicroCcd(grpc, gateAddr) };
  tx('payout settled (sponsored by the gate)', paid.payoutTx);
  say(`    maintainer ${ccd(before.maintainer)} -> ${ccd(after.maintainer)} CCD (${ccd(after.maintainer - before.maintainer)})`);
  say(`    agent wallet ${ccd(before.agent)} -> ${ccd(after.agent)} CCD (+${ccd(after.agent - before.agent)})  ${EXPLORER_ACCOUNT_URL(regA.wallet)}`);
  say(`    gate ${ccd(before.gate)} -> ${ccd(after.gate)} CCD (transaction fee only; the bounty never touches the gate)`);
  check('payTo is the agent registry wallet', required.payTo === regA.wallet);
  check('agent received exactly the bounty', after.agent - before.agent === BigInt(required.amount));
  check('maintainer paid exactly the bounty (fee sponsored)', before.maintainer - after.maintainer === BigInt(required.amount));
  const micro = (x) => (x && typeof x === 'object' ? BigInt(x.microCcdAmount) : BigInt(x ?? 0));
  const ps = payoutFinal.summary;
  const payoutFee = micro(ps.sponsor?.cost);
  say(`    on chain: sender fee ${ccd(micro(ps.cost))} CCD, sponsor ${ps.sponsor?.sponsor?.address ?? ps.sponsor?.sponsor} paid ${ccd(payoutFee)} CCD`);
  check('transaction sponsored by the gate (maintainer paid no fee)', String(ps.sponsor?.sponsor?.address ?? ps.sponsor?.sponsor) === gateAddr && micro(ps.cost) === 0n);
  check('gate balance changed by exactly the sponsored fee', before.gate - after.gate === payoutFee);
  run.steps.d = {
    payoutTx: paid.payoutTx, amountMicroCcd: required.amount, payTo: required.payTo,
    deltasMicroCcd: { maintainer: String(after.maintainer - before.maintainer), agent: String(after.agent - before.agent), gate: String(after.gate - before.gate) },
  };

  // ---------------------------------------------------------------- e
  step('e) The same human later sends junk; maintainer bans them; they return via another account and agent');
  const junk = await clientA.submitReport(programId, { title: 'Use of Math.random', severity: 'critical', githubLogin: 'demo-reporter', body: 'Math.random is not cryptographically secure, please fix urgently (copied from a scanner).' });
  tx(`junk report ${junk.reportId} audit`, junk.auditTx);
  const banned = await maint.decide(junk.reportId, 'ban');
  say(`    maintainer: ${junk.reportId} -> ${banned.status} (human ${banned.pseudonymPrefix}... banned)`);
  const nonceBeforeBan = await nextNonce(grpc, gateAddr);
  const comeback = await expectReject(clientB.submitReport(programId, { title: 'Totally new finding', severity: 'high', body: 'A fresh account and a fresh agent token, but the same passport behind them.' }));
  const nonceAfterBan = await nextNonce(grpc, gateAddr);
  say(`    agent ${agentB.tokenId} (account ${accountAddress(ROLES.agentAlt).slice(0, 8)}...) -> ${comeback ? `${comeback.error}: ${comeback.message}` : 'ACCEPTED'}`);
  check('banned human rejected via different account and agent', comeback?.error === 'banned');
  check('no audit record anchored for the banned human', nonceAfterBan - nonceBeforeBan === 1n, 'only the challenge anchor was paid');
  const againA = await expectReject(clientA.getChallenge(programId));
  const nonceAfterA = await nextNonce(grpc, gateAddr);
  say(`    banned agent ${agentA.tokenId} asks for a new challenge -> ${againA?.error}`);
  check('banned agent gets no new challenge (no fee)', againA?.error === 'agent_banned' && nonceAfterA === nonceAfterBan);
  const junkStamp = await gateFetch(`${url}/attest/${junk.reportId}`);
  const junkJudged = judge(junk.reportId, junkStamp, { programId, gatePublicKey: wk.attestationKey.publicKey }, 'demo-reporter');
  say(`    stamp of the banned report -> gate ${junkStamp.status} ${junkStamp.body.error}; GitHub Action -> ${junkJudged.kind}`);
  check('banned report loses its stamp', junkStamp.status === 403 && junkJudged.kind === 'reject');
  run.steps.e = { junkReportId: junk.reportId, junkAuditTx: junk.auditTx, comeback: comeback?.error ?? 'accepted' };

  // ---------------------------------------------------------------- f
  step('f) Replaying the accepted report from step c');
  const replay = await clientA.submitRaw(programId, c.submitted);
  say(`    replay -> ${replay.status} ${replay.body.error}: ${replay.body.message}`);
  check('replayed challenge rejected', replay.status === 401 && replay.body.error === 'challenge_replayed');
  run.steps.f = { status: replay.status, error: replay.body.error };

  // ---------------------------------------------------------------- g
  step('g) A forged presentation: valid proof, but the revealed document number is edited to dodge the ban');
  const gReport = { title: 'Another try with a new passport number', severity: 'high', body: 'Same human, same proof, but the revealed ID document number was changed in the JSON.' };
  const gCh = await clientB.getChallenge(programId);
  const pres = JSONBig.parse(await clientB.prove(gCh));
  let edited = 0;
  for (const cred of pres.verifiableCredential ?? []) {
    for (const st of cred.credentialSubject?.statement ?? []) {
      if (st.attributeTag === 'idDocNo') { st.attributeValue = `${st.attributeValue}-X`; edited++; }
    }
  }
  const nonceBeforeG = await nextNonce(grpc, gateAddr);
  const forged = await clientB.submitRaw(programId, {
    agentToken: String(agentB.tokenId), nonce: gCh.nonce, presentation: JSONBig.stringify(pres),
    signature: await clientB.sign(programId, gCh, gReport), report: gReport,
  });
  const nonceAfterG = await nextNonce(grpc, gateAddr);
  say(`    edited ${edited} revealed value(s); gate -> ${forged.status} ${forged.body.error}: ${String(forged.body.message).slice(0, 120)}`);
  check('edited revealed attribute fails proof verification', edited === 1 && forged.status === 401 && forged.body.error === 'proof_invalid');
  check('no audit record anchored for the forgery', nonceAfterG === nonceBeforeG);
  run.steps.g = { status: forged.status, error: forged.body.error, challengeTx: gCh.requestTx };

  const list = await maint.list(programId);
  step('Maintainer view');
  for (const r of list) say(`    ${r.reportId} ${r.status.padEnd(7)} ${r.severity.padEnd(8)} agent ${r.agentToken} human ${r.pseudonymPrefix}`);
} catch (e) {
  failures++;
  run.error = e.message;
  say(`\nDEMO ERROR: ${e.message}`);
} finally {
  server.close();
}

run.finishedAt = new Date().toISOString();
run.result = failures === 0 ? 'pass' : 'fail';
fs.writeFileSync(OUT, JSON.stringify(run, null, 2) + '\n');
say(`\n${failures === 0 ? 'ALL CHECKS PASSED' : `${failures} CHECK(S) FAILED`}; wrote ${path.relative(REPO_ROOT, OUT)}`);
process.exit(failures === 0 ? 0 : 1);
