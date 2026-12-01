// Gate business logic, independent of HTTP. Dependencies are injected so tests can fake the chain.
//   deps = { store, chain, registry, masterKey, attestationKey, now?, config?, log? }
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  bodySha256, canonicalSignature, CHALLENGE_REQUEST_SKEW_MS, challengeMessage, challengeRequestMessage, parseAgentToken,
  reportDigest, SEVERITIES, validateReport,
} from '../lib/protocol.mjs';
import { derivePseudonym, programSecret } from './pseudonym.mjs';
import { signAttestation } from './attestation.mjs';
import { acceptedMatches, buildRequirements, decodePayment, paymentRequired } from './x402.mjs';

export class GateError extends Error {
  constructor(status, code, message, extra, headers) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
    this.headers = headers;
  }
}

const DAY_MS = 24 * 60 * 60_000;
const DEFAULTS = {
  challengeTtlMs: 15 * 60_000,
  challengeWindowMs: 10 * 60_000,
  challengesPerWindow: 5, // per agent token, across programs
  challengesPerIpPerDay: 50, // anchors paid for one client IP in 24 h
  challengesPerDay: 500, // anchors paid for everybody in 24 h (gate fee budget)
  defaultMaxOpen: 3,
  defaultBountiesCcd: { low: 1, medium: 2, high: 5, critical: 10 },
  payoutWaitMs: 120_000, // how long one payout call waits for finalization
};

const hashToken = (t) => createHash('sha256').update(t).digest('hex');
const NONCE_RE = /^[0-9a-f]{64}$/;
const ATTESTABLE = new Set(['pending', 'valid', 'paying', 'paid']);
/** Failures of the gate or its dependencies (not of the caller's input). */
const serverSide = (e) => !(e instanceof GateError) || e.status >= 500;

function counter() {
  const m = new Map();
  return {
    get: (k) => m.get(k) ?? 0,
    inc: (k) => m.set(k, (m.get(k) ?? 0) + 1),
    dec: (k) => {
      const left = (m.get(k) ?? 1) - 1;
      if (left > 0) m.set(k, left); else m.delete(k);
    },
  };
}

export function createService(deps) {
  const { store, chain, registry, masterKey, attestationKey } = deps;
  const now = deps.now ?? (() => Date.now());
  const log = deps.log ?? ((...a) => console.error(...a));
  const cfg = { ...DEFAULTS, ...(deps.config ?? {}) };
  // In-flight reservations, taken synchronously before any await (single gate process).
  const inflightAgent = counter(); // agent token -> challenges being anchored
  const inflightIp = counter(); // client ip -> challenges being anchored
  let inflightTotal = 0;
  const intake = counter(); // program|pseudonym -> reports being anchored
  const ipAnchors = new Map(); // client ip -> timestamps of anchors paid in the last 24 h (memory only)

  function program(id) {
    const p = typeof id === 'string' ? store.getProgram(id) : null;
    if (!p) throw new GateError(404, 'program_not_found', 'unknown program');
    return p;
  }

  function requireMaintainer(p, bearer) {
    const given = Buffer.from(hashToken(String(bearer ?? '')), 'hex');
    const want = Buffer.from(p.token_hash, 'hex');
    if (!bearer || !timingSafeEqual(given, want)) throw new GateError(401, 'unauthorized', 'maintainer token required');
  }

  function report(id) {
    const r = typeof id === 'string' ? store.getReport(id) : null;
    if (!r) throw new GateError(404, 'report_not_found', 'unknown report');
    return r;
  }

  async function activeAgent(agentToken) {
    const agent = await registry.getAgent(agentToken);
    if (!agent.exists) throw new GateError(403, 'agent_not_registered', 'agent token is not in the Agent Registry');
    if (!agent.active) throw new GateError(403, 'agent_not_active', 'agent is not Active in the Agent Registry');
    if (!agent.wallet) throw new GateError(403, 'agent_no_wallet', 'agent has no wallet in the Agent Registry');
    return agent;
  }

  function ipCount(ip, t) {
    const list = (ipAnchors.get(ip) ?? []).filter((x) => x > t - DAY_MS);
    if (list.length) ipAnchors.set(ip, list); else ipAnchors.delete(ip);
    return list.length;
  }

  const paid = (r, hash) => {
    const req = JSON.parse(r.payout_requirements);
    const settlement = { success: true, transaction: hash, network: req.network, payer: r.payout_payer };
    return { status: 200, body: { reportId: r.id, status: 'paid', payoutTx: hash, settlement }, settlement };
  };

  function unpaidResponse(r, requirements, resourceUrl, error) {
    const pr = paymentRequired(requirements, resourceUrl, `bounty for report ${r.id} (${r.severity})`);
    if (error) pr.body.error = error;
    return { status: 402, body: pr.body, headers: { 'payment-required': pr.header } };
  }

  /**
   * The only way out of `paying`. Decides from finalized chain state for the attempt's own hash:
   *  paid    -> paid
   *  failed  -> valid (the nonce was spent by this very transaction, so the payload can never land)
   *  absent  -> if the last finalized block is past the expiry and the sender's finalized nonce shows the
   *             attempt's nonce unused -> valid; if not yet expired -> resend the same bytes and wait
   *  else    -> stay paying
   * Every write is conditioned on status='paying' AND payout_tx=<this attempt's hash>.
   */
  async function reconcile(r, resourceUrl, { waitMs = 0, pollAbsent = false } = {}) {
    const hash = r.payout_tx;
    const requirements = JSON.parse(r.payout_requirements);
    const st = await chain.facilitator.status(hash, requirements, { sender: r.payout_sender, waitMs, pollAbsent });
    if (st.state === 'paid') {
      store.markPaid(r.id, hash);
      const cur = store.getReport(r.id);
      if (cur.status === 'paid' && cur.payout_tx === hash) return paid(cur, hash);
      throw new GateError(409, 'payout_state_changed', 'report changed while confirming the payout; retry');
    }
    if (st.state === 'failed') {
      store.releasePayout(r.id, hash);
      return unpaidResponse(r, requirements, resourceUrl, `payout transaction ${hash} failed on chain; sign a new payment`);
    }
    if (st.state === 'absent') {
      const expired = Number.isFinite(st.finalizedTimeMs) && st.finalizedTimeMs > Number(r.payout_expiry) * 1000;
      if (expired) {
        if (BigInt(st.finalizedNonce) <= BigInt(r.payout_nonce)) {
          store.releasePayout(r.id, hash);
          return unpaidResponse(r, requirements, resourceUrl, `payout ${hash} expired without reaching the chain; sign a new payment`);
        }
        throw new GateError(409, 'payout_needs_review',
          `payout ${hash} expired and is unknown to the node, but the payer's nonce ${r.payout_nonce} was used by another transaction. `
          + 'Check the payer account history; if the bounty was not paid, release with POST /reports/:id/payout/release.', { payoutTx: hash });
      }
      try {
        await chain.facilitator.submit(r.payout_signed, hash); // same bytes, same hash: cannot pay twice
      } catch (e) {
        log('payout resubmit failed:', String(e?.message ?? e).slice(0, 200));
      }
      throw new GateError(502, 'settlement_unconfirmed', `payout ${hash} submitted but not yet on chain; retry later`, { payoutTx: hash });
    }
    if (st.state === 'mismatch') {
      throw new GateError(409, 'payout_needs_review', `payout ${hash} finalized but not as the expected transfer (${st.reason}); needs manual review`, { payoutTx: hash });
    }
    throw new GateError(502, 'settlement_unconfirmed', `payout ${hash} submitted but not yet confirmed; retry later`, { payoutTx: hash });
  }

  return {
    createProgram({ name, repo, bountiesCcd, maxOpen } = {}) {
      if (typeof name !== 'string' || !name.trim() || name.length > 100) throw new GateError(400, 'bad_request', 'name required');
      if (repo !== undefined && repo !== null && (typeof repo !== 'string' || !repo.trim() || repo.length > 200)) {
        throw new GateError(400, 'bad_request', 'repo must be a string of at most 200 characters');
      }
      if (maxOpen !== undefined && maxOpen !== null && !(Number.isInteger(maxOpen) && maxOpen >= 1 && maxOpen <= 1000)) {
        throw new GateError(400, 'bad_request', 'maxOpen must be an integer between 1 and 1000');
      }
      const bounties = {};
      for (const sev of SEVERITIES) {
        const v = Number(bountiesCcd?.[sev] ?? cfg.defaultBountiesCcd[sev]);
        const micro = v * 1e6;
        const whole = Math.round(micro);
        if (!Number.isFinite(v) || v > 1_000_000 || whole < 1 || Math.abs(micro - whole) > 1e-6) {
          throw new GateError(400, 'bad_request', `invalid bounty for ${sev}: must be a whole number of microCCD, at least 0.000001 CCD`);
        }
        bounties[sev] = String(whole);
      }
      const id = 'prg_' + randomBytes(8).toString('hex');
      const token = 'bgm_' + randomBytes(24).toString('base64url');
      store.insertProgram({
        id, name: name.trim(), repo: repo ? repo.trim() : null, tokenHash: hashToken(token), bounties,
        maxOpen: maxOpen ?? cfg.defaultMaxOpen, createdAt: now(),
      });
      return { programId: id, maintainerToken: token, bountiesMicroCcd: bounties };
    },

    publicProgram(id) {
      const p = program(id);
      return { programId: p.id, name: p.name, repo: p.repo, bountiesMicroCcd: p.bounties, maxOpenPerHuman: p.max_open };
    },

    /** Programs for the read-only demo index: no maintainer token, no hashes. */
    publicPrograms() {
      return store.listPrograms().map((p) => ({
        programId: p.id, name: p.name, repo: p.repo, bountiesMicroCcd: p.bounties, createdAt: p.created_at,
      }));
    },

    /**
     * Read-only program board, safe to serve without a maintainer token: no report bodies, no agent
     * wallets and no GitHub logins. Used by the public demo dashboard.
     */
    publicBoard(id) {
      const p = program(id);
      return {
        programId: p.id, name: p.name, repo: p.repo, bountiesMicroCcd: p.bounties, maxOpenPerHuman: p.max_open,
        reports: store.listReports(p.id).map((r) => ({
          reportId: r.id, agentToken: r.agent_token, severity: r.severity, title: r.title, status: r.status,
          pseudonymPrefix: r.pseudonym.slice(0, 12), requestTx: r.request_tx, auditTx: r.audit_tx,
          payoutTx: r.payout_tx, createdAt: r.created_at, decidedAt: r.decided_at,
        })),
      };
    },

    /**
     * Anchors a VerificationRequestV1 (one gate-paid transaction). The caller must prove control of the
     * agent's registry wallet by signing (program, agent token, ts); the signed request is single-use.
     * Budgets: per agent token (window), per client IP (24 h) and gate-wide (24 h), reserved before any await.
     */
    async issueChallenge(programId, req, { ip = 'unknown' } = {}) {
      const p = program(programId);
      const { agentToken, ts, signature } = req ?? {};
      const token = parseAgentToken(agentToken);
      if (token === null) throw new GateError(400, 'bad_request', 'agent token id required');
      if (!Number.isSafeInteger(ts)) throw new GateError(400, 'bad_request', 'ts (milliseconds) required');
      const sig = canonicalSignature(signature);
      if (!sig) throw new GateError(401, 'no_signature', 'agent wallet signature over the challenge request required');
      const t = now();
      if (Math.abs(t - ts) > CHALLENGE_REQUEST_SKEW_MS) throw new GateError(401, 'stale_request', 'challenge request timestamp too far from gate time');
      if (store.agentBanned(p.id, token)) throw new GateError(403, 'agent_banned', 'this agent has a banned report in this program');

      if (store.recentChallenges(token, t - cfg.challengeWindowMs) + inflightAgent.get(token) >= cfg.challengesPerWindow) {
        throw new GateError(429, 'challenge_rate_limited', 'too many challenges for this agent; try later');
      }
      if (store.challengesSince(t - DAY_MS) + inflightTotal >= cfg.challengesPerDay) {
        throw new GateError(429, 'gate_budget_exhausted', 'the gate has spent its daily challenge budget; try tomorrow');
      }
      if (ipCount(ip, t) + inflightIp.get(ip) >= cfg.challengesPerIpPerDay) {
        throw new GateError(429, 'ip_budget_exhausted', 'too many challenges from this address today');
      }
      inflightAgent.inc(token);
      inflightIp.inc(ip);
      inflightTotal++;
      let claimed = false;
      try {
        const agent = await activeAgent(token);
        const message = challengeRequestMessage({ programId: p.id, agentToken: token, ts });
        if (!(await chain.verifyAccountSignature(agent.wallet, message, sig))) {
          throw new GateError(401, 'signature_mismatch', "challenge request is not signed by the agent's registry wallet");
        }
        store.pruneChallengeRequests(t - 2 * CHALLENGE_REQUEST_SKEW_MS);
        if (!store.claimChallengeRequest(token, ts, t)) throw new GateError(401, 'challenge_request_replayed', 'challenge request already used');
        claimed = true;
        const nonce = randomBytes(32).toString('hex');
        const { requestJson, requestTx } = await chain.anchorChallenge({
          nonceHex: nonce, connectionId: randomUUID(), resourceId: `bounty-gate:${p.id}:agent:${token}`,
        });
        const expiresAt = t + cfg.challengeTtlMs;
        store.insertChallenge({ nonce, programId: p.id, agentToken: token, requestJson, requestTx, expiresAt, createdAt: t });
        ipAnchors.set(ip, [...(ipAnchors.get(ip) ?? []), t]);
        return { programId: p.id, agentToken: token, nonce, expiresAt, requestTx, requestJson };
      } catch (e) {
        // A server-side failure must not burn the agent's signed request (clients retry on 502/503).
        if (claimed && serverSide(e)) store.releaseChallengeRequest(token, ts);
        throw e;
      } finally {
        inflightAgent.dec(token);
        inflightIp.dec(ip);
        inflightTotal--;
      }
    },

    /**
     * Intake pipeline. Steps 1-2 are local (no chain or registry call), so slop costs nothing.
     *  1 shape  2 single-use challenge  3 registry  4 wallet signature  5 ZK proof
     *  6 pseudonym, ban, rate limit (capacity reserved)  7 audit anchor  8 re-check + insert
     * A server-side failure (node, registry, verifier) releases the challenge so the agent can retry it.
     */
    async submitReport(programId, input) {
      const p = program(programId);
      const { agentToken, nonce, presentation, signature, report: rep } = input ?? {};
      const token = parseAgentToken(agentToken);
      if (token === null) throw new GateError(400, 'no_agent', 'agent token id required');
      if (!NONCE_RE.test(String(nonce ?? ''))) throw new GateError(401, 'no_challenge', 'a gate challenge nonce is required');
      if (typeof presentation !== 'string' || presentation.length < 100 || presentation.length > 200_000) {
        throw new GateError(401, 'no_proof', 'a verifiable presentation is required');
      }
      const sig = canonicalSignature(signature);
      if (!sig) throw new GateError(401, 'no_signature', 'agent wallet signature required');
      const bad = validateReport(rep);
      if (bad) throw new GateError(400, 'bad_report', bad);

      const ch = store.getChallenge(nonce);
      if (!ch || ch.program_id !== p.id || ch.agent_token !== token) {
        throw new GateError(401, 'challenge_mismatch', 'challenge does not belong to this program and agent');
      }
      const t = now();
      if (ch.used_at) throw new GateError(401, 'challenge_replayed', 'challenge already used');
      if (ch.expires_at <= t) throw new GateError(401, 'challenge_expired', 'challenge expired');
      if (!store.consumeChallenge(nonce, t)) throw new GateError(401, 'challenge_replayed', 'challenge already used');

      try {
        const agent = await activeAgent(token);
        const githubLogin = rep.githubLogin ? rep.githubLogin.toLowerCase() : null;
        const digest = reportDigest(rep);
        const message = challengeMessage({ programId: p.id, agentToken: token, nonce, digest });
        if (!(await chain.verifyAccountSignature(agent.wallet, message, sig))) {
          throw new GateError(401, 'signature_mismatch', "signature is not from the agent's registry wallet");
        }

        const reportId = 'rpt_' + randomBytes(8).toString('hex');
        const v = await chain.verifyPresentation({ requestJson: ch.request_json, presentationJson: presentation, recordId: reportId });
        if (!v.ok && v.transient) throw new GateError(503, 'verifier_unavailable', 'the chain node is unavailable; retry with the same challenge');
        if (!v.ok) throw new GateError(401, 'proof_invalid', v.error);
        let pseudonym;
        try {
          pseudonym = derivePseudonym(programSecret(masterKey, p.id), v.revealed?.idDocIssuer, v.revealed?.idDocNo);
        } catch {
          throw new GateError(401, 'proof_incomplete', 'presentation does not reveal the dedupe attributes');
        } finally {
          if (v.revealed) for (const k of Object.keys(v.revealed)) delete v.revealed[k];
        }

        const key = `${p.id}|${pseudonym}`;
        const admit = (reserved) => {
          if (store.isBanned(p.id, pseudonym)) throw new GateError(403, 'banned', 'banned pseudonym: the human behind this agent is banned from this program');
          if (store.openCount(p.id, pseudonym) + reserved >= p.max_open) {
            throw new GateError(429, 'too_many_open', `this human already has ${p.max_open} open reports in this program`);
          }
        };
        admit(intake.get(key)); // counts reports of this human that are being anchored right now
        intake.inc(key);
        try {
          const auditTx = await chain.anchorAudit(v.handle, { info: 'bounty-gate report accepted', program: p.id, report: reportId });
          // Commit: re-check ban and capacity synchronously (no await between check and insert).
          admit(0);
          store.insertReport({
            id: reportId, programId: p.id, agentToken: token, agentWallet: agent.wallet, pseudonym, title: rep.title, severity: rep.severity,
            body: rep.body, bodySha256: digest, status: 'pending', requestTx: ch.request_tx, auditTx, attestationTs: t, createdAt: t, githubLogin,
          });
          return { reportId, status: 'pending', auditTx, requestTx: ch.request_tx, attestation: this.attest(reportId) };
        } finally {
          intake.dec(key);
        }
      } catch (e) {
        if (serverSide(e)) store.releaseChallenge(nonce, t);
        throw e;
      }
    },

    publicReport(id) {
      const r = report(id);
      return {
        reportId: r.id, programId: r.program_id, agentToken: r.agent_token, severity: r.severity, status: r.status,
        requestTx: r.request_tx, auditTx: r.audit_tx, payoutTx: r.payout_tx, createdAt: r.created_at,
      };
    },

    listReports(programId, bearer) {
      const p = program(programId);
      requireMaintainer(p, bearer);
      return store.listReports(p.id).map(maintainerView);
    },

    getReportForMaintainer(id, bearer) {
      const r = report(id);
      requireMaintainer(program(r.program_id), bearer);
      return maintainerView(r);
    },

    decide(id, decision, bearer) {
      const r = report(id);
      const p = program(r.program_id);
      requireMaintainer(p, bearer);
      const t = now();
      if (decision === 'valid' || decision === 'invalid') {
        if (!store.setStatus(id, 'pending', decision, t)) throw new GateError(409, 'already_decided', `report is ${r.status}`);
      } else if (decision === 'ban') {
        store.transaction(() => {
          const cur = store.getReport(id);
          if (!['pending', 'invalid'].includes(cur.status) || !store.setStatus(id, cur.status, 'banned', t)) {
            throw new GateError(409, 'already_decided', `report is ${cur.status}`);
          }
          store.ban(p.id, r.pseudonym, id, t);
        });
      } else {
        throw new GateError(400, 'bad_request', 'decision must be valid, invalid or ban');
      }
      return maintainerView(store.getReport(id));
    },

    /**
     * Explicit maintainer action after the agent's registry wallet changed (or the agent was revoked):
     * choose the payee. Only the wallet that signed the report or the current registry wallet is allowed.
     */
    async approvePayee(id, payTo, bearer) {
      const r = report(id);
      requireMaintainer(program(r.program_id), bearer);
      if (r.status !== 'valid') throw new GateError(409, 'not_payable', `report is ${r.status}`);
      if (typeof payTo !== 'string' || !payTo) throw new GateError(400, 'bad_request', 'payTo required');
      const agent = await registry.getAgent(r.agent_token);
      const allowed = [r.agent_wallet, agent.exists ? agent.wallet : null].filter(Boolean);
      if (!allowed.includes(payTo)) {
        throw new GateError(400, 'payee_not_allowed', 'payTo must be the wallet that signed the report or the current registry wallet');
      }
      if (!store.setPayeeOverride(id, payTo)) throw new GateError(409, 'not_payable', 'report is no longer payable');
      return maintainerView(store.getReport(id));
    },

    /**
     * x402 payout. Without a payment header: 402 + PaymentRequirements (payTo = the wallet that signed
     * the report). With one: verify, sponsor-sign, persist the attempt (hash, signed bytes, sender nonce,
     * expiry) in the valid->paying transition, then submit and reconcile. A report in `paying` is only
     * ever reconciled, never settled again. The gate never receives the bounty; it only pays the fee.
     */
    async payout(id, bearer, paymentHeader, resourceUrl) {
      const r = report(id);
      const p = program(r.program_id);
      requireMaintainer(p, bearer);
      if (r.status === 'paid') return { status: 200, body: { reportId: id, status: 'paid', payoutTx: r.payout_tx } };
      if (r.status === 'paying') return reconcile(r, resourceUrl, { waitMs: 0 });
      if (r.status !== 'valid') throw new GateError(409, 'not_payable', `report is ${r.status}; mark it valid first`);

      let payTo = r.payee_override;
      if (!payTo) {
        const agent = await registry.getAgent(r.agent_token);
        if (!agent.exists || !agent.active || agent.wallet !== r.agent_wallet) {
          throw new GateError(409, 'payee_changed',
            'the agent\'s registry entry changed since the report was signed; choose the payee with POST /reports/:id/payee',
            { signerWallet: r.agent_wallet, registryWallet: agent.exists ? agent.wallet : null, registryActive: Boolean(agent.active) });
        }
        payTo = r.agent_wallet;
      }
      const amount = p.bounties[r.severity];
      let requirements = r.payout_requirements ? JSON.parse(r.payout_requirements) : null;
      if (!requirements || requirements.payTo !== payTo || requirements.amount !== String(amount)) {
        requirements = buildRequirements({ payTo, amountMicroCcd: amount, extra: chain.facilitator.extra() });
        if (!store.setRequirements(id, requirements)) throw new GateError(409, 'payout_in_progress', 'payout already in progress');
      }
      if (!paymentHeader) return unpaidResponse(r, requirements, resourceUrl);

      const payload = decodePayment(paymentHeader);
      if (!payload || !acceptedMatches(requirements, payload.accepted)) return unpaidResponse(r, requirements, resourceUrl, 'payment does not match requirements');
      const full = { ...payload, accepted: requirements };
      const v = await chain.facilitator.verify(full, requirements);
      if (!v.isValid) return unpaidResponse(r, requirements, resourceUrl, `payment invalid: ${v.invalidReason ?? 'unknown'}`);
      let attempt;
      try {
        attempt = await chain.facilitator.prepare(full);
      } catch (e) {
        throw new GateError(502, 'settlement_error', `could not prepare the payout (nothing was sent): ${String(e?.message ?? e).slice(0, 200)}`);
      }
      if (!store.beginPayout(id, { ...attempt, payer: v.payer ?? attempt.sender }, requirements, now())) {
        throw new GateError(409, 'payout_state_changed', 'report or payment requirements changed (payout in progress or payee changed); nothing was sent');
      }
      // From here on the attempt is durable; any failure leaves the report in `paying` for reconcile().
      let sent = true;
      try {
        await chain.facilitator.submit(attempt.signedJson, attempt.hash);
      } catch (e) {
        sent = false; // reconcile() sees "absent" at once and resends the same bytes
        log('payout submit error (attempt kept, will reconcile):', String(e?.message ?? e).slice(0, 200));
      }
      return reconcile(store.getReport(id), resourceUrl, { waitMs: cfg.payoutWaitMs, pollAbsent: sent });
    },

    /**
     * Maintainer override for a payout stuck in `payout_needs_review`: the attempt expired and its hash is
     * unknown to the node, but the payer's nonce was used by some other transaction. The maintainer has
     * checked the payer account and confirms the bounty was not paid.
     */
    async releasePayout(id, payoutTx, bearer) {
      const r = report(id);
      requireMaintainer(program(r.program_id), bearer);
      if (r.status !== 'paying') throw new GateError(409, 'not_paying', `report is ${r.status}`);
      if (payoutTx !== r.payout_tx) throw new GateError(409, 'attempt_mismatch', 'payoutTx is not the current payout attempt');
      const st = await chain.facilitator.status(r.payout_tx, JSON.parse(r.payout_requirements), { sender: r.payout_sender });
      const expired = st.state === 'absent' && st.finalizedTimeMs > Number(r.payout_expiry) * 1000;
      if (!expired && st.state !== 'failed') {
        throw new GateError(409, 'not_releasable', `chain state of the attempt is ${st.state}${st.state === 'absent' ? ' (not expired yet)' : ''}`);
      }
      if (!store.releasePayout(id, payoutTx)) throw new GateError(409, 'payout_state_changed', 'report changed; reload');
      return maintainerView(store.getReport(id));
    },

    attest(id) {
      const r = report(id);
      if (!ATTESTABLE.has(r.status)) throw new GateError(403, 'not_attestable', `report is ${r.status}; no stamp is issued`);
      return signAttestation(attestationKey, {
        reportId: r.id, programId: r.program_id, agentToken: r.agent_token, githubLogin: r.github_login ?? null, status: r.status,
        bodySha256: bodySha256(r.body), reportDigest: r.body_sha256, auditTx: r.audit_tx, ts: r.attestation_ts, issuedAt: now(),
      });
    },
  };
}

function maintainerView(r) {
  return {
    reportId: r.id, programId: r.program_id, agentToken: r.agent_token, agentWallet: r.agent_wallet, githubLogin: r.github_login ?? null,
    payTo: r.payee_override ?? r.agent_wallet, payeeOverride: Boolean(r.payee_override),
    pseudonymPrefix: r.pseudonym.slice(0, 12), title: r.title, severity: r.severity, body: r.body, status: r.status,
    requestTx: r.request_tx, auditTx: r.audit_tx, payoutTx: r.payout_tx, createdAt: r.created_at, decidedAt: r.decided_at,
  };
}
