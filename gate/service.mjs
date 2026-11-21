// Gate business logic, independent of HTTP. Dependencies are injected so tests can fake the chain.
//   deps = { store, chain, registry, masterKey, attestationKey, now?, config? }
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { challengeMessage, reportDigest, SEVERITIES, validateReport } from '../lib/protocol.mjs';
import { derivePseudonym, programSecret } from './pseudonym.mjs';
import { signAttestation } from './attestation.mjs';
import { acceptedMatches, buildRequirements, decodePayment, paymentRequired } from './x402.mjs';

export class GateError extends Error {
  constructor(status, code, message, extra) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

const DEFAULTS = {
  challengeTtlMs: 15 * 60_000,
  challengeWindowMs: 10 * 60_000,
  challengesPerWindow: 5,
  defaultMaxOpen: 3,
  defaultBountiesCcd: { low: 1, medium: 2, high: 5, critical: 10 },
};

const hashToken = (t) => createHash('sha256').update(t).digest('hex');
const TOKEN_RE = /^[0-9]{1,20}$/;
const NONCE_RE = /^[0-9a-f]{64}$/;

export function createService(deps) {
  const { store, chain, registry, masterKey, attestationKey } = deps;
  const now = deps.now ?? (() => Date.now());
  const cfg = { ...DEFAULTS, ...(deps.config ?? {}) };
  const inflight = new Map(); // agent token -> challenges currently being anchored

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

  async function confirmSubmitted(r, requirements, payer) {
    const c = await chain.facilitator.confirm(r.payout_tx, requirements);
    if (c.state === 'paid') {
      store.setPaid(r.id, r.payout_tx, payer);
      const settlement = { success: true, transaction: r.payout_tx, network: requirements.network, payer };
      return { status: 200, body: { reportId: r.id, status: 'paid', payoutTx: r.payout_tx, settlement }, settlement };
    }
    if (c.state === 'failed') {
      store.clearPayingTx(r.id);
      throw new GateError(502, 'settlement_failed_on_chain', `payout transaction ${r.payout_tx} did not transfer the bounty; try again`);
    }
    throw new GateError(502, 'settlement_unconfirmed', `payout ${r.payout_tx} submitted but not yet confirmed; retry later`);
  }

  return {
    createProgram({ name, repo, bountiesCcd, maxOpen } = {}) {
      if (typeof name !== 'string' || !name.trim() || name.length > 100) throw new GateError(400, 'bad_request', 'name required');
      const bounties = {};
      for (const sev of SEVERITIES) {
        const v = Number(bountiesCcd?.[sev] ?? cfg.defaultBountiesCcd[sev]);
        if (!(v > 0) || v > 1_000_000) throw new GateError(400, 'bad_request', `invalid bounty for ${sev}`);
        bounties[sev] = String(Math.round(v * 1e6));
      }
      const id = 'prg_' + randomBytes(8).toString('hex');
      const token = 'bgm_' + randomBytes(24).toString('base64url');
      store.insertProgram({
        id, name: name.trim(), repo: repo ?? null, tokenHash: hashToken(token), bounties,
        maxOpen: Number.isInteger(maxOpen) && maxOpen > 0 ? maxOpen : cfg.defaultMaxOpen, createdAt: now(),
      });
      return { programId: id, maintainerToken: token, bountiesMicroCcd: bounties };
    },

    publicProgram(id) {
      const p = program(id);
      return { programId: p.id, name: p.name, repo: p.repo, bountiesMicroCcd: p.bounties, maxOpenPerHuman: p.max_open };
    },

    /** Anchors a VerificationRequestV1 (one gate-paid transaction), so it is gated by registry status and a rate limit. */
    async issueChallenge(programId, agentToken) {
      const p = program(programId);
      if (!TOKEN_RE.test(String(agentToken ?? ''))) throw new GateError(400, 'bad_request', 'agent token id required');
      const t = now();
      const key = String(agentToken);
      // Reserve the slot before the awaited anchor so concurrent requests cannot all pass the check.
      const used = store.recentChallenges(key, t - cfg.challengeWindowMs) + (inflight.get(key) ?? 0);
      if (used >= cfg.challengesPerWindow) {
        throw new GateError(429, 'challenge_rate_limited', 'too many challenges for this agent; try later');
      }
      inflight.set(key, (inflight.get(key) ?? 0) + 1);
      try {
        await activeAgent(agentToken);
        const nonce = randomBytes(32).toString('hex');
        const { requestJson, requestTx } = await chain.anchorChallenge({
          nonceHex: nonce, connectionId: randomUUID(), resourceId: `bounty-gate:${p.id}:agent:${agentToken}`,
        });
        const expiresAt = t + cfg.challengeTtlMs;
        store.insertChallenge({ nonce, programId: p.id, agentToken, requestJson, requestTx, expiresAt, createdAt: t });
        return { programId: p.id, agentToken: key, nonce, expiresAt, requestTx, requestJson };
      } finally {
        const left = (inflight.get(key) ?? 1) - 1;
        if (left > 0) inflight.set(key, left); else inflight.delete(key);
      }
    },

    /**
     * Intake pipeline. Steps 1-2 are local (no chain or registry call), so slop costs nothing.
     *  1 shape  2 single-use challenge  3 registry  4 wallet signature  5 ZK proof
     *  6 pseudonym, ban, rate limit  7 audit anchor (only now does the gate pay a fee)
     */
    async submitReport(programId, input) {
      const p = program(programId);
      const { agentToken, nonce, presentation, signature, report: rep } = input ?? {};
      if (!TOKEN_RE.test(String(agentToken ?? ''))) throw new GateError(400, 'no_agent', 'agent token id required');
      if (!NONCE_RE.test(String(nonce ?? ''))) throw new GateError(401, 'no_challenge', 'a gate challenge nonce is required');
      if (typeof presentation !== 'string' || presentation.length < 100 || presentation.length > 200_000) {
        throw new GateError(401, 'no_proof', 'a verifiable presentation is required');
      }
      if (!signature || typeof signature !== 'object') throw new GateError(401, 'no_signature', 'agent wallet signature required');
      const bad = validateReport(rep);
      if (bad) throw new GateError(400, 'bad_report', bad);

      const ch = store.getChallenge(nonce);
      if (!ch || ch.program_id !== p.id || ch.agent_token !== String(agentToken)) {
        throw new GateError(401, 'challenge_mismatch', 'challenge does not belong to this program and agent');
      }
      const t = now();
      if (ch.used_at) throw new GateError(401, 'challenge_replayed', 'challenge already used');
      if (ch.expires_at <= t) throw new GateError(401, 'challenge_expired', 'challenge expired');
      if (!store.consumeChallenge(nonce, t)) throw new GateError(401, 'challenge_replayed', 'challenge already used');

      const agent = await activeAgent(agentToken);
      const digest = reportDigest(rep);
      const message = challengeMessage({ programId: p.id, agentToken: String(agentToken), nonce, digest });
      if (!(await chain.verifyAccountSignature(agent.wallet, message, signature))) {
        throw new GateError(401, 'signature_mismatch', "signature is not from the agent's registry wallet");
      }

      const reportId = 'rpt_' + randomBytes(8).toString('hex');
      const v = await chain.verifyPresentation({ requestJson: ch.request_json, presentationJson: presentation, recordId: reportId });
      if (!v.ok) throw new GateError(401, 'proof_invalid', v.error);
      let pseudonym;
      try {
        pseudonym = derivePseudonym(programSecret(masterKey, p.id), v.revealed?.idDocIssuer, v.revealed?.idDocNo);
      } catch {
        throw new GateError(401, 'proof_incomplete', 'presentation does not reveal the dedupe attributes');
      } finally {
        if (v.revealed) for (const k of Object.keys(v.revealed)) delete v.revealed[k];
      }

      if (store.isBanned(p.id, pseudonym)) throw new GateError(403, 'banned', 'banned pseudonym: the human behind this agent is banned from this program');
      if (store.openCount(p.id, pseudonym) >= p.max_open) {
        throw new GateError(429, 'too_many_open', `this human already has ${p.max_open} open reports in this program`);
      }

      const auditTx = await chain.anchorAudit(v.handle, { info: 'bounty-gate report accepted', program: p.id, report: reportId });
      store.insertReport({
        id: reportId, programId: p.id, agentToken, agentWallet: agent.wallet, pseudonym, title: rep.title, severity: rep.severity,
        body: rep.body, bodySha256: digest, status: 'pending', requestTx: ch.request_tx, auditTx, attestationTs: t, createdAt: t,
      });
      return { reportId, status: 'pending', auditTx, requestTx: ch.request_tx, attestation: this.attest(reportId) };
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
        if (r.status !== 'pending') throw new GateError(409, 'already_decided', `report is ${r.status}`);
        store.setStatus(id, decision, t);
      } else if (decision === 'ban') {
        if (!['pending', 'invalid'].includes(r.status)) throw new GateError(409, 'already_decided', `report is ${r.status}`);
        store.setStatus(id, 'banned', t);
        store.ban(p.id, r.pseudonym, id, t);
      } else {
        throw new GateError(400, 'bad_request', 'decision must be valid, invalid or ban');
      }
      return maintainerView(store.getReport(id));
    },

    /**
     * x402 payout. Without a payment header: 402 + PaymentRequirements (payTo = agent wallet).
     * With one: verify against the stored requirements, then settle as a gate-sponsored transaction.
     * The gate never receives the bounty; it only pays the transaction fee.
     */
    async payout(id, bearer, paymentHeader, resourceUrl) {
      const r = report(id);
      const p = program(r.program_id);
      requireMaintainer(p, bearer);
      if (r.status === 'paid') return { status: 200, body: { reportId: id, status: 'paid', payoutTx: r.payout_tx } };
      if (r.status === 'paying' && r.payout_tx) return confirmSubmitted(r, JSON.parse(r.payout_requirements), r.payout_payer);
      if (r.status === 'paying') throw new GateError(409, 'payout_in_progress', 'payout already in progress');
      if (r.status !== 'valid') throw new GateError(409, 'not_payable', `report is ${r.status}; mark it valid first`);

      let requirements = r.payout_requirements ? JSON.parse(r.payout_requirements) : null;
      if (!requirements) {
        const agent = await activeAgent(r.agent_token);
        requirements = buildRequirements({ payTo: agent.wallet, amountMicroCcd: p.bounties[r.severity], extra: chain.facilitator.extra() });
        store.setRequirements(id, requirements);
      }
      const unpaid = (error) => {
        const pr = paymentRequired(requirements, resourceUrl, `bounty for report ${id} (${r.severity})`);
        if (error) pr.body.error = error;
        return { status: 402, body: pr.body, headers: { 'payment-required': pr.header } };
      };
      if (!paymentHeader) return unpaid();

      const payload = decodePayment(paymentHeader);
      if (!payload || !acceptedMatches(requirements, payload.accepted)) return unpaid('payment does not match requirements');
      if (!store.casStatus(id, 'valid', 'paying')) throw new GateError(409, 'payout_in_progress', 'payout already in progress');
      try {
        const full = { ...payload, accepted: requirements };
        const v = await chain.facilitator.verify(full, requirements);
        if (!v.isValid) {
          store.casStatus(id, 'paying', 'valid');
          return unpaid(`payment invalid: ${v.invalidReason ?? 'unknown'}`);
        }
        const s = await chain.facilitator.settle(full, requirements);
        if (s.success) {
          store.setPaid(id, s.transaction, s.payer ?? null);
          return { status: 200, body: { reportId: id, status: 'paid', payoutTx: s.transaction, settlement: s }, settlement: s };
        }
        if (!s.transaction) {
          // Nothing reached the chain: safe to let the maintainer try again.
          store.casStatus(id, 'paying', 'valid');
          return unpaid(`settlement failed: ${s.errorReason ?? 'unknown'}`);
        }
        // Submitted, but the facilitator could not confirm it. Never revert blindly: that could pay twice.
        store.setPayingTx(id, s.transaction, s.payer ?? null);
        return confirmSubmitted(store.getReport(id), requirements, s.payer ?? null);
      } catch (e) {
        if (store.getReport(id).payout_tx) throw new GateError(502, 'settlement_unconfirmed', 'payout submitted; retry to confirm');
        store.casStatus(id, 'paying', 'valid');
        throw new GateError(502, 'settlement_error', `settlement error: ${e.message}`);
      }
    },

    attest(id) {
      const r = report(id);
      return signAttestation(attestationKey, { reportId: r.id, programId: r.program_id, agentToken: r.agent_token, auditTx: r.audit_tx, ts: r.attestation_ts });
    },
  };
}

function maintainerView(r) {
  return {
    reportId: r.id, programId: r.program_id, agentToken: r.agent_token, agentWallet: r.agent_wallet,
    pseudonymPrefix: r.pseudonym.slice(0, 12), title: r.title, severity: r.severity, body: r.body, status: r.status,
    requestTx: r.request_tx, auditTx: r.audit_tx, payoutTx: r.payout_tx, createdAt: r.created_at, decidedAt: r.decided_at,
  };
}
