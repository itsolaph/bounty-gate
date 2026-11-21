// Agent-side client for Bounty Gate.
//   1. getChallenge   - the agent wallet signs (program, agent token, ts); the gate anchors a
//                       VerificationRequestV1 bound to (program, agent token, nonce)
//   2. prove          - the human's Concordium identity produces a ZK presentation (age >= 18, reveals
//                       idDocIssuer + idDocNo, which the gate turns into a per-program HMAC and drops).
//                       The SDK refuses any request that asks for more than that.
//   3. sign           - the agent's registry wallet signs the challenge + report digest
//   4. submit
import {
  AccountAddress, VerifiablePresentationV1, VerificationRequestV1, buildBasicAccountSigner,
  createIdentityCommitmentInputWithHdWallet, signMessage, streamToList,
} from '@concordium/web-sdk';
import { JSONBig, retry, waitFinal } from '../lib/concordium.mjs';
import { NETWORK } from '../lib/config.mjs';
import { challengeMessage, challengeRequestMessage, DEDUPE_ATTRIBUTES, MIN_AGE, reportDigest } from '../lib/protocol.mjs';

export class GateHttpError extends Error {
  constructor(status, body) {
    super(`${status} ${body?.error ?? ''}: ${body?.message ?? ''}`);
    this.status = status;
    this.body = body;
  }
}

let lastTs = 0;
const LOCAL_HOSTS =new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
/** Clients send wallet signatures and identity proofs to the gate: require https except on this machine. */
export function assertSecureGateUrl(gateUrl) {
  let u;
  try {
    u = new URL(gateUrl);
  } catch {
    throw new Error(`invalid gate URL: ${gateUrl}`);
  }
  if (u.protocol === 'https:') return;
  if (u.protocol === 'http:' && LOCAL_HOSTS.has(u.hostname)) return;
  throw new Error(`refusing to talk to gate ${u.origin}: https is required for non-localhost gates`);
}

export async function gateFetch(url, { method = 'GET', body, token, headers = {} } = {}) {
  const res = await retry(async () => {
    const r = await fetch(url, {
      method,
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(180_000),
    });
    if (r.status === 502 || r.status === 503) throw new Error(`gate HTTP ${r.status}`);
    return r;
  }, 'gate');
  const json = await res.json().catch(() => ({}));
  return { status: res.status, body: json, headers: res.headers };
}

async function ok(p) {
  const { status, body } = await p;
  if (status >= 300) throw new GateHttpError(status, body);
  return body;
}

const ymd = (ms) => Number(new Date(ms).toISOString().slice(0, 10).replace(/-/g, ''));
const MIN_DOB_LOWER = '18000101';

/**
 * Check a gate's proof request before the identity proves anything. Allowed: exactly one identity claim
 * with (a) dob in [18000101, today - MIN_AGE years] (+/- 2 days for clock and timezone skew) and (b) reveals of
 * idDocIssuer and idDocNo, nothing else; context nonce and resource id must match this challenge.
 * Throws with a reason; returns nothing on success.
 */
export function checkProofRequest(requestJson, { nonce, programId, agentToken, now = Date.now() }) {
  const req = typeof requestJson === 'string' ? JSON.parse(requestJson) : requestJson;
  const fail = (why) => { throw new Error(`refusing to prove: ${why}`); };
  if (req?.type !== 'ConcordiumVerificationRequestV1') fail('not a VerificationRequestV1');
  const ctx = req.context;
  if (ctx?.type !== 'ConcordiumUnfilledContextInformationV1' || !Array.isArray(ctx.given)) fail('unexpected context');
  const given = Object.fromEntries(ctx.given.map((g) => [g?.label, g?.context]));
  const labels = ctx.given.map((g) => g?.label).sort().join(',');
  if (labels !== 'ConnectionID,ContextString,Nonce,ResourceID') fail('unexpected context labels');
  if (String(given.Nonce).toLowerCase() !== String(nonce).toLowerCase()) fail('context nonce does not match the challenge');
  if (given.ResourceID !== `bounty-gate:${programId}:agent:${agentToken}`) fail('context resource id does not match this program and agent');
  if (JSON.stringify(ctx.requested ?? []) !== JSON.stringify(['BlockHash'])) fail('unexpected requested context');

  if (!Array.isArray(req.subjectClaims) || req.subjectClaims.length !== 1) fail('exactly one subject claim expected');
  const claim = req.subjectClaims[0];
  if (claim?.type !== 'identity' || !Array.isArray(claim.statements) || claim.statements.length !== 1 + DEDUPE_ATTRIBUTES.length) {
    fail('unexpected identity claim');
  }
  const age = claim.statements.filter((s) => s?.type === 'AttributeInRange' && s.attributeTag === 'dob');
  if (age.length !== 1) fail('expected exactly one age statement');
  const { lower, upper } = age[0];
  if (String(lower) !== MIN_DOB_LOWER) fail('age statement lower bound narrowed (would leak the date of birth)');
  const d = new Date(now);
  const target = Date.UTC(d.getUTCFullYear() - MIN_AGE, d.getUTCMonth(), d.getUTCDate() + 1);
  const up = Number(upper);
  if (!(up >= ymd(target - 2 * 86_400_000) && up <= ymd(target + 2 * 86_400_000))) fail(`age statement is not "age >= ${MIN_AGE}"`);
  const reveals = claim.statements.filter((s) => s?.type === 'RevealAttribute').map((s) => s.attributeTag).sort();
  if (JSON.stringify(reveals) !== JSON.stringify([...DEDUPE_ATTRIBUTES].sort())) fail('request reveals attributes other than idDocIssuer and idDocNo');
}

/**
 * holder = { idObject, hdWallet, identityProviderIndex = 0, identityIndex = 0 }  (the human's identity)
 * wallet = { address, signingKeyHex }                                             (the agent's registry wallet)
 */
export function createAgentClient({ gateUrl, agentToken, wallet, holder, grpc }) {
  assertSecureGateUrl(gateUrl);
  const base = gateUrl.replace(/\/$/, '');
  const token = String(agentToken);
  const signer = () => buildBasicAccountSigner(wallet.signingKeyHex);
  return {
    async getChallenge(programId) {
      const ts = (lastTs = Math.max(Date.now(), lastTs + 1)); // the gate accepts each (agent, ts) once
      const signature = await signMessage(AccountAddress.fromBase58(wallet.address), challengeRequestMessage({ programId, agentToken: token, ts }), signer());
      const ch = await ok(gateFetch(`${base}/programs/${encodeURIComponent(programId)}/challenge`, { method: 'POST', body: { agentToken: token, ts, signature } }));
      if (ch.programId !== programId || String(ch.agentToken) !== token) throw new Error('gate returned a challenge for another program or agent');
      return ch;
    },

    async prove(challenge, { programId = challenge.programId } = {}) {
      checkProofRequest(challenge.requestJson, { nonce: challenge.nonce, programId, agentToken: token });
      const request = VerificationRequestV1.fromJSON(JSONBig.parse(challenge.requestJson));
      // The holder can only prove against a request whose anchor is finalized on chain.
      await waitFinal(grpc, request.transactionRef);
      const ipIndex = holder.identityProviderIndex ?? 0;
      const ipInfo = (await retry(() => streamToList(grpc.getIdentityProviders()), 'ips')).find((x) => x.ipIdentity === ipIndex);
      const ars = await retry(() => streamToList(grpc.getAnonymityRevokers()), 'ars');
      const arIds = holder.idObject.preIdentityObject.choiceArData.arIdentities;
      const arsInfos = Object.fromEntries(ars.filter((a) => arIds.includes(a.arIdentity)).map((a) => [a.arIdentity, a]));
      const input = createIdentityCommitmentInputWithHdWallet(holder.idObject, { ipInfo, arsInfos }, holder.identityIndex ?? 0, holder.hdWallet);
      const idClaims = request.subjectClaims.find((s) => s.type === 'identity');
      const statements = VerifiablePresentationV1.revealRequestedStatements(idClaims.statements, holder.idObject.attributeList.chosenAttributes);
      const claims = VerifiablePresentationV1.createIdentityClaims(NETWORK, ipIndex, statements);
      const presentation = await retry(() => VerifiablePresentationV1.createFromAnchor(grpc, request, [claims], [input], []), 'createFromAnchor');
      return JSONBig.stringify(presentation);
    },

    async sign(programId, challenge, report) {
      const message = challengeMessage({ programId, agentToken: token, nonce: challenge.nonce, digest: reportDigest(report) });
      return signMessage(AccountAddress.fromBase58(wallet.address), message, signer());
    },

    submitRaw: (programId, body) => gateFetch(`${base}/programs/${encodeURIComponent(programId)}/reports`, { method: 'POST', body }),

    /** Full flow; returns { reportId, auditTx, attestation, ... } or throws GateHttpError. report.githubLogin is optional. */
    async submitReport(programId, report, { challenge } = {}) {
      const ch = challenge ?? (await this.getChallenge(programId));
      const presentation = await this.prove(ch, { programId });
      const signature = await this.sign(programId, ch, report);
      const body = { agentToken: token, nonce: ch.nonce, presentation, signature, report };
      const res = await ok(this.submitRaw(programId, body));
      return { ...res, submitted: body };
    },
  };
}
