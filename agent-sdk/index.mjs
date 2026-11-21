// Agent-side client for Bounty Gate.
//   1. getChallenge   - the gate anchors a VerificationRequestV1 bound to (program, agent token, nonce)
//   2. prove          - the human's Concordium identity produces a ZK presentation (age >= 18, reveals
//                       idDocIssuer + idDocNo, which the gate turns into a per-program HMAC and drops)
//   3. sign           - the agent's registry wallet signs the challenge + report digest
//   4. submit
import {
  AccountAddress, VerifiablePresentationV1, VerificationRequestV1, buildBasicAccountSigner,
  createIdentityCommitmentInputWithHdWallet, signMessage, streamToList,
} from '@concordium/web-sdk';
import { JSONBig, retry, waitFinal } from '../lib/concordium.mjs';
import { NETWORK } from '../lib/config.mjs';
import { challengeMessage, reportDigest } from '../lib/protocol.mjs';

export class GateHttpError extends Error {
  constructor(status, body) {
    super(`${status} ${body?.error ?? ''}: ${body?.message ?? ''}`);
    this.status = status;
    this.body = body;
  }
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

/**
 * holder = { idObject, hdWallet, identityProviderIndex = 0, identityIndex = 0 }  (the human's identity)
 * wallet = { address, signingKeyHex }                                             (the agent's registry wallet)
 */
export function createAgentClient({ gateUrl, agentToken, wallet, holder, grpc }) {
  const base = gateUrl.replace(/\/$/, '');
  return {
    getChallenge: (programId) => ok(gateFetch(`${base}/programs/${programId}/challenge?agent=${encodeURIComponent(agentToken)}`)),

    async prove(challenge) {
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
      const message = challengeMessage({ programId, agentToken: String(agentToken), nonce: challenge.nonce, digest: reportDigest(report) });
      return signMessage(AccountAddress.fromBase58(wallet.address), message, buildBasicAccountSigner(wallet.signingKeyHex));
    },

    submitRaw: (programId, body) => gateFetch(`${base}/programs/${programId}/reports`, { method: 'POST', body }),

    /** Full flow; returns { reportId, auditTx, attestation, ... } or throws GateHttpError. */
    async submitReport(programId, report, { challenge } = {}) {
      const ch = challenge ?? (await this.getChallenge(programId));
      const presentation = await this.prove(ch);
      const signature = await this.sign(programId, ch, report);
      const body = { agentToken: String(agentToken), nonce: ch.nonce, presentation, signature, report };
      const res = await ok(this.submitRaw(programId, body));
      return { ...res, submitted: body };
    },
  };
}
