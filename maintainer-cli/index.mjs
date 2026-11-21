// Maintainer-side client: list reports, decide, and pay bounties through the gate's x402 endpoint.
// The maintainer's own key signs the payment; the gate only submits it (and pays the fee).
// Before signing, the client checks the gate's 402 against the report and the program: the payee must be
// the wallet that signed the report (or a payee the maintainer approved explicitly) and the amount must be
// the program's bounty for the report's severity.
import { AccountAddress, buildBasicAccountSigner } from '@concordium/web-sdk';
import { ExactConcordiumScheme as X402Client } from '@x402/concordium/exact/client';
import { decodePaymentRequiredHeader, decodePaymentResponseHeader, encodePaymentSignatureHeader } from '@x402/core/http';
import { GRPC_HOST, GRPC_PORT } from '../lib/config.mjs';
import { assertSecureGateUrl, gateFetch, GateHttpError } from '../agent-sdk/index.mjs';

/** Pure check of a 402 offer against what the maintainer expects to pay. Throws on mismatch. */
export function checkRequirements(requirements, { report, program, allowPayee }) {
  const expectedPayTo = allowPayee ?? report.agentWallet;
  if (requirements.payTo !== expectedPayTo) {
    throw new Error(`gate asks to pay ${requirements.payTo}, but the report was signed by ${report.agentWallet}`
      + (allowPayee ? ` (approved payee ${allowPayee})` : '; pass --allow-payee after approving a payee change'));
  }
  if (allowPayee && report.payTo !== allowPayee) throw new Error(`payee ${allowPayee} is not the payee approved on the gate (${report.payTo})`);
  const want = program.bountiesMicroCcd?.[report.severity];
  if (!want || String(requirements.amount) !== String(want)) {
    throw new Error(`gate asks for ${requirements.amount} microCCD, but the ${report.severity} bounty is ${want} microCCD`);
  }
  if (requirements.asset !== 'CCD' || requirements.scheme !== 'exact') throw new Error('unexpected payment scheme or asset');
}

export function createMaintainerClient({ gateUrl, token, payer }) {
  assertSecureGateUrl(gateUrl);
  const base = gateUrl.replace(/\/$/, '');
  const call = async (path, opts = {}) => {
    const r = await gateFetch(`${base}${path}`, { token, ...opts });
    if (r.status >= 300) throw new GateHttpError(r.status, r.body);
    return r.body;
  };
  return {
    list: (programId) => call(`/programs/${encodeURIComponent(programId)}/reports`).then((b) => b.reports),
    get: (reportId) => call(`/reports/${encodeURIComponent(reportId)}`),
    decide: (reportId, decision) => call(`/reports/${encodeURIComponent(reportId)}/decision`, { method: 'POST', body: { decision } }),
    approvePayee: (reportId, payTo) => call(`/reports/${encodeURIComponent(reportId)}/payee`, { method: 'POST', body: { payTo } }),
    releasePayout: (reportId, payoutTx) => call(`/reports/${encodeURIComponent(reportId)}/payout/release`, { method: 'POST', body: { payoutTx } }),

    /** x402: request -> 402 PaymentRequirements -> check -> sign payment -> retry with PAYMENT-SIGNATURE header. */
    async pay(reportId, { onRequirements, allowPayee } = {}) {
      const path = `${base}/reports/${encodeURIComponent(reportId)}/payout`;
      const report = await this.get(reportId);
      const program = await call(`/programs/${encodeURIComponent(report.programId)}`);
      const first = await gateFetch(path, { method: 'POST', token });
      if (first.status === 200) return { alreadyPaid: true, ...first.body };
      if (first.status !== 402) throw new GateHttpError(first.status, first.body);
      const required = first.headers.get('payment-required') ? decodePaymentRequiredHeader(first.headers.get('payment-required')) : first.body;
      const requirements = required.accepts.find((a) => a.scheme === 'exact' && a.asset === 'CCD');
      if (!requirements) throw new Error('gate offered no CCD exact payment option');
      checkRequirements(requirements, { report, program, allowPayee });
      onRequirements?.(requirements);
      const client = new X402Client(
        { accountAddress: AccountAddress.fromBase58(payer.address), signer: buildBasicAccountSigner(payer.signingKeyHex) },
        { grpcUrl: `${GRPC_HOST}:${GRPC_PORT}`, useTls: true },
      );
      const partial = await client.createPaymentPayload(required.x402Version ?? 2, requirements);
      const payload = { ...partial, accepted: requirements, resource: required.resource };
      const second = await gateFetch(path, { method: 'POST', token, headers: { 'payment-signature': encodePaymentSignatureHeader(payload) } });
      if (second.status !== 200) throw new GateHttpError(second.status, second.body);
      const header = second.headers.get('payment-response');
      return { ...second.body, requirements, settlement: header ? decodePaymentResponseHeader(header) : second.body.settlement };
    },
  };
}
