// Maintainer-side client: list reports, decide, and pay bounties through the gate's x402 endpoint.
// The maintainer's own key signs the payment; the gate only submits it (and pays the fee).
import { AccountAddress, buildBasicAccountSigner } from '@concordium/web-sdk';
import { ExactConcordiumScheme as X402Client } from '@x402/concordium/exact/client';
import { decodePaymentRequiredHeader, decodePaymentResponseHeader, encodePaymentSignatureHeader } from '@x402/core/http';
import { GRPC_HOST, GRPC_PORT } from '../lib/config.mjs';
import { gateFetch, GateHttpError } from '../agent-sdk/index.mjs';

export function createMaintainerClient({ gateUrl, token, payer }) {
  const base = gateUrl.replace(/\/$/, '');
  const call = async (path, opts = {}) => {
    const r = await gateFetch(`${base}${path}`, { token, ...opts });
    if (r.status >= 300) throw new GateHttpError(r.status, r.body);
    return r.body;
  };
  return {
    list: (programId) => call(`/programs/${programId}/reports`).then((b) => b.reports),
    get: (reportId) => call(`/reports/${reportId}`),
    decide: (reportId, decision) => call(`/reports/${reportId}/decision`, { method: 'POST', body: { decision } }),

    /** x402: request -> 402 PaymentRequirements -> sign payment -> retry with PAYMENT-SIGNATURE header. */
    async pay(reportId, { onRequirements } = {}) {
      const path = `${base}/reports/${reportId}/payout`;
      const first = await gateFetch(path, { method: 'POST', token });
      if (first.status === 200) return { alreadyPaid: true, ...first.body };
      if (first.status !== 402) throw new GateHttpError(first.status, first.body);
      const required = first.headers.get('payment-required') ? decodePaymentRequiredHeader(first.headers.get('payment-required')) : first.body;
      const requirements = required.accepts.find((a) => a.scheme === 'exact' && a.asset === 'CCD');
      if (!requirements) throw new Error('gate offered no CCD exact payment option');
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
