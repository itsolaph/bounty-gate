// x402 "exact" payout on Concordium. The maintainer pays the agent wallet directly;
// the gate only acts as facilitator (verifies, then submits as a sponsored transaction and pays the fee).
import { CONCORDIUM_TESTNET_CAIP2 } from '@x402/concordium';
import {
  decodePaymentSignatureHeader, encodePaymentRequiredHeader, encodePaymentResponseHeader,
} from '@x402/core/http';

export const X402_VERSION = 2;
export const PAYMENT_HEADER = 'payment-signature';
export const PAYMENT_REQUIRED_HEADER = 'payment-required';
export const PAYMENT_RESPONSE_HEADER = 'payment-response';

export function buildRequirements({ payTo, amountMicroCcd, network = CONCORDIUM_TESTNET_CAIP2, extra = {}, maxTimeoutSeconds = 300 }) {
  if (!payTo) throw new Error('payTo required');
  const amount = BigInt(amountMicroCcd);
  if (amount <= 0n) throw new Error('amount must be positive');
  // asset must be 'CCD' explicitly: an empty asset makes the client build a CCD transfer
  // while the facilitator expects a PLT token update (asset_type_mismatch).
  return { scheme: 'exact', network, asset: 'CCD', amount: amount.toString(), payTo, maxTimeoutSeconds, extra };
}

export function paymentRequired(requirements, resourceUrl, description) {
  const body = {
    x402Version: X402_VERSION,
    error: 'payment required',
    resource: { url: resourceUrl, description, mimeType: 'application/json' },
    accepts: [requirements],
  };
  return { body, header: encodePaymentRequiredHeader(body) };
}

export function decodePayment(headerValue) {
  try {
    return decodePaymentSignatureHeader(headerValue);
  } catch {
    return null;
  }
}

export const encodeSettlement = (s) => encodePaymentResponseHeader(s);

/** The client must have accepted exactly what the gate stored; never trust the echoed copy otherwise. */
export function acceptedMatches(stored, accepted) {
  if (!accepted) return false;
  return ['scheme', 'network', 'asset', 'amount', 'payTo'].every((k) => String(accepted[k]) === String(stored[k]));
}
