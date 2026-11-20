# Bounty Gate: day-1 risk spikes (Concordium testnet, 21 Nov 2026)

All four run headless from Node 26 + `@concordium/web-sdk@12`; no browser wallet, no phone.

| # | Question | Result | Evidence (testnet) |
|---|---|---|---|
| 1 | Can a server create a Concordium identity + account without the wallet app? | YES. Test IdP (ipIdentity 0) issuance form can be POSTed directly; identity object polled; credential deployed. Faucet: `PUT wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/<addr>` (20k CCD, once). | account `49FKg14E…` (+ `3FBE7Lvf…`, `3pFZdAGH…` from same identity) |
| 2 | Can the holder build a Verify & Access V1 ZK presentation server-side and the verifier check + anchor it? | YES. ~7 s to presentation, ~13-19 s incl. anchored request + audit record. `MIN_AGE=60` against dob 1990 → `VERIFY FAILED: the credential was not valid`. One flipped proof byte → deserialize failure. | request `746bb1dd…`, audit `eb6d9758…` |
| 3 | Dedupe one human across accounts? | YES, but NOT via an issuer pseudonym. `credentialSubject.id` (`encidcred`) is re-randomised every presentation (unlinkable). Working approach: request `revealAttribute(idDocIssuer, idDocNo)`, gate computes `HMAC(program_secret, issuer|docNo)` and discards raw values. Two presentations → same pseudonym `f8a78c84…`, different subject ids. Also catches the same passport across two identity providers. Trade-off: the gate sees the doc number for a moment; must be stated in the submission. | audit `08c3fd08…`, `c4f22e72…` |
| 4 | Agent Registry write + x402 payout headless? | YES. Hosted MCP `build_register` → sign with SDK → `CIS-8004.register` on `<12802,0>`: agent token 1333 (`JyP9UtRxKb31oX78x9AU3`), Active. x402 `exact` CCD: maintainer signs, gate sponsors; verify+settle OK; maintainer −5.000000 CCD exactly, payee +5. | register `929e5795…`, payout `e578639f…` |

## Pitfalls hit
- `@concordium/web-sdk/nodejs` exports `ConcordiumGRPCNodeClient` (not a transport class).
- Account deploy helper is `createCredentialPayloadNoSeed` (old name `…TransactionNoSeed` gone).
- `VerifiablePresentationV1.createFromAnchor(..., contextValues)`: pass `[]` when the request has no `requested` labels beyond BlockHash; extra entries throw "Mismatch between amount of requested context".
- x402 requirements: set `asset: 'CCD'` explicitly. Empty string makes the client build a CCD transfer but the facilitator expect a PLT TokenUpdate (`asset_type_mismatch`).
- Public node `grpc.testnet.concordium.com:20000` returns intermittent HTTP 502; wrap calls in retry.
- Testnet registry contracts: CIS-8004 `<12802,0>`, CIS-8 `<12801,0>` (mainnet 10082 / 10081).

## Design change vs Checkpoint 1 text
Checkpoint 1 said "per-program pseudonym from a Web3 ID issuer". Real mechanism: per-program HMAC over revealed ID-document attributes, done by the gate; optionally the gate then issues a Web3 ID credential holding that pseudonym so later reports skip the reveal.
