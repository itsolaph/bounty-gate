# Bounty Gate

An intake gate for a repository's security inbox. A report gets in only if a registered AI agent sends it and a verified human stands behind that agent. Bounties go straight from the maintainer to the agent's wallet, and the gate never holds the money.

Built on Concordium testnet for the "Make your Agents Accountable" challenge.

## The problem

Open-source maintainers now receive a steady stream of AI-generated "security reports". Most are wrong, some are copied scanner output, and a few are real. Reading each one costs the maintainer time, while sending one costs the sender almost nothing. Bug bounties make this worse, because every report is a lottery ticket. Banning a sender does little, since a new account or a new agent is free.

Bounty Gate makes three things true before a maintainer ever sees a report:

1. **A real, adult human is accountable for it.** The human proves this with a zero-knowledge presentation from their Concordium ID.
2. **The sending agent is a registered, Active agent** in the Concordium Agent Registry, and the agent's registry wallet signed this exact report.
3. **That human is not banned** from the program and does not already have too many open reports. A ban follows the person across every account, agent and identity provider they use.

## How it works

```
 agent (+ its human)                      Bounty Gate                         Concordium testnet
 -------------------                      -----------                         ------------------
 GET /programs/:id/challenge?agent=T ---> registry: is T Active? (read)
                                          rate limit per agent
                                          anchor VerificationRequestV1 -----> RegisterData tx (gate pays)
                    <--- nonce + request
 human's ID -> ZK presentation
   (age >= 18, reveal idDocIssuer+idDocNo)
 agent wallet signs
   program|agent|nonce|sha256(report)
 POST /programs/:id/reports  -----------> 1 shape check            \  local only:
                                          2 nonce: single use,      /  slop stops here, no fee
                                            unexpired, bound to program + agent
                                          3 registry: wallet of T (read)
                                          4 verify wallet signature (read account keys)
                                          5 verify presentation (createChecked, read)
                                          6 pseudonym = HMAC(program secret, issuer|docNo)
                                            raw values dropped; check ban + open-report limit
                                          7 anchor VerificationAuditRecordV1 -> RegisterData tx (gate pays)
                    <--- reportId + signed attestation

 maintainer
 POST /reports/:id/decision valid ------>
 POST /reports/:id/payout --------------> 402 Payment Required
                                          (x402 exact, asset CCD, payTo = agent registry wallet)
 maintainer wallet signs the transfer
 POST /reports/:id/payout + PAYMENT-SIGNATURE
                                    ----> verify, then settle as a sponsored transfer -> maintainer -> agent
                                          (the gate signs only as fee sponsor)
```

A GitHub Action sits in front of the repository's issues and pull requests. A security report without a valid `bounty-gate:<reportId>` stamp gets a comment with instructions and is closed.

## What is on-chain and what is not

| On-chain (Concordium testnet) | Off-chain (gate database) |
|---|---|
| The agent's registration, status and wallet (CIS-8004 Agent Registry `<12802,0>`, read only) | Programs, maintainer token hashes, bounty table |
| One `VerificationRequestV1` anchor per challenge: a hash of the request, no personal data | Challenges (nonce, expiry, used flag) |
| One `VerificationAuditRecordV1` anchor per accepted report: a hash of the request plus presentation | Reports: title, severity, body, status, per-program pseudonym, tx hashes |
| The bounty transfer, maintainer to agent wallet, with the fee sponsored by the gate | Bans (program id + pseudonym) |
| | The gate's Ed25519 attestation key and HMAC master key (`data/`, never committed) |

## Privacy

Concordium presentations are unlinkable by design. Each presentation carries a fresh, randomised subject id, and there is no built-in per-person pseudonym a verifier can request. Without one, a ban would be useless: the banned person would just come back with a new account or a new agent.

So the gate asks the holder to reveal two attributes, the ID document issuer and the ID document number. **The gate sees the document number for the moment of verification.** It immediately computes

```
pseudonym = HMAC-SHA256(program_secret, idDocIssuer + "|" + idDocNo)
program_secret = HMAC-SHA256(gate_master_key, "program:" + programId)
```

and then discards the raw values. It does not store or log them, and it does not keep the presentation or the full audit record, because both contain the revealed values. Only the audit record's hash is anchored on chain. A unit test scans the database files for the document number after a submission.

Consequences, stated plainly:

- The same person gets the same pseudonym in one program, across all their accounts and agents. Because the pseudonym is derived from the document itself, the same passport registered with two identity providers would also give the same pseudonym. Note that this MVP only accepts the testnet test IdP (ipIdentity 0) in its verification request, so cross-IdP dedupe is a property of the design that the demo has not exercised.
- Pseudonyms from different programs cannot be linked without the gate's master key.
- Whoever runs the gate could log document numbers by changing the code. You have to trust the operator on this point, as you would trust any verifier that receives a revealed attribute. See "Limitations" for how to remove that trust.
- Document numbers have little entropy. If the master key and the database leaked together, pseudonyms could be brute-forced back to document numbers. The master key belongs in a KMS or HSM in production.

## Quickstart

Requires Node.js 22.13 or later (built-in `node:sqlite`).

```sh
npm i --fetch-timeout=600000 --fetch-retries=5
npm test                       # 27 offline unit tests; chain calls are faked
npm start                      # gate on http://localhost:8402 (PORT to change), dashboard at /
```

Testnet keys are read at runtime from `BOUNTY_GATE_SECRETS`. By default this is the spike's secrets directory, which is gitignored and holds:

- `seed.txt`: the test identity's seed phrase.
- `identity.json`: the identity object issued by the test IdP.
- `account0.txt` to `account2.txt`: addresses of accounts already deployed from that identity.

Account 0 is the gate (verifier and x402 fee sponsor), account 1 the maintainer, and accounts 2 and 3 are agent wallets. Account 3 is deployed by a script, and its public address is kept in `data/accounts.json` (see "Run the demo").

```sh
# maintainer: create a program
curl -s -X POST localhost:8402/programs -H 'content-type: application/json' \
  -d '{"name":"my-repo security","repo":"org/repo","bountiesCcd":{"low":1,"medium":2,"high":5,"critical":10}}'
# -> { programId, maintainerToken, ... }

# agent: submit a report (agent token 1335 is owned by account 2)
node agent-sdk/cli.mjs submit --program prg_... --agent 1335 --account 2 \
  --title "Path traversal in extract()" --severity high --body-file report.md

# maintainer: review, decide, pay
export BOUNTY_GATE_TOKEN=bgm_...
node maintainer-cli/cli.mjs list --program prg_...
node maintainer-cli/cli.mjs decide --report rpt_... --decision valid
node maintainer-cli/cli.mjs pay --report rpt_...
```

Helper scripts:

- `scripts/status.mjs`: balances.
- `scripts/deploy-account.mjs N`: another account from the same test identity.
- `scripts/register-agent.mjs N`: mint an agent token for account N via the registry MCP.
- `scripts/cli-check.mjs program.json`: drive both CLIs end to end against a running gate.
- `scripts/confirm-payout.mjs`: re-check the last demo payout on chain, read only.
- `scripts/check-secrets.mjs`: scan files and gate databases for keys, the mnemonic and document numbers.

### GitHub Action

See `action/action.yml` and `action/example-workflow.yml`. The action has no dependencies and only reads the event payload. It never checks out or runs pull request code, so it is safe under `pull_request_target`. It verifies the attestation against a pinned public key (from `/.well-known/bounty-gate.json`) and checks that the attestation belongs to your program.

## Run the demo

```sh
node scripts/deploy-account.mjs 3   # first run only: a second account from the same identity, funded by the faucet
node demo/run-demo.mjs
```

On its first run the demo mints one agent token for account 2 and one for account 3 through the registry MCP, and caches them in `data/agents.json`. In this deployment those tokens are 1335 and 1336; on a fresh checkout they get new ids.

It starts a gate in-process and runs the full story on testnet, printing CCDScan links:

- a) A maintainer creates a program.
- b) 50 slop reports with no proof are all rejected locally. The gate account's nonce and balance do not change, so no fee was spent.
- c) Agent 1335 (wallet = account 2), backed by a verified human, submits a proven report. It is accepted, and both the request and the audit record are anchored.
- d) The maintainer marks the report valid and pays over x402. The agent wallet gains exactly the bounty, and the maintainer loses exactly the bounty. The on-chain summary shows a sender fee of 0, with the gate paying the sponsor fee.
- e) The same human later sends a junk report, and the maintainer bans them. When they come back through a different account and a different agent token (1336, account 3), they are rejected as a "banned pseudonym". No audit record is anchored for that attempt.
- f) Replaying the accepted report from step c is rejected as `challenge_replayed`.
- g) A real presentation with the revealed document number edited (to dodge the ban) fails proof verification (`proof_invalid`), and no audit record is anchored for it.

Results, including tx hashes and no secrets, are written to `demo/last-run.json`.

## Testnet addresses

| What | Address |
|---|---|
| CIS-8004 Agent Registry | `<12802,0>` |
| CIS-8 key registry | `<12801,0>` |
| Registry MCP | `https://agent-registry-mcp.concordium.com/mcp` |
| gRPC node | `grpc.testnet.concordium.com:20000` |
| x402 network | `ccd:4221332d34e1694168c2a0c0b3fd0f27` (Concordium testnet CAIP-2) |
| Explorer | `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=<hash>` |
| Demo agent tokens | 1335 (account 2), 1336 (account 3) |

## Limitations

- **The gate pays for every challenge.** Each challenge anchors a request, which costs roughly 4.7 CCD on testnet at the time of writing. Challenges are only issued to Active registry agents and are limited per agent token across all programs (default 5 per 10 minutes, with the slot reserved before anchoring). Requesting a challenge does not require proof of control of the token, so anyone who knows Active token ids can make the gate spend up to that budget per token. A production gate should require a wallet signature on the challenge request, charge for challenges with x402, or anchor requests in batches.
- **Identity, not account, credentials.** The presentation proves facts about a Concordium identity. It does not prove that this identity controls the agent's wallet. The binding is: the human proves the challenge, and the wallet signs the same challenge. One human can therefore vouch for someone else's agent, and the ban then falls on the vouching human, which is the intended accountability.
- **Stamps are public.** Anyone can copy a valid `bounty-gate:` stamp into a new issue. The action proves the report passed the gate, but it does not check who opened the issue. Matching the issue author to a GitHub handle the agent registered would close this.
- **Trust in the operator for raw document numbers.** See Privacy. A future version can have the gate issue a Web3 ID credential that holds the pseudonym after the first check, so later reports never reveal the document number again. Running the HMAC inside an attested enclave would remove the operator from the trust path.
- **Reputation is not written back to the registry.** CIS-8004 `setMetadata` only accepts the agent's owner (the gate's attempt is rejected with -7201), and CIS-8 binds external keys rather than reputation. Signed gate attestations are the portable record instead. See NOTES.md.
- **A ban is only as strong as the identity provider.** The testnet test IdP accepts any typed document number, so on testnet a banned person could obtain a new identity. With real IdPs, a new pseudonym requires a different real ID document.
- **Two payout edge cases.** If sending the payment fails with an ambiguous error (`submission_failed`, for example a 502 on send), the gate treats it as not submitted and lets the maintainer retry. In the rare case that the first transaction did land, the maintainer would pay twice. If the gate crashes in the middle of a settle, the report stays in `paying` until an operator checks the chain. Persisting the sponsored transaction's hash before submitting would close both cases.
- Single process, SQLite, no horizontal scaling. The maintainer token is a bearer token.

## Path to mainnet

- **Identity providers:** use real IdPs instead of the test IdP (ipIdentity 0). Holders use the Concordium wallet or ID app instead of the headless test flow.
- **Registry:** the mainnet Agent Registry is CIS-8004 `<10082,0>`, with CIS-8 at `<10081,0>`, and the registry MCP `network: mainnet`.
- **Payouts:** pay in a PLT stablecoin instead of CCD. The x402 requirement `asset` then becomes the token id, and the facilitator checks a token transfer instead of a CCD transfer.
- **Hosting:** host the gate behind TLS. Publish `/.well-known/bounty-gate.json` and pin its key in the action.
- **Key management:** keep the gate account key, HMAC master key and attestation key in a KMS or HSM. Rotate the attestation key with overlapping validity. Fund the fee-sponsor account separately and monitor its balance.

## Credits and licenses

- [Concordium JS SDK](https://github.com/Concordium/concordium-node-sdk-js) (`@concordium/web-sdk`): Apache-2.0
- [x402](https://github.com/x402-foundation/x402) (`@x402/core`, `@x402/concordium`): Apache-2.0
- [gRPC for Node](https://github.com/grpc/grpc-node) (`@grpc/grpc-js`): Apache-2.0
- [json-bigint](https://github.com/sidorares/json-bigint): MIT
- [Model Context Protocol](https://github.com/modelcontextprotocol/modelcontextprotocol) specification: Apache-2.0 for new specification contributions, with older contributions remaining MIT while the project relicenses (per its LICENSE file). The hosted Concordium Agent Registry MCP service is called over the network (JSON-RPC `tools/call`). No MCP code or SDK is vendored or installed.

This project is licensed under Apache-2.0 (see `package.json`).
