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
 agent wallet signs program|agent|ts
 POST /programs/:id/challenge  ---------> budgets: per agent, per IP, gate-wide (reserved first)
                                          agent not banned in this program?
                                          registry: is T Active, which wallet? (contract read)
                                          verify the wallet signature; request is single-use
                                          anchor VerificationRequestV1 -----> RegisterData tx (gate pays)
                    <--- nonce + request
 SDK checks the request asks only for
   age >= 18 + idDocIssuer + idDocNo
 human's ID -> ZK presentation
 agent wallet signs
   program|agent|nonce|sha256(report + githubLogin)
 POST /programs/:id/reports  -----------> 1 shape check            \  local only:
                                          2 nonce: single use,      /  slop stops here, no fee
                                            unexpired, bound to program + agent
                                          3 registry: wallet of T (contract read)
                                          4 verify wallet signature (read account keys)
                                          5 verify presentation (createChecked, read)
                                          6 pseudonym = HMAC(program secret, issuer|norm(docNo))
                                            raw values dropped; check ban + open-report limit
                                            (capacity reserved before the anchor)
                                          7 anchor VerificationAuditRecordV1 -> RegisterData tx (gate pays)
                                          8 re-check ban + limit, then store
                    <--- reportId + signed attestation

 maintainer
 POST /reports/:id/decision valid ------>
 POST /reports/:id/payout --------------> 402 Payment Required
                                          (x402 exact, asset CCD, payTo = the wallet that signed the report)
 client checks payTo + amount against
   the report and program; maintainer
   wallet signs the transfer
 POST /reports/:id/payout + PAYMENT-SIGNATURE
                                    ----> verify, sponsor-sign, compute the tx hash,
                                          store the attempt (hash, nonce, expiry) and enter `paying`,
                                          submit -> sponsored transfer maintainer -> agent
                                          (the gate signs only as fee sponsor)
```

A GitHub Action sits in front of the repository's issues and pull requests. A security report needs a `bounty-gate:<reportId>` stamp whose report was signed for the GitHub account that opened the item. Otherwise it gets one comment with instructions and is closed. If the gate cannot be reached, the item stays open and is labelled `bounty-gate-unchecked`.

## What is on-chain and what is not

| On-chain (Concordium testnet) | Off-chain (gate database) |
|---|---|
| The agent's registration, status and wallet (CIS-8004 Agent Registry `<12802,0>`, read directly from the contract) | Programs, maintainer token hashes, bounty table |
| One `VerificationRequestV1` anchor per challenge: a hash of the request, no personal data | Challenges (nonce, expiry, used flag) |
| One `VerificationAuditRecordV1` anchor per accepted report: a hash of the request plus presentation | Reports: title, severity, body, status, per-program pseudonym, tx hashes |
| The bounty transfer, maintainer to agent wallet, with the fee sponsored by the gate | Bans (program id + pseudonym) |
| | Payout attempts: tx hash, signed transaction, payer nonce and expiry |
| | The gate's Ed25519 attestation key (`data/`) and the HMAC master key (outside `data/`, see Privacy); never committed |

## Privacy

Concordium presentations are unlinkable by design. Each presentation carries a fresh, randomised subject id, and there is no built-in per-person pseudonym a verifier can request. Without one, a ban would be useless: the banned person would just come back with a new account or a new agent.

So the gate asks the holder to reveal two attributes, the ID document issuer and the ID document number. **The gate sees the document number for the moment of verification.** It immediately computes

```
pseudonym = HMAC-SHA256(program_secret, norm(idDocIssuer) + "|" + norm(idDocNo))
program_secret = HMAC-SHA256(gate_master_key, "program:" + programId)
```

`norm` applies Unicode NFKC and upper-cases. For the document number it also strips whitespace and dashes, so `ab 12-34` and `AB1234` from two identity providers map to one pseudonym. The values are read from the verified audit record, not from the submitted JSON.

and then discards the raw values. It does not store or log them, and it does not keep the presentation or the full audit record, because both contain the revealed values. Only the audit record's hash is anchored on chain. A unit test scans the database files for the document number after a submission.

Consequences, stated plainly:

- The same person gets the same pseudonym in one program, across all their accounts and agents. Because the pseudonym is derived from the document itself, the same passport registered with two identity providers would also give the same pseudonym. Note that this MVP only accepts the testnet test IdP (ipIdentity 0) in its verification request, so cross-IdP dedupe is a property of the design that the demo has not exercised.
- Pseudonyms from different programs cannot be linked without the gate's master key.
- Whoever runs the gate could log document numbers by changing the code. You have to trust the operator on this point, as you would trust any verifier that receives a revealed attribute. See "Limitations" for how to remove that trust.
- Document numbers have little entropy. If the master key and the database leaked together, pseudonyms could be brute-forced back to document numbers. The master key is therefore kept outside the data directory: `BOUNTY_GATE_MASTER_KEY_FILE`, default `$XDG_CONFIG_HOME/bounty-gate/gate-master.key` (that is, `~/.config/bounty-gate/gate-master.key`), created with mode 0600. The gate warns if it is configured inside the data directory. In production it belongs in a KMS or HSM.
- The agent SDK refuses to prove a request that asks for anything beyond `age >= 18` and the two dedupe attributes, or whose nonce or resource id do not match its own challenge. A malicious or compromised gate therefore cannot use the SDK to collect names, dates of birth or nationalities.

## Quickstart

Requires Node.js 22.13 or later (built-in `node:sqlite`).

```sh
npm i --fetch-timeout=600000 --fetch-retries=5
npm test                       # 64 offline unit tests; chain calls and the GitHub API are faked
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

# agent: submit a report (agent token 1335 is owned by account 2). --github-login binds the
# stamp to the GitHub account that will open the issue.
node agent-sdk/cli.mjs submit --program prg_... --agent 1335 --account 2 \
  --title "Path traversal in extract()" --severity high --body-file report.md --github-login my-bot

# maintainer: review, decide, pay
export BOUNTY_GATE_TOKEN=bgm_...
node maintainer-cli/cli.mjs list --program prg_...
node maintainer-cli/cli.mjs decide --report rpt_... --decision valid
node maintainer-cli/cli.mjs pay --report rpt_...      # checks payee + amount before signing; re-run to re-check a pending payout
node maintainer-cli/cli.mjs payee --report rpt_... --pay-to ADDR      # only after a payee_changed refusal
node maintainer-cli/cli.mjs release --report rpt_... --payout-tx HASH # only after a payout_needs_review answer
```

Both clients refuse plain-http gates other than localhost. Set `TRUST_PROXY=1` when the gate runs behind a reverse proxy, so the per-IP challenge budget uses `X-Forwarded-For`.

Helper scripts:

- `scripts/status.mjs`: balances.
- `scripts/deploy-account.mjs N`: another account from the same test identity.
- `scripts/register-agent.mjs N`: mint an agent token for account N via the registry MCP.
- `scripts/cli-check.mjs program.json`: drive both CLIs end to end against a running gate.
- `scripts/confirm-payout.mjs`: re-check the last demo payout on chain, read only.
- `scripts/check-secrets.mjs`: scan files and gate databases for keys, the mnemonic and document numbers.

### GitHub Action

See `action/action.yml` and `action/example-workflow.yml`. The action has no dependencies and only reads the event payload. It never checks out or runs pull request code, so it is safe under `pull_request_target`. Pin it to a reviewed commit SHA, never a branch, because the step runs with a write token. The example uses a placeholder SHA.

On every `opened`, `edited`, `labeled` and `reopened` event it re-checks the current body:

- It fetches `GET /attest/:reportId` and verifies the Ed25519 signature against the pinned key from `/.well-known/bounty-gate.json`. The attestation must be for your program, and the report must be pending, valid, paying or paid. The gate refuses to attest invalid or banned reports.
- **Stamp binding.** The attestation carries the GitHub login that the agent's wallet signed into the report (`githubLogin`; GitHub App logins like `my-app[bot]` are allowed). The item must have been opened by that login, compared case-insensitively. A stamp copied onto someone else's issue is rejected.
- **Accept** adds `bounty-gate-verified`. **Reject** removes it, adds `needs-bounty-gate`, and closes the item (`close-rejected`). So an edit that breaks or swaps the stamp loses the label.
- **Neutral.** Gate outages, 5xx and 429 answers, and unreadable answers never reject. The item stays open, gets `bounty-gate-unchecked`, and loses `bounty-gate-verified`, because its content was not checked. Only definitive answers reject: 404, a refused attestation, a bad signature, or a mismatch.
- The action keeps a single bot comment per item, marked with a hidden HTML comment, and updates it in place instead of posting duplicates.

## Run the demo

```sh
node scripts/deploy-account.mjs 3   # first run only: a second account from the same identity, funded by the faucet
node demo/run-demo.mjs
```

On its first run the demo mints one agent token for account 2 and one for account 3 through the registry MCP, and caches them in `data/agents.json`. In this deployment those tokens are 1335 and 1336; on a fresh checkout they get new ids.

It starts a gate in-process and runs the full story on testnet, printing CCDExplorer links:

- a) A maintainer creates a program.
- b) 50 slop reports with no proof are all rejected locally. So are 10 challenge requests for agent 1335 that are unsigned or signed by the wrong wallet. The gate account's nonce and balance do not change, so no fee was spent.
- c) Agent 1335 (wallet = account 2), backed by a verified human, signs a challenge request and submits a proven report for GitHub login `demo-reporter`. It is accepted, and both the request and the audit record are anchored. The GitHub Action's decision logic accepts the stamp for `demo-reporter` and rejects the same stamp pasted by another account.
- d) The maintainer marks the report valid and pays over x402. The maintainer client checks the 402's payee and amount against the report and program before signing. The agent wallet gains exactly the bounty, and the maintainer loses exactly the bounty. The on-chain summary shows a sender fee of 0, with the gate paying the sponsor fee.
- e) The same human later sends a junk report, and the maintainer bans them. When they come back through a different account and a different agent token (1336, account 3), they are rejected as a "banned pseudonym". No audit record is anchored for that attempt. Agent 1335 itself gets no new challenge (`agent_banned`, no fee). The banned report's stamp is withdrawn: `/attest` answers 403, and the action rejects it.
- f) Replaying the accepted report from step c is rejected as `challenge_replayed`.
- g) A real presentation with the revealed document number edited (to dodge the ban) fails proof verification (`proof_invalid`), and no audit record is anchored for it.

Results, including tx hashes and no secrets, are written to `demo/last-run.json`.

## Dashboard

The gate serves its own dashboard at `/`, with no build step and no framework:

- **Public board** (the default view) reads `GET /board` and `GET /programs/:id/board`. It is read-only: report title, severity, agent token, the first characters of the human pseudonym, status and the CCDExplorer links. Report bodies, agent wallets and GitHub logins are not in that view, so it can be served without a token.
- **Maintainer view**: sign in with the program id and its maintainer token to read bodies, mark a report valid or invalid, ban the human, and get the `bounty-maintainer pay --report <id>` command that signs the payout.

Static files are served with `frame-ancestors 'none'`, `X-Frame-Options: DENY` and a CSP that allows only same-origin scripts, styles and fetches. All report text is inserted with `textContent`.

## Running it as a service

`gate/server.mjs` binds `127.0.0.1` and expects a TLS reverse proxy in front of it. Configuration is by environment variable:

| Variable | Meaning |
|---|---|
| `PORT` | listen port (default 8402) |
| `PUBLIC_URL` | public https origin; used in `/.well-known/bounty-gate.json` and as the x402 `resource` |
| `BOUNTY_GATE_DATA` | directory for `gate.sqlite` and the attestation key |
| `BOUNTY_GATE_MASTER_KEY_FILE` | pseudonym master key, outside the data dir (default `~/.config/bounty-gate/gate-master.key`) |
| `BOUNTY_GATE_SECRETS` | directory with the testnet identity and account keys |
| `TRUST_PROXY=1` | take the client IP from `X-Forwarded-For` (only behind a proxy you control) |

A minimal unit:

```ini
[Service]
User=bounty
WorkingDirectory=/srv/bounty-gate
Environment=PORT=8402
Environment=PUBLIC_URL=https://gate.example.org
Environment=BOUNTY_GATE_DATA=/var/lib/bounty-gate
Environment=TRUST_PROXY=1
ExecStart=/usr/bin/node gate/server.mjs
Restart=on-failure
NoNewPrivileges=true
```

`GET /health` answers `{ "ok": true, "gateAccount": "<address>" }`; point the proxy's health check and the process supervisor at it.

**Path to production.** Before real money runs through a gate: terminate TLS with a proxy that sets `X-Forwarded-For` and `TRUST_PROXY=1`; keep the data dir and the master key on separate volumes with restricted permissions; back up `gate.sqlite` (WAL) and the master key together, since one without the other either loses the board or voids every ban; run two instances only after moving the in-memory budgets into the store. The "Path to mainnet" section below lists the chain-side changes.

## Testnet addresses

| What | Address |
|---|---|
| CIS-8004 Agent Registry | `<12802,0>` |
| CIS-8 key registry | `<12801,0>` |
| Registry MCP | `https://agent-registry-mcp.concordium.com/mcp` |
| gRPC node | `grpc.testnet.concordium.com:20000` |
| x402 network | `ccd:4221332d34e1694168c2a0c0b3fd0f27` (Concordium testnet CAIP-2) |
| Explorer (CCDExplorer) | `https://ccdexplorer.io/testnet/transaction/<hash>`, `https://ccdexplorer.io/testnet/account/<address>` |
| Demo agent tokens | 1335 (account 2), 1336 (account 3) |

## Security model

Who is trusted for what, and what each party can and cannot do:

- **Agent Registry.** The gate reads agent status and wallet straight from the CIS-8004 contract (`CIS-8004.agentOf` via a fee-free gRPC `invokeContract` on `<12802,0>`). It decodes the result with the schema embedded in the contract's own on-chain module, and checks that the instance really is `init_CIS-8004`. The hosted registry MCP is only used to build `register` payloads in the setup scripts. It is never asked who may sign or who gets paid. The gate trusts its gRPC node, like any Concordium verifier.
- **Challenges cost the gate a fee, so they are authenticated and budgeted.** A challenge request must be signed by the agent's registry wallet over `(programId, agentToken, ts)`. `ts` must be within 5 minutes of gate time, and each `(agentToken, ts)` is accepted once. Budgets are checked and reserved before anything is awaited: per agent token across all programs (5 per 10 minutes), per client IP (50 per day, in memory), and gate-wide (500 per day). An agent with a banned report in the program gets no challenge. Server-side failures do not burn the signed request.
- **Signatures.** Untrusted signature objects are rebuilt canonically before the SDK sees them. Indices must be canonical decimals up to 255, and values 128 hex characters. Otherwise `{"0": .., "00": ..}` would let one key count twice toward a multisig threshold.
- **Intake races.** Capacity per (program, human) is reserved in memory before the audit anchor is awaited. Ban and open-report count are re-checked synchronously right before the insert. A ban issued mid-flight therefore still keeps the report out.
- **Payout state machine.** `valid -> paying -> paid`. The gate verifies the client-signed transfer and adds its sponsor signature. It computes the final transaction hash locally and checks that the stored form reproduces it. Then, in the one SQL statement that moves `valid -> paying`, it stores the hash, the signed bytes, the payer's nonce and the expiry. Only then does it submit. `paying` is left only on chain evidence read from finalized state:
  - finalized transfer of the right amount to the right payee: `paid`;
  - finalized but failed: `valid` (this transaction spent the nonce, so the payload can never land);
  - unknown to the node, the last finalized block is past the expiry, and the payer's finalized nonce shows the attempt's nonce unused: `valid`;
  - unknown to the node and not yet expired: the same bytes are resent (harmless: same hash, same nonce);
  - anything else stays `paying`.

  Every settlement write is conditioned on `status = 'paying' AND payout_tx = <attempt hash>`, so a late result for an old attempt cannot touch a newer one. A retried POST, with or without a new payment header, only reconciles. Re-running `pay` is the recovery path after a crash. One case is left to a human: expired, unknown hash, but the payer's nonce was used by some other transaction. The gate answers `payout_needs_review`, and the maintainer can release explicitly after checking the payer account.
- **Payee.** The bounty goes to `agent_wallet` as stored at intake: the wallet that signed the report. If the registry entry changed since (token transferred, wallet changed, agent revoked), the gate refuses with `payee_changed`. The maintainer must then pick the payee explicitly (`POST /reports/:id/payee`), and only the signing wallet or the current registry wallet is allowed.
- **Clients do not trust the gate blindly.** The maintainer client signs a payment only if `payTo` equals the report's signing wallet (or a payee the maintainer approved and names with `--allow-payee`), and `amount` equals the program's bounty for that severity. The agent SDK only proves the fixed request described under Privacy. Both clients require https for non-localhost gates.
- **Stamps.** See "GitHub Action". The attestation is signed fresh on each request and carries the current status, the signed GitHub login, `bodySha256` (sha256 of the report body, UTF-8, LF newlines) and the report digest the wallet signed. The body digest is informational. A public issue should not contain the confidential report, so the action does not compare it.
- **HTTP.** Malformed request targets get a 400. No rejection can escape the handler and stop the process. The dashboard is served with `frame-ancestors 'none'` and `X-Frame-Options: DENY`. Program input is validated: bounties must be whole microCCD and at least 1, `repo` a string of at most 200 characters.

## Limitations

- **The gate pays for challenges it cannot recover.** An Active agent wallet can still spend its own budget (5 anchors per 10 minutes), and minting agents is permissionless. The gate-wide daily budget caps the total, but once it is used up, honest agents wait until the next day too. The per-IP budget lives in memory and resets when the gate restarts. A production gate should charge for challenges with x402 or anchor requests in batches.
- **Identity, not account, credentials.** The presentation proves facts about a Concordium identity. It does not prove that this identity controls the agent's wallet. The binding is: the human proves the challenge, and the wallet signs the same challenge. One human can therefore vouch for someone else's agent, and the ban then falls on the vouching human, which is the intended accountability.
- **A stamp can be reused by its own GitHub login.** Binding the stamp to the login stops copying by others. The same account can still put its own stamp on several issues. That account is accountable and bannable, and a maintainer can close duplicates. Reports submitted without `githubLogin` get a stamp the action never accepts.
- **Trust in the operator for raw document numbers.** See Privacy. A future version can have the gate issue a Web3 ID credential that holds the pseudonym after the first check, so later reports never reveal the document number again. Running the HMAC inside an attested enclave would remove the operator from the trust path.
- **Reputation is not written back to the registry.** CIS-8004 `setMetadata` only accepts the agent's owner (the gate's attempt is rejected with -7201), and CIS-8 binds external keys rather than reputation. Signed gate attestations are the portable record instead. See NOTES.md.
- **A ban is only as strong as the identity provider.** The testnet test IdP accepts any typed document number, so on testnet a banned person could obtain a new identity. With real IdPs, a new pseudonym requires a different real ID document.
- **One payout case needs a human.** An attempt that expired, whose hash the node does not know, while the payer's nonce was used by another transaction, cannot be told apart by the gate from "paid, but the node lost track". It stays `paying` until the maintainer releases it.
- **Upgrading an existing gate.** The gate refuses to start if an old `data/gate-master.key` exists and differs from the configured key (or the configured key does not exist yet). Move the key the database was created with to `BOUNTY_GATE_MASTER_KEY_FILE`. Document-number normalisation changed the HMAC input, so bans recorded before this version still match only document numbers that were already upper-case without spaces or dashes. Re-ban if needed.
- **Single process.** The intake and challenge reservations are in-process, and the store is SQLite, so there is no horizontal scaling. The maintainer token is a bearer token.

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

This project is licensed under MIT (see `LICENSE`).
