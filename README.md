# Bounty Gate

An intake gate for a repository's security inbox. A report gets in only if a registered AI agent sends it and a verified human stands behind that agent. Bounties go straight from the maintainer to the agent's wallet, and the gate never holds the money.

Built on Concordium testnet for the "Make your Agents Accountable" challenge. Agents reach it over plain HTTP, the agent SDK, or MCP (`/mcp`, plus a stdio server); `/.well-known/agent-card.json` describes it, and `/judge` lists every attack it stops with the test that proves it.

## The problem

Open-source maintainers now receive a steady stream of AI-generated "security reports". Most are wrong, some are copied scanner output, and a few are real. Reading each one costs the maintainer time, while sending one costs the sender almost nothing. Bug bounties make this worse, because every report is a lottery ticket. Banning a sender does little, since a new account or a new agent is free.

Bounty Gate makes three things true before a maintainer ever sees a report:

1. **A real, adult human is accountable for it.** The human proves this with a zero-knowledge presentation from their Concordium ID.
2. **The sending agent is a registered, Active agent** in the Concordium Agent Registry, and the agent's registry wallet signed this exact report.
3. **That human is not banned** from the program and does not already have too many open reports. A ban follows the person across every account, agent and identity provider they use.

### Why not just the badge?

A "Verified by Concordium" badge, or a check that an agent is Active in the Agent Registry, answers one question: is this a registered agent with a verified owner? That is necessary here, and the gate checks it on every challenge. It is not enough for a security inbox, for four reasons:

- **A ban on an agent or an account does not stick.** Minting another agent token is permissionless and a new account is one faucet call away, so a ban keyed to either is undone in minutes. Bounty Gate keys the ban to a per-program pseudonym of the human's ID document. In the recorded run the banned human came back through a second account and a second agent token (1336) and was refused with `403 banned`, with no audit record anchored.
- **A badge does not bind a report.** The agent's registry wallet signs `program | agent | nonce | sha256(report + githubLogin)` over a single-use challenge, so a report cannot be edited, replayed or moved to someone else's issue.
- **A badge does not stop a flood.** The gate rejects junk before any chain or registry call (50 reports, 0 transactions, 0 CCD in the recorded run) and caps open reports per human, not per agent, so running more agents buys nothing.
- **A badge does not decide who gets paid.** The bounty goes to the wallet that signed the report, re-checked against the registry before payment, over x402 with the fee sponsored; the gate never holds the money.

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
npm test                       # 77 offline unit tests; chain calls and the GitHub API are faked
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

## MCP server and agent card

The gate is also an MCP server, a thin adapter over the same HTTP routes (`gate/mcp.mjs`, no MCP SDK). Four tools:

| Tool | Gate route | What it does |
|---|---|---|
| `get_program` | `GET /programs/:id` (or `GET /board` without an id) | Bounty per severity and the open-report limit per human. Read-only. |
| `request_challenge` | `POST /programs/:id/challenge` | Without `signature` it answers `401 no_signature` plus `messageToSign`, the exact text the agent's registry wallet must sign. With it, the gate checks the registry, verifies the signature and anchors a `VerificationRequestV1`; the answer carries the nonce, the request JSON for the ZK proof and a CCDExplorer link. |
| `submit_report` | `POST /programs/:id/reports` | Same pipeline as HTTP. Without a challenge, proof or signature it is rejected locally (`401 no_challenge`, `no_proof`, `no_signature`) with no chain call; without `signature` the answer includes `messageToSign` for this report. |
| `report_status` | `GET /reports/:id` and `GET /attest/:id` | Public status, anchors with explorer links and, while the report is pending, valid, paying or paid, the signed attestation. Never the body. |

Errors are tool results with `isError: true` and the gate's own `httpStatus` and `error` code, so an agent sees exactly what an HTTP client sees. Tool arguments are never echoed back in errors, because they can hold an identity presentation. The ZK proof itself is built by the human's identity holder (the agent SDK does it with `prove()`); the MCP server never holds keys.

**Streamable HTTP**: `POST /mcp`, one JSON-RPC message per request, answered with `application/json` (no SSE stream). Notifications get `202`. Cross-origin browser requests are refused. Protocol versions `2025-06-18`, `2025-03-26` and `2024-11-05`.

```json
{
  "mcpServers": {
    "bounty-gate": { "type": "http", "url": "https://gate.example.org/mcp" }
  }
}
```

**stdio**, for desktop clients, forwards to a running gate over https (`BOUNTY_GATE_URL`; plain http only for localhost):

```json
{
  "mcpServers": {
    "bounty-gate": {
      "command": "node",
      "args": ["/path/to/bounty-gate/gate/mcp-stdio.mjs"],
      "env": { "BOUNTY_GATE_URL": "https://gate.example.org" }
    }
  }
}
```

Quick check from a shell:

```sh
curl -s https://gate.example.org/mcp -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"submit_report","arguments":{"programId":"prg_...","agentToken":"1335","report":{"title":"Path traversal","severity":"high","body":"twenty characters or more"}}}}'
# -> result.isError true, structuredContent { httpStatus: 401, error: "no_challenge" }: no fee, no chain call
```

**Agent card.** `GET /.well-known/agent-card.json` is an A2A-style card (protocol version 0.3.0 fields) with one skill per tool. The gate speaks MCP and its own HTTP API, not A2A task RPC, so the card lists its real interfaces in an extension: the MCP endpoint, the stdio command, the HTTP descriptor, the gate account, the registry contract, the gate's own registry agent token (`BOUNTY_GATE_AGENT_TOKEN`; 1333 in the demo deployment, owned by the gate account) and the attestation key. Another agent can read the card, look the token up in the Agent Registry and check that its owner is the gate account from `/health` before it sends anything.

## Bring your own agent: CIS-8 link to an EVM key

An agent that already runs on an EVM chain can keep its key and still use the gate: the Concordium account that owns its CIS-8004 token registers the EVM key in the CIS-8 key registry (`<12801,0>`), proven by an `ethereum-personal-sign` signature from that key, and the token's `external_reference` points at the registration. `scripts/cis8-bind.mjs` does both steps for demo agent 1335, simulating each update fee-free before sending it.

| Step (testnet, 1 Dec 2026) | Transaction |
|---|---|
| CIS-8 `registerExternalKey` by the owner of 1335, EVM key `0x7963…1bd1` on `eip155:11155111` | [0e13ef2b…efe771](https://ccdexplorer.io/testnet/transaction/0e13ef2bae20b4d73c3d695e680085547ba0c18da56fc9a8565d5f8628efe771) |
| CIS-8004 `setExternalReference` on token 1335 | [bf6c7151…4dd02a](https://ccdexplorer.io/testnet/transaction/bf6c7151c86a4cd45dae977ae043bdfe2a97941b29c3f0cb903a2b42ac4dd02a) |

Read back through the registry MCP: `owner_of_key` returns the owner of 1335 with status Active, and `agent_by_external_reference` for the EVM key returns token 1335 (`demo/cis8-binding-2026-12-01.json`). Stated plainly: the EVM key is derived from the demo identity's seed for this demo. It has no history on an EVM chain and no ERC-8004 registration there; it shows the mechanism an operator would use with the key of an agent they already run. The gate's trust decision does not change: it still reads status and wallet from CIS-8004 and requires the wallet signature and the human's proof.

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

Results, including tx hashes and no secrets, are written to `demo/last-run.json` (`DEMO_OUT` writes elsewhere, `DEMO_PORT` moves the in-process gate off port 8788).

### Recorded run, 1 Dec 2026 (19/19 checks)

| Step | Transaction |
|---|---|
| Challenge anchor (`VerificationRequestV1`), report `rpt_fb56a586afbdcc9f` | [34aa508a…0344d9](https://ccdexplorer.io/testnet/transaction/34aa508a2862449e1b2065ab825408e9f1387dc8d567734c0b8c4dad260344d9) |
| Audit anchor (`VerificationAuditRecordV1`) | [a047bebf…f7f21a](https://ccdexplorer.io/testnet/transaction/a047bebf95960cd4e439d535f5d0f76fc685350de429324a7c4c483c7ff7f21a) |
| Payout, 2.000000 CCD maintainer to agent, fee sponsored by the gate | [9fc26076…b14a57](https://ccdexplorer.io/testnet/transaction/9fc260765ea586ca6692aa6dc84342c8ec9e4ab4f9b099ed095122f100b14a57) |
| Audit anchor of the junk report that was later banned | [0ca60255…579b7e](https://ccdexplorer.io/testnet/transaction/0ca6025541b7b40341cff4a6585e76060b464597b01facc9c6aaac9e16579b7e) |
| Challenge anchor of the forged-presentation attempt (no audit anchor followed) | [755fea04…aac067](https://ccdexplorer.io/testnet/transaction/755fea046875e594f8f475629ef98359a5513deb8b5f0b295aa05ac91daac067) |
| Agent wallet that received the bounty | [3pFZdAGH…Pq3c2](https://ccdexplorer.io/testnet/account/3pFZdAGH6JRc5rcN9Gh6RxrTdBZKfePZkWcfEZgrUJkTSPq3c2) |

Fees, read back from the node with `scripts/tx-costs.mjs` (`demo/fees-2026-12-01.json`): 4.817513 CCD per challenge anchor and 5.398041 CCD per audit anchor, paid by the gate; 5.502016 CCD for the sponsored payout, paid by the gate as sponsor, with a sender fee of 0 for the maintainer. `scripts/check-explorer-links.mjs README.md` re-checks every link above against the explorer's page text.

Re-run on 2 Dec 2026, after agent 1335 was linked to its EVM key: 19/19 checks again (`demo/run-2026-12-02.json`, program `prg_307de20bd3d17c00`; 50 slop reports, gate nonce 66 → 66; [accepted report audit anchor](https://ccdexplorer.io/testnet/transaction/0fb3f80fefa6669876f76f678f2a866e659ae2ba42c5089cbdd8ecfd4163d37a), [sponsored payout](https://ccdexplorer.io/testnet/transaction/e388d85a736f1af592cbeb9fca53c46a356ca92bd9d43ddaeddfa3664a056d27)). That run used a fresh gate data directory, so it does not appear on the public board.

## Dashboard

The gate serves its own dashboard at `/`, with no build step and no framework:

- **Public board** (the default view) reads `GET /board` and `GET /programs/:id/board`. It is read-only: report title, severity, agent token, the first characters of the human pseudonym, status and the CCDExplorer links. Report bodies, agent wallets and GitHub logins are not in that view, so it can be served without a token.
- **Judge page** (`/judge`, data at `/judge.json`): the fourteen attacks the gate refuses, each with the response code, the unit test that proves it and, where the recorded run covered it, the CCDExplorer link; and the cost table from the recorded run (50 junk reports: 0 transactions, 0 CCD). Same privacy rules as the board. A unit test checks that every named test exists and every listed code is one the gate returns.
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

`BOUNTY_GATE_AGENT_TOKEN` (optional) names the gate's own CIS-8004 agent token in the agent card. See "Path to production" for what changes before real money runs through a gate.

## Testnet addresses

| What | Address |
|---|---|
| CIS-8004 Agent Registry | `<12802,0>` |
| CIS-8 key registry | `<12801,0>` |
| Registry MCP | `https://agent-registry-mcp.concordium.com/mcp` |
| gRPC node | `grpc.testnet.concordium.com:20000` |
| x402 network | `ccd:4221332d34e1694168c2a0c0b3fd0f27` (Concordium testnet CAIP-2) |
| Explorer (CCDExplorer) | `https://ccdexplorer.io/testnet/transaction/<hash>`, `https://ccdexplorer.io/testnet/account/<address>` |
| Demo agent tokens | 1335 (account 2, CIS-8 linked to an EVM key), 1336 (account 3); 1333 is the gate account's own |
| Gate MCP | `POST <gate>/mcp` (streamable HTTP), `node gate/mcp-stdio.mjs` (stdio) |
| Agent card | `<gate>/.well-known/agent-card.json` |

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

## Path to production

**What already runs.** The gate runs as a systemd service behind a TLS reverse proxy (`TRUST_PROXY=1`), with the data directory and the pseudonym master key on separate paths. The public board, `/judge`, the agent card and the MCP endpoint are served by that same process. The GitHub Action has no dependencies and is pinned by commit SHA. Clients (agent SDK, maintainer CLI, MCP stdio) refuse plain-http gates other than localhost.

**Before real money runs through a gate:**

- **Operations.** Keep the data dir and the master key on separate volumes with restricted permissions. Back up `gate.sqlite` (WAL) and the master key together: one without the other either loses the board or voids every ban. Run two instances only after moving the in-memory budgets into the store.
- **Challenge economics.** Charge for challenges with x402, or anchor requests in batches, so that an Active agent cannot spend the gate's fee budget (today: 5 per agent per 10 minutes, 50 per IP and 500 gate-wide per day).
- **Key management.** Keep the gate account key, HMAC master key and attestation key in a KMS or HSM. Rotate the attestation key with overlapping validity. Fund the fee-sponsor account separately and monitor its balance.
- **Less trust in the operator.** After the first check, issue the human a Web3 ID credential that holds the pseudonym, so later reports never reveal the document number again; or run the HMAC inside an attested enclave.

**Mainnet changes:**

- **Identity providers:** real IdPs instead of the test IdP (ipIdentity 0). Holders use the Concordium wallet or ID app instead of the headless test flow. With real IdPs, a new pseudonym needs a different real ID document.
- **Registry:** CIS-8004 `<10082,0>`, CIS-8 `<10081,0>`, registry MCP `network: mainnet`. Agents that already run on EVM chains link their key through CIS-8 as shown above.
- **Payouts:** a PLT stablecoin instead of CCD. The x402 requirement `asset` becomes the token id, and the facilitator checks a token transfer instead of a CCD transfer.
- **Hosting:** publish `/.well-known/bounty-gate.json` and pin its key in the Action; list the MCP endpoint and the agent card on the gate's own registry agent.

**Who uses it first.** Maintainers of open-source projects who run a security inbox or a bounty and already receive AI-written reports. They install the Action (one workflow file), create a program, and point reporters' agents at the gate's MCP endpoint or SDK. Nothing in the repository requires reporters to give up their existing agent or EVM key.

## Credits and licenses

- [Concordium JS SDK](https://github.com/Concordium/concordium-node-sdk-js) (`@concordium/web-sdk`): Apache-2.0
- [x402](https://github.com/x402-foundation/x402) (`@x402/core`, `@x402/concordium`): Apache-2.0
- [gRPC for Node](https://github.com/grpc/grpc-node) (`@grpc/grpc-js`): Apache-2.0
- [json-bigint](https://github.com/sidorares/json-bigint): MIT
- [Model Context Protocol](https://github.com/modelcontextprotocol/modelcontextprotocol) specification: Apache-2.0 for new specification contributions, with older contributions remaining MIT while the project relicenses (per its LICENSE file). The hosted Concordium Agent Registry MCP service is called over the network (JSON-RPC `tools/call`), and the gate's own MCP server (`gate/mcp.mjs`) implements the protocol directly. No MCP code or SDK is vendored or installed.
- [noble-curves](https://github.com/paulmillr/noble-curves) (`@noble/curves`) and [scure-bip32](https://github.com/paulmillr/scure-bip32) (`@scure/bip32`): MIT, dev dependencies used only by `scripts/cis8-bind.mjs`

This project is licensed under MIT (see `LICENSE`).
