// Mint a CIS-8004 agent token owned by account <credNumber> (payload built by the hosted registry MCP,
// signed locally). Stores { credNumber: tokenId } in data/agents.json so re-runs reuse the token.
// Usage: node scripts/register-agent.mjs <credNumber>
import fs from 'node:fs';
import path from 'node:path';
import { AccountTransactionType, CcdAmount, ContractAddress, Energy, Parameter, ReceiveName } from '@concordium/web-sdk';
import { accountAddress, accountSigningKey, setupDir as dataDir } from '../lib/config.mjs';
import { balanceMicroCcd, createGrpc, outcomeOk, sendAccountTx, waitFinal } from '../lib/concordium.mjs';
import { callTool, getAgent } from '../lib/registry.mjs';

export async function registerAgent(grpc, credNumber) {
  const sender = accountAddress(credNumber);
  if ((await balanceMicroCcd(grpc, sender)) < 1_000_000n) {
    await fetch(`https://wallet-proxy.testnet.concordium.com/v0/testnetGTUDrop/${sender}`, { method: 'PUT' });
    await new Promise((r) => setTimeout(r, 15000));
  }
  const b = await callTool('build_register', { sender });
  const hash = await sendAccountTx(grpc, {
    sender, signingKeyHex: await accountSigningKey(credNumber), type: AccountTransactionType.Update,
    payload: {
      amount: CcdAmount.zero(),
      address: ContractAddress.create(b.contract_address.index, b.contract_address.subindex),
      receiveName: ReceiveName.fromString(b.receive_name),
      message: Parameter.fromHexString(b.parameter_hex),
      maxContractExecutionEnergy: Energy.create(b.suggested_energy ?? 30000),
    },
  });
  const final = await waitFinal(grpc, hash);
  if (!outcomeOk(final)) throw new Error('register transaction failed');
  return { tokenId: mintedTokenId(final.summary), txHash: hash };
}

// CIS-2 Mint event: tag 0xFE, token id (u8 length + bytes, here u64 little endian), amount, owner.
function mintedTokenId(summary) {
  const json = JSON.stringify(summary, (k, v) => (typeof v === 'bigint' ? v.toString() : v));
  for (const m of json.matchAll(/"(fe08[0-9a-f]{16}[0-9a-f]*)"/g)) {
    return Buffer.from(m[1].slice(4, 20), 'hex').readBigUInt64LE().toString();
  }
  throw new Error('no CIS-2 mint event in register outcome');
}

export function knownAgents() {
  const file = path.join(dataDir(), 'agents.json');
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
}

export async function ensureAgent(grpc, credNumber) {
  const agents = knownAgents();
  if (agents[credNumber]) {
    const a = await getAgent(agents[credNumber]);
    if (a.active && a.wallet === accountAddress(credNumber)) return { tokenId: agents[credNumber], reused: true };
  }
  const { tokenId, txHash } = await registerAgent(grpc, credNumber);
  agents[credNumber] = tokenId;
  fs.writeFileSync(path.join(dataDir(), 'agents.json'), JSON.stringify(agents, null, 2));
  return { tokenId, txHash, reused: false };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const r = await ensureAgent(createGrpc(), Number(process.argv[2]));
  console.log(JSON.stringify(r), JSON.stringify(await getAgent(r.tokenId)));
  process.exit(0);
}
