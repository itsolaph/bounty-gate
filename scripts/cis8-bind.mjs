// Bind a demo agent to an EVM key through the Concordium registries (testnet):
//   1. CIS-8 registerExternalKey on <12801,0>: the agent owner's account records that it controls the EVM key,
//      proven by an ethereum-personal-sign signature of the canonical bytes the registry MCP returns.
//   2. CIS-8004 setExternalReference on <12802,0>: the agent token points at that CIS-8 registration.
// Payloads are built by the hosted registry MCP and signed locally, like scripts/register-agent.mjs.
// The EVM key is derived from the test identity's seed (BIP-44 m/44'/60'/0'/0/0) and never printed or stored.
// Usage: node scripts/cis8-bind.mjs [--send] [--token 1335] [--account 2] [--namespace eip155:11155111]
//   without --send it only builds, signs and checks locally (no transaction).
import { AccountAddress, AccountTransactionType, CcdAmount, ContractAddress, Energy, Parameter, ReceiveName } from '@concordium/web-sdk';
import { mnemonicToSeedSync } from '@scure/bip39';
import { HDKey } from '@scure/bip32';
import { secp256k1 } from '@noble/curves/secp256k1';
import { keccak_256 } from '@noble/hashes/sha3';
import fs from 'node:fs';
import path from 'node:path';
import { accountAddress, accountSigningKey, EXPLORER_TX_URL, secretsDir } from '../lib/config.mjs';
import { createGrpc, ignoreTransientUnhandled, outcomeOk, retry, sendAccountTx, waitFinal } from '../lib/concordium.mjs';
import { callTool } from '../lib/registry.mjs';

const arg = (name, dflt) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : dflt;
};
const SEND = process.argv.includes('--send');
const TOKEN = arg('token', '1335');
const ACCOUNT = Number(arg('account', '2'));
const NAMESPACE = arg('namespace', 'eip155:11155111'); // Sepolia: the EVM test network
const CIS8 = { index: 12801, subindex: 0 };
const KEY_TYPE = 'secp256k1-uncompressed';
// The contract rejects some metadata shapes with InvalidMetadata (-7108); --no-metadata sends none.
const METADATA = process.argv.includes('--no-metadata') ? null : [{ key: 'agent', value: `cis8004:12802:${TOKEN}` }];
const SCHEME = 'ethereum-personal-sign';

const hex = (b) => Buffer.from(b).toString('hex');

/** EVM key from the identity seed; only the public key and address leave this function. */
function evmKey() {
  const mnemonic = fs.readFileSync(path.join(secretsDir(), 'seed.txt'), 'utf8').trim();
  const node = HDKey.fromMasterSeed(mnemonicToSeedSync(mnemonic)).derive("m/44'/60'/0'/0/0");
  const priv = node.privateKey;
  const pub = secp256k1.getPublicKey(priv, false); // 65 bytes, 0x04 || x || y
  const address = '0x' + hex(keccak_256(pub.slice(1)).slice(-20));
  return {
    publicKeyHex: hex(pub), address,
    personalSign(bytes) {
      const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${bytes.length}`, 'utf8');
      const digest = keccak_256(Buffer.concat([prefix, bytes]));
      const sig = secp256k1.sign(digest, priv);
      const recovered = sig.recoverPublicKey(digest).toRawBytes(false);
      if (hex(recovered) !== hex(pub)) throw new Error('signature does not recover to the EVM key');
      return hex(sig.toCompactRawBytes()) + (27 + sig.recovery).toString(16).padStart(2, '0');
    },
  };
}

const big = (k, v) => (typeof v === 'bigint' ? String(v) : v);

/** Fee-free dry run of the update (invokeContract); throws with the contract's reject reason. */
async function simulate(grpc, sender, built, label) {
  const r = await retry(() => grpc.invokeContract({
    invoker: AccountAddress.fromBase58(sender),
    contract: ContractAddress.create(built.contract_address.index, built.contract_address.subindex),
    method: ReceiveName.fromString(built.receive_name), parameter: Parameter.fromHexString(built.parameter_hex),
    amount: CcdAmount.zero(), energy: Energy.create(built.suggested_energy ?? 30000),
  }), 'invoke');
  console.log(`${label} simulated: ${r.tag}${r.tag === 'failure' ? ' ' + JSON.stringify(r.reason, big).slice(0, 300) : ''}`);
  if (r.tag !== 'success') throw new Error(`${label} would fail; nothing sent`);
}

async function send(grpc, sender, credNumber, built, label) {
  await simulate(grpc, sender, built, label);
  const hash = await sendAccountTx(grpc, {
    sender, signingKeyHex: await accountSigningKey(credNumber), type: AccountTransactionType.Update,
    payload: {
      amount: CcdAmount.zero(),
      address: ContractAddress.create(built.contract_address.index, built.contract_address.subindex),
      receiveName: ReceiveName.fromString(built.receive_name),
      message: Parameter.fromHexString(built.parameter_hex),
      maxContractExecutionEnergy: Energy.create(built.suggested_energy ?? 30000),
    },
  });
  const final = await waitFinal(grpc, hash);
  console.log(`${label}: ${outcomeOk(final) ? 'ok' : 'FAILED'} ${EXPLORER_TX_URL(hash)}`);
  if (!outcomeOk(final)) throw new Error(`${label} transaction failed: ${JSON.stringify(final.summary, big).slice(0, 400)}`);
  return hash;
}

ignoreTransientUnhandled();
const owner = accountAddress(ACCOUNT);
const agent = await callTool('agent_of', { token_id: Number(TOKEN) });
if (!agent || agent.owner_account !== owner) throw new Error(`agent ${TOKEN} is not owned by account ${ACCOUNT}`);
const key = evmKey();
const externalKey = { namespace: NAMESPACE, key_type: KEY_TYPE, public_key_hex: key.publicKeyHex };
console.log(`agent ${TOKEN} (${agent.token_address}) owner = account ${ACCOUNT}; EVM address ${key.address} (${NAMESPACE})`);

const existing = await callTool('owner_of_key', { external_key: externalKey });
console.log('CIS-8 registration before:', JSON.stringify(existing));
const grpc = createGrpc();
const out = { token: TOKEN, tokenAddress: agent.token_address, evmAddress: key.address, namespace: NAMESPACE, keyType: KEY_TYPE };

if (!existing) {
  const canon = await callTool('build_cis8_canonical_bytes', {
    concordium_account: owner, external_namespace: NAMESPACE, external_key_namespace: NAMESPACE,
    external_key_type: KEY_TYPE, external_public_key_hex: key.publicKeyHex, proof_scheme: SCHEME,
  });
  const bytesHex = canon.canonical_bytes_hex ?? canon.bytes_hex ?? canon.hex;
  if (!bytesHex) throw new Error(`unexpected canonical-bytes answer: ${Object.keys(canon).join(',')}`);
  const signature = key.personalSign(Buffer.from(bytesHex, 'hex'));
  const built = await callTool('build_cis8_register', {
    sender: owner, external_key: externalKey, proof: { scheme: SCHEME, signature_hex: signature },
    metadata: METADATA,
  });
  console.log(`registerExternalKey payload built (${built.receive_name}, ${built.parameter_hex.length / 2} bytes, energy ${built.suggested_energy})`);
  if (!SEND) await simulate(grpc, owner, built, 'CIS-8 registerExternalKey');
  if (SEND) out.cis8Tx = await send(grpc, owner, ACCOUNT, built, 'CIS-8 registerExternalKey');
}

const reference = { contract_address: CIS8, kind: 'Cis8', key: externalKey };
if (JSON.stringify(agent.external_reference ?? null).includes(key.publicKeyHex.toLowerCase())) {
  console.log('agent already references this key');
} else if (SEND || existing) {
  const built = await callTool('build_set_external_reference', { token_id: TOKEN, sender: owner, external_reference: reference });
  console.log(`setExternalReference payload built (${built.receive_name}, energy ${built.suggested_energy})`);
  if (SEND) out.referenceTx = await send(grpc, owner, ACCOUNT, built, 'CIS-8004 setExternalReference');
}

if (SEND) {
  out.registration = await callTool('owner_of_key', { external_key: externalKey });
  out.agent = await callTool('agent_of', { token_id: Number(TOKEN) });
  out.lookup = await callTool('agent_by_external_reference', { external_reference: reference });
  console.log(JSON.stringify(out, null, 2));
}
process.exit(0);
