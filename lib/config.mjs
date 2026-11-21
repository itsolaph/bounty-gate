// Runtime configuration. Secrets are read from disk on demand and never logged.
// BOUNTY_GATE_SECRETS points at a directory holding seed.txt and accountN.txt files
// (default: the spike's testnet secrets, relative to this repo).
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const NETWORK = 'Testnet';
export const GRPC_HOST = process.env.CONCORDIUM_GRPC_HOST ?? 'grpc.testnet.concordium.com';
export const GRPC_PORT = Number(process.env.CONCORDIUM_GRPC_PORT ?? 20000);
export const REGISTRY_MCP_URL = process.env.REGISTRY_MCP_URL ?? 'https://agent-registry-mcp.concordium.com/mcp';
export const REGISTRY_NETWORK = 'testnet';
export const REGISTRY_CONTRACT = { index: 12802, subindex: 0 };
export const EXPLORER_TX_URL = (hash) => `https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=${hash}`;
export const EXPLORER_ACCOUNT_URL = (addr) => `https://testnet.ccdscan.io/?dcount=1&dentity=account&daddress=${addr}`;

export function secretsDir() {
  return process.env.BOUNTY_GATE_SECRETS
    ? path.resolve(process.env.BOUNTY_GATE_SECRETS)
    : path.join(REPO_ROOT, 'spike', '.secrets');
}

export function dataDir() {
  const dir = process.env.BOUNTY_GATE_DATA ? path.resolve(process.env.BOUNTY_GATE_DATA) : path.join(REPO_ROOT, 'data');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

/**
 * The pseudonym master key. Kept apart from the data dir on purpose: with the database and this key
 * together, low-entropy document numbers could be brute-forced back from the pseudonyms.
 * BOUNTY_GATE_MASTER_KEY_FILE overrides; default $XDG_CONFIG_HOME/bounty-gate/gate-master.key (~/.config/...).
 */
export function masterKeyFile() {
  if (process.env.BOUNTY_GATE_MASTER_KEY_FILE) return path.resolve(process.env.BOUNTY_GATE_MASTER_KEY_FILE);
  const base = process.env.XDG_CONFIG_HOME ? path.resolve(process.env.XDG_CONFIG_HOME) : path.join(os.homedir(), '.config');
  return path.join(base, 'bounty-gate', 'gate-master.key');
}

function readSecret(name) {
  const file = path.join(secretsDir(), name);
  if (!fs.existsSync(file)) throw new Error(`missing secret file ${name} in configured secrets dir`);
  return fs.readFileSync(file, 'utf8').trim();
}

/** Demo setup state (public addresses, minted agent token ids); independent of the gate's data dir. */
export function setupDir() {
  const dir = path.join(REPO_ROOT, 'data');
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

// Accounts deployed later by scripts/deploy-account.mjs are listed (public addresses only) in data/accounts.json.
function extraAccounts() {
  const file = path.join(setupDir(), 'accounts.json');
  return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : {};
}

export function hasAccount(n) {
  return fs.existsSync(path.join(secretsDir(), `account${n}.txt`)) || Boolean(extraAccounts()[n]);
}

/** Base58 address of the n-th account deployed from the test identity. */
export function accountAddress(n) {
  if (fs.existsSync(path.join(secretsDir(), `account${n}.txt`))) return readSecret(`account${n}.txt`);
  const extra = extraAccounts()[n];
  if (!extra) throw new Error(`account ${n} not deployed; run scripts/deploy-account.mjs ${n}`);
  return extra;
}

/** Lazily derive keys from the seed; returns an opaque wallet object. */
let walletPromise;
async function wallet() {
  if (!walletPromise) {
    walletPromise = import('@concordium/web-sdk').then(({ ConcordiumHdWallet }) =>
      ConcordiumHdWallet.fromSeedPhrase(readSecret('seed.txt'), NETWORK));
  }
  return walletPromise;
}

/** Hex ed25519 signing key for account credential n (identity provider 0, identity 0). */
export async function accountSigningKey(n) {
  return (await wallet()).getAccountSigningKey(0, 0, n).toString('hex');
}

export async function hdWallet() {
  return wallet();
}

export function identityObject() {
  return JSON.parse(readSecret('identity.json'));
}

// Well-known roles in the demo setup.
export const ROLES = { gate: 0, maintainer: 1, agent: 2, agentAlt: 3 };
