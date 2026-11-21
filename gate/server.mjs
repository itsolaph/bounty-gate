// Gate entrypoint: wires the real Concordium chain + registry into the HTTP handler.
//   PORT (default 8402), PUBLIC_URL, BOUNTY_GATE_DATA, BOUNTY_GATE_SECRETS, BOUNTY_GATE_MASTER_KEY_FILE, TRUST_PROXY=1
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { accountAddress, accountSigningKey, dataDir, masterKeyFile, ROLES } from '../lib/config.mjs';
import { createGrpc, ignoreTransientUnhandled } from '../lib/concordium.mjs';
import { createRegistry } from '../lib/registry.mjs';
import { createConcordiumChain } from './chain.mjs';
import { loadOrCreateKey } from './attestation.mjs';
import { createHandler } from './app.mjs';
import { createService } from './service.mjs';
import { openStore } from './store.mjs';

export function loadOrCreateMasterKey(file = masterKeyFile(), dataDirPath = dataDir()) {
  const rel = path.relative(dataDirPath, file);
  if (!rel.startsWith('..') && !path.isAbsolute(rel)) {
    console.error('warning: the pseudonym master key is inside the data dir; set BOUNTY_GATE_MASTER_KEY_FILE to a path outside it');
  }
  // Earlier versions kept the key in the data dir. Silently creating a new one would change every pseudonym
  // and make existing bans stop matching, so refuse instead.
  const legacy = path.join(dataDirPath, 'gate-master.key');
  if (path.resolve(legacy) !== path.resolve(file) && fs.existsSync(legacy)) {
    const same = fs.existsSync(file) && fs.readFileSync(file, 'utf8').trim() === fs.readFileSync(legacy, 'utf8').trim();
    if (!same) {
      throw new Error(`found a pseudonym master key in the data dir (${path.basename(legacy)}) that differs from ${file}; `
        + 'move the one this database was created with to BOUNTY_GATE_MASTER_KEY_FILE (default ~/.config/bounty-gate/gate-master.key) and restart');
    }
    console.error('warning: delete the old copy of the pseudonym master key in the data dir; it is identical to the configured one');
  }
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  if (!fs.existsSync(file)) fs.writeFileSync(file, randomBytes(32).toString('hex'), { mode: 0o600, flag: 'wx' });
  const key = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
  if (key.length < 32) throw new Error('pseudonym master key file is malformed (need 32 hex-encoded bytes)');
  return key;
}

export const DEFAULT_PORT = 8402;

export async function startGate({ port = Number(process.env.PORT ?? DEFAULT_PORT), host = '127.0.0.1', publicUrl, config } = {}) {
  const dir = dataDir();
  const gateAddress = accountAddress(ROLES.gate);
  const grpc = createGrpc();
  const chain = createConcordiumChain({ grpc, gateAddress, gateKeyHex: await accountSigningKey(ROLES.gate) });
  const attestationKey = loadOrCreateKey(dir);
  const service = createService({
    store: openStore(path.join(dir, 'gate.sqlite')), chain, registry: createRegistry(grpc),
    masterKey: loadOrCreateMasterKey(masterKeyFile(), dir), attestationKey, config,
  });
  const url = publicUrl ?? process.env.PUBLIC_URL ?? `http://localhost:${port}`;
  const server = http.createServer(createHandler({ service, attestationKey, publicUrl: url, info: { gateAccount: gateAddress } }));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  return { server, url };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  ignoreTransientUnhandled();
  const { url } = await startGate();
  console.log(`bounty gate listening on ${url}`);
}
