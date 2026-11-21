// Gate entrypoint: wires the real Concordium chain + registry into the HTTP handler.
//   PORT (default 8402), PUBLIC_URL, BOUNTY_GATE_DATA, BOUNTY_GATE_SECRETS
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { randomBytes } from 'node:crypto';
import { accountAddress, accountSigningKey, dataDir, ROLES } from '../lib/config.mjs';
import { createGrpc, ignoreTransientUnhandled } from '../lib/concordium.mjs';
import { registry } from '../lib/registry.mjs';
import { createConcordiumChain } from './chain.mjs';
import { loadOrCreateKey } from './attestation.mjs';
import { createHandler } from './app.mjs';
import { createService } from './service.mjs';
import { openStore } from './store.mjs';

function loadOrCreateMasterKey(dir) {
  const file = path.join(dir, 'gate-master.key');
  if (!fs.existsSync(file)) fs.writeFileSync(file, randomBytes(32).toString('hex'), { mode: 0o600 });
  return Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'hex');
}

export const DEFAULT_PORT = 8402;

export async function startGate({ port = Number(process.env.PORT ?? DEFAULT_PORT), host = '127.0.0.1', publicUrl } = {}) {
  const dir = dataDir();
  const gateAddress = accountAddress(ROLES.gate);
  const chain = createConcordiumChain({ grpc: createGrpc(), gateAddress, gateKeyHex: await accountSigningKey(ROLES.gate) });
  const attestationKey = loadOrCreateKey(dir);
  const service = createService({
    store: openStore(path.join(dir, 'gate.sqlite')), chain, registry, masterKey: loadOrCreateMasterKey(dir), attestationKey,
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
