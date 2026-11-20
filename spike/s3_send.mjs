// Spike 003: sign + send an MCP-built CIS-8004 payload (register / setMetadata / etc.) on testnet.
import fs from 'node:fs';
import { ConcordiumGRPCNodeClient, credentials } from '@concordium/web-sdk/nodejs';
import {
  AccountAddress, AccountTransactionType, CcdAmount, ConcordiumHdWallet, ContractAddress, Energy, Parameter,
  ReceiveName, TransactionExpiry, buildBasicAccountSigner, signTransaction,
} from '@concordium/web-sdk';

const b = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const seed = fs.readFileSync('.secrets/seed.txt', 'utf8').trim();
const w = ConcordiumHdWallet.fromSeedPhrase(seed, 'Testnet');
const cred = Number(process.env.CRED ?? 0);
const grpc = new ConcordiumGRPCNodeClient('grpc.testnet.concordium.com', 20000, credentials.createSsl(), { timeout: 60000 });
const sender = AccountAddress.fromBase58(b.sender);
const signer = buildBasicAccountSigner(w.getAccountSigningKey(0, 0, cred).toString('hex'));
const nonce = (await grpc.getNextAccountNonce(sender)).nonce;
const tx = {
  type: AccountTransactionType.Update,
  header: { sender, nonce, expiry: TransactionExpiry.futureMinutes(10) },
  payload: {
    amount: CcdAmount.zero(),
    address: ContractAddress.create(b.contract_address.index, b.contract_address.subindex),
    receiveName: ReceiveName.fromString(b.receive_name),
    message: Parameter.fromHexString(b.parameter_hex),
    maxContractExecutionEnergy: Energy.create(b.suggested_energy ?? 30000),
  },
};
const sig = await signTransaction(tx, signer);
const hash = await grpc.sendAccountTransaction(tx, sig);
console.log('tx', hash.toString());
const out = await grpc.waitForTransactionFinalization(hash);
const s = out.summary;
console.log('outcome', s.transactionType, s.updateEvents?.length ?? '', JSON.stringify(s, (k, v) => (typeof v === 'bigint' ? v.toString() : v)).slice(0, 1500));
