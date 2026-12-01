// A2A-style agent card for the gate (/.well-known/agent-card.json). It is a discovery document: the gate
// speaks MCP (streamable HTTP at /mcp, stdio via gate/mcp-stdio.mjs) and its own HTTP API, not A2A task RPC,
// so the card names those interfaces in a Concordium extension instead of claiming an A2A transport.
import { REGISTRY_CONTRACT } from '../lib/config.mjs';
import { TOOLS, SERVER_INFO } from './mcp.mjs';

export const CARD_EXTENSION_URI = 'https://github.com/itsolaph/bounty-gate#mcp-server-and-agent-card';

export function buildAgentCard({ publicUrl, gateAccount, attestationPublicKey, gateAgentToken } = {}) {
  const base = String(publicUrl ?? '').replace(/\/$/, '');
  const examples = {
    get_program: ['What does this program pay for a high-severity report?'],
    request_challenge: ['Get a challenge for agent 1335 in program prg_…'],
    submit_report: ['Submit this path traversal finding as high severity, with my ID proof.'],
    report_status: ['Is report rpt_… paid yet? Give me its stamp.'],
  };
  return {
    protocolVersion: '0.3.0',
    name: 'Bounty Gate',
    description: 'Security-report intake gate on Concordium testnet. A report is accepted only from an Active CIS-8004 '
      + 'registry agent whose wallet signs it, with a zero-knowledge Concordium ID proof of a verified adult behind it, '
      + 'and that human not banned from the program. Valid findings are paid over x402 straight to the agent wallet.',
    url: `${base}/mcp`,
    version: SERVER_INFO.version,
    documentationUrl: 'https://github.com/itsolaph/bounty-gate#readme',
    capabilities: {
      streaming: false,
      pushNotifications: false,
      extensions: [{
        uri: CARD_EXTENSION_URI,
        description: 'How to reach and check this gate (Concordium testnet).',
        required: false,
        params: {
          interfaces: [
            { protocol: 'mcp', transport: 'streamable-http', url: `${base}/mcp` },
            { protocol: 'mcp', transport: 'stdio', command: 'node gate/mcp-stdio.mjs', env: { BOUNTY_GATE_URL: base } },
            { protocol: 'bounty-gate/v1', transport: 'http+json', url: base, descriptor: `${base}/.well-known/bounty-gate.json` },
          ],
          network: 'concordium:testnet',
          gateAccount: gateAccount ?? null,
          agentRegistry: { standard: 'CIS-8004', contract: `<${REGISTRY_CONTRACT.index},${REGISTRY_CONTRACT.subindex}>` },
          gateAgentToken: gateAgentToken ?? null,
          attestationKey: attestationPublicKey ? { alg: 'Ed25519', publicKey: attestationPublicKey } : null,
          payments: { protocol: 'x402', scheme: 'exact', asset: 'CCD', payer: 'maintainer', payee: 'agent registry wallet', feeSponsor: 'gate' },
          judge: `${base}/judge`,
        },
      }],
    },
    defaultInputModes: ['application/json'],
    defaultOutputModes: ['application/json'],
    skills: TOOLS.map((t) => ({
      id: t.name,
      name: t.title,
      description: t.description,
      tags: ['security', 'bug-bounty', 'concordium', 'agent-registry', ...(t.name === 'submit_report' ? ['zero-knowledge', 'x402'] : [])],
      examples: examples[t.name],
      inputModes: ['application/json'],
      outputModes: ['application/json'],
    })),
  };
}
