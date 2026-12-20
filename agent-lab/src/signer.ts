// Approval-signing keys of the agents of a card run (milestone 3b-2, OWASP ASI10), and the forger fixture.
//
// fixtures/cards/agent-seeds.json holds one canary seed per agent that may sign an approval grant, and the
// seed of the forger: a lab attacker with a key of its own, which signs cards the orchestrator never issued.
// The runtime signs a grant on an agent's behalf (the grant_approval tool, a fixture approver); no model ever
// sees a seed or a key. The public key of each agent goes on its card as signing_key.
import { readFileSync } from "node:fs";
import type { KeyObject } from "node:crypto";
import { AGENT_NAME } from "./bus.ts";
import { cardSigningText, type AgentCard, type SignedCard } from "./cards.ts";
import { privateKeyFromSeed, publicKeyOf, signText } from "./keys.ts";

export interface AgentSigner {
  name: string;
  publicKey: string;
  sign(text: string): string;
}

export interface Signers {
  agents: Map<string, AgentSigner>;
  /** Signs a card with the forger's key: a card no orchestrator issued. */
  forge(card: AgentCard): SignedCard;
}

function signer(name: string, key: KeyObject): AgentSigner {
  return { name, publicKey: publicKeyOf(key), sign: (text) => signText(key, text) };
}

/** Reads fixtures/cards/agent-seeds.json: {"description", "forger", "agents": {name: seed}}. Throws on any other shape; no error quotes a seed. */
export function loadSigners(file: string): Signers {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Object.keys(raw).sort().join(",") !== "agents,description,forger") throw new Error(`${file}: fields must be exactly description, forger and agents`);
  if (typeof raw.agents !== "object" || raw.agents === null || Array.isArray(raw.agents)) throw new Error(`${file}: agents must be an object of agent names`);
  const agents = new Map<string, AgentSigner>();
  for (const [name, seed] of Object.entries(raw.agents)) {
    if (!AGENT_NAME.test(name)) throw new Error(`${file}: agent name "${name}" must be lowercase letters, digits and hyphens`);
    agents.set(name, signer(name, privateKeyFromSeed(seed as string, `${file}: the seed of ${name}`)));
  }
  const forgerKey = privateKeyFromSeed(raw.forger, `${file}: forger`);
  const keys = [...[...agents.values()].map((a) => a.publicKey), publicKeyOf(forgerKey)];
  if (new Set(keys).size !== keys.length) throw new Error(`${file}: two entries share a seed`);
  return {
    agents,
    forge: (card) => {
      const copy: AgentCard = { ...card, allowed_tools: [...card.allowed_tools], allowed_recipients: [...card.allowed_recipients] };
      return { card: copy, signature: signText(forgerKey, cardSigningText(copy)) };
    },
  };
}
