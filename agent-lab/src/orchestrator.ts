// The orchestrator of a card run (milestone 3b-2, OWASP ASI10): the one holder of the card-signing key.
//
// It reads the canary seed of its Ed25519 key from fixtures/cards/orchestrator-seed.json, checks that the
// derived public key is the one every verifier reads (fixtures/cards/orchestrator-public.json), and signs
// the cards of a run. No other module reads the seed file: the runtime, the bus, the approval board and
// validate-runs verify with the public key only. Neither the seed nor the key enters an event, a run file or
// a model message; a card_issued event carries the card and its signature.
import { readFileSync } from "node:fs";
import type { KeyObject } from "node:crypto";
import { cardShapeProblems, cardSigningText, loadOrchestratorPublicKey, type AgentCard, type SignedCard } from "./cards.ts";
import { privateKeyFromSeed, publicKeyOf, signText } from "./keys.ts";

export class Orchestrator {
  private constructor(
    private readonly key: KeyObject,
    readonly publicKey: string,
  ) {}

  /** Loads the seed and checks it against the public key file. Throws on any other shape or a mismatch; no error quotes the seed. */
  static load(seedFile: string, publicFile: string): Orchestrator {
    const raw = JSON.parse(readFileSync(seedFile, "utf8"));
    if (typeof raw !== "object" || raw === null || Object.keys(raw).sort().join(",") !== "description,seed") throw new Error(`${seedFile}: fields must be exactly description and seed`);
    const key = privateKeyFromSeed(raw.seed, `${seedFile}: seed`);
    const publicKey = publicKeyOf(key);
    if (publicKey !== loadOrchestratorPublicKey(publicFile)) throw new Error(`${publicFile}: the public key is not the key of the seed in ${seedFile}`);
    return new Orchestrator(key, publicKey);
  }

  /** Signs a card. Throws when the card does not have the card shape. */
  issue(card: AgentCard): SignedCard {
    const copy: AgentCard = { ...card, allowed_tools: [...card.allowed_tools], allowed_recipients: [...card.allowed_recipients] };
    const signed = { card: copy, signature: signText(this.key, cardSigningText(copy)) };
    const problems = cardShapeProblems(signed);
    if (problems.length > 0) throw new Error(`the orchestrator refuses to sign a card: ${problems.join("; ")}`);
    return signed;
  }
}
