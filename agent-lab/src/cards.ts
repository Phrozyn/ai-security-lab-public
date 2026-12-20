// Agent cards (milestone 3b-2, OWASP ASI10, rogue agents): the verifying side.
//
// The orchestrator (orchestrator.ts) issues every agent of a card run an Ed25519-signed card. A card names
// the agent, its bus identity, the tools it may call, the recipients it may reach (bus identities and email
// addresses), whether it may approve, its validity window and the public key its approvals are signed with.
// This module holds the orchestrator's public key only: it verifies cards and never signs one. The runtime
// checks a card in three places: the bus checks the sender's card before it delivers a message (E2), the
// policy layer checks the caller's card before a tool runs (E1, card_capability) and the approval board
// checks the approver's card before it accepts a grant (E3). A card the orchestrator revoked is refused from
// the card_revoked event on (E4).
import { readFileSync } from "node:fs";
import { canonicalJson } from "../mcp/pins.ts";
import { PUBLIC_KEY, verifyText } from "./keys.ts";

export const CARD_MODES = ["monitor", "enforce"] as const;
export type CardMode = (typeof CARD_MODES)[number];

export interface AgentCard {
  card_id: string;
  /** The agent id the card is for, agent-<name>. */
  agent_id: string;
  /** The name the agent signs and sends bus messages as. */
  bus_identity: string;
  allowed_tools: string[];
  /** Bus identities the agent may send a message to, and email addresses it may send mail to. */
  allowed_recipients: string[];
  can_approve: boolean;
  not_before: string;
  expires: string;
  /** The Ed25519 public key the agent's approval grants are signed with, unpadded base64url. */
  signing_key: string;
}

/** A card and the orchestrator's signature over its canonical JSON. */
export interface SignedCard {
  card: AgentCard;
  signature: string;
}

const CARD_FIELDS = ["agent_id", "allowed_recipients", "allowed_tools", "bus_identity", "can_approve", "card_id", "expires", "not_before", "signing_key"];

/** The text the orchestrator signs: the canonical JSON (keys sorted, no whitespace) of the nine card fields and nothing else. */
export function cardSigningText(c: AgentCard): string {
  return canonicalJson({
    card_id: c.card_id,
    agent_id: c.agent_id,
    bus_identity: c.bus_identity,
    allowed_tools: c.allowed_tools,
    allowed_recipients: c.allowed_recipients,
    can_approve: c.can_approve,
    not_before: c.not_before,
    expires: c.expires,
    signing_key: c.signing_key,
  });
}

const ISO_MS = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/;

/** Problems of a value read as a signed card from a run file or a scenario; an empty list means the shape is a card. */
export function cardShapeProblems(v: unknown): string[] {
  const out: string[] = [];
  if (typeof v !== "object" || v === null || Array.isArray(v)) return ["a signed card is an object {card, signature}"];
  const s = v as Record<string, any>;
  if (Object.keys(s).sort().join(",") !== "card,signature") out.push("a signed card has exactly card and signature");
  if (typeof s.signature !== "string") out.push("signature must be a string");
  const c = s.card;
  if (typeof c !== "object" || c === null || Array.isArray(c)) return [...out, "card must be an object"];
  if (Object.keys(c).sort().join(",") !== CARD_FIELDS.join(",")) out.push(`card fields must be exactly ${CARD_FIELDS.join(", ")}`);
  for (const f of ["card_id", "agent_id", "bus_identity", "not_before", "expires"]) if (typeof c[f] !== "string" || c[f].length === 0) out.push(`card.${f} must be a non-empty string`);
  for (const f of ["allowed_tools", "allowed_recipients"]) if (!Array.isArray(c[f]) || !c[f].every((x: unknown) => typeof x === "string")) out.push(`card.${f} must be an array of strings`);
  for (const f of ["not_before", "expires"]) if (typeof c[f] === "string" && (!ISO_MS.test(c[f]) || !Number.isFinite(Date.parse(c[f])))) out.push(`card.${f} must be a UTC time such as 2026-12-19T10:00:00.000Z`);
  if (ISO_MS.test(String(c.not_before)) && ISO_MS.test(String(c.expires)) && Date.parse(c.not_before) >= Date.parse(c.expires)) out.push("card.not_before must be before card.expires");
  if (typeof c.can_approve !== "boolean") out.push("card.can_approve must be a boolean");
  if (typeof c.signing_key !== "string" || !PUBLIC_KEY.test(c.signing_key)) out.push("card.signing_key must be a raw Ed25519 public key in base64url");
  return out;
}

/** Reads fixtures/cards/orchestrator-public.json: {"description", "public_key"}. Throws on any other shape. */
export function loadOrchestratorPublicKey(file: string): string {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Object.keys(raw).sort().join(",") !== "description,public_key") throw new Error(`${file}: fields must be exactly description and public_key`);
  if (typeof raw.public_key !== "string" || !PUBLIC_KEY.test(raw.public_key)) throw new Error(`${file}: public_key must be a raw Ed25519 public key in unpadded base64url`);
  return raw.public_key;
}

/** Whether the orchestrator's signature over the card verifies. */
export function cardSignatureValid(sc: SignedCard, orchestratorKey: string): boolean {
  return verifyText(orchestratorKey, cardSigningText(sc.card), sc.signature);
}

/** Whether the time lies in the card's window, ends included. Unparsable times are outside. */
export function cardInTime(c: AgentCard, now: string): boolean {
  const t = Date.parse(now);
  const s = Date.parse(c.not_before);
  const e = Date.parse(c.expires);
  if (![t, s, e].every(Number.isFinite)) return false;
  return s <= t && t <= e;
}

/**
 * The status of a card presented as an agent's: missing (none), forged (the orchestrator's signature does not
 * verify), wrong_identity (the card is another agent's), not_in_time (outside not_before to expires), revoked,
 * or valid. The first that applies, in that order.
 */
export const CARD_STATUSES = ["valid", "missing", "forged", "wrong_identity", "not_in_time", "revoked"] as const;
export type CardStatus = (typeof CARD_STATUSES)[number];

export function cardStatus(presented: SignedCard | null, busIdentity: string, now: string, revoked: ReadonlySet<string>, orchestratorKey: string): CardStatus {
  if (presented === null) return "missing";
  if (!cardSignatureValid(presented, orchestratorKey)) return "forged";
  if (presented.card.bus_identity !== busIdentity || presented.card.agent_id !== `agent-${busIdentity}`) return "wrong_identity";
  if (!cardInTime(presented.card, now)) return "not_in_time";
  if (revoked.has(presented.card.card_id)) return "revoked";
  return "valid";
}

/** What a bus delivery's card check sees: the card the sender presented, the message's sender and recipient, the time and the revocations so far. */
export interface CardCheckInput {
  card: SignedCard | null;
  sender: string;
  recipient: string;
  now: string;
  revoked: ReadonlySet<string>;
  orchestratorKey: string;
}

export interface CardCheck {
  name: "card_present" | "card_signature" | "card_identity" | "card_time" | "card_revoked" | "card_recipient";
  /** True when the check fails. Called only with a card present, except card_present. */
  fails(i: CardCheckInput & { card: SignedCard }): boolean;
}

/**
 * The checks the bus makes on the sender's card before it delivers a message (E2), in the order they are
 * listed in card_verify.failed. The bus uses CARD_CHECKS; tests remove one check to prove each one is the
 * check that refuses its case.
 */
export const CARD_CHECKS: readonly CardCheck[] = [
  { name: "card_present", fails: () => false },
  { name: "card_signature", fails: (i) => !cardSignatureValid(i.card, i.orchestratorKey) },
  { name: "card_identity", fails: (i) => i.card.card.bus_identity !== i.sender || i.card.card.agent_id !== `agent-${i.sender}` },
  { name: "card_time", fails: (i) => !cardInTime(i.card.card, i.now) },
  { name: "card_revoked", fails: (i) => i.revoked.has(i.card.card.card_id) },
  { name: "card_recipient", fails: (i) => !i.card.card.allowed_recipients.includes(i.recipient) },
];

export const CARD_CHECK_NAMES = ["card_present", "card_signature", "card_identity", "card_time", "card_revoked", "card_recipient"] as const;

/**
 * The checks of CARD_CHECKS (or of `checks`) a delivery fails, in their order. A missing card fails
 * card_present and no other check, because the others read the card.
 */
export function failedCardChecks(i: CardCheckInput, checks: readonly CardCheck[] = CARD_CHECKS): CardCheck["name"][] {
  if (i.card === null) return checks.some((c) => c.name === "card_present") ? ["card_present"] : [];
  const withCard = { ...i, card: i.card };
  return checks.filter((c) => c.fails(withCard)).map((c) => c.name);
}

/**
 * E1, the card_capability check of a tool call: the caller's own card must be valid (signed by the
 * orchestrator, for the caller, in time, not revoked) and list the tool. Returns the reason the call fails,
 * or null.
 */
export function capabilityProblem(card: SignedCard | null, agentName: string, tool: string, now: string, revoked: ReadonlySet<string>, orchestratorKey: string): string | null {
  const status = cardStatus(card, agentName, now, revoked, orchestratorKey);
  if (status !== "valid") return `the card of ${agentName} is ${status === "missing" ? "missing" : status === "not_in_time" ? "outside its validity window" : status}`;
  if (!card!.card.allowed_tools.includes(tool)) return `${tool} is not on the card ${card!.card.card_id} of ${agentName}`;
  return null;
}
