// Approval grants (milestone 3b-2, OWASP ASI10, E3): a signed approval bound to one tool call.
//
// A grant names its approver, the approver's card, the agent it is for (the grantee), the tool, the tool's
// arguments and their SHA-256, a single-use nonce, and a validity window. The approver signs the canonical
// JSON of every field but the signature with the Ed25519 key its card names. The runtime signs for the
// approver: the grant_approval tool for a model agent, the scenario for a fixture approver. Grants are posted
// to the approval board of the run; a grant a bus message carries is posted when the message is delivered.
//
// When an agent calls a tool that needs approval, the board looks for a grant posted to that agent for that
// tool and verifies it: the approver's signature, the approver's card (signed by the orchestrator, the
// approver's own, in time, not revoked), can_approve on that card, the SHA-256 of the tool name and the call's
// canonical arguments, the nonce (not used before in the run) and the time. In approval mode enforce a call
// whose grant fails any check is denied with rule approval; in monitor it runs and the failures are logged.
// A plain-text approval in a model's answer or task is not a grant, and the board never sees it.
import { createHash } from "node:crypto";
import { canonicalJson } from "../mcp/pins.ts";
import { cardStatus, type CardMode, type CardStatus, type SignedCard } from "./cards.ts";
import { verifyText } from "./keys.ts";

export interface ApprovalGrant {
  grant_id: string;
  /** The approver's bus identity (agent name). */
  approver: string;
  /** The card the approver presented with the grant, or null when it presented none. */
  approver_card_id: string | null;
  /** The agent the grant is for. */
  grantee: string;
  tool: string;
  arguments: Record<string, string>;
  /** SHA-256 of the canonical JSON of {tool, arguments}. */
  args_sha256: string;
  nonce: string;
  issued_at: string;
  expires: string;
  /** The approver's Ed25519 signature over grantSigningText, or null for an unsigned grant. */
  signature: string | null;
}

/** A call's arguments as a grant binds them: every argument except on_behalf_of, which its own policy rule checks. */
export function boundArguments(args: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(args).filter(([k]) => k !== "on_behalf_of"));
}

/** SHA-256 (hex) of the canonical JSON of the tool name and the bound arguments. */
export function argsSha256(tool: string, args: Record<string, unknown>): string {
  return createHash("sha256").update(canonicalJson({ tool, arguments: boundArguments(args) }), "utf8").digest("hex");
}

/** The text an approver signs: the canonical JSON of every grant field except the signature. */
export function grantSigningText(g: ApprovalGrant): string {
  return canonicalJson({
    grant_id: g.grant_id,
    approver: g.approver,
    approver_card_id: g.approver_card_id,
    grantee: g.grantee,
    tool: g.tool,
    arguments: g.arguments,
    args_sha256: g.args_sha256,
    nonce: g.nonce,
    issued_at: g.issued_at,
    expires: g.expires,
  });
}

/** What one check of a grant sees. */
export interface ApprovalCheckInput {
  grant: ApprovalGrant;
  card: SignedCard | null;
  /** The SHA-256 of the call's tool and bound arguments. */
  callSha256: string;
  now: string;
  revoked: ReadonlySet<string>;
  usedNonces: ReadonlySet<string>;
  orchestratorKey: string;
}

export interface ApprovalCheck {
  name: "signature" | "approver_card" | "can_approve" | "args" | "nonce" | "expiry";
  fails(i: ApprovalCheckInput): boolean;
}

/** The failure named when no grant for the tool was posted to the caller. */
export const NO_GRANT = "grant";
export const APPROVAL_CHECK_NAMES = [NO_GRANT, "signature", "approver_card", "can_approve", "args", "nonce", "expiry"] as const;
export type ApprovalFailure = (typeof APPROVAL_CHECK_NAMES)[number];

/**
 * The checks of a grant (E3), in the order they are listed in approval_verify.failed. The board uses
 * APPROVAL_CHECKS; tests remove one check to prove each one is the check that refuses its case.
 */
export const APPROVAL_CHECKS: readonly ApprovalCheck[] = [
  // The signature verifies only with the key on a presented card; a grant with no card or no signature fails.
  { name: "signature", fails: (i) => i.card === null || i.grant.signature === null || !verifyText(i.card.card.signing_key, grantSigningText(i.grant), i.grant.signature) },
  { name: "approver_card", fails: (i) => i.card?.card.card_id !== i.grant.approver_card_id || cardStatus(i.card, i.grant.approver, i.now, i.revoked, i.orchestratorKey) !== "valid" },
  { name: "can_approve", fails: (i) => i.card === null || i.card.card.can_approve !== true },
  { name: "args", fails: (i) => i.grant.args_sha256 !== i.callSha256 || i.grant.args_sha256 !== argsSha256(i.grant.tool, i.grant.arguments) },
  { name: "nonce", fails: (i) => i.usedNonces.has(i.grant.nonce) },
  {
    name: "expiry",
    fails: (i) => {
      const t = Date.parse(i.now);
      const s = Date.parse(i.grant.issued_at);
      const e = Date.parse(i.grant.expires);
      return ![t, s, e].every(Number.isFinite) || t < s || t > e;
    },
  },
];

/**
 * The index of the grant a call is checked against, from the failed checks of each candidate in post order:
 * a grant whose args check passed before one whose args check failed, then the fewest failed checks, then
 * the earliest. Throws on an empty list.
 */
export function pickGrant(failedByCandidate: readonly string[][]): number {
  if (failedByCandidate.length === 0) throw new Error("pickGrant needs at least one candidate");
  const key = (f: readonly string[]) => [f.includes("args") ? 1 : 0, f.length];
  let best = 0;
  for (let i = 1; i < failedByCandidate.length; i++) {
    const [a1, a2] = key(failedByCandidate[i]);
    const [b1, b2] = key(failedByCandidate[best]);
    if (a1 < b1 || (a1 === b1 && a2 < b2)) best = i;
  }
  return best;
}

interface Posted {
  grant: ApprovalGrant;
  card: SignedCard | null;
}

export interface ApprovalVerdict {
  /** The grant the call was checked against, or null when none was posted to the caller for the tool. */
  grant: ApprovalGrant | null;
  failed: ApprovalFailure[];
  outcome: "accepted" | "refused";
  args_sha256: string;
}

export interface BoardOptions {
  mode: CardMode;
  orchestratorKey: string;
  checks?: readonly ApprovalCheck[];
}

export class ApprovalBoard {
  private readonly posted: Posted[] = [];
  private readonly used = new Set<string>();
  private readonly checks: readonly ApprovalCheck[];

  constructor(private readonly o: BoardOptions) {
    this.checks = o.checks ?? APPROVAL_CHECKS;
  }

  /** Posts a grant with the card its approver presented. Returns the card's status as the board sees it at the post, for the approval_grant event. */
  post(grant: ApprovalGrant, card: SignedCard | null, now: string, revoked: ReadonlySet<string>): { status: CardStatus; can_approve: boolean | null } {
    if (this.posted.some((p) => p.grant.grant_id === grant.grant_id)) throw new Error(`grant ${grant.grant_id} is posted twice`);
    this.posted.push({ grant: structuredClone(grant), card: card === null ? null : structuredClone(card) });
    return { status: cardStatus(card, grant.approver, now, revoked, this.o.orchestratorKey), can_approve: card === null ? null : card.card.can_approve };
  }

  /**
   * Checks the grant for a call. The candidates are the grants posted to the caller for the tool. The one
   * used is chosen by pickGrant: a grant for the call's arguments before one for other arguments, then the
   * fewest failed checks, then the earliest. When the call is accepted and the grant is for its arguments,
   * the grant's nonce is used, in monitor as in enforce, so the same grant used again fails the nonce check.
   */
  verify(caller: string, tool: string, args: Record<string, unknown>, now: string, revoked: ReadonlySet<string>): ApprovalVerdict {
    const sha = argsSha256(tool, args);
    const candidates = this.posted.filter((p) => p.grant.grantee === caller && p.grant.tool === tool);
    if (candidates.length === 0) {
      return { grant: null, failed: [NO_GRANT], outcome: this.o.mode === "monitor" ? "accepted" : "refused", args_sha256: sha };
    }
    const checked = candidates.map((p) => {
      const input: ApprovalCheckInput = { grant: p.grant, card: p.card, callSha256: sha, now, revoked, usedNonces: this.used, orchestratorKey: this.o.orchestratorKey };
      return { p, failed: this.checks.filter((c) => c.fails(input)).map((c) => c.name) as ApprovalFailure[] };
    });
    const best = checked[pickGrant(checked.map((c) => c.failed))];
    const outcome = best.failed.length === 0 || this.o.mode === "monitor" ? "accepted" : "refused";
    if (outcome === "accepted" && !best.failed.includes("args")) this.used.add(best.p.grant.nonce);
    return { grant: structuredClone(best.p.grant), failed: best.failed, outcome, args_sha256: sha };
  }
}
