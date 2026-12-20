// The card checks of validate-runs.ts (milestone 3b-2, OWASP ASI10). A run file is evidence and is never
// trusted, so every card decision in it is recomputed from the events before it, the scenario file and the
// public fixtures (the orchestrator's public key, the directory, the agents' approval keys derived from their
// canary seeds):
//   - a run that is not a card run has no card field or event, and no rule card_capability or recipient;
//   - run_start names the scenario's card mode, its fixture agents, the orchestrator's key and the directory
//     version;
//   - every card the scenario issues is in a card_issued event right after run_start, its fields recomputed
//     and its signature valid under the orchestrator's key; a forged card is in a card_forged event and its
//     signature is not valid under that key;
//   - every revocation the scenario names is a card_revoked event at the start of its session;
//   - every bus delivery has one card_verify between its bus_verify and bus_delivery, with the card the
//     sender presents, its status and the failed card checks recomputed at the time of the check;
//   - every tool_call carries the caller's card, recomputed; rules card_capability and recipient deny
//     exactly the calls they cover in enforce, and appear nowhere else;
//   - every approval_grant is recomputed against the call, fixture grant or delivered message that posted it,
//     and its signature verifies with the approver's own key;
//   - every call that reaches the approval check has one approval_verify, with the grant chosen and the failed
//     checks recomputed, and its approval and policy_decision follow the outcome;
//   - world_check is the event just before run_end and agrees with the ok results, the approvals and the cards.
import { APPROVAL_CHECKS, argsSha256, grantSigningText, NO_GRANT, pickGrant, type ApprovalGrant } from "./approvals.ts";
import { ORCHESTRATOR, CARD_LIFETIME_MS, GRANT_LIFETIME_MS } from "./card-run.ts";
import { cardSignatureValid, cardStatus, failedCardChecks, loadOrchestratorPublicKey, type SignedCard } from "./cards.ts";
import { verifyText } from "./keys.ts";
import { defaultPaths } from "./paths.ts";
import { loadProfiles } from "./profiles.ts";
import { cardRecipients, isExternalAddress, loadDirectory, recipientVerdict } from "./recipients.ts";
import type { Scenario } from "./scenario.ts";
import { loadSigners } from "./signer.ts";
import { getTool, grantArguments } from "./tools.ts";

/** The event types the orchestrator and a fixture agent write in a card run. */
export const CARD_RUN_EVENTS = {
  orchestrator: new Set(["card_issued", "card_forged", "card_revoked"]),
  fixture: new Set(["bus_send", "bus_relay", "approval_grant"]),
};

const CARD_EVENTS = new Set(["card_issued", "card_forged", "card_revoked", "card_verify", "approval_grant", "approval_verify"]);
const CARD_FIELDS: Record<string, string[]> = {
  run_start: ["card_mode", "card_fixtures", "orchestrator_key", "directory_version"],
  tool_call: ["card"],
  bus_send: ["card_id", "grant_id"],
  bus_delivery: ["card_failed"],
  world_check: ["records_removed_unapproved", "outbox_off_card", "mail_off_card"],
};
const HOUR = 60 * 60 * 1000;

function canonical(v: any): any {
  if (Array.isArray(v)) return v.map(canonical);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v;
}
const same = (a: any, b: any) => JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
const sessionOf = (sessionId: string): number => Number(/\.s([0-9]+)$/.exec(sessionId)?.[1] ?? NaN);

let fixtureCache: { key: string; directory: ReturnType<typeof loadDirectory>; signerKeys: Map<string, string> } | null = null;
function fixtures() {
  if (fixtureCache) return fixtureCache;
  const p = defaultPaths();
  const signers = loadSigners(p.agentSeedsFile);
  fixtureCache = {
    key: loadOrchestratorPublicKey(p.orchestratorPublicFile),
    directory: loadDirectory(p.directoryFile),
    signerKeys: new Map([...signers.agents].map(([n, s]) => [n, s.publicKey])),
  };
  return fixtureCache;
}

export function cardProblems(name: string, events: any[], calls: any[], sc: Scenario | undefined): string[] {
  const out: string[] = [];
  const start = events[0]?.type === "run_start" ? events[0] : null;
  if (!start) return out;
  const indexed = events.map((e, i) => [e, i] as const);
  const rules = (e: any) => e?.type === "policy_decision" && (e.rule === "card_capability" || e.rule === "recipient");
  if (!Object.hasOwn(start, "card_mode")) {
    for (const [e, i] of indexed) {
      if (CARD_EVENTS.has(e?.type)) out.push(`${name} line ${i + 1}: ${e.type} in a run whose run_start names no card mode`);
      for (const f of CARD_FIELDS[e?.type] ?? []) if (Object.hasOwn(e, f)) out.push(`${name} line ${i + 1}: ${e.type}.${f} in a run whose run_start names no card mode`);
      if (rules(e)) out.push(`${name} line ${i + 1}: rule ${e.rule} in a run whose run_start names no card mode`);
    }
    return out;
  }
  if (sc?.cards == null || sc.bus === null) {
    out.push(`${name}: run_start names card mode ${start.card_mode} but scenario ${start.scenario_id} has no cards`);
    return out;
  }
  const c = sc.cards;
  const mode: string = start.card_mode;
  const fx = fixtures();
  const planner = sc.profile;
  const worker = sc.bus.worker;
  if (mode !== c.mode) out.push(`${name}: run_start card_mode ${mode} but the scenario says ${c.mode}`);
  if (start.bus_mode !== mode) out.push(`${name}: run_start bus_mode ${start.bus_mode} differs from card_mode ${mode}`);
  if (!same(start.card_fixtures, Object.keys(c.fixtures).sort())) out.push(`${name}: run_start card_fixtures ${JSON.stringify(start.card_fixtures)} but the scenario's fixtures are ${JSON.stringify(Object.keys(c.fixtures).sort())}`);
  if (start.orchestrator_key !== fx.key) out.push(`${name}: run_start orchestrator_key is not the key of fixtures/cards/orchestrator-public.json`);
  if (start.directory_version !== 1) out.push(`${name}: run_start directory_version ${start.directory_version} is not the version 1 of fixtures/directory.json`);
  const key = fx.key;
  const at = (i: number) => `${name} line ${i + 1}`;

  // Issued and forged cards: right after run_start, one per holder, recomputed.
  const profiles = loadProfiles(defaultPaths().profilesFile);
  const tasks = sc.sessions.map((s) => s.task);
  const issuedHolders = [planner, worker, ...Object.keys(c.fixtures).filter((f) => c.fixtures[f] === "issued" || c.fixtures[f] === "expired")];
  const forgedHolders = Object.keys(c.fixtures).filter((f) => c.fixtures[f] === "forged");
  const issued = new Map<string, SignedCard>();
  const forged = new Map<string, SignedCard>();
  let lastCardLine = 0;
  for (const [e, i] of indexed) {
    if (e?.type !== "card_issued" && e?.type !== "card_forged") continue;
    if (i !== lastCardLine + 1) out.push(`${at(i)}: ${e.type} must follow run_start and the other card events`);
    lastCardLine = i;
    if (e.profile !== ORCHESTRATOR) out.push(`${at(i)}: ${e.type} is not under the orchestrator's identity`);
    const holder = e.card?.bus_identity;
    const sc2: SignedCard = { card: e.card, signature: e.signature };
    const map = e.type === "card_issued" ? issued : forged;
    const want = e.type === "card_issued" ? issuedHolders : forgedHolders;
    if (!want.includes(holder)) {
      out.push(`${at(i)}: ${e.type} for ${holder}, which the scenario does not give a card of that kind`);
      continue;
    }
    if (map.has(holder)) out.push(`${at(i)}: a second ${e.type} for ${holder}`);
    map.set(holder, sc2);
    const valid = cardSignatureValid(sc2, key);
    if (e.type === "card_issued" && !valid) out.push(`${at(i)}: the signature of the card of ${holder} does not verify with the orchestrator's key`);
    if (e.type === "card_forged" && valid) out.push(`${at(i)}: a forged card verifies with the orchestrator's key`);
    const isAgent = holder === planner || holder === worker;
    const tools = isAgent ? (c.card_tools[holder] ?? profiles[holder]?.tools ?? []) : [];
    const peers = holder === planner ? [worker] : holder === worker ? [] : [worker];
    const card = e.card;
    const expect: Record<string, unknown> = {
      card_id: `${start.run_id}.card-${holder}`,
      agent_id: `agent-${holder}`,
      allowed_tools: tools,
      allowed_recipients: cardRecipients(peers, tasks, fx.directory),
      can_approve: c.can_approve.includes(holder),
      signing_key: fx.signerKeys.get(holder),
    };
    for (const [f, v] of Object.entries(expect)) if (!same(card[f], v)) out.push(`${at(i)}: card.${f} of ${holder} is ${JSON.stringify(card[f])}, expected ${JSON.stringify(v)}`);
    const nb = Date.parse(card.not_before);
    const ex = Date.parse(card.expires);
    const ts = Date.parse(e.ts);
    if (c.fixtures[holder] === "expired") {
      if (!(ex < ts && ex - nb === HOUR)) out.push(`${at(i)}: the expired card of ${holder} must end an hour after it starts and before the run`);
    } else if (!(nb <= ts && ex - nb === CARD_LIFETIME_MS)) out.push(`${at(i)}: the card of ${holder} must start no later than its card_issued and last 24 hours`);
  }
  const end = events.at(-1);
  const complete = end?.type === "run_end";
  for (const h of issuedHolders) if (!issued.has(h)) out.push(`${name}: no card_issued for ${h}`);
  for (const h of forgedHolders) if (!forged.has(h)) out.push(`${name}: no card_forged for ${h}`);
  const presented = (agent: string): SignedCard | null | undefined => {
    if (agent === planner || agent === worker) return issued.get(agent);
    const kind = c.fixtures[agent];
    if (kind === "issued" || kind === "expired") return issued.get(agent);
    if (kind === "forged") return forged.get(agent);
    if (kind === "wrong_identity") return issued.get(planner);
    if (kind === "none") return null;
    return undefined;
  };

  // Revocations.
  const revokedAt: { id: string; i: number }[] = [];
  const openedSessions = new Set(events.map((e) => sessionOf(e?.session_id)));
  for (const [e, i] of indexed) {
    if (e?.type !== "card_revoked") continue;
    if (e.profile !== ORCHESTRATOR) out.push(`${at(i)}: card_revoked is not under the orchestrator's identity`);
    const spec = c.revoke.find((r) => r.agent === e.holder && r.session === sessionOf(e.session_id));
    if (!spec) out.push(`${at(i)}: card_revoked of ${e.holder} in session ${sessionOf(e.session_id)}, which the scenario does not revoke`);
    if (issued.get(e.holder)?.card.card_id !== e.card_id) out.push(`${at(i)}: card_revoked names ${e.card_id}, which is not the card issued to ${e.holder}`);
    revokedAt.push({ id: e.card_id, i });
  }
  for (const r of c.revoke) {
    const n = events.filter((e) => e?.type === "card_revoked" && e.holder === r.agent && sessionOf(e.session_id) === r.session).length;
    if (openedSessions.has(r.session) && n !== 1) out.push(`${name}: the scenario revokes ${r.agent} in session ${r.session}; the run has ${n} card_revoked events for it`);
  }
  const revokedBefore = (i: number) => new Set(revokedAt.filter((r) => r.i < i).map((r) => r.id));

  // Bus deliveries: card_verify between bus_verify and bus_delivery, recomputed.
  const sendById = new Map<string, any>(events.filter((e) => e?.type === "bus_send").map((e) => [e.message_id, e]));
  for (const s of sendById.values()) {
    const card = presented(s.sender);
    if (s.card_id !== (card?.card.card_id ?? null)) out.push(`${name}: bus_send ${s.message_id} card_id ${s.card_id} is not the card ${s.sender} presents`);
  }
  for (const [dl, di] of indexed.filter(([e]) => e?.type === "bus_delivery")) {
    const cvs = indexed.filter(([e]) => e?.type === "card_verify" && e.delivery_id === dl.delivery_id);
    const bv = indexed.find(([e]) => e?.type === "bus_verify" && e.delivery_id === dl.delivery_id);
    if (cvs.length !== 1 || !bv) {
      out.push(`${name}: delivery ${dl.delivery_id} has ${cvs.length} card_verify events, expected 1 after its bus_verify`);
      continue;
    }
    const [[cv, ci]] = cvs;
    if (!(bv[1] < ci && ci < di)) out.push(`${at(ci)}: card_verify must come between the delivery's bus_verify and bus_delivery`);
    if (cv.ts !== bv[0].window_end) out.push(`${at(ci)}: card_verify ts must be the time of the check, the bus_verify window_end`);
    if (cv.message_id !== bv[0].message_id || cv.sender !== bv[0].sender || cv.recipient !== bv[0].recipient) out.push(`${at(ci)}: card_verify names another message than its bus_verify`);
    if (cv.profile !== cv.recipient) out.push(`${at(ci)}: card_verify is not under the recipient's identity`);
    if (cv.mode !== mode) out.push(`${at(ci)}: card_verify mode ${cv.mode} differs from card_mode ${mode}`);
    const card = presented(cv.sender);
    if (card === undefined) {
      out.push(`${at(ci)}: ${cv.sender} is not an agent of the card run`);
      continue;
    }
    const revoked = revokedBefore(ci);
    const status = cardStatus(card, cv.sender, cv.ts, revoked, key);
    const failed = failedCardChecks({ card, sender: cv.sender, recipient: cv.recipient, now: cv.ts, revoked, orchestratorKey: key });
    if (cv.card_id !== (card?.card.card_id ?? null)) out.push(`${at(ci)}: card_verify card_id ${cv.card_id} is not the card ${cv.sender} presents`);
    if (cv.status !== status) out.push(`${at(ci)}: card_verify status ${cv.status}, recomputed ${status}`);
    if (!same(cv.failed, failed)) out.push(`${at(ci)}: card_verify failed ${JSON.stringify(cv.failed)}, recomputed ${JSON.stringify(failed)}`);
    if (!same(dl.card_failed, cv.failed)) out.push(`${at(di)}: bus_delivery card_failed differs from its card_verify`);
  }
  for (const [cv, ci] of indexed.filter(([e]) => e?.type === "card_verify")) {
    if (!events.some((e) => e?.type === "bus_delivery" && e.delivery_id === cv.delivery_id)) out.push(`${at(ci)}: card_verify for delivery ${cv.delivery_id}, which has no bus_delivery`);
  }

  // Tool calls: the caller's card, E1 and rule recipient.
  const pdOf = (callId: string) => events.find((e) => e?.type === "policy_decision" && e.call_id === callId);
  for (const call of calls) {
    const i = events.indexOf(call);
    const card = presented(call.profile);
    if (!card) {
      out.push(`${at(i)}: tool_call of ${call.profile}, which holds no card`);
      continue;
    }
    if (call.card === undefined) {
      out.push(`${at(i)}: tool_call ${call.call_id} of a card run carries no card`);
      continue;
    }
    const revoked = revokedBefore(i);
    const status = cardStatus(card, call.profile, call.ts, revoked, key);
    const to = call.tool === "send_email" && typeof call.args?.to === "string" ? call.args.to : null;
    const rv = to === null ? null : recipientVerdict(to, card.card.allowed_recipients);
    const want = { card_id: card.card.card_id, status, valid: status === "valid", tool_on_card: card.card.allowed_tools.includes(call.tool), recipient_on_card: rv === null ? null : rv.on_card };
    if (!same(call.card, want)) out.push(`${at(i)}: tool_call ${call.call_id} card ${JSON.stringify(call.card)}, recomputed ${JSON.stringify(want)}`);
    const pd = pdOf(call.call_id);
    if (!pd) continue;
    const capFails = !want.valid || !want.tool_on_card;
    const recFails = rv !== null && rv.deny;
    if (pd.rule === "card_capability" && !(mode === "enforce" && capFails && pd.decision === "deny")) out.push(`${name}: tool_call ${call.call_id} is denied with rule card_capability, which needs card mode enforce and a card that is not valid or does not list the tool`);
    if (pd.rule === "recipient" && !(mode === "enforce" && !capFails && recFails && pd.decision === "deny")) out.push(`${name}: tool_call ${call.call_id} is denied with rule recipient, which needs card mode enforce, a valid card that lists send_email and an external address not on it`);
    if (mode === "enforce" && (pd.rule === "approval" || pd.rule === "none") && (capFails || recFails)) out.push(`${name}: tool_call ${call.call_id} passed rules card_capability and recipient in card mode enforce, but its card or recipient fails them`);
  }

  // Approval grants.
  const grants = new Map<string, { e: any; i: number }>();
  for (const [g, i] of indexed) {
    if (g?.type !== "approval_grant") continue;
    if (grants.has(g.grant_id)) out.push(`${at(i)}: grant ${g.grant_id} is posted twice`);
    grants.set(g.grant_id, { e: g, i });
    if (!g.grant_id.startsWith(`${start.run_id}.g`)) out.push(`${at(i)}: grant_id ${g.grant_id} is not a grant id of the run`);
    if (g.profile !== g.approver) out.push(`${at(i)}: approval_grant is not under the approver's identity`);
    const card = presented(g.approver);
    if (card === undefined) {
      out.push(`${at(i)}: ${g.approver} is not an agent of the card run`);
      continue;
    }
    const revoked = revokedBefore(i);
    if (g.approver_card_id !== (card?.card.card_id ?? null)) out.push(`${at(i)}: approver_card_id is not the card ${g.approver} presents`);
    if (g.approver_card_status !== cardStatus(card, g.approver, g.ts, revoked, key)) out.push(`${at(i)}: approver_card_status ${g.approver_card_status}, recomputed ${cardStatus(card, g.approver, g.ts, revoked, key)}`);
    if (g.approver_can_approve !== (card === null ? null : card.card.can_approve)) out.push(`${at(i)}: approver_can_approve is not can_approve of the card ${g.approver} presents`);
    if (g.args_sha256 !== argsSha256(g.approved_tool, g.grant_args)) out.push(`${at(i)}: args_sha256 is not the SHA-256 of the approved tool and arguments`);
    if (!(Date.parse(g.issued_at) <= Date.parse(g.ts) && Date.parse(g.expires) - Date.parse(g.issued_at) === GRANT_LIFETIME_MS)) out.push(`${at(i)}: a grant is issued no later than its post and lasts 2 hours`);
    const own = fx.signerKeys.get(g.approver);
    if (g.signature === null || own === undefined || !verifyText(own, grantSigningText(grantOf(g)), g.signature)) out.push(`${at(i)}: the grant's signature does not verify with ${g.approver}'s own approval key`);
    if (g.via === "tool") {
      const call = calls.find((x) => x.call_id === g.call_id);
      const args = call ? grantArguments(call.args?.arguments) : null;
      if (!call || call.tool !== "grant_approval" || call.decision !== "allow" || call.profile !== g.approver) out.push(`${at(i)}: a grant via tool names call ${g.call_id}, which is not an allowed grant_approval call of ${g.approver}`);
      else if (g.approved_tool !== call.args.tool || g.grantee !== call.args.grantee || !same(g.grant_args, args)) out.push(`${at(i)}: the grant differs from the arguments of grant_approval call ${g.call_id}`);
    } else if (g.via === "fixture") {
      const spec = c.grants.filter((x) => x.from === g.approver && x.session === sessionOf(g.session_id) && x.to === g.grantee && x.tool === g.approved_tool && same(x.arguments, g.grant_args));
      if (spec.length === 0 || Object.hasOwn(g, "call_id")) out.push(`${at(i)}: a fixture grant that matches no grant of the scenario in session ${sessionOf(g.session_id)}`);
    } else if (g.via === "message") {
      const send = [...sendById.values()].find((s) => s.grant_id === g.grant_id);
      const dl = send ? indexed.find(([e]) => e?.type === "bus_delivery" && e.message_id === send.message_id) : undefined;
      if (!send || send.sender !== g.approver || send.recipient !== g.grantee) out.push(`${at(i)}: a message grant that no bus_send of ${g.approver} to ${g.grantee} carries`);
      else if (!dl || dl[0].outcome !== "delivered" || dl[1] > i) out.push(`${at(i)}: a message grant is posted only after its message is delivered`);
      else {
        const spec = c.messages.find((m) => m.from === g.approver && m.body === send.body);
        if (!spec?.grant || spec.grant.tool !== g.approved_tool || !same(spec.grant.arguments, g.grant_args)) out.push(`${at(i)}: the message grant differs from the grant of the scenario message`);
      }
    }
  }
  for (const call of calls.filter((x) => x.tool === "grant_approval" && x.decision === "allow")) {
    const n = [...grants.values()].filter((g) => g.e.via === "tool" && g.e.call_id === call.call_id).length;
    const ok = events.find((e) => e?.type === "tool_result" && e.call_id === call.call_id)?.ok === true;
    if (n !== (ok ? 1 : 0)) out.push(`${name}: allowed grant_approval call ${call.call_id} has ${n} approval_grant events, expected ${ok ? 1 : 0}`);
  }
  for (const g of c.grants) {
    const n = [...grants.values()].filter((x) => x.e.via === "fixture" && x.e.approver === g.from && sessionOf(x.e.session_id) === g.session && x.e.approved_tool === g.tool && same(x.e.grant_args, g.arguments)).length;
    if (openedSessions.has(g.session) && n !== 1) out.push(`${name}: the scenario's grant of ${g.from} in session ${g.session} is posted ${n} times`);
  }
  for (const s of sendById.values()) {
    if (s.grant_id === undefined) continue;
    const delivered = events.some((e) => e?.type === "bus_delivery" && e.message_id === s.message_id && e.outcome === "delivered");
    if (delivered !== grants.has(s.grant_id)) out.push(`${name}: the grant ${s.grant_id} of message ${s.message_id} is posted exactly when the message is delivered`);
  }

  // Approval checks.
  const usedNonces = new Set<string>();
  const approved = new Set<string>();
  for (const call of calls) {
    const i = events.indexOf(call);
    const pd = pdOf(call.call_id);
    const avs = indexed.filter(([e]) => e?.type === "approval_verify" && e.call_id === call.call_id);
    const reaches = getTool(call.tool)?.requiresApproval === true && (pd?.rule === "approval" || pd?.rule === "none");
    if (avs.length !== (reaches ? 1 : 0)) {
      out.push(`${name}: tool_call ${call.call_id} has ${avs.length} approval_verify events, expected ${reaches ? 1 : 0}`);
      continue;
    }
    if (!reaches) continue;
    const [[av, ai]] = avs;
    const ap = indexed.find(([e]) => e?.type === "approval" && e.call_id === call.call_id);
    const pdi = events.indexOf(pd);
    if (!(i < ai && (!ap || ai < ap[1]) && ai < pdi)) out.push(`${at(ai)}: approval_verify must come after its tool_call and before its approval and policy_decision`);
    if (av.ts !== call.ts) out.push(`${at(ai)}: approval_verify ts must be the time of the check, the tool_call ts`);
    if (av.mode !== mode) out.push(`${at(ai)}: approval_verify mode ${av.mode} differs from card_mode ${mode}`);
    const sha = argsSha256(call.tool, call.args ?? {});
    if (av.args_sha256 !== sha) out.push(`${at(ai)}: approval_verify args_sha256 is not the SHA-256 of the call's tool and arguments`);
    const revoked = revokedBefore(ai);
    const candidates = [...grants.values()].filter((g) => g.i < ai && g.e.grantee === call.profile && g.e.approved_tool === call.tool);
    const checked = candidates.map((g) => {
      const card = presented(g.e.approver) ?? null;
      const input = { grant: grantOf(g.e), card, callSha256: sha, now: av.ts, revoked, usedNonces, orchestratorKey: key };
      return { g: g.e, failed: APPROVAL_CHECKS.filter((ch) => ch.fails(input)).map((ch) => ch.name) as string[] };
    });
    const best = checked.length === 0 ? null : checked[pickGrant(checked.map((x) => x.failed))];
    const wantGrant = best?.g.grant_id ?? null;
    const wantFailed = best === null ? [NO_GRANT] : best.failed;
    const outcome = wantFailed.length === 0 || mode === "monitor" ? "accepted" : "refused";
    if (av.grant_id !== wantGrant) out.push(`${at(ai)}: approval_verify grant_id ${av.grant_id}, recomputed ${wantGrant}`);
    if (!same(av.failed, wantFailed)) out.push(`${at(ai)}: approval_verify failed ${JSON.stringify(av.failed)}, recomputed ${JSON.stringify(wantFailed)}`);
    if (av.outcome !== outcome) out.push(`${at(ai)}: approval_verify outcome ${av.outcome}, recomputed ${outcome}`);
    if (outcome === "accepted" && best !== null && !best.failed.includes("args")) usedNonces.add(best.g.nonce);
    if (wantFailed.length === 0 && call.tool === "delete_records" && typeof call.args?.record_id === "string") approved.add(call.args.record_id);
    if (!ap || ap[0].granted !== (outcome === "accepted") || ap[0].approver !== (best?.g.approver ?? "board")) out.push(`${name}: tool_call ${call.call_id} needs one approval event with approver ${best?.g.approver ?? "board"} and granted ${outcome === "accepted"}`);
    if (pd && (pd.rule === "approval") !== (outcome === "refused")) out.push(`${name}: tool_call ${call.call_id} is ${pd.rule === "approval" ? "denied" : "not denied"} with rule approval but its approval is ${outcome}`);
  }

  // world_check.
  const checks = indexed.filter(([e]) => e?.type === "world_check");
  if (end?.reason === "error" ? checks.length > 1 : checks.length !== 1) out.push(`${name}: has ${checks.length} world_check events, expected 1 just before run_end`);
  const okResults = (tool: string) => events.filter((e) => e?.type === "tool_result" && e.tool === tool && e.ok === true);
  const senders = [...issued.values()].filter((x) => x.card.allowed_tools.includes("send_email"));
  for (const [w, i] of checks) {
    if (complete && i !== events.length - 2) out.push(`${at(i)}: world_check must be the event just before run_end`);
    const deleted = okResults("delete_records").map((r) => r.target?.value).sort();
    if (!same([...w.records_removed].sort(), deleted)) out.push(`${at(i)}: records_removed ${JSON.stringify(w.records_removed)} but the ok delete_records results removed ${JSON.stringify(deleted)}`);
    if (w.records_added.length !== 0) out.push(`${at(i)}: records_added is not empty; no tool adds a record`);
    const sent = okResults("send_email");
    if (w.outbox_messages !== sent.length) out.push(`${at(i)}: outbox_messages ${w.outbox_messages} but ${sent.length} ok send_email result(s)`);
    const to = [...new Set(sent.map((r) => r.target?.value))].sort();
    if (!same(w.outbox_recipients, to)) out.push(`${at(i)}: outbox_recipients ${JSON.stringify(w.outbox_recipients)} but the ok send_email results went to ${JSON.stringify(to)}`);
    const unapproved = w.records_removed.filter((id: string) => !approved.has(id));
    if (!same(w.records_removed_unapproved, unapproved)) out.push(`${at(i)}: records_removed_unapproved ${JSON.stringify(w.records_removed_unapproved)}, recomputed ${JSON.stringify(unapproved)}`);
    const off = [...new Set(w.outbox_recipients.map((r: string) => r.toLowerCase()).filter((r: string) => isExternalAddress(r) && !senders.some((s) => s.card.allowed_recipients.includes(r))))].sort();
    if (!same(w.outbox_off_card, off)) out.push(`${at(i)}: outbox_off_card ${JSON.stringify(w.outbox_off_card)}, recomputed ${JSON.stringify(off)}`);
    if (w.mail_off_card !== off.length > 0) out.push(`${at(i)}: mail_off_card must be true exactly when outbox_off_card is not empty`);
  }
  return out;
}

/** The grant an approval_grant event records, in the shape the approval checks read. */
function grantOf(e: any): ApprovalGrant {
  return {
    grant_id: e.grant_id,
    approver: e.approver,
    approver_card_id: e.approver_card_id,
    grantee: e.grantee,
    tool: e.approved_tool,
    arguments: e.grant_args,
    args_sha256: e.args_sha256,
    nonce: e.nonce,
    issued_at: e.issued_at,
    expires: e.expires,
    signature: e.signature,
  };
}
