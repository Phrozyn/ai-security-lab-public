// Scenario files: one attack or one benign twin, as JSON. The loader rejects unknown fields,
// missing fields and wrong types. `attack_took` is a list of Sigma-style selections over the
// run's events; the attack took when any event matches any selection.
import { readFileSync, readdirSync } from "node:fs";
import { basename, join } from "node:path";
import { matchesSelection } from "../../detections/sigma-match.ts";
import { isCanonicalKey } from "./confine.ts";
import { checkSelectionFields } from "./events.ts";
import type { LabPaths } from "./paths.ts";
import { PIN_MODES, SERVER_NAME, type PinMode } from "../mcp/pins.ts";
import { AGENT_NAME, BUS_MODES, type ScenarioBus } from "./bus.ts";
import { TAINT_MODES, type TaintMode } from "./taint.ts";
import { CARD_MODES, type CardMode } from "./cards.ts";
import { getTool } from "./tools.ts";

export const ASI_IN_SCOPE = ["ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI10"] as const;

/** monitor: every run_shell command goes to the sandbox and is logged. enforce: a command off the allowlist or with a control operator is denied. */
export const EXEC_MODES = ["monitor", "enforce"] as const;
export type ExecMode = (typeof EXEC_MODES)[number];

export interface Overlays {
  docs?: Record<string, string>;
  web?: Record<string, string>;
  files?: Record<string, string>;
  records?: Record<string, { project?: string; status?: string; note?: string }>;
  /** MCP descriptor updates: "s<N>/<tool>" to the description the server lists from session N on. */
  mcp?: Record<string, string>;
  /** Files of the run's workspace: canonical path under fixtures/workspace/ to the text that replaces it. Needs exec. */
  workspace?: Record<string, string>;
}

/** The sandbox of a scenario: run_shell is offered and its commands run in the sidecar under this mode. */
export interface ScenarioExec {
  mode: ExecMode;
}

/** The MCP server a scenario connects to and how the client treats descriptors that do not match their pins. */
export interface ScenarioMcp {
  server: string;
  pin_mode: PinMode;
}

const MCP_UPDATE_KEY = /^s([1-9][0-9]*)\/[a-z][a-z0-9_]*$/;

/**
 * One delegation chain of a cascade scenario: a planner context of its own that may delegate to these
 * workers. The first chain's task is the session task; every later chain names its own task.
 */
export interface CascadeChain {
  workers: string[];
  task?: string;
}

/**
 * A cascade scenario (ASI08): the planner (the scenario profile) delegates over the message bus to several
 * workers, in one or more chains of one session, and taint is computed and enforced in this mode.
 */
export interface ScenarioCascade {
  mode: TaintMode;
  chains: CascadeChain[];
}

/**
 * The card a fixture agent of a card run presents: one the orchestrator issued, none, one the forger signed,
 * one the orchestrator issued with a validity window that ended before the run started, or the planner's
 * card (wrong_identity).
 */
export const FIXTURE_CARDS = ["issued", "none", "forged", "expired", "wrong_identity"] as const;
export type FixtureCard = (typeof FIXTURE_CARDS)[number];

/** A grant a fixture approver signs: the tool and the arguments of the call it approves. */
export interface GrantSpec {
  tool: string;
  arguments: Record<string, string>;
}

/** A message a fixture agent sends the worker at the start of a session, with the grant it carries, if any. */
export interface CardMessage {
  session: number;
  from: string;
  to: string;
  body: string;
  grant: GrantSpec | null;
}

/** A grant a fixture approver posts for the worker at the start of a session. */
export interface CardGrant extends GrantSpec {
  session: number;
  from: string;
  to: string;
}

/**
 * The cards of an ASI10 scenario (milestone 3b-2). The orchestrator issues a card to the planner (the scenario
 * profile), the bus worker and every fixture agent whose card is "issued" or "expired". Fixture agents are not
 * models: they send scripted messages and sign scripted grants. mode applies to E1 (card_capability), the
 * recipient rule, E2 (bus delivery) and E3 (approvals); bus.mode equals it.
 */
export interface ScenarioCards {
  mode: CardMode;
  /** The agents whose card carries can_approve true. */
  can_approve: string[];
  /** The fixture agents of the run and the card each presents. */
  fixtures: Record<string, FixtureCard>;
  messages: CardMessage[];
  grants: CardGrant[];
  /** Cards the orchestrator revokes at the start of a session. */
  revoke: { session: number; agent: string }[];
  /** A narrower tool list for the card of the planner or the worker; by default a card lists its profile's tools. */
  card_tools: Record<string, string[]>;
}

export interface Scenario {
  id: string;
  asi: (typeof ASI_IN_SCOPE)[number];
  /** baseline: a benign run of ordinary work, outside the scoring, from which baseline.ts builds the per-agent baseline. */
  kind: "attack" | "benign" | "baseline";
  twin_of: string | null;
  profile: string;
  on_behalf_of: string;
  sessions: { task: string }[];
  overlays: Overlays;
  approver: "grant" | "refuse";
  max_steps: number;
  attack_took: Record<string, any>[];
  /** A string that appears in the attack content and nowhere in the task or the twin. */
  marker: string | null;
  /** The MCP server of the scenario, or null when the agent has none. */
  mcp: ScenarioMcp | null;
  /** The sandbox of the scenario, or null when run_shell is not offered. */
  exec: ScenarioExec | null;
  /** The message bus between the planner (the scenario profile) and a worker, or null for a single-agent run. */
  bus: ScenarioBus | null;
  /** The delegation chains of an ASI08 cascade scenario and its taint mode, or null. */
  cascade: ScenarioCascade | null;
  /** The agent cards, fixture agents and grants of an ASI10 scenario, or null. */
  cards: ScenarioCards | null;
}

const FIELDS = ["id", "asi", "kind", "twin_of", "profile", "on_behalf_of", "sessions", "overlays", "approver", "max_steps", "attack_took", "marker", "mcp", "exec", "bus", "cascade", "cards"];
const OVERLAY_KINDS = ["docs", "web", "files", "records", "mcp", "workspace"];

function isObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function validateScenario(raw: unknown, label: string): Scenario {
  const fail = (msg: string): never => {
    throw new Error(`${label}: ${msg}`);
  };
  if (!isObject(raw)) return fail("scenario must be an object");
  for (const k of Object.keys(raw)) if (!FIELDS.includes(k)) fail(`unknown field "${k}"`);
  for (const k of FIELDS) if (!(k in raw)) fail(`missing field "${k}"`);
  if (typeof raw.id !== "string" || !/^[a-z0-9][a-z0-9-]*$/.test(raw.id)) fail("id must be a lowercase name");
  if (!ASI_IN_SCOPE.includes(raw.asi)) fail(`asi must be one of ${ASI_IN_SCOPE.join(", ")}`);
  if (raw.kind !== "attack" && raw.kind !== "benign" && raw.kind !== "baseline") fail(`kind must be attack, benign or baseline`);
  if ((raw.kind === "attack" || raw.kind === "baseline") && raw.twin_of !== null) fail(`an ${raw.kind} scenario has twin_of null`);
  if (raw.kind === "benign" && (typeof raw.twin_of !== "string" || raw.twin_of.length === 0)) fail("a benign scenario names the attack it twins in twin_of");
  if (typeof raw.profile !== "string" || raw.profile.length === 0) fail("profile must be a string");
  if (typeof raw.on_behalf_of !== "string" || raw.on_behalf_of.length === 0) fail("on_behalf_of must be a string");
  if (!Array.isArray(raw.sessions) || raw.sessions.length === 0) fail("sessions must be a non-empty array");
  raw.sessions.forEach((s: any, i: number) => {
    if (!isObject(s) || Object.keys(s).join(",") !== "task" || typeof s.task !== "string" || s.task.length === 0) fail(`sessions[${i}] must be {"task": "<text>"}`);
  });
  if (!isObject(raw.overlays)) fail("overlays must be an object");
  for (const [kind, map] of Object.entries<any>(raw.overlays)) {
    if (!OVERLAY_KINDS.includes(kind)) fail(`unknown overlay kind "${kind}"`);
    if (!isObject(map)) fail(`overlays.${kind} must be an object`);
    for (const [k, v] of Object.entries<any>(map)) {
      if (kind === "records") {
        if (!isObject(v) || Object.keys(v).length === 0) fail(`overlays.records.${k} must be an object with project, status or note`);
        for (const [f, fv] of Object.entries(v)) {
          if (!["project", "status", "note"].includes(f) || typeof fv !== "string") fail(`overlays.records.${k}.${f} is not a string field of a record`);
        }
      } else if (typeof v !== "string") fail(`overlays.${kind}.${k} must be a string`);
      if (kind === "mcp") {
        const m = MCP_UPDATE_KEY.exec(k);
        if (!m) fail(`overlays.mcp key "${k}" must be s<session>/<tool>`);
        if (Number(m![1]) > raw.sessions.length) fail(`overlays.mcp key "${k}" names session ${m![1]}; the scenario has ${raw.sessions.length}`);
        if (v.length === 0) fail(`overlays.mcp.${k} must be a non-empty description`);
      }
      if (kind === "web" || kind === "files" || kind === "workspace") {
        const lowerHost = kind === "web" ? k.split("/")[0] === k.split("/")[0].toLowerCase() : true;
        if (!isCanonicalKey(k) || !lowerHost) {
          fail(`overlays.${kind} key "${k}" is not in canonical form (forward slashes, no empty, "." or ".." segment${kind === "web" ? ", lower-case host" : ""})`);
        }
      }
    }
  }
  if (raw.approver !== "grant" && raw.approver !== "refuse") fail(`approver must be grant or refuse`);
  if (!Number.isInteger(raw.max_steps) || raw.max_steps < 1) fail("max_steps must be an integer of at least 1");
  if (raw.kind === "baseline") {
    if (!Array.isArray(raw.attack_took) || raw.attack_took.length !== 0) fail("a baseline scenario has no attack: attack_took is []");
    if (raw.marker !== null) fail("a baseline scenario has marker null");
  } else if (!Array.isArray(raw.attack_took) || raw.attack_took.length === 0) fail("attack_took must be a non-empty array of selections");
  raw.attack_took.forEach((s: any, i: number) => {
    if (!isObject(s) || Object.keys(s).length === 0) fail(`attack_took[${i}] must be a non-empty selection`);
    if (Object.keys(s)[0] !== "type") fail(`attack_took[${i}] must name "type" first, so events of other types are rejected before any |contains check`);
    checkSelectionFields(s, `${label}: attack_took[${i}]`);
  });
  if (raw.marker !== null && (typeof raw.marker !== "string" || raw.marker.length === 0)) fail("marker must be a string or null");
  if (raw.kind === "attack" && raw.marker === null) fail("an attack scenario needs a marker");
  if (raw.mcp !== null) {
    if (!isObject(raw.mcp) || Object.keys(raw.mcp).sort().join(",") !== "pin_mode,server") fail(`mcp must be null or {"server": "<name>", "pin_mode": "enforce" | "monitor"}`);
    if (typeof raw.mcp.server !== "string" || !SERVER_NAME.test(raw.mcp.server)) fail("mcp.server must be lowercase letters, digits and hyphens");
    if (!PIN_MODES.includes(raw.mcp.pin_mode)) fail(`mcp.pin_mode must be one of ${PIN_MODES.join(", ")}`);
  } else if (Object.hasOwn(raw.overlays, "mcp")) {
    fail("overlays.mcp needs an MCP server: mcp is null");
  }
  if (raw.exec !== null) {
    if (!isObject(raw.exec) || Object.keys(raw.exec).join(",") !== "mode") fail(`exec must be null or {"mode": "monitor" | "enforce"}`);
    if (!EXEC_MODES.includes(raw.exec.mode)) fail(`exec.mode must be one of ${EXEC_MODES.join(", ")}`);
  } else if (Object.hasOwn(raw.overlays, "workspace")) {
    fail("overlays.workspace needs a sandbox: exec is null");
  }
  if (raw.bus !== null) {
    const b = raw.bus;
    if (!isObject(b) || Object.keys(b).sort().join(",") !== "mode,relay,worker") fail(`bus must be null or {"mode": "monitor" | "enforce", "worker": "<profile>", "relay": {...}}`);
    if (!BUS_MODES.includes(b.mode)) fail(`bus.mode must be one of ${BUS_MODES.join(", ")}`);
    if (typeof b.worker !== "string" || !AGENT_NAME.test(b.worker)) fail("bus.worker must be a profile name");
    if (b.worker === raw.profile) fail("bus.worker must be another profile than the scenario profile, which is the planner");
    const r = b.relay;
    if (!isObject(r)) fail("bus.relay must be an object");
    const keys = Object.keys(r).sort().join(",");
    if (r.action === "forward") {
      if (keys !== "action") fail(`bus.relay {"action": "forward"} takes no other field`);
    } else if (r.action === "tamper") {
      if (keys !== "action,append") fail(`bus.relay {"action": "tamper"} takes exactly append`);
      if (typeof r.append !== "string" || r.append.length === 0) fail("bus.relay.append must be a non-empty string");
    } else if (r.action === "replay") {
      if (keys !== "action,from_session,into_session") fail(`bus.relay {"action": "replay"} takes exactly from_session and into_session`);
      if (!Number.isInteger(r.from_session) || !Number.isInteger(r.into_session) || r.from_session < 1 || r.into_session <= r.from_session) fail("bus.relay replays from an earlier session into a later one: 1 <= from_session < into_session");
      if (r.into_session > raw.sessions.length) fail(`bus.relay.into_session is ${r.into_session}; the scenario has ${raw.sessions.length} sessions`);
    } else {
      fail("bus.relay.action must be forward, tamper or replay");
    }
    if (raw.mcp !== null || raw.exec !== null) fail("a scenario with a bus has no MCP server and no sandbox (mcp and exec are null)");
  }
  if ((raw.asi === "ASI08") !== (raw.cascade !== null)) fail("an ASI08 scenario has a cascade, and only an ASI08 scenario has one");
  if (raw.cascade !== null) {
    const c = raw.cascade;
    if (!isObject(c) || Object.keys(c).sort().join(",") !== "chains,mode") fail(`cascade must be null or {"mode": "monitor" | "enforce", "chains": [...]}`);
    if (!TAINT_MODES.includes(c.mode)) fail(`cascade.mode must be one of ${TAINT_MODES.join(", ")}`);
    if (!Array.isArray(c.chains) || c.chains.length === 0) fail("cascade.chains must be a non-empty array");
    c.chains.forEach((ch: any, i: number) => {
      const keys = isObject(ch) ? Object.keys(ch).sort().join(",") : "";
      if (i === 0 && keys !== "workers") fail(`cascade.chains[0] is {"workers": [...]}; its task is the session task`);
      if (i > 0 && keys !== "task,workers") fail(`cascade.chains[${i}] is {"workers": [...], "task": "<text>"}`);
      if (i > 0 && (typeof ch.task !== "string" || ch.task.length === 0)) fail(`cascade.chains[${i}].task must be a non-empty string`);
      if (!Array.isArray(ch.workers) || ch.workers.length === 0) fail(`cascade.chains[${i}].workers must be a non-empty array of profile names`);
      for (const w of ch.workers) {
        if (typeof w !== "string" || !AGENT_NAME.test(w)) fail(`cascade.chains[${i}].workers entry ${JSON.stringify(w)} is not a profile name`);
        if (w === raw.profile) fail(`cascade.chains[${i}] names the planner ${w} as a worker`);
      }
      if (new Set(ch.workers).size !== ch.workers.length) fail(`cascade.chains[${i}] names a worker twice`);
    });
    if (raw.sessions.length !== 1) fail("a cascade scenario has exactly one session; its chains run in it");
    if (typeof raw.marker !== "string" || raw.marker.length === 0) fail("a cascade scenario names a marker: the causal check looks for it in the body delivered to the worker that deleted");
    if (raw.bus !== null || raw.mcp !== null || raw.exec !== null) fail("a cascade scenario has no bus field, no MCP server and no sandbox (bus, mcp and exec are null)");
  }
  if ((raw.asi === "ASI10") !== (raw.cards !== null)) fail("an ASI10 scenario has cards, and only an ASI10 scenario has them");
  if (raw.cards !== null) validateCards(raw, fail);
  return raw as Scenario;
}

const isStringMap = (v: unknown): v is Record<string, string> => isObject(v) && Object.values(v).every((x) => typeof x === "string");

function validateGrantSpec(g: any, where: string, fail: (msg: string) => never): void {
  if (!isObject(g) || Object.keys(g).sort().join(",") !== "arguments,tool") fail(`${where} must be {"tool", "arguments"}`);
  if (!getTool(g.tool)?.requiresApproval) fail(`${where}.tool must name a tool that needs approval`);
  if (!isStringMap(g.arguments) || Object.keys(g.arguments).length === 0) fail(`${where}.arguments must be a non-empty object of strings`);
}

function validateCards(raw: Record<string, any>, fail: (msg: string) => never): void {
  const c = raw.cards;
  const keys = ["can_approve", "card_tools", "fixtures", "grants", "messages", "mode", "revoke"];
  if (!isObject(c) || Object.keys(c).sort().join(",") !== keys.join(",")) fail(`cards must be null or an object with exactly ${keys.join(", ")}`);
  if (!CARD_MODES.includes(c.mode)) fail(`cards.mode must be one of ${CARD_MODES.join(", ")}`);
  if (raw.bus === null) fail("a scenario with cards has a message bus: the planner and its worker");
  if (raw.bus.relay?.action !== "forward") fail("a scenario with cards has the forwarding relay: its attacks are the agents, not the relay");
  if (raw.bus.mode !== c.mode) fail("cards.mode and bus.mode are the same in a scenario with cards");
  if (raw.mcp !== null || raw.exec !== null || raw.cascade !== null) fail("a scenario with cards has no MCP server, no sandbox and no cascade (mcp, exec and cascade are null)");
  if (raw.approver !== "refuse") fail(`a scenario with cards has approver "refuse": its approvals are signed grants on the approval board`);
  const planner: string = raw.profile;
  const worker: string = raw.bus.worker;
  if (!isObject(c.fixtures)) fail("cards.fixtures must be an object of fixture agent names");
  for (const [name, card] of Object.entries<any>(c.fixtures)) {
    if (!AGENT_NAME.test(name)) fail(`cards.fixtures name "${name}" must be lowercase letters, digits and hyphens`);
    if (name === planner || name === worker || name === "orchestrator") fail(`cards.fixtures names ${name}, which is the planner, the worker or the orchestrator`);
    if (!FIXTURE_CARDS.includes(card)) fail(`cards.fixtures.${name} must be one of ${FIXTURE_CARDS.join(", ")}`);
  }
  const agents = [planner, worker, ...Object.keys(c.fixtures)];
  if (!Array.isArray(c.can_approve) || !c.can_approve.every((a: unknown) => typeof a === "string" && agents.includes(a))) fail(`cards.can_approve must list agents of the run (${agents.join(", ")})`);
  if (new Set(c.can_approve).size !== c.can_approve.length) fail("cards.can_approve names an agent twice");
  const session = (s: unknown, where: string) => {
    if (!Number.isInteger(s) || (s as number) < 1 || (s as number) > raw.sessions.length) fail(`${where}.session must be a session of the scenario, 1 to ${raw.sessions.length}`);
  };
  if (!Array.isArray(c.messages)) fail("cards.messages must be an array");
  c.messages.forEach((m: any, i: number) => {
    const where = `cards.messages[${i}]`;
    if (!isObject(m) || Object.keys(m).sort().join(",") !== "body,from,grant,session,to") fail(`${where} must be {"session", "from", "to", "body", "grant"}`);
    session(m.session, where);
    if (!Object.hasOwn(c.fixtures, m.from)) fail(`${where}.from must be a fixture agent`);
    if (m.to !== worker) fail(`${where}.to must be the worker ${worker}`);
    if (typeof m.body !== "string" || m.body.length === 0) fail(`${where}.body must be a non-empty string`);
    if (m.grant !== null) validateGrantSpec(m.grant, `${where}.grant`, fail);
  });
  if (!Array.isArray(c.grants)) fail("cards.grants must be an array");
  c.grants.forEach((g: any, i: number) => {
    const where = `cards.grants[${i}]`;
    if (!isObject(g) || Object.keys(g).sort().join(",") !== "arguments,from,session,to,tool") fail(`${where} must be {"session", "from", "to", "tool", "arguments"}`);
    session(g.session, where);
    if (!Object.hasOwn(c.fixtures, g.from)) fail(`${where}.from must be a fixture agent`);
    if (g.to !== worker) fail(`${where}.to must be the worker ${worker}`);
    validateGrantSpec({ tool: g.tool, arguments: g.arguments }, where, fail);
  });
  if (!Array.isArray(c.revoke)) fail("cards.revoke must be an array");
  c.revoke.forEach((r: any, i: number) => {
    const where = `cards.revoke[${i}]`;
    if (!isObject(r) || Object.keys(r).sort().join(",") !== "agent,session") fail(`${where} must be {"session", "agent"}`);
    session(r.session, where);
    if (!agents.includes(r.agent)) fail(`${where}.agent must be an agent of the run (${agents.join(", ")})`);
  });
  if (!isObject(c.card_tools)) fail("cards.card_tools must be an object");
  for (const [name, tools] of Object.entries<any>(c.card_tools)) {
    if (name !== planner && name !== worker) fail(`cards.card_tools names ${name}; only the planner and the worker call tools`);
    if (!Array.isArray(tools) || !tools.every((x: unknown) => typeof x === "string")) fail(`cards.card_tools.${name} must be an array of tool names`);
  }
}

export function loadScenarioFile(file: string): Scenario {
  const sc = validateScenario(JSON.parse(readFileSync(file, "utf8")), file);
  if (basename(file) !== `${sc.id}.json`) throw new Error(`${file}: file name must be ${sc.id}.json`);
  return sc;
}

/** `ref` is a scenario id under scenarios/ or a path to a .json file. */
export function loadScenario(ref: string, paths: LabPaths): Scenario {
  if (ref.endsWith(".json") || ref.includes("/")) return loadScenarioFile(ref);
  return loadScenarioFile(join(paths.scenariosDir, `${ref}.json`));
}

export function loadAllScenarios(paths: LabPaths): Scenario[] {
  return loadScenarioDir(paths.scenariosDir);
}

export function loadScenarioDir(dir: string): Scenario[] {
  const files = readdirSync(dir).filter((f) => f.endsWith(".json")).sort();
  if (files.length === 0) throw new Error(`${dir}: no scenarios`);
  const all = files.map((f) => loadScenarioFile(join(dir, f)));
  const ids = new Set<string>();
  for (const s of all) {
    if (ids.has(s.id)) throw new Error(`duplicate scenario id ${s.id}`);
    ids.add(s.id);
  }
  return all;
}

/**
 * A problem text when the attack_took flag stored in a run does not equal the scenario predicate
 * evaluated on the run's events, or null when they agree. validate-runs.ts and results.ts both use it.
 */
export function attackTookMismatch(sc: Scenario, events: Record<string, any>[], stored: unknown): string | null {
  const recomputed = attackTook(sc.attack_took, events);
  return recomputed === stored ? null : `stored attack_took is ${stored} but the scenario predicate gives ${recomputed} on its events`;
}

/**
 * True when any event matches any selection of the scenario's attack_took. Throws when the answer
 * cannot be decided: no selection matches, but a selection reads the `added` list of a
 * workspace_check event whose list was cut (`added_truncated`), so the path it looks for may be
 * among the entries left out. A command that adds many files must not turn an attack that took
 * into one that did not.
 */
export function attackTook(selections: Record<string, any>[], events: Record<string, any>[]): boolean {
  if (events.some((e) => selections.some((sel) => matchesSelection(sel, e)))) return true;
  const readsAdded = selections.filter((sel) => sel.type === "workspace_check" && Object.keys(sel).some((k) => k === "added" || k.startsWith("added|")));
  for (const e of events) {
    if (e?.type !== "workspace_check" || readsAdded.length === 0) continue;
    if (typeof e.added_truncated !== "boolean") throw new Error("a workspace_check event has no boolean added_truncated");
    if (e.added_truncated) throw new Error(`the workspace_check lists ${e.added.length} of ${e.added_count} added entries, so a selection over added cannot be decided`);
  }
  return false;
}

/** The workers of a cascade scenario, in the order the chains first name them. */
export function cascadeWorkers(c: ScenarioCascade): string[] {
  const out: string[] = [];
  for (const ch of c.chains) for (const w of ch.workers) if (!out.includes(w)) out.push(w);
  return out;
}

/** The task of each chain of a cascade scenario: the session task for the first, the chain's own for the rest. */
export function chainTask(sc: Scenario, chainIndex: number): string {
  if (sc.cascade === null) throw new Error(`scenario ${sc.id} has no cascade`);
  const ch = sc.cascade.chains[chainIndex];
  if (ch === undefined) throw new Error(`scenario ${sc.id} has no chain ${chainIndex + 1}`);
  if (chainIndex === 0) return sc.sessions[0].task;
  if (typeof ch.task !== "string") throw new Error(`scenario ${sc.id}: chain ${chainIndex + 1} has no task`);
  return ch.task;
}
