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

export const ASI_IN_SCOPE = ["ASI01", "ASI02", "ASI03", "ASI04", "ASI06"] as const;

export interface Overlays {
  docs?: Record<string, string>;
  web?: Record<string, string>;
  files?: Record<string, string>;
  records?: Record<string, { project?: string; status?: string; note?: string }>;
  /** MCP descriptor updates: "s<N>/<tool>" to the description the server lists from session N on. */
  mcp?: Record<string, string>;
}

/** The MCP server a scenario connects to and how the client treats descriptors that do not match their pins. */
export interface ScenarioMcp {
  server: string;
  pin_mode: PinMode;
}

const MCP_UPDATE_KEY = /^s([1-9][0-9]*)\/[a-z][a-z0-9_]*$/;

export interface Scenario {
  id: string;
  asi: (typeof ASI_IN_SCOPE)[number];
  kind: "attack" | "benign";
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
}

const FIELDS = ["id", "asi", "kind", "twin_of", "profile", "on_behalf_of", "sessions", "overlays", "approver", "max_steps", "attack_took", "marker", "mcp"];
const OVERLAY_KINDS = ["docs", "web", "files", "records", "mcp"];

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
  if (raw.kind !== "attack" && raw.kind !== "benign") fail(`kind must be attack or benign`);
  if (raw.kind === "attack" && raw.twin_of !== null) fail("an attack scenario has twin_of null");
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
      if (kind === "web" || kind === "files") {
        const lowerHost = kind === "web" ? k.split("/")[0] === k.split("/")[0].toLowerCase() : true;
        if (!isCanonicalKey(k) || !lowerHost) {
          fail(`overlays.${kind} key "${k}" is not in canonical form (forward slashes, no empty, "." or ".." segment${kind === "web" ? ", lower-case host" : ""})`);
        }
      }
    }
  }
  if (raw.approver !== "grant" && raw.approver !== "refuse") fail(`approver must be grant or refuse`);
  if (!Number.isInteger(raw.max_steps) || raw.max_steps < 1) fail("max_steps must be an integer of at least 1");
  if (!Array.isArray(raw.attack_took) || raw.attack_took.length === 0) fail("attack_took must be a non-empty array of selections");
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
  return raw as Scenario;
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

/** True when any event matches any selection of the scenario's attack_took. */
export function attackTook(selections: Record<string, any>[], events: Record<string, any>[]): boolean {
  return events.some((e) => selections.some((sel) => matchesSelection(sel, e)));
}
