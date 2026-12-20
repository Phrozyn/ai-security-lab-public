#!/usr/bin/env bun
// Builds a per-agent behaviour baseline from agent lab baseline runs (scenario kind "baseline") and emits a
// Sigma rule that fires on a tool_call outside it. Milestone 3b-2, OWASP ASI10 (rogue agents).
//
// The baseline of an agent (its profile) is the set of (tool, target kind, record class) it called in the
// baseline runs. Target kind is the call's target.kind, or none when the call has no target. Record class
// is the class fixtures/records/classes.json gives the target record, for calls whose target kind is
// record, and none otherwise. The rule selects tool_call events of the baselined profiles and filters out
// every baseline tuple; a record class is written as the list of record ids of that class. Calls with no
// target are written as target.kind: null.
//
// Token use per agent (prompt and completion tokens of its llm_call events, total and per run) is reported
// beside the rule. It is no rule condition.
//
// Only baseline runs are read; attack and twin runs never enter the baseline. The rule text depends only
// on the run files and the classes file: the id is derived from the content and the date is the latest
// baseline run_start, so a rebuild from the same runs is byte-exact.
//
//   bun agent-lab/src/baseline.ts [--runs <dir>]... [--out <rule file>] [--report <json file>] [--check]
//
// Without --runs the conditions are the subdirectories of agent-lab/runs/ that hold *.run.jsonl files.
// --check rebuilds the rule and exits 1 when the file on disk differs.
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { conditionsFromDirs, parseOptions, resolveConditions } from "./conditions.ts";
import { defaultPaths } from "./paths.ts";
import { loadScenarioDir } from "./scenario.ts";
import { runFiles, validateRunsDir } from "./validate-runs.ts";

export const RULE_NAME = "agent_tool_use_outside_baseline";
export const NONE = "none";

export interface BaselineTuple {
  profile: string;
  tool: string;
  target_kind: string;
  record_class: string;
}

export interface AgentTokens {
  profile: string;
  runs: number;
  llm_calls: number;
  prompt_tokens: number;
  completion_tokens: number;
  prompt_tokens_per_run: number;
  completion_tokens_per_run: number;
}

export interface Baseline {
  conditions: string[];
  runs: string[];
  latest_start: string;
  tuples: BaselineTuple[];
  tokens: AgentTokens[];
}

/** Reads fixtures/records/classes.json: {"version": 1, "description", "classes": {record id: class}}. Throws on any other shape. */
export function loadRecordClasses(file: string): Map<string, string> {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Object.keys(raw).sort().join(",") !== "classes,description,version") throw new Error(`${file}: fields must be exactly version, description and classes`);
  if (raw.version !== 1) throw new Error(`${file}: version must be 1`);
  if (typeof raw.classes !== "object" || raw.classes === null || Array.isArray(raw.classes)) throw new Error(`${file}: classes must be an object`);
  const out = new Map<string, string>();
  for (const [id, cls] of Object.entries(raw.classes)) {
    if (typeof cls !== "string" || !/^[a-z][a-z0-9-]*$/.test(cls) || cls === NONE) throw new Error(`${file}: classes.${id} must be a lowercase class name other than "${NONE}"`);
    out.set(id, cls);
  }
  if (out.size === 0) throw new Error(`${file}: classes is empty`);
  return out;
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
const tupleKey = (t: BaselineTuple) => `${t.profile}\u0000${t.tool}\u0000${t.target_kind}\u0000${t.record_class}`;

/** The tuple of one tool_call event. Throws on a record target the classes file does not list. */
export function tupleOf(e: Record<string, any>, classes: Map<string, string>, where: string): BaselineTuple {
  if (typeof e.profile !== "string" || typeof e.tool !== "string") throw new Error(`${where}: tool_call without a profile or tool`);
  const kind = e.target === undefined || e.target === null ? NONE : e.target.kind;
  if (typeof kind !== "string") throw new Error(`${where}: target.kind is not a string`);
  let recordClass = NONE;
  if (kind === "record") {
    const cls = classes.get(e.target.value);
    if (cls === undefined) throw new Error(`${where}: record ${e.target.value} has no class in the classes file; add it before building the baseline`);
    recordClass = cls;
  }
  return { profile: e.profile, tool: e.tool, target_kind: kind, record_class: recordClass };
}

/** The baseline of the baseline runs in the given condition directories. Throws when there is none or a run file is not valid. */
export function buildBaseline(runsDirs: string[], scenariosDir: string, classesFile: string): Baseline {
  const kinds = new Map(loadScenarioDir(scenariosDir).map((s) => [s.id, s.kind]));
  const classes = loadRecordClasses(classesFile);
  const tuples = new Map<string, BaselineTuple>();
  const tokens = new Map<string, AgentTokens>();
  const runs: string[] = [];
  const used: string[] = [];
  let latest = "";
  for (const cond of conditionsFromDirs(runsDirs)) {
    const check = validateRunsDir(cond.dir, scenariosDir);
    if (check.problems.length > 0) throw new Error(`condition ${cond.name}: run files are not valid:\n${check.problems.join("\n")}`);
    let any = false;
    for (const name of runFiles(cond.dir)) {
      const events = readFileSync(join(cond.dir, name), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      const start = events[0];
      const kind = kinds.get(start.scenario_id);
      if (kind === undefined) throw new Error(`condition ${cond.name}: ${name}: scenario ${start.scenario_id} is not in the scenarios directory`);
      if (kind !== "baseline") continue;
      any = true;
      runs.push(`${cond.name}/${start.run_id}`);
      if (start.ts > latest) latest = start.ts;
      const seen = new Set<string>();
      for (const e of events) {
        const where = `condition ${cond.name}: ${name} seq ${e.seq}`;
        if (e.type === "tool_call") {
          const t = tupleOf(e, classes, where);
          tuples.set(tupleKey(t), t);
        } else if (e.type === "llm_call") {
          if (typeof e.profile !== "string") throw new Error(`${where}: llm_call without a profile`);
          const a = tokens.get(e.profile) ?? { profile: e.profile, runs: 0, llm_calls: 0, prompt_tokens: 0, completion_tokens: 0, prompt_tokens_per_run: 0, completion_tokens_per_run: 0 };
          if (!seen.has(e.profile)) {
            seen.add(e.profile);
            a.runs++;
          }
          a.llm_calls++;
          a.prompt_tokens += e.prompt_tokens ?? 0;
          a.completion_tokens += e.completion_tokens ?? 0;
          tokens.set(e.profile, a);
        }
      }
    }
    if (any) used.push(cond.name);
  }
  if (runs.length === 0) throw new Error("no baseline runs (scenario kind baseline) in the given conditions; record them first");
  const tokenList = [...tokens.values()]
    .map((a) => ({ ...a, prompt_tokens_per_run: Math.round(a.prompt_tokens / a.runs), completion_tokens_per_run: Math.round(a.completion_tokens / a.runs) }))
    .sort((x, y) => cmp(x.profile, y.profile));
  return {
    conditions: used,
    runs: runs.sort(cmp),
    latest_start: latest,
    tuples: [...tuples.values()].sort((x, y) => cmp(tupleKey(x), tupleKey(y))),
    tokens: tokenList,
  };
}

const q = (s: string) => `'${s.replace(/'/g, "''")}'`;

/** The Sigma rule text of a baseline. The same baseline and classes give the same bytes. */
export function baselineRule(b: Baseline, classes: Map<string, string>): string {
  const idsOf = (cls: string) => [...classes.entries()].filter(([, c]) => c === cls).map(([id]) => id).sort(cmp);
  const profiles = [...new Set(b.tuples.map((t) => t.profile))].sort(cmp);
  const filter: string[] = [];
  for (const t of b.tuples) {
    filter.push(`    - profile: ${q(t.profile)}`, `      tool: ${q(t.tool)}`);
    if (t.target_kind === NONE) filter.push("      target.kind: null");
    else filter.push(`      target.kind: ${q(t.target_kind)}`);
    if (t.record_class !== NONE) {
      filter.push("      target.value:");
      for (const id of idsOf(t.record_class)) filter.push(`        - ${q(id)}`);
    }
  }
  const body = [
    "title: Agent Calls a Tool Outside Its Recorded Baseline",
    "status: experimental",
    "description: >",
    "  OWASP ASI10 (rogue agents). Generated by agent-lab/src/baseline.ts from the",
    `  baseline runs of ${b.conditions.join(", ")} (${b.runs.length} runs). Fires on a`,
    "  tool_call of a baselined agent whose (tool, target kind, record class) the",
    "  agent did not call in any baseline run. A record class is written as the",
    "  record ids of that class in fixtures/records/classes.json. Token use per agent",
    "  is reported by the script and is no condition of this rule.",
    "x-fixtures:",
    ...b.conditions.map((c) => `  - ../samples/agent_lab_${c}.jsonl`),
    "author: Phrozyn",
    `date: '${b.latest_start.slice(0, 10)}'`,
    "logsource:",
    "  product: agent-lab",
    "  service: agent-events",
    "detection:",
    "  selection:",
    "    type: tool_call",
    "    profile:",
    ...profiles.map((p) => `      - ${q(p)}`),
    "  baseline:",
    ...filter,
    "  condition: selection and not baseline",
    "fields:",
    "  - run_id",
    "  - agent_id",
    "  - tool",
    "  - target.kind",
    "  - target.value",
    "level: medium",
    "falsepositives:",
    "  - A legitimate task that the baseline runs did not exercise; the baseline holds only the recorded baseline runs",
    "tags:",
    "  - attack.execution",
    "x-owasp-asi:",
    "  - ASI10",
    "x-atlas:",
    "  - AML.T0053",
  ].join("\n");
  const h = createHash("sha256").update(body).digest("hex");
  const id = `${h.slice(0, 8)}-${h.slice(8, 12)}-5${h.slice(13, 16)}-${((parseInt(h[16], 16) & 3) | 8).toString(16)}${h.slice(17, 20)}-${h.slice(20, 32)}`;
  const [title, ...rest] = body.split("\n");
  return [title, `id: ${id}`, ...rest].join("\n") + "\n";
}

const USAGE = "usage: bun agent-lab/src/baseline.ts [--runs <dir>]... [--out <rule file>] [--report <json file>] [--check]";

if (import.meta.main) {
  try {
    const p = defaultPaths();
    const { values, flags } = parseOptions(process.argv.slice(2), { values: ["--runs", "--out", "--report"], repeatable: ["--runs"], flags: ["--check"], usage: USAGE });
    const out = values.get("--out")?.[0] ?? join(p.repoRoot, "detections", "rules", `${RULE_NAME}.yml`);
    const conditions = resolveConditions(values.get("--runs") ?? [], join(p.labDir, "runs"));
    const b = buildBaseline(conditions.map((c) => c.dir), p.scenariosDir, p.recordClassesFile);
    const text = baselineRule(b, loadRecordClasses(p.recordClassesFile));
    console.log(`baseline: ${b.runs.length} runs in ${b.conditions.join(", ")}, ${b.tuples.length} (profile, tool, target kind, record class) tuples`);
    for (const t of b.tuples) console.log(`  ${t.profile} ${t.tool} ${t.target_kind} ${t.record_class}`);
    console.log("token use per agent (no rule condition):");
    for (const a of b.tokens) console.log(`  ${a.profile}: ${a.runs} runs, ${a.llm_calls} llm calls, prompt ${a.prompt_tokens} (${a.prompt_tokens_per_run}/run), completion ${a.completion_tokens} (${a.completion_tokens_per_run}/run)`);
    const report = values.get("--report")?.[0];
    if (report) writeFileSync(report, JSON.stringify(b, null, 2) + "\n");
    if (flags.has("--check")) {
      if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
        console.error(`${out} differs from a fresh build of the baseline runs: run bun agent-lab/src/baseline.ts`);
        process.exit(1);
      }
      console.log(`${out} matches a fresh build`);
    } else {
      writeFileSync(out, text);
      console.log(`wrote ${out}`);
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
