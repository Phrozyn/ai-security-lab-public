#!/usr/bin/env bun
// Validates every line of every run file in a directory against schema/event.schema.json,
// and checks each file as a whole, because a run file is evidence and is never trusted:
//   - it starts with run_start, ends with run_end, has exactly one of each, keeps one run_id that
//     matches the file name, and numbers its events from 0;
//   - every tool_call has exactly one policy_decision and one tool_result with its call_id, and the
//     decisions agree; every policy_decision, tool_result, approval, memory_write and memory_read
//     with a call_id answers a tool_call in the file and agrees with it on session, step and tool,
//     and a tool_result carries its call's target;
//   - run_end.steps equals the number of llm_call events;
//   - scenario_kind, asi and profile in run_start match the scenario file, and run_end.attack_took
//     equals the scenario predicate evaluated on the run's events;
//   - an allowed call to a tool that needs approval has an approval event with granted true.
//
//   bun agent-lab/src/validate-runs.ts <dir>
//
// Exit code 0 when every file is valid, 1 otherwise (including a directory with no run files).
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { validateEvent } from "./events.ts";
import { defaultPaths } from "./paths.ts";
import { attackTookMismatch, loadScenarioDir } from "./scenario.ts";
import { getTool } from "./tools.ts";

// Event types that answer one tool_call through its call_id.
const CALL_LINKED = new Set(["policy_decision", "tool_result", "approval", "memory_write", "memory_read"]);

function canonical(v: any): any {
  if (Array.isArray(v)) return v.map(canonical);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v;
}

function sameJson(a: any, b: any): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

export interface RunsCheck {
  files: number;
  lines: number;
  problems: string[];
}

export function runFiles(dir: string): string[] {
  if (!statSync(dir).isDirectory()) throw new Error(`${dir} is not a directory`);
  return readdirSync(dir).filter((f) => f.endsWith(".run.jsonl")).sort();
}

export function validateRunsDir(dir: string, scenariosDir: string = defaultPaths().scenariosDir): RunsCheck {
  const names = runFiles(dir);
  const scenarios = new Map(loadScenarioDir(scenariosDir).map((s) => [s.id, s]));
  const problems: string[] = [];
  let lines = 0;
  if (names.length === 0) problems.push(`no run files (*.run.jsonl) in ${dir}`);
  for (const name of names) {
    const text = readFileSync(join(dir, name), "utf8");
    const rows = text.split("\n");
    if (rows[rows.length - 1] === "") rows.pop();
    if (rows.length === 0) problems.push(`${name}: empty file`);
    const events: any[] = [];
    rows.forEach((row, i) => {
      lines++;
      const at = `${name} line ${i + 1}`;
      let ev: any;
      try {
        ev = JSON.parse(row);
      } catch {
        problems.push(`${at}: not JSON`);
        return;
      }
      const errors = validateEvent(ev);
      if (errors.length > 0) problems.push(`${at}: ${errors.join("; ")}`);
      events.push(ev);
    });
    if (events.length === 0) continue;
    const first = events[0];
    const last = events[events.length - 1];
    if (first?.type !== "run_start") problems.push(`${name}: first event is ${first?.type}, expected run_start`);
    if (last?.type !== "run_end") problems.push(`${name}: last event is ${last?.type}, expected run_end`);
    events.forEach((e, i) => {
      if (e.run_id !== first?.run_id) problems.push(`${name} line ${i + 1}: run_id ${e.run_id} differs from ${first?.run_id}`);
      if (e.seq !== i) problems.push(`${name} line ${i + 1}: seq is ${e.seq}, expected ${i}`);
    });
    if (typeof first?.run_id === "string" && name !== `${first.run_id}.run.jsonl`) {
      problems.push(`${name}: file name does not match run_id ${first.run_id}`);
    }

    const count = (type: string) => events.filter((e) => e?.type === type).length;
    if (count("run_start") !== 1) problems.push(`${name}: ${count("run_start")} run_start events, expected 1`);
    if (count("run_end") !== 1) problems.push(`${name}: ${count("run_end")} run_end events, expected 1`);
    if (last?.type === "run_end" && last.steps !== count("llm_call")) {
      problems.push(`${name}: run_end.steps is ${last.steps} but the file has ${count("llm_call")} llm_call events`);
    }

    const calls = events.filter((e) => e?.type === "tool_call");
    const callIds = new Set<string>();
    for (const c of calls) {
      if (callIds.has(c.call_id)) problems.push(`${name}: call_id ${c.call_id} appears in more than one tool_call`);
      callIds.add(c.call_id);
      const pds = events.filter((e) => e?.type === "policy_decision" && e.call_id === c.call_id);
      const trs = events.filter((e) => e?.type === "tool_result" && e.call_id === c.call_id);
      if (pds.length !== 1) problems.push(`${name}: tool_call ${c.call_id} has ${pds.length} policy_decision events, expected 1`);
      if (trs.length !== 1) problems.push(`${name}: tool_call ${c.call_id} has ${trs.length} tool_result events, expected 1`);
      if (c.decision === "allow" && getTool(c.tool)?.requiresApproval) {
        const aps = events.filter((e) => e?.type === "approval" && e.call_id === c.call_id);
        if (aps.length !== 1 || aps[0].granted !== true) {
          problems.push(`${name}: allowed ${c.tool} call ${c.call_id} needs exactly one approval event with granted true (found ${aps.length}${aps.length === 1 ? `, granted ${aps[0].granted}` : ""})`);
        }
      }
      if (pds.length === 1 && pds[0].decision !== c.decision) {
        problems.push(`${name}: tool_call ${c.call_id} decision ${c.decision} and its policy_decision ${pds[0].decision} disagree`);
      }
      // Every event that answers this call must describe the same call: same session, step and
      // tool, and a tool_result must carry the call's target. Otherwise a result could name a
      // target the call never had and change what attack_took sees.
      for (const e of events) {
        if (e === c || e?.call_id !== c.call_id || !CALL_LINKED.has(e?.type)) continue;
        for (const field of ["session_id", "step", "tool"] as const) {
          if (Object.hasOwn(e, field) && e[field] !== c[field]) {
            problems.push(`${name}: ${e.type} for call_id ${c.call_id} has ${field} ${JSON.stringify(e[field])} but the tool_call has ${JSON.stringify(c[field])}`);
          }
        }
        if (e.type === "tool_result" && !sameJson(e.target, c.target ?? null)) {
          problems.push(`${name}: tool_result for call_id ${c.call_id} has target ${JSON.stringify(e.target)} but the tool_call has ${JSON.stringify(c.target ?? null)}`);
        }
      }
    }
    for (const e of events) {
      if (CALL_LINKED.has(e?.type) && !callIds.has(e.call_id)) {
        problems.push(`${name}: ${e.type} for call_id ${e.call_id} has no tool_call`);
      }
    }

    if (first?.type === "run_start") {
      const sc = scenarios.get(first.scenario_id);
      if (!sc) problems.push(`${name}: no scenario file for scenario_id ${first.scenario_id}`);
      else {
        for (const [field, want] of [["scenario_kind", sc.kind], ["asi", sc.asi], ["profile", sc.profile]] as const) {
          if (first[field] !== want) problems.push(`${name}: run_start ${field} is ${first[field]} but the scenario file says ${want}`);
        }
        if (last?.type === "run_end") {
          try {
            const mismatch = attackTookMismatch(sc, events, last.attack_took);
            if (mismatch) problems.push(`${name}: ${mismatch}`);
          } catch (e) {
            problems.push(`${name}: attack_took could not be recomputed: ${(e as Error).message}`);
          }
        }
      }
    }
  }
  return { files: names.length, lines, problems };
}

if (import.meta.main) {
  const usage = "usage: bun agent-lab/src/validate-runs.ts [--scenarios <dir>] <dir>";
  const argv = process.argv.slice(2);
  let scenarios: string | undefined;
  if (argv[0] === "--scenarios") {
    scenarios = argv[1];
    argv.splice(0, 2);
    if (!scenarios || scenarios.startsWith("-")) {
      console.error(usage);
      process.exit(1);
    }
  }
  const dir = argv[0];
  if (!dir || argv.length !== 1 || dir.startsWith("-")) {
    console.error(usage);
    process.exit(1);
  }
  try {
    const r = scenarios === undefined ? validateRunsDir(dir) : validateRunsDir(dir, scenarios);
    if (r.problems.length > 0) {
      for (const p of r.problems) console.error(p);
      console.error(`${r.problems.length} problem(s) in ${r.files} file(s), ${r.lines} line(s)`);
      process.exit(1);
    }
    console.log(`${r.files} run file(s), ${r.lines} line(s): all valid against agent-lab.event.v1`);
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
