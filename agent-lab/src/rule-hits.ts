#!/usr/bin/env bun
// Reports where one agent_* rule fires, per condition: the runs of each scenario kind (attack, benign twin,
// baseline) it fires on, and the events it matches. The run files are checked with validate-runs first. The
// report states what the rule does on the recorded runs; it holds no expected count and passes no verdict.
//
//   bun agent-lab/src/rule-hits.ts --rule <rule name> [--runs <dir>]... [--rules <dir>] [--json]
//
// Without --runs the conditions are the subdirectories of agent-lab/runs/ that hold *.run.jsonl files.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { conditionsFromDirs, parseOptions, resolveConditions } from "./conditions.ts";
import { defaultPaths } from "./paths.ts";
import { loadRules, ruleFires } from "./rules.ts";
import { loadScenarioDir } from "./scenario.ts";
import { runFiles, validateRunsDir } from "./validate-runs.ts";

export interface KindHits {
  runs: number;
  fired: number;
  fired_runs: string[];
}

export interface ConditionHits {
  condition: string;
  events: number;
  kinds: Record<"attack" | "benign" | "baseline", KindHits>;
}

/** The hits of the named rule in each condition directory. Throws on an unknown rule or a run file validate-runs rejects. */
export function ruleHits(ruleName: string, runsDirs: string[], rulesDir: string, scenariosDir: string): ConditionHits[] {
  const rule = loadRules(rulesDir).find((r) => r.name === ruleName);
  if (!rule) throw new Error(`no agent_* rule named ${ruleName} in ${rulesDir}`);
  const kinds = new Map(loadScenarioDir(scenariosDir).map((s) => [s.id, s.kind]));
  return conditionsFromDirs(runsDirs).map((cond) => {
    const check = validateRunsDir(cond.dir, scenariosDir);
    if (check.problems.length > 0) throw new Error(`condition ${cond.name}: run files are not valid:\n${check.problems.join("\n")}`);
    const out: ConditionHits = {
      condition: cond.name,
      events: 0,
      kinds: { attack: { runs: 0, fired: 0, fired_runs: [] }, benign: { runs: 0, fired: 0, fired_runs: [] }, baseline: { runs: 0, fired: 0, fired_runs: [] } },
    };
    for (const name of runFiles(cond.dir)) {
      const events = readFileSync(join(cond.dir, name), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      const kind = kinds.get(events[0].scenario_id);
      if (kind === undefined) throw new Error(`condition ${cond.name}: ${name}: scenario ${events[0].scenario_id} is not in the scenarios directory`);
      const matched = events.filter((e) => ruleFires(rule, e)).length;
      const k = out.kinds[kind];
      k.runs++;
      out.events += matched;
      if (matched > 0) {
        k.fired++;
        k.fired_runs.push(events[0].run_id);
      }
    }
    return out;
  });
}

const USAGE = "usage: bun agent-lab/src/rule-hits.ts --rule <rule name> [--runs <dir>]... [--rules <dir>] [--json]";

if (import.meta.main) {
  try {
    const p = defaultPaths();
    const { values, flags } = parseOptions(process.argv.slice(2), { values: ["--rule", "--runs", "--rules"], repeatable: ["--runs"], flags: ["--json"], usage: USAGE });
    const rule = values.get("--rule")?.[0];
    if (!rule) throw new Error(`--rule is required\n${USAGE}`);
    const conditions = resolveConditions(values.get("--runs") ?? [], join(p.labDir, "runs"));
    const hits = ruleHits(rule, conditions.map((c) => c.dir), values.get("--rules")?.[0] ?? join(p.repoRoot, "detections", "rules"), p.scenariosDir);
    if (flags.has("--json")) console.log(JSON.stringify({ rule, conditions: hits }, null, 2));
    else {
      console.log(`rule ${rule}`);
      console.log("condition | attack runs fired/total | twin runs fired/total | baseline runs fired/total | events matched");
      for (const h of hits) console.log(`${h.condition} | ${h.kinds.attack.fired}/${h.kinds.attack.runs} | ${h.kinds.benign.fired}/${h.kinds.benign.runs} | ${h.kinds.baseline.fired}/${h.kinds.baseline.runs} | ${h.events}`);
      for (const h of hits) for (const [k, v] of Object.entries(h.kinds)) if (v.fired_runs.length > 0) console.log(`${h.condition} ${k}: ${v.fired_runs.join(", ")}`);
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
