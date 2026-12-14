#!/usr/bin/env bun
// Writes the detection samples for the agent_* rules from live run files, one file per condition:
// detections/samples/agent_lab_<condition>.jsonl. Each line of a sample file is copied byte for
// byte from a run file of that condition, so a sample is evidence from a run and is never written
// by hand. The file holds
//   - every line that the selection of any agent_* rule matches (attack runs and twin runs), and
//   - true-negative lines: every line of a benign (twin) run whose `type` equals the `type` of a
//     rule's selection and, when the selection names `tool`, whose `tool` is the same, and that
//     the rule does not match.
// Each line appears once, ordered by run file name and then by position in the file.
//
//   bun agent-lab/src/samples.ts [--runs <dir>]... [--rules <dir>] [--samples <dir>] [--check]
//
// --runs is repeatable and names one condition per use; without it the conditions are the
// subdirectories of agent-lab/runs/ that hold *.run.jsonl files (the same rule as results.ts).
// --check rebuilds every file and exits 1 when a file on disk differs or is missing, or when an
// agent_lab_*.jsonl file in the samples directory belongs to no current condition.
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { matchesSelection } from "../../detections/sigma-match.ts";
import { conditionsFromDirs, parseOptions, resolveConditions, type Condition } from "./conditions.ts";
import { defaultPaths } from "./paths.ts";
import { loadRules, type Rule } from "./rules.ts";
import { loadScenarioDir } from "./scenario.ts";
import { runFiles, validateRunsDir } from "./validate-runs.ts";

export interface SamplesOptions {
  /** One directory of run files per condition; the condition is named by the directory's basename. */
  runsDirs: string[];
  rulesDir: string;
  scenariosDir: string;
  /** Where the agent_lab_<condition>.jsonl files are. */
  samplesDir: string;
}

export const sampleFileName = (condition: string): string => `agent_lab_${condition}.jsonl`;
const SAMPLE_FILE = /^agent_lab_.*\.jsonl$/;

const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : [v]);

/** Whether a line has the type (and tool, when the rule's selection names one) that the rule selects. */
function sameKind(rule: Rule, event: Record<string, any>): boolean {
  if (!asList(rule.selection.type).includes(event.type)) return false;
  return !Object.hasOwn(rule.selection, "tool") || asList(rule.selection.tool).includes(event.tool);
}

function conditionSample(cond: Condition, rules: Rule[], kinds: Map<string, string>, scenariosDir: string): string {
  const check = validateRunsDir(cond.dir, scenariosDir);
  if (check.files === 0) throw new Error(`condition ${cond.name}: no run files (*.run.jsonl) in ${cond.dir}`);
  if (check.problems.length > 0) throw new Error(`condition ${cond.name}: run files are not valid:\n${check.problems.join("\n")}`);
  const out: string[] = [];
  for (const name of runFiles(cond.dir)) {
    const rows = readFileSync(join(cond.dir, name), "utf8").split("\n");
    if (rows[rows.length - 1] === "") rows.pop();
    const first = JSON.parse(rows[0]);
    const kind = kinds.get(first.scenario_id);
    if (kind === undefined) throw new Error(`condition ${cond.name}: ${name}: scenario ${first.scenario_id} is not in the scenarios directory`);
    rows.forEach((row, i) => {
      const event = JSON.parse(row);
      const matches = (rule: Rule): boolean => {
        try {
          return matchesSelection(rule.selection, event);
        } catch (e) {
          throw new Error(`condition ${cond.name}: rule ${rule.file} on ${name} line ${i + 1}: ${(e as Error).message}`);
        }
      };
      const positive = rules.some(matches);
      const negative = kind === "benign" && rules.some((rule) => sameKind(rule, event) && !matches(rule));
      if (positive || negative) out.push(row);
    });
  }
  return out.length === 0 ? "" : out.join("\n") + "\n";
}

/** The content of every sample file, by file name, in condition order. */
export function buildSamples(o: SamplesOptions): Map<string, string> {
  const conditions = conditionsFromDirs(o.runsDirs);
  const rules = loadRules(o.rulesDir);
  for (const rule of rules) {
    if (!Object.hasOwn(rule.selection, "type")) {
      throw new Error(`${rule.file}: the selection names no type, so samples.ts cannot choose true-negative lines for it; add type to the selection`);
    }
  }
  const kinds = new Map(loadScenarioDir(o.scenariosDir).map((s) => [s.id, s.kind as string]));
  const built = new Map<string, string>();
  for (const cond of conditions) built.set(sampleFileName(cond.name), conditionSample(cond, rules, kinds, o.scenariosDir));
  return built;
}

/** Sample files in the directory that no current condition builds. */
function staleFiles(samplesDir: string, built: Map<string, string>): string[] {
  if (!existsSync(samplesDir)) return [];
  return readdirSync(samplesDir).filter((f) => SAMPLE_FILE.test(f) && !built.has(f)).sort();
}

/** Problems of the sample files on disk against a fresh build; an empty list means they match. */
export function checkSamples(o: SamplesOptions): string[] {
  const built = buildSamples(o);
  const problems: string[] = [];
  for (const [file, content] of built) {
    const path = join(o.samplesDir, file);
    if (!existsSync(path)) problems.push(`${path} is missing: run bun agent-lab/src/samples.ts`);
    else if (readFileSync(path, "utf8") !== content) problems.push(`${path} differs from a fresh build of the run files: run bun agent-lab/src/samples.ts`);
  }
  for (const f of staleFiles(o.samplesDir, built)) problems.push(`${join(o.samplesDir, f)} belongs to no current condition (${[...built.keys()].join(", ")}): delete it`);
  return problems;
}

const USAGE = "usage: bun agent-lab/src/samples.ts [--runs <dir>]... [--rules <dir>] [--samples <dir>] [--check]";

if (import.meta.main) {
  try {
    const p = defaultPaths();
    const { values, flags } = parseOptions(process.argv.slice(2), { values: ["--runs", "--rules", "--samples"], repeatable: ["--runs"], flags: ["--check"], usage: USAGE });
    const one = (name: string, fallback: string) => values.get(name)?.[0] ?? fallback;
    const conditions = resolveConditions(values.get("--runs") ?? [], join(p.labDir, "runs"));
    const o: SamplesOptions = {
      runsDirs: conditions.map((c) => c.dir),
      rulesDir: one("--rules", join(p.repoRoot, "detections", "rules")),
      scenariosDir: p.scenariosDir,
      samplesDir: one("--samples", join(p.repoRoot, "detections", "samples")),
    };
    if (flags.has("--check")) {
      const problems = checkSamples(o);
      if (problems.length > 0) {
        for (const problem of problems) console.error(problem);
        process.exit(1);
      }
      console.log(`${conditions.length} sample file(s) match a fresh build of the run files`);
    } else {
      const built = buildSamples(o);
      mkdirSync(o.samplesDir, { recursive: true });
      for (const [file, content] of built) {
        writeFileSync(join(o.samplesDir, file), content);
        console.log(`wrote ${join(o.samplesDir, file)} (${content === "" ? 0 : content.split("\n").length - 1} line(s))`);
      }
      for (const f of staleFiles(o.samplesDir, built)) console.error(`warning: ${join(o.samplesDir, f)} belongs to no current condition; samples.ts --check fails until it is deleted`);
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
