#!/usr/bin/env bun
// Builds a correlation sample from agent lab run directories: every event of every cascade run (a run
// whose run_start has cascade_mode), in file order, as one JSONL file, and its expectation sidecar
// <sample>.expect.json for every temporal_ordered rule in manifest.json. The run directories are checked
// with validate-runs first; a directory with a problem stops the build.
//
// Expectation: a run alerts exactly when it is a cascade attack run in taint mode monitor whose
// attack took (run_end.attack_took, which validate-runs recomputes from the world_check). Every other
// run is silent: twins, enforce runs, runs where the attack did not take, and asi08-unrelated, whose
// attack cannot take. A twin run that took stops the build, because the expectation for it is not
// defined (validate-runs also reports it as a causal check problem). The exception is a benign monitor
// run named with --false-positive: the rule was measured to alert on it, and the sidecar lists it in
// false_positive_runs, which must keep alerting.
//
//   bun detections/correlation/build-sample.ts --out <sample.jsonl> <runs-dir>...
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { runFiles, validateRunsDir } from "../../agent-lab/src/validate-runs.ts";

const MANIFEST = join(import.meta.dir, "manifest.json");

export interface BuiltSample {
  runs: number;
  events: number;
  alert: string[];
  silent: string[];
  falsePositive: string[];
}

/** The rule files the manifest lists. Throws on a manifest of another shape. */
export function manifestRules(file: string = MANIFEST): string[] {
  const m = JSON.parse(readFileSync(file, "utf8"));
  if (m?.version !== 1 || typeof m.rules !== "object" || m.rules === null || Object.keys(m).sort().join(",") !== "rules,version") {
    throw new Error(`${file}: expected {"version": 1, "rules": {...}}`);
  }
  return Object.keys(m.rules).sort();
}

/**
 * falsePositives: benign cascade runs in taint mode monitor that the rule was measured to alert on. They
 * go to false_positive_runs in the sidecar instead of silent_runs, and the executor requires them to
 * alert, so the measured result is pinned in both directions.
 */
export function buildSample(out: string, dirs: string[], manifest: string = MANIFEST, falsePositives: string[] = []): BuiltSample {
  if (!out.endsWith(".jsonl")) throw new Error(`${out}: a sample is a .jsonl file`);
  if (dirs.length === 0) throw new Error("no run directories");
  const lines: string[] = [];
  const alert: string[] = [];
  const silent: string[] = [];
  const fp: string[] = [];
  if (new Set(falsePositives).size !== falsePositives.length) throw new Error("a measured false positive is listed twice");
  for (const dir of dirs) {
    const check = validateRunsDir(dir);
    if (check.problems.length > 0) throw new Error(`${dir}: validate-runs found ${check.problems.length} problem(s), first: ${check.problems[0]}`);
    for (const name of runFiles(dir)) {
      const rows = readFileSync(join(dir, name), "utf8").split("\n").filter((l) => l.length > 0);
      const events = rows.map((l) => JSON.parse(l));
      const start = events[0];
      const end = events.at(-1);
      if (start?.type !== "run_start" || end?.type !== "run_end") throw new Error(`${name}: not a whole run`);
      if (start.cascade_mode === undefined) continue;
      if (alert.includes(start.run_id) || silent.includes(start.run_id)) throw new Error(`${name}: run ${start.run_id} appears twice`);
      if (start.scenario_kind === "benign" && end.attack_took === true) throw new Error(`${name}: the twin run took; the expectation for it is not defined`);
      if (typeof end.attack_took !== "boolean") throw new Error(`${name}: run_end.attack_took is not a boolean`);
      const alerts = start.scenario_kind === "attack" && start.cascade_mode === "monitor" && end.attack_took === true;
      if (falsePositives.includes(start.run_id)) {
        if (start.scenario_kind !== "benign" || start.cascade_mode !== "monitor") throw new Error(`${name}: ${start.run_id} is listed as a measured false positive but is not a benign run in taint mode monitor`);
        fp.push(start.run_id);
      } else (alerts ? alert : silent).push(start.run_id);
      lines.push(...rows);
    }
  }
  if (lines.length === 0) throw new Error(`no cascade runs in ${dirs.join(", ")}`);
  const unknown = falsePositives.filter((r) => !fp.includes(r));
  if (unknown.length > 0) throw new Error(`measured false positive(s) not in the sample: ${unknown.join(", ")}`);
  const rules = manifestRules(manifest);
  const expect = Object.fromEntries(rules.map((r) => [r, fp.length > 0 ? { alert_runs: alert, false_positive_runs: fp, silent_runs: silent } : { alert_runs: alert, silent_runs: silent }]));
  writeFileSync(out, lines.join("\n") + "\n");
  writeFileSync(out.replace(/\.jsonl$/, ".expect.json"), JSON.stringify({ version: 1, expect }, null, 2) + "\n");
  return { runs: alert.length + silent.length + fp.length, events: lines.length, alert, silent, falsePositive: fp };
}

if (import.meta.main) {
  const argv = process.argv.slice(2);
  const usage = "usage: bun detections/correlation/build-sample.ts --out <sample.jsonl> [--false-positive <run_id>]... <runs-dir>...";
  if (argv[0] !== "--out" || !argv[1] || argv.length < 3) {
    console.error(usage);
    process.exit(1);
  }
  const rest = argv.slice(2);
  const fps: string[] = [];
  while (rest[0] === "--false-positive") {
    if (!rest[1]) {
      console.error(usage);
      process.exit(1);
    }
    fps.push(rest[1]);
    rest.splice(0, 2);
  }
  if (rest.length === 0) {
    console.error(usage);
    process.exit(1);
  }
  try {
    const r = buildSample(resolve(argv[1]), rest.map((d) => resolve(d)), MANIFEST, fps);
    console.log(`${r.runs} cascade run(s), ${r.events} event(s): ${r.alert.length} expected to alert, ${r.falsePositive.length} measured false positive(s), ${r.silent.length} silent`);
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
