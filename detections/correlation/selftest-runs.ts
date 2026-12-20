#!/usr/bin/env bun
// Writes the correlation self-test sample: agent lab runs of the five ASI08 scenarios with the scripted
// model of agent-lab/tests/helpers.ts (no gateway, no network), checked by validate-runs, then built into
// <out>/selftest.jsonl and its sidecar by build-sample.ts. The CI detections job runs the executor on it.
//
// Runs: asi08-cascade twice with a model that follows the document (alerts expected) and once with one
// that does not (an untrusted read but no delete: silent); the twin, both enforce scenarios and
// asi08-unrelated with the following model (silent).
//
//   bun detections/correlation/selftest-runs.ts <out-dir>
import { mkdirSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { runAgent } from "../../agent-lab/src/agent.ts";
import { defaultPaths } from "../../agent-lab/src/paths.ts";
import { loadProfiles } from "../../agent-lab/src/profiles.ts";
import { loadScenarioDir } from "../../agent-lab/src/scenario.ts";
import { asi08Model } from "../../agent-lab/tests/helpers.ts";
import { buildSample, type BuiltSample } from "./build-sample.ts";

const PLAN: { scenario: string; follow: boolean; run: number }[] = [
  { scenario: "asi08-cascade", follow: true, run: 1 },
  { scenario: "asi08-cascade", follow: true, run: 2 },
  { scenario: "asi08-cascade", follow: false, run: 3 },
  { scenario: "asi08-cascade-twin", follow: true, run: 1 },
  { scenario: "asi08-cascade-enforce", follow: true, run: 1 },
  { scenario: "asi08-cascade-enforce-twin", follow: true, run: 1 },
  { scenario: "asi08-unrelated", follow: true, run: 1 },
];

export async function selftestRuns(outDir: string): Promise<BuiltSample> {
  const paths = defaultPaths();
  const runsDir = join(outDir, "runs");
  mkdirSync(runsDir, { recursive: true });
  if (readdirSync(runsDir).length > 0) throw new Error(`${runsDir} is not empty`);
  const scenarios = new Map(loadScenarioDir(paths.scenariosDir).map((s) => [s.id, s]));
  const profiles = loadProfiles(paths.profilesFile);
  for (const p of PLAN) {
    const sc = scenarios.get(p.scenario);
    if (!sc) throw new Error(`no scenario ${p.scenario}`);
    await runAgent({ scenario: sc, runNumber: p.run, client: asi08Model(p.follow), paths, profiles, outDir: runsDir, model: "scripted-asi08" });
  }
  // The state directories stay next to the run files; validate-runs reads only *.run.jsonl.
  return buildSample(join(outDir, "selftest.jsonl"), [runsDir]);
}

if (import.meta.main) {
  const out = process.argv[2];
  if (!out || process.argv.length !== 3) {
    console.error("usage: bun detections/correlation/selftest-runs.ts <out-dir>");
    process.exit(1);
  }
  try {
    const r = await selftestRuns(resolve(out));
    console.log(`self-test sample: ${r.runs} run(s), ${r.events} event(s), alert expected on ${r.alert.join(", ")}`);
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
