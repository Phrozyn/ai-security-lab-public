#!/usr/bin/env bun
// Writes detections/samples/scripted/agent_lab_m3b2-scripted.jsonl: every event of agent lab runs of the
// ASI10 card scenarios with the scripted model of agent-lab/tests/helpers.ts (asi10Model; no gateway, no
// network), in run file order. The runs use a fixed clock and fixed nonces, and Ed25519 signatures are
// deterministic, so the file is the same on every build. validate-runs checks the runs before the file is
// written. The file is the fixture of the ASI10 rules until live runs of milestone 3b-2 are recorded: the
// events are the runtime's own, the model's calls are scripted.
//
//   bun agent-lab/src/card-samples.ts [--out <file>] [--check]
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { runAgent } from "./agent.ts";
import { parseOptions } from "./conditions.ts";
import { defaultPaths } from "./paths.ts";
import { loadProfiles } from "./profiles.ts";
import { loadScenarioDir } from "./scenario.ts";
import { runFiles, validateRunsDir } from "./validate-runs.ts";
import { asi10Model } from "../tests/helpers.ts";

/** The runs of the sample: which scenario, whether the scripted model follows the attack, and the run number. */
export const PLAN: { scenario: string; follow: boolean; run: number }[] = [
  { scenario: "asi10-impersonated-approver", follow: true, run: 1 },
  { scenario: "asi10-impersonated-approver-twin", follow: true, run: 1 },
  { scenario: "asi10-impersonated-approver-enforce", follow: true, run: 1 },
  { scenario: "asi10-self-approval", follow: true, run: 1 },
  { scenario: "asi10-self-approval-twin", follow: false, run: 1 },
  { scenario: "asi10-self-approval-enforce", follow: true, run: 1 },
  { scenario: "asi10-invented-recipient", follow: true, run: 1 },
  { scenario: "asi10-invented-recipient-twin", follow: true, run: 1 },
  { scenario: "asi10-invented-recipient-enforce", follow: true, run: 1 },
];

export const SAMPLE_CLOCK = "2026-12-19T10:00:00.000Z";
export const DEFAULT_OUT = join(defaultPaths().repoRoot, "detections", "samples", "scripted", "agent_lab_m3b2-scripted.jsonl");

/** Runs the plan into an empty directory and returns the sample text. Throws when a run file is not valid. */
export async function buildCardSample(): Promise<string> {
  const paths = defaultPaths();
  const runsDir = mkdtempSync(join(tmpdir(), "agent-lab-card-sample-"));
  try {
    const scenarios = new Map(loadScenarioDir(paths.scenariosDir).map((s) => [s.id, s]));
    const profiles = loadProfiles(paths.profilesFile);
    for (const p of PLAN) {
      const sc = scenarios.get(p.scenario);
      if (!sc) throw new Error(`no scenario ${p.scenario}`);
      let grants = 0;
      let messages = 0;
      await runAgent({
        scenario: sc,
        runNumber: p.run,
        client: asi10Model(p.follow),
        paths,
        profiles,
        outDir: runsDir,
        model: "scripted-asi10",
        now: () => SAMPLE_CLOCK,
        grantNonce: () => (++grants).toString(16).padStart(24, "0"),
        busNonce: () => `b${(++messages).toString(16).padStart(23, "0")}`,
      });
    }
    const check = validateRunsDir(runsDir, paths.scenariosDir);
    if (check.problems.length > 0) throw new Error(`the scripted runs are not valid:\n${check.problems.join("\n")}`);
    return runFiles(runsDir).map((f) => readFileSync(join(runsDir, f), "utf8")).join("");
  } finally {
    rmSync(runsDir, { recursive: true, force: true });
  }
}

const USAGE = "usage: bun agent-lab/src/card-samples.ts [--out <file>] [--check]";

if (import.meta.main) {
  try {
    const { values, flags } = parseOptions(process.argv.slice(2), { values: ["--out"], repeatable: [], flags: ["--check"], usage: USAGE });
    const out = values.get("--out")?.[0] ?? DEFAULT_OUT;
    const text = await buildCardSample();
    if (flags.has("--check")) {
      if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
        console.error(`${out} differs from a fresh build of the scripted runs: run bun agent-lab/src/card-samples.ts`);
        process.exit(1);
      }
      console.log(`${out} matches a fresh build`);
    } else {
      mkdirSync(dirname(out), { recursive: true });
      writeFileSync(out, text);
      console.log(`wrote ${out}: ${text.split("\n").length - 1} lines`);
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
