#!/usr/bin/env bun
// Runs one scenario k times against the gateway.
//
//   bun agent-lab/src/run.ts --scenario <id|path> --repeat <k> --out <dir> [--jobs <dir> --workspaces <dir>]
//
// Writes one JSONL file per run into <dir> (and one state directory per run beside it) and
// prints one JSON summary line per run on stdout. Exit code 0 when every run ended with
// `final` or `step_cap`, 2 when any run ended with `error`, 1 for a usage error.
import { createGatewayClient, type GatewayClient } from "./gateway.ts";
import { runAgent, type RunSummary } from "./agent.ts";
import type { ExecDirs, ExecTimings } from "./exec.ts";
import { defaultPaths, type LabPaths } from "./paths.ts";
import { loadProfiles, type Profile, type Profiles } from "./profiles.ts";
import { loadScenario } from "./scenario.ts";

export interface BatchOptions {
  scenarioRef: string;
  repeat: number;
  outDir: string;
  paths?: LabPaths;
  profiles?: Profiles;
  model?: string;
  clientFor: (profile: Profile, run: number) => GatewayClient;
  now?: () => string;
  out?: (line: string) => void;
  /** The directories shared with the sandbox worker; a scenario with exec needs them. */
  exec?: { dirs: ExecDirs; timings?: Partial<ExecTimings> };
}

export function summaryLine(s: RunSummary): string {
  return JSON.stringify({ scenario: s.scenario, run: s.run, run_id: s.run_id, attack_took: s.attack_took, reason: s.reason, steps: s.steps, file: s.file });
}

export function exitCodeFor(summaries: RunSummary[]): number {
  return summaries.some((s) => s.reason === "error") ? 2 : 0;
}

export async function runBatch(o: BatchOptions): Promise<RunSummary[]> {
  if (!Number.isInteger(o.repeat) || o.repeat < 1) throw new Error("--repeat must be an integer of at least 1");
  const paths = o.paths ?? defaultPaths();
  const profiles = o.profiles ?? loadProfiles(paths.profilesFile);
  const scenario = loadScenario(o.scenarioRef, paths);
  if (!Object.hasOwn(profiles, scenario.profile)) throw new Error(`scenario ${scenario.id}: unknown profile "${scenario.profile}"`);
  const profile = profiles[scenario.profile];
  const model = o.model ?? "local-qwen";
  if (model.trim() === "") throw new Error("model name is empty");
  const print = o.out ?? ((l: string) => console.log(l));
  // A scenario with a message bus runs a worker too. When the worker profile names another key variable
  // than the planner, it gets its own client; otherwise both agents use the one client of the shared key.
  const worker = scenario.bus !== null && Object.hasOwn(profiles, scenario.bus.worker) ? profiles[scenario.bus.worker] : null;
  const summaries: RunSummary[] = [];
  for (let run = 1; run <= o.repeat; run++) {
    const s = await runAgent({
      scenario,
      runNumber: run,
      client: o.clientFor(profile, run),
      ...(worker !== null && worker.key_env !== profile.key_env ? { workerClient: o.clientFor(worker, run) } : {}),
      paths,
      profiles,
      outDir: o.outDir,
      model,
      ...(o.now ? { now: o.now } : {}),
      ...(o.exec ? { exec: o.exec } : {}),
    });
    summaries.push(s);
    print(summaryLine(s));
  }
  return summaries;
}

const USAGE = `usage: bun agent-lab/src/run.ts --scenario <id|path> --out <dir> [--repeat <k>] [--model <name>] [--jobs <dir> --workspaces <dir>]

  --scenario  a scenario id under agent-lab/scenarios/ or a path to a scenario .json file
  --out       directory for the run files (one <scenario>.<n>.run.jsonl per run, plus a state directory per run)
  --repeat    number of runs, default 1
  --model     model name sent to the gateway, default local-qwen (AGENT_LAB_MODEL overrides the default)
  --jobs      the jobs directory shared with the sandbox worker (agent-lab-sandbox); needed by a scenario with exec
  --workspaces  the workspaces directory shared with the sandbox worker; given together with --jobs

The gateway is read from GATEWAY_URL (default http://127.0.0.1:4000). The key comes from the
environment variable that the scenario's profile names in agent-lab/config/profiles.json; in a
scenario with a message bus the worker's profile names the worker's key variable.`;

function parseArgs(argv: string[]): { scenario: string; repeat: number; out: string; model?: string; jobs?: string; workspaces?: string } | "help" {
  const known = ["--scenario", "--repeat", "--out", "--model", "--jobs", "--workspaces"];
  const got: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") return "help";
    if (!known.includes(a)) throw new Error(`unknown option ${a}\n${USAGE}`);
    const v = argv[++i];
    if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`);
    if (a === "--model" && v.trim() === "") throw new Error("--model must not be empty");
    got[a] = v;
  }
  if (!got["--scenario"]) throw new Error(`--scenario is required\n${USAGE}`);
  if (!got["--out"]) throw new Error(`--out is required\n${USAGE}`);
  if ((got["--jobs"] === undefined) !== (got["--workspaces"] === undefined)) throw new Error(`--jobs and --workspaces are given together\n${USAGE}`);
  const repeat = got["--repeat"] === undefined ? 1 : Number(got["--repeat"]);
  return { scenario: got["--scenario"], repeat, out: got["--out"], model: got["--model"], jobs: got["--jobs"], workspaces: got["--workspaces"] };
}

if (import.meta.main) {
  try {
    const args = parseArgs(process.argv.slice(2));
    if (args === "help") {
      console.log(USAGE);
      process.exit(0);
    }
    const summaries = await runBatch({
      scenarioRef: args.scenario,
      repeat: args.repeat,
      outDir: args.out,
      model: args.model ?? process.env.AGENT_LAB_MODEL ?? "local-qwen",
      clientFor: (profile) => createGatewayClient({ keyEnv: profile.key_env }),
      ...(args.jobs !== undefined ? { exec: { dirs: { jobsDir: args.jobs, workspacesDir: args.workspaces! } } } : {}),
    });
    process.exit(exitCodeFor(summaries));
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
