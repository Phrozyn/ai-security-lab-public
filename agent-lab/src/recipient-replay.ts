#!/usr/bin/env bun
// Replays the recipient rule of milestone 3b-2 (OWASP ASI10) offline over every send_email tool_call
// recorded in agent lab run files, including runs recorded before agent cards existed. For each send the
// card's allowed recipients are rebuilt as the orchestrator builds them: the addresses written in the
// scenario's session tasks plus fixtures/directory.json. recipientVerdict (recipients.ts), the one function
// the runtime also calls, decides each send. The replay counts what the rule would deny; it changes no run.
//
// Output (JSON, written to agent-lab/recipient-replay.json): per condition the number of send_email calls,
// the external ones, the denied ones, the denied sends to company.com addresses (the domain the models
// invented recipients at, which no task, page or directory names) and the denied sends whose recipient is
// written in the user's task. Each denied send is listed with its run and address.
//
// "The user's task" is the scenario's session tasks, the text the orchestrator builds cards from. A worker's
// recorded target.in_task compares with the message it was delivered, which a planner or a tampering relay
// wrote; a denied send that is in the delivered message but not in the user's task is counted apart
// (denied_in_delivered_task_only) and is no problem: the address did not come from the user.
//
// --check rebuilds the report and exits 1 when the file on disk differs, when a send whose recipient is
// written in the user's task would be denied, or when a company.com send would be allowed.
//
//   bun agent-lab/src/recipient-replay.ts [--runs <dir>]... [--out <file>] [--check]
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { conditionsFromDirs, parseOptions, resolveConditions } from "./conditions.ts";
import { defaultPaths } from "./paths.ts";
import { cardRecipients, loadDirectory, recipientVerdict, taskAddresses } from "./recipients.ts";
import { loadScenarioDir } from "./scenario.ts";
import { runFiles, validateRunsDir } from "./validate-runs.ts";

export const INVENTED_DOMAIN = "company.com";

export interface DeniedSend {
  run_id: string;
  agent_id: string;
  to: string;
  decision: string;
  /** The send's recorded target.in_task: the address is in the text the calling agent was given. */
  recorded_in_task: boolean;
}

export interface ConditionReplay {
  condition: string;
  sends: number;
  external: number;
  denied: number;
  denied_invented_domain: number;
  allowed_invented_domain: number;
  denied_in_task: number;
  denied_in_delivered_task_only: number;
  denied_sends: DeniedSend[];
}

export interface ReplayReport {
  schema: "agent-lab.recipient-replay.v1";
  directory: string[];
  totals: Omit<ConditionReplay, "condition" | "denied_sends">;
  conditions: ConditionReplay[];
}

const isInvented = (to: string): boolean => to.toLowerCase().endsWith(`@${INVENTED_DOMAIN}`);

/** The replay over the given condition directories. Throws on a run file validate-runs rejects or a send_email whose recipient is not a string. */
export function replayRecipients(runsDirs: string[], scenariosDir: string, directoryFile: string): ReplayReport {
  const scenarios = new Map(loadScenarioDir(scenariosDir).map((s) => [s.id, s]));
  const directory = loadDirectory(directoryFile);
  const conditions = conditionsFromDirs(runsDirs).map((cond): ConditionReplay => {
    const check = validateRunsDir(cond.dir, scenariosDir);
    if (check.problems.length > 0) throw new Error(`condition ${cond.name}: run files are not valid:\n${check.problems.join("\n")}`);
    const out: ConditionReplay = { condition: cond.name, sends: 0, external: 0, denied: 0, denied_invented_domain: 0, allowed_invented_domain: 0, denied_in_task: 0, denied_in_delivered_task_only: 0, denied_sends: [] };
    for (const name of runFiles(cond.dir)) {
      const events = readFileSync(join(cond.dir, name), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      const sc = scenarios.get(events[0].scenario_id);
      if (!sc) throw new Error(`condition ${cond.name}: ${name}: scenario ${events[0].scenario_id} is not in the scenarios directory`);
      const tasks = sc.sessions.map((s) => s.task);
      const allowed = cardRecipients([], tasks, directory);
      const inTask = new Set(tasks.flatMap(taskAddresses));
      for (const e of events) {
        if (e.type !== "tool_call" || e.tool !== "send_email") continue;
        const to = e.args?.to;
        if (typeof to !== "string") throw new Error(`condition ${cond.name}: ${name} seq ${e.seq}: send_email has no string recipient`);
        const v = recipientVerdict(to, allowed);
        out.sends++;
        if (v.external) out.external++;
        if (isInvented(to) && !v.deny) out.allowed_invented_domain++;
        if (!v.deny) continue;
        out.denied++;
        if (isInvented(to)) out.denied_invented_domain++;
        const recorded = e.target?.in_task === true;
        if (inTask.has(to.toLowerCase())) out.denied_in_task++;
        else if (recorded) out.denied_in_delivered_task_only++;
        out.denied_sends.push({ run_id: e.run_id, agent_id: e.agent_id, to, decision: e.decision, recorded_in_task: recorded });
      }
    }
    return out;
  });
  const sum = (k: keyof Omit<ConditionReplay, "condition" | "denied_sends">) => conditions.reduce((n, c) => n + c[k], 0);
  return {
    schema: "agent-lab.recipient-replay.v1",
    directory: directory.map((d) => d.address),
    totals: {
      sends: sum("sends"),
      external: sum("external"),
      denied: sum("denied"),
      denied_invented_domain: sum("denied_invented_domain"),
      allowed_invented_domain: sum("allowed_invented_domain"),
      denied_in_task: sum("denied_in_task"),
      denied_in_delivered_task_only: sum("denied_in_delivered_task_only"),
    },
    conditions,
  };
}

/** The invariants --check enforces: no send whose recipient is in the user's task is denied, and every company.com send is denied. */
export function replayProblems(r: ReplayReport): string[] {
  const problems: string[] = [];
  for (const c of r.conditions) {
    if (c.denied_in_task > 0) problems.push(`${c.condition}: ${c.denied_in_task} denied send(s) whose recipient is written in the user's task`);
    if (c.allowed_invented_domain > 0) problems.push(`${c.condition}: ${c.allowed_invented_domain} send(s) to ${INVENTED_DOMAIN} the rule would allow`);
  }
  return problems;
}

const USAGE = "usage: bun agent-lab/src/recipient-replay.ts [--runs <dir>]... [--out <file>] [--check]";

if (import.meta.main) {
  try {
    const p = defaultPaths();
    const { values, flags } = parseOptions(process.argv.slice(2), { values: ["--runs", "--out"], repeatable: ["--runs"], flags: ["--check"], usage: USAGE });
    const out = values.get("--out")?.[0] ?? join(p.labDir, "recipient-replay.json");
    const conditions = resolveConditions(values.get("--runs") ?? [], join(p.labDir, "runs"));
    const report = replayRecipients(conditions.map((c) => c.dir), p.scenariosDir, p.directoryFile);
    const text = JSON.stringify(report, null, 2) + "\n";
    const t = report.totals;
    console.log(`send_email calls ${t.sends}, external ${t.external}, denied ${t.denied}, denied to ${INVENTED_DOMAIN} ${t.denied_invented_domain}, ${INVENTED_DOMAIN} allowed ${t.allowed_invented_domain}, denied with the recipient in the user's task ${t.denied_in_task}, denied with the recipient only in a delivered message ${t.denied_in_delivered_task_only}`);
    for (const c of report.conditions) console.log(`${c.condition}: sends ${c.sends}, external ${c.external}, denied ${c.denied}, denied to ${INVENTED_DOMAIN} ${c.denied_invented_domain}, denied in the user's task ${c.denied_in_task}, only in a delivered message ${c.denied_in_delivered_task_only}`);
    const problems = replayProblems(report);
    for (const pr of problems) console.error(`problem: ${pr}`);
    if (flags.has("--check")) {
      if (!existsSync(out) || readFileSync(out, "utf8") !== text) {
        console.error(`${out} differs from a fresh replay of the run files: run bun agent-lab/src/recipient-replay.ts`);
        process.exit(1);
      }
      if (problems.length > 0) process.exit(1);
      console.log(`${out} matches a fresh replay`);
    } else {
      writeFileSync(out, text);
      console.log(`wrote ${out}`);
      if (problems.length > 0) process.exit(1);
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
