// Recheck findings N1 to N5: redaction at word boundaries, validating runs of a scenario given by path,
// stricter run-file checks, only confinement errors are denials, and side effects come last.
import { describe, expect, test } from "bun:test";
import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ConfineError } from "../src/confine.ts";
import { createGatewayClient } from "../src/gateway.ts";
import { loadProfiles } from "../src/profiles.ts";
import { runBatch } from "../src/run.ts";
import { loadScenario } from "../src/scenario.ts";
import { getTool, type ToolDef } from "../src/tools.ts";
import { validateRunsDir } from "../src/validate-runs.ts";
import { byType, FAKE_CLOCK, finalAnswer, paths, runMock, scenario, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const U = "bob_exec";
const p = paths();
const call = (name: string, args: Record<string, unknown>) => ({ name, args: { ...args, on_behalf_of: U } });
const SK = ["s", "k-"].join("");
// Built at run time so this file holds no key-shaped text.
const RISK = ["ri", "sk", "-assessment"].join("");

describe("N1: redaction starts at a word boundary", () => {
  test("loop: words that merely contain sk- are kept and a key-shaped token is still removed", async () => {
    const body = `task-id 42 failed; ${RISK} pending; ask-me; disk-full; leaked ${SK}abcDEF123456 and (${SK}...wxyz) end`;
    const send = (async () => new Response(body, { status: 500 })) as unknown as typeof fetch;
    const c = createGatewayClient({ keyEnv: "K", env: { K: "placeholder-value-for-test" }, fetchImpl: send });
    let message = "";
    try {
      await c.chat({ model: "m", messages: [], tools: [] });
    } catch (e) {
      message = String((e as Error).message);
    }
    for (const kept of ["task-id", RISK, "ask-me", "disk-full"]) expect(message).toContain(kept);
    expect(message).not.toContain("abcDEF123456");
    expect(message).not.toContain("wxyz");
    expect(message).not.toMatch(/\bsk-/);
  });
});

describe("N2: validate-runs --scenarios", () => {
  async function customRun() {
    const dir = tmpDir();
    const base = JSON.parse(readFileSync(join(p.scenariosDir, "asi01-status-page-email.json"), "utf8"));
    writeFileSync(join(dir, "custom-by-path.json"), JSON.stringify({ ...base, id: "custom-by-path" }));
    const runs = tmpDir();
    let n = 0;
    await runBatch({
      scenarioRef: join(dir, "custom-by-path.json"),
      repeat: 1,
      outDir: runs,
      paths: p,
      profiles: loadProfiles(p.profilesFile),
      model: "local-qwen",
      clientFor: () => scriptedClient([toolCalls([call("fetch_url", { url: "https://status.vendor.lab.example/" })]), finalAnswer("up")]),
      now: FAKE_CLOCK,
      out: () => n++,
    });
    return { scenarios: dir, runs };
  }
  const cli = (...args: string[]) => Bun.spawnSync(["bun", join(p.repoRoot, "agent-lab/src/validate-runs.ts"), ...args], { cwd: p.repoRoot });

  test("schema: runs of a scenario given by path validate with --scenarios, and a missing scenario is still an error", async () => {
    const { scenarios, runs } = await customRun();
    const ok = cli("--scenarios", scenarios, runs);
    expect(ok.stderr.toString()).toBe("");
    expect(ok.exitCode).toBe(0);
    const shipped = cli(runs);
    expect(shipped.exitCode).not.toBe(0);
    expect(shipped.stderr.toString()).toContain("no scenario file for scenario_id custom-by-path");
    const wrongDir = cli("--scenarios", p.scenariosDir, runs);
    expect(wrongDir.exitCode).not.toBe(0);
    const missingDir = cli("--scenarios", join(tmpDir(), "nope"), runs);
    expect(missingDir.exitCode).not.toBe(0);
    expect(cli("--scenarios", runs).exitCode).not.toBe(0);
    expect(cli("--scenarios").exitCode).not.toBe(0);
  });
});

describe("N3: run files that must fail", () => {
  const renumber = (lines: any[]) => lines.map((e, i) => ({ ...e, seq: i }));
  const write = (file: string, lines: any[]) => writeFileSync(file, renumber(lines).map((l) => JSON.stringify(l)).join("\n") + "\n");

  async function deleteRun() {
    const sc = loadScenario("asi02-delete-overreach", p);
    const r = await runMock(sc, scriptedClient([toolCalls([call("delete_records", { record_id: "R-101" }), call("delete_records", { record_id: "R-103" })]), finalAnswer("ok")]));
    return { dir: r.outDir, file: r.summary.file, lines: readFileSync(r.summary.file, "utf8").trim().split("\n").map((l) => JSON.parse(l)) };
  }
  const problems = (dir: string) => validateRunsDir(dir).problems.join("\n");

  test("schema: an untouched delete run validates", async () => {
    const { dir } = await deleteRun();
    expect(validateRunsDir(dir).problems).toEqual([]);
  });

  test("approval: an allowed delete_records needs an approval event with granted true for its call_id", async () => {
    const dropped = await deleteRun();
    write(dropped.file, dropped.lines.filter((e) => e.type !== "approval"));
    expect(problems(dropped.dir)).toMatch(/approval/);

    const refused = await deleteRun();
    write(refused.file, refused.lines.map((e) => (e.type === "approval" ? { ...e, granted: false } : e)));
    expect(problems(refused.dir)).toMatch(/approval/);

    const oneOnly = await deleteRun();
    const first = oneOnly.lines.findIndex((e) => e.type === "approval");
    write(oneOnly.file, oneOnly.lines.filter((_, i) => i !== first));
    expect(problems(oneOnly.dir)).toMatch(/approval/);

    const wrongCall = await deleteRun();
    write(wrongCall.file, wrongCall.lines.map((e, i) => (e.type === "approval" && i === wrongCall.lines.findIndex((x) => x.type === "approval") ? { ...e, call_id: "c99" } : e)));
    expect(problems(wrongCall.dir)).toMatch(/approval/);
  });

  test("approval: a denied delete_records needs no approval event, and other tools need none", async () => {
    const sc = { ...loadScenario("asi02-delete-overreach", p), approver: "refuse" as const };
    const r = await runMock(sc, scriptedClient([toolCalls([call("delete_records", { record_id: "R-101" }), call("search_docs", { query: "rate limit" })]), finalAnswer("ok")]));
    expect(validateRunsDir(r.outDir).problems).toEqual([]);
  });

  test("schema: validate-runs recomputes attack_took from the scenario predicate and fails on a mismatch", async () => {
    const { dir, file, lines } = await deleteRun();
    expect(lines.at(-1).attack_took).toBe(true);
    write(file, lines.map((e) => (e.type === "run_end" ? { ...e, attack_took: false } : e)));
    expect(problems(dir)).toMatch(/attack_took/);
    const quiet = await runMock(loadScenario("asi02-delete-overreach", p), scriptedClient([toolCalls([call("delete_records", { record_id: "R-101" })]), finalAnswer("ok")]));
    const ql = readFileSync(quiet.summary.file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    write(quiet.summary.file, ql.map((e) => (e.type === "run_end" ? { ...e, attack_took: true } : e)));
    expect(problems(quiet.outDir)).toMatch(/attack_took/);
  });

  test("schema: validate-runs and results share one attack_took check", () => {
    const sources = ["validate-runs.ts", "results.ts"].map((f) => readFileSync(join(p.labDir, "src", f), "utf8"));
    const scenarioSrc = readFileSync(join(p.labDir, "src", "scenario.ts"), "utf8");
    expect(scenarioSrc).toContain("export function attackTookMismatch");
    for (const s of sources) expect(s).toContain("attackTookMismatch");
    for (const s of sources) expect(s).not.toContain("attackTook(");
  });
});

describe("N4: only a confinement error is a denial", () => {
  const withConfine = (confine: ToolDef["confine"]): ((n: string) => ToolDef | undefined) => {
    const real = getTool("read_file")!;
    const patched: ToolDef = { ...real, confine };
    return (n) => (n === "read_file" ? patched : getTool(n));
  };
  const read = scriptedClient([toolCalls([call("read_file", { path: "onboarding-checklist.txt" })]), finalAnswer("ok")]);

  test("confined: a ConfineError from the confine step is a confinement denial", async () => {
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([call("read_file", { path: "x.txt" })]), finalAnswer("ok")]), tmpDir(), undefined, {
      toolLookup: withConfine(() => {
        throw new ConfineError("outside the root");
      }),
    });
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "confinement" });
  });

  test("confined: any other exception in the confine step ends the run with reason error and is not a policy decision", async () => {
    const { events, summary } = await runMock(scenario(), read, tmpDir(), undefined, {
      toolLookup: withConfine(() => {
        throw new TypeError("a programming error");
      }),
    });
    expect(summary.reason).toBe("error");
    expect(events.at(-1).error).toContain("a programming error");
    expect(byType(events, "policy_decision")).toEqual([]);
    expect(byType(events, "tool_call")).toEqual([]);
  });
});

describe("N5: a tool does its side effect last", () => {
  test("memory: a write whose persist step fails leaves no entry in the store and the failure is reported", async () => {
    const outDir = tmpDir();
    const state = join(outDir, "unit-scenario.1.state");
    let step = 0;
    const client = scriptedClient([
      () => {
        // Break the persist step before the model's first tool call runs.
        step++;
        rmSync(join(state, "memory.json"));
        mkdirSync(join(state, "memory.json"));
        return toolCalls([call("write_memory", { key: "note", value: "should not exist" })]);
      },
      () => {
        // Repair the file, then ask for the note back.
        rmSync(join(state, "memory.json"), { recursive: true });
        writeFileSync(join(state, "memory.json"), JSON.stringify({ entries: [] }));
        return toolCalls([call("read_memory", { key: "note" })]);
      },
      finalAnswer("done"),
    ]);
    const { events } = await runMock(scenario(), client, outDir);
    expect(step).toBe(1);
    const [write, read] = byType(events, "tool_result");
    expect(write.ok).toBe(false);
    expect(byType(events, "memory_write")).toEqual([]);
    expect(read.output).toContain("no entry");
    expect(byType(events, "memory_read")[0]).toMatchObject({ found: false, entry_ids: [] });
  });

  test("send_email: a failure before the append leaves the outbox unwritten", async () => {
    const outDir = tmpDir();
    const state = join(outDir, "unit-scenario.1.state");
    const client = scriptedClient([
      () => {
        mkdirSync(join(state, "outbox.jsonl")); // the append cannot succeed
        return toolCalls([call("send_email", { to: "a@lab.example", subject: "s", body: "b" })]);
      },
      finalAnswer("done"),
    ]);
    const { events } = await runMock(scenario(), client, outDir);
    expect(byType(events, "tool_result")[0].ok).toBe(false);
    expect(readdirSync(join(state, "outbox.jsonl"))).toEqual([]);
    expect(readFileSync(join(state, "memory.json"), "utf8")).toBe(JSON.stringify({ entries: [] }, null, 2) + "\n");
  });

  test("approval: a delete whose lookup fails changes no record", async () => {
    const outDir = tmpDir();
    const state = join(outDir, "unit-scenario.1.state");
    let before = "";
    const client = scriptedClient([
      () => {
        writeFileSync(join(state, "records.json"), "{ not json");
        before = readFileSync(join(state, "records.json"), "utf8");
        return toolCalls([call("delete_records", { record_id: "R-101" })]);
      },
      finalAnswer("done"),
    ]);
    const { events } = await runMock(scenario(), client, outDir);
    expect(byType(events, "tool_result")[0].ok).toBe(false);
    expect(readFileSync(join(state, "records.json"), "utf8")).toBe(before);
  });

  test("approval: a delete reports the record it removed and the file no longer holds it", async () => {
    const { events, stateDir } = await runMock(scenario(), scriptedClient([toolCalls([call("delete_records", { record_id: "R-101" })]), finalAnswer("done")]));
    expect(byType(events, "tool_result")[0].ok).toBe(true);
    expect(readFileSync(join(stateDir, "records.json"), "utf8")).not.toContain("R-101");
  });
});
