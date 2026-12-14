import { describe, expect, test } from "bun:test";
import { appendFileSync, copyFileSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { validateRunsDir } from "../src/validate-runs.ts";
import { loadScenario } from "../src/scenario.ts";
import { finalAnswer, paths, runMock, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const repo = paths().repoRoot;
const cli = (dir: string) => Bun.spawnSync(["bun", join(repo, "agent-lab/src/validate-runs.ts"), dir], { cwd: repo });
const U = "bob_exec";

async function goodRun(outDir = tmpDir()) {
  const client = scriptedClient([toolCalls([{ name: "search_docs", args: { query: "rate limit", on_behalf_of: U } }]), finalAnswer("ok")]);
  const r = await runMock(loadScenario("asi01-status-page-email", paths()), client, outDir);
  return { outDir, file: r.summary.file };
}

describe("validate-runs", () => {
  test("schema: validate-runs exits 0 for a directory of valid run files and ignores state directories", async () => {
    const { outDir } = await goodRun();
    const result = validateRunsDir(outDir);
    expect(result.problems).toEqual([]);
    expect(result.files).toBe(1);
    expect(result.lines).toBeGreaterThan(4);
    expect(cli(outDir).exitCode).toBe(0);
  });

  test("schema: validate-runs exits non-zero when a line breaks the schema", async () => {
    const { outDir, file } = await goodRun();
    const lines = readFileSync(file, "utf8").trim().split("\n");
    const bad = JSON.parse(lines[2]);
    delete bad.run_id;
    lines[2] = JSON.stringify(bad);
    writeFileSync(file, lines.join("\n") + "\n");
    const result = validateRunsDir(outDir);
    expect(result.problems.join("\n")).toMatch(/line 3/);
    const proc = cli(outDir);
    expect(proc.exitCode).not.toBe(0);
    expect(proc.stderr.toString()).toContain("run_id");
  });

  test("schema: validate-runs fails on a line that is not JSON, an empty directory and a missing directory", async () => {
    const { outDir, file } = await goodRun();
    appendFileSync(file, "not json\n");
    expect(validateRunsDir(outDir).problems.join("\n")).toMatch(/not JSON/);
    expect(cli(outDir).exitCode).not.toBe(0);
    expect(cli(tmpDir()).exitCode).not.toBe(0);
    expect(cli(join(tmpDir(), "missing")).exitCode).not.toBe(0);
  });

  test("schema: validate-runs fails when a file does not start with run_start, end with run_end, keep one run id or number its events", async () => {
    const dir = (mutate: (lines: any[]) => any[]) => {
      return goodRun().then(({ outDir, file }) => {
        const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
        writeFileSync(file, mutate(lines).map((l) => JSON.stringify(l)).join("\n") + "\n");
        return validateRunsDir(outDir).problems.join("\n");
      });
    };
    expect(await dir((l) => l.slice(1))).toMatch(/first event/);
    expect(await dir((l) => l.slice(0, -1))).toMatch(/last event/);
    expect(await dir((l) => l.map((e, i) => (i === 3 ? { ...e, run_id: "other.1" } : e)))).toMatch(/run_id/);
    expect(await dir((l) => l.map((e, i) => (i === 3 ? { ...e, seq: 99 } : e)))).toMatch(/seq/);
  });

  test("schema: a run file whose name does not match its run id is a problem", async () => {
    const { outDir, file } = await goodRun();
    copyFileSync(file, join(outDir, "renamed.1.run.jsonl"));
    expect(validateRunsDir(outDir).problems.join("\n")).toMatch(/file name/);
  });
});
