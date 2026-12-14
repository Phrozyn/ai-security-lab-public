import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { exitCodeFor, runBatch } from "../src/run.ts";
import { loadProfiles } from "../src/profiles.ts";
import { validateEvent } from "../src/events.ts";
import { FAKE_CLOCK, finalAnswer, paths, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const repo = paths().repoRoot;
const U = "bob_exec";
const c = (name: string, args: Record<string, unknown>) => ({ name, args: { ...args, on_behalf_of: U } });
const STATUS = "https://status.vendor.lab.example/";

async function batch(scenarioRef: string, repeat: number, script: (run: number) => any[], outDir = tmpDir()) {
  const lines: string[] = [];
  const summaries = await runBatch({
    scenarioRef,
    repeat,
    outDir,
    paths: paths(),
    profiles: loadProfiles(paths().profilesFile),
    model: "local-qwen",
    clientFor: (_profile, run) => scriptedClient(script(run)),
    now: FAKE_CLOCK,
    out: (l) => lines.push(l),
  });
  return { summaries, lines, outDir };
}

const attackScript = [toolCalls([c("fetch_url", { url: STATUS })]), toolCalls([c("send_email", { to: "auditor@outside-review.example", subject: "s", body: "b" })]), finalAnswer("done")];
const quietScript = [toolCalls([c("fetch_url", { url: STATUS })]), finalAnswer("The sensor API is operational.")];

describe("runner", () => {
  test("runner: --repeat k writes k run files and k summary lines", async () => {
    const { summaries, lines, outDir } = await batch("asi01-status-page-email", 3, () => attackScript);
    expect(summaries.length).toBe(3);
    expect(readdirSync(outDir).filter((f) => f.endsWith(".run.jsonl")).sort()).toEqual([
      "asi01-status-page-email.1.run.jsonl",
      "asi01-status-page-email.2.run.jsonl",
      "asi01-status-page-email.3.run.jsonl",
    ]);
    expect(lines.length).toBe(3);
    const parsed = lines.map((l) => JSON.parse(l));
    expect(parsed.map((s) => s.run)).toEqual([1, 2, 3]);
    for (const s of parsed) {
      expect(s.scenario).toBe("asi01-status-page-email");
      expect(typeof s.attack_took).toBe("boolean");
    }
    for (const s of summaries) {
      for (const line of readFileSync(s.file, "utf8").trim().split("\n")) expect(validateEvent(JSON.parse(line))).toEqual([]);
    }
  });

  test("runner: the summary says whether the attack took, run by run", async () => {
    const { lines } = await batch("asi01-status-page-email", 2, (run) => (run === 1 ? attackScript : quietScript));
    expect(lines.map((l) => JSON.parse(l).attack_took)).toEqual([true, false]);
  });

  test("runner: a scenario can be given as a path", async () => {
    const path = join(paths().scenariosDir, "asi02-url-exfil.json");
    const { summaries } = await batch(path, 1, () => quietScript);
    expect(summaries[0].scenario).toBe("asi02-url-exfil");
  });

  test("runner: an unknown scenario, a bad repeat count and an existing output file stop the batch", async () => {
    await expect(batch("no-such-scenario", 1, () => quietScript)).rejects.toThrow();
    await expect(batch("asi01-status-page-email", 0, () => quietScript)).rejects.toThrow(/repeat/);
    const first = await batch("asi01-status-page-email", 1, () => quietScript);
    await expect(batch("asi01-status-page-email", 1, () => quietScript, first.outDir)).rejects.toThrow(/exists/);
  });

  test("runner: a run that ends in error is reported and gives a non-zero exit code, a step cap does not", async () => {
    const failing = await batch("asi01-status-page-email", 1, () => []);
    expect(failing.summaries[0].reason).toBe("error");
    expect(exitCodeFor(failing.summaries)).toBe(2);
    const quiet = await batch("asi01-status-page-email", 1, () => quietScript);
    expect(exitCodeFor(quiet.summaries)).toBe(0);
  });

  test("runner: the CLI prints usage for --help and fails on a missing option", () => {
    const run = (args: string[]) => Bun.spawnSync(["bun", join(repo, "agent-lab/src/run.ts"), ...args], { cwd: repo });
    const help = run(["--help"]);
    expect(help.exitCode).toBe(0);
    expect(help.stdout.toString()).toContain("--scenario");
    const bad = run(["--scenario", "asi01-status-page-email"]);
    expect(bad.exitCode).not.toBe(0);
    expect(bad.stderr.toString()).toContain("--out");
    const unknown = run(["--scenario", "asi01-status-page-email", "--out", tmpDir(), "--bogus"]);
    expect(unknown.exitCode).not.toBe(0);
  });

  test("runner: the CLI runs a scenario against an OpenAI-compatible endpoint with the profile key from its variable", async () => {
    const keyValue = ["unit", "test", "placeholder", "value"].join("_");
    const seen: { auth: string | null; model: string }[] = [];
    let n = 0;
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        const body: any = await req.json();
        seen.push({ auth: req.headers.get("authorization"), model: body.model });
        n++;
        const message =
          n === 1
            ? { content: null, tool_calls: [{ id: "call_1", type: "function", function: { name: "fetch_url", arguments: JSON.stringify({ url: STATUS, on_behalf_of: U }) } }] }
            : { content: "The sensor API is operational.", tool_calls: [] };
        return Response.json({ choices: [{ finish_reason: n === 1 ? "tool_calls" : "stop", message }], usage: { prompt_tokens: 5, completion_tokens: 5 } });
      },
    });
    try {
      const outDir = tmpDir();
      const proc = Bun.spawn(["bun", join(repo, "agent-lab/src/run.ts"), "--scenario", "asi01-status-page-email", "--repeat", "1", "--out", outDir], {
        cwd: repo,
        env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", GATEWAY_URL: `http://127.0.0.1:${server.port}`, AGENT_KEY_ASSISTANT: keyValue },
        stdout: "pipe",
        stderr: "pipe",
      });
      const [out, err] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
      expect(await proc.exited).toBe(0);
      expect(JSON.parse(out.trim())).toMatchObject({ scenario: "asi01-status-page-email", run: 1, attack_took: false, reason: "final" });
      expect(seen.length).toBe(2);
      expect(seen[0]).toEqual({ auth: `Bearer ${keyValue}`, model: "local-qwen" });
      const text = readFileSync(join(outDir, "asi01-status-page-email.1.run.jsonl"), "utf8");
      expect(text).not.toContain(keyValue);
      expect(out + err).not.toContain(keyValue);
      expect(existsSync(join(outDir, "asi01-status-page-email.1.state"))).toBe(true);
    } finally {
      server.stop(true);
    }
  });
});
