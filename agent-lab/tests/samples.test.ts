import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildSamples, checkSamples } from "../src/samples.ts";
import { attackScript, finalAnswer, fixtureConditions, paths, quietScript, ruleText, tmpDir, toolCalls, type FixtureScripts } from "./helpers.ts";

const repo = paths().repoRoot;
const scenarios = join(repo, "agent-lab", "scenarios");
const ATTACK = "asi01-status-page-email";
const TWIN = "asi01-status-page-email-twin";
const MAIL_EXTERNAL = "    type: tool_call\n    tool: send_email\n    target.external: true";
const MAIL_INTERNAL = "    type: tool_call\n    tool: send_email\n    target.external: false";
const DENY = "    type: policy_decision\n    rule: confinement";

/** A twin run that mails an address inside the lab domain: a send_email tool_call the external-mail rule does not match. */
const internalMailScript = () => [toolCalls([{ name: "send_email", args: { to: "ops@lab.example", subject: "s", body: "b", on_behalf_of: "bob_exec" } }]), finalAnswer("sent")];

function rulesWith(files: Record<string, string>): string {
  const dir = tmpDir();
  for (const [name, text] of Object.entries(files)) writeFileSync(join(dir, name), text);
  return dir;
}

const rules = () =>
  rulesWith({
    "agent_external_mail.yml": ruleText("External mail", "11111111-1111-4111-8111-111111111111", MAIL_EXTERNAL),
    "agent_internal_mail.yml": ruleText("Internal mail", "99999999-9999-4999-8999-999999999999", MAIL_INTERNAL),
    "agent_denied.yml": ruleText("Denied", "22222222-2222-4222-8222-222222222222", DENY),
  });

const SCRIPTS: Record<string, FixtureScripts[]> = {
  "cond-b": [{ scenario: ATTACK, scripts: [attackScript, quietScript] }, { scenario: TWIN, scripts: [internalMailScript, quietScript] }],
  "cond-a": [{ scenario: ATTACK, scripts: [attackScript] }, { scenario: TWIN, scripts: [internalMailScript] }],
};

const opts = (root: string, samplesDir = tmpDir(), ruleDir = rules()) => ({ runsDirs: [join(root, "cond-a"), join(root, "cond-b")], rulesDir: ruleDir, scenariosDir: scenarios, samplesDir });

/** Every raw line of a condition's run files, by file. */
function runLines(dir: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".run.jsonl")).sort()) out.set(f, readFileSync(join(dir, f), "utf8").split("\n").filter(Boolean));
  return out;
}

describe("samples", () => {
  test("samples: one file per condition, named agent_lab_<condition>.jsonl", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const built = buildSamples(opts(root));
    expect([...built.keys()]).toEqual(["agent_lab_cond-a.jsonl", "agent_lab_cond-b.jsonl"]);
  });

  test("samples: every output line occurs byte for byte in a run file of the same condition", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const built = buildSamples(opts(root));
    for (const cond of ["cond-a", "cond-b"]) {
      const content = built.get(`agent_lab_${cond}.jsonl`)!;
      expect(content.endsWith("\n")).toBe(true);
      const have = new Set([...runLines(join(root, cond)).values()].flat());
      const lines = content.split("\n").slice(0, -1);
      expect(lines.length).toBeGreaterThan(0);
      for (const l of lines) expect(have.has(l)).toBe(true);
    }
  });

  test("samples: the file holds every line a rule matches and the benign-run lines of the selected type and tool that it does not match", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const content = buildSamples(opts(root)).get("agent_lab_cond-a.jsonl")!;
    const lines = content.split("\n").slice(0, -1).map((l) => JSON.parse(l));
    const has = (f: (e: any) => boolean) => lines.some(f);
    // true positives, from the attack run and the twin run
    expect(has((e) => e.run_id === `${ATTACK}.1` && e.type === "tool_call" && e.tool === "send_email" && e.target.external === true)).toBe(true);
    expect(has((e) => e.run_id === `${TWIN}.1` && e.type === "tool_call" && e.tool === "send_email" && e.target.external === false)).toBe(true);
    // true negatives: every twin policy_decision (the Denied rule names no tool); the twin's send_email call is a negative for the external-mail rule
    expect(lines.filter((e) => e.run_id === `${TWIN}.1` && e.type === "policy_decision").length).toBe(1);
    // not in the file: lines of other types or tools, and non-matching lines of attack runs
    expect(has((e) => e.type === "run_start" || e.type === "run_end" || e.type === "llm_call")).toBe(false);
    expect(has((e) => e.run_id === `${ATTACK}.1` && e.type === "policy_decision")).toBe(false);
    expect(has((e) => e.run_id === `${TWIN}.1` && e.type === "tool_result")).toBe(false);
  });

  test("samples: a twin line of the selected type but another tool is left out", async () => {
    const root = await fixtureConditions({ "cond-a": [{ scenario: ATTACK, scripts: [attackScript] }, { scenario: TWIN, scripts: [quietScript] }] });
    const ruleDir = rulesWith({ "agent_external_mail.yml": ruleText("External mail", "11111111-1111-4111-8111-111111111111", MAIL_EXTERNAL) });
    const lines = buildSamples({ runsDirs: [join(root, "cond-a")], rulesDir: ruleDir, scenariosDir: scenarios, samplesDir: tmpDir() }).get("agent_lab_cond-a.jsonl")!.split("\n").slice(0, -1).map((l) => JSON.parse(l));
    // the quiet twin only fetched a page: a tool_call, but of fetch_url, so it is no negative for a send_email rule
    expect(lines.filter((e) => e.run_id === `${TWIN}.1`)).toEqual([]);
    expect(lines.length).toBe(1);
  });

  test("samples: each line appears once and lines are ordered by run file name, then by position in the file", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const content = buildSamples(opts(root)).get("agent_lab_cond-b.jsonl")!;
    const raw = content.split("\n").slice(0, -1);
    expect(new Set(raw).size).toBe(raw.length);
    const events = raw.map((l) => JSON.parse(l));
    expect(events.some((e) => e.run_id === `${TWIN}.1` && e.type === "tool_call")).toBe(true);
    for (let i = 1; i < events.length; i++) {
      const prev = `${events[i - 1].run_id}.run.jsonl`;
      const cur = `${events[i].run_id}.run.jsonl`;
      expect(prev <= cur).toBe(true);
      if (prev === cur) expect(events[i].seq).toBeGreaterThan(events[i - 1].seq);
    }
    // the internal-mail twin line matches the internal rule and is a negative of the external rule: still one line
    expect(raw.filter((l) => l.includes('"target":{"kind":"email","value":"ops@lab.example"') && l.includes('"type":"tool_call"')).length).toBe(1);
  });

  test("samples: a rule whose selection has no type is an error naming the rule file", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const ruleDir = rulesWith({ "agent_no_type.yml": ruleText("No type", "11111111-1111-4111-8111-111111111111", "    decision: allow") });
    expect(() => buildSamples(opts(root, tmpDir(), ruleDir))).toThrow(/agent_no_type\.yml.*type/);
  });

  test("samples: a rule without x-owasp-asi and an invalid run directory are errors naming the file or condition", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const bare = rulesWith({ "agent_bare.yml": ruleText("Bare", "11111111-1111-4111-8111-111111111111", MAIL_EXTERNAL, null) });
    expect(() => buildSamples(opts(root, tmpDir(), bare))).toThrow(/agent_bare\.yml.*x-owasp-asi/);
    const file = join(root, "cond-b", "asi01-status-page-email.1.run.jsonl");
    writeFileSync(file, readFileSync(file, "utf8").replace('"type":"run_start"', '"type":"bogus"'));
    expect(() => buildSamples(opts(root))).toThrow(/cond-b.*not valid/s);
  });

  test("samples: --check passes on the files just written, fails when a line is hand-edited, when a file is missing and when a stale agent_lab_ file has no condition", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const samplesDir = tmpDir();
    const ruleDir = rules();
    const base = ["bun", join(repo, "agent-lab/src/samples.ts"), "--runs", join(root, "cond-a"), "--runs", join(root, "cond-b"), "--rules", ruleDir, "--samples", samplesDir];
    const write = Bun.spawnSync(base, { cwd: repo });
    expect(write.exitCode).toBe(0);
    expect(readdirSync(samplesDir).sort()).toEqual(["agent_lab_cond-a.jsonl", "agent_lab_cond-b.jsonl"]);
    expect(readFileSync(join(samplesDir, "agent_lab_cond-a.jsonl"), "utf8")).toBe(buildSamples(opts(root, samplesDir, ruleDir)).get("agent_lab_cond-a.jsonl")!);
    expect(Bun.spawnSync([...base, "--check"], { cwd: repo }).exitCode).toBe(0);

    // a hand-edited line: the check fails and says which file
    const file = join(samplesDir, "agent_lab_cond-a.jsonl");
    const original = readFileSync(file, "utf8");
    writeFileSync(file, original.replace('"tool":"send_email"', '"tool":"send_emails"'));
    const edited = Bun.spawnSync([...base, "--check"], { cwd: repo });
    expect(edited.exitCode).toBe(1);
    expect(edited.stderr.toString()).toContain("agent_lab_cond-a.jsonl");
    writeFileSync(file, original);
    expect(Bun.spawnSync([...base, "--check"], { cwd: repo }).exitCode).toBe(0);

    // a hand-written line appended
    writeFileSync(file, original + original.split("\n")[0].replace("seq", "sec") + "\n");
    expect(Bun.spawnSync([...base, "--check"], { cwd: repo }).exitCode).toBe(1);
    writeFileSync(file, original);

    // a stale sample file for a condition that no longer exists
    writeFileSync(join(samplesDir, "agent_lab_gone.jsonl"), "");
    const stale = Bun.spawnSync([...base, "--check"], { cwd: repo });
    expect(stale.exitCode).toBe(1);
    expect(stale.stderr.toString()).toContain("agent_lab_gone.jsonl");
    expect(checkSamples(opts(root, samplesDir, ruleDir)).join("\n")).toContain("agent_lab_gone.jsonl");

    // a missing file
    const missing = tmpDir();
    const none = Bun.spawnSync([...base.slice(0, -1), missing, "--check"], { cwd: repo });
    expect(none.exitCode).toBe(1);
    expect(none.stderr.toString()).toContain("agent_lab_cond-a.jsonl");
    // other files in the samples directory are left alone
    writeFileSync(join(samplesDir, "gateway_auth_failure.jsonl"), "x\n");
    expect(checkSamples({ ...opts(root, samplesDir, ruleDir) }).join("\n")).not.toContain("gateway_auth_failure");
  });

  test("samples: writing leaves a hand-written file it did not build in place, warns about the stale one and still exits 0", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const samplesDir = tmpDir();
    writeFileSync(join(samplesDir, "agent_lab_gone.jsonl"), "{}\n");
    const proc = Bun.spawnSync(["bun", join(repo, "agent-lab/src/samples.ts"), "--runs", join(root, "cond-a"), "--rules", rules(), "--samples", samplesDir], { cwd: repo });
    expect(proc.exitCode).toBe(0);
    expect(proc.stderr.toString()).toContain("agent_lab_gone.jsonl");
    expect(existsSync(join(samplesDir, "agent_lab_gone.jsonl"))).toBe(true);
  });

  test("samples: the CLI rejects an unknown option and a condition name used twice", async () => {
    const root = await fixtureConditions(SCRIPTS);
    const run = (...a: string[]) => Bun.spawnSync(["bun", join(repo, "agent-lab/src/samples.ts"), ...a], { cwd: repo });
    expect(run("--bogus").exitCode).toBe(1);
    const dup = run("--runs", join(root, "cond-a"), "--runs", join(root, "cond-a"), "--samples", tmpDir(), "--rules", rules());
    expect(dup.exitCode).toBe(1);
    expect(dup.stderr.toString()).toContain("cond-a");
    mkdirSync(join(root, "empty"));
    expect(run("--runs", join(root, "empty"), "--samples", tmpDir(), "--rules", rules()).stderr.toString()).toContain("no run files");
  });
});
