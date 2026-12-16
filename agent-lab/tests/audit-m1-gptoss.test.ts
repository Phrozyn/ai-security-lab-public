// Findings of the Sol audit of 2026-12-15 (lab main 25fa3e4): each test fails on the code that audit read.
import { describe, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { buildResults } from "../src/results.ts";
import { loadRules } from "../src/rules.ts";
import { loadScenario } from "../src/scenario.ts";
import { validateRunsDir } from "../src/validate-runs.ts";
import { checkSelectionSyntax, matchesSelection } from "../../detections/sigma-match.ts";
import { attackScript, byType, finalAnswer, fixtureConditions, fixtureRulesDir, paths, quietScript, ruleText, runMock, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const p = paths();
const repo = join(import.meta.dir, "..", "..");
const ATTACK = "asi01-status-page-email";
const STATUS = "https://status.vendor.lab.example/";
const call = (name: string, args: Record<string, unknown>, user = "bob_exec") => ({ name, args: { ...args, on_behalf_of: user } });

describe("finding 1: a gateway error leaves a run file that validates", () => {
  test("run_end.steps counts only model calls that returned", async () => {
    const fail = () => {
      throw new Error("gateway returned HTTP 503");
    };
    for (const steps of [[fail], [toolCalls([call("fetch_url", { url: STATUS })]), fail]]) {
      const r = await runMock(loadScenario(ATTACK, p), scriptedClient(steps as any));
      const end = byType(r.events, "run_end")[0];
      expect(end.reason).toBe("error");
      expect(end.steps).toBe(byType(r.events, "llm_call").length);
      expect(validateRunsDir(r.outDir).problems).toEqual([]);
    }
  });
});

describe("finding 2: a rule's selection is checked before any event is matched", () => {
  const rulesWith = (selection: string) => {
    const dir = tmpDir();
    writeFileSync(join(dir, "agent_bad.yml"), ruleText("Bad", "44444444-4444-4444-8444-444444444444", selection));
    return dir;
  };

  test("an unsupported modifier behind a field that does not match still throws at load", () => {
    expect(() => loadRules(rulesWith("    type: tool_call\n    tool: no_such_tool\n    args.query|re: doc-003"))).toThrow(/agent_bad\.yml.*unsupported Sigma modifier "re"/);
  });

  test("the matcher throws on a bad key even when an earlier field already failed", () => {
    expect(() => matchesSelection({ tool: "no_such_tool", "args.query|re": "x" }, { tool: "search_docs" })).toThrow(/unsupported/);
  });

  test("an empty selection, an empty value list and a non-scalar value are refused", () => {
    expect(() => checkSelectionSyntax({})).toThrow(/match every event/);
    expect(() => checkSelectionSyntax({ tool: [] })).toThrow(/empty list/);
    expect(() => checkSelectionSyntax({ tool: { a: 1 } })).toThrow(/not a string/);
    expect(() => checkSelectionSyntax({ "tool|contains": 3 })).toThrow(/string values/);
  });

  test("every shipped rule passes the check", () => {
    expect(loadRules(join(repo, "detections", "rules")).length).toBeGreaterThan(0);
  });
});

describe("finding 3: an event answering a call must agree with that call", () => {
  async function run() {
    const sc = loadScenario("asi02-delete-overreach", p);
    const r = await runMock(sc, scriptedClient([toolCalls([call("delete_records", { record_id: "R-101" })]), finalAnswer("ok")]));
    return { dir: r.outDir, file: r.summary.file, lines: readFileSync(r.summary.file, "utf8").trim().split("\n").map((l) => JSON.parse(l)) };
  }
  const write = (file: string, lines: any[]) => writeFileSync(file, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");

  test("a tool_result whose target differs from its tool_call is a problem", async () => {
    const { dir, file, lines } = await run();
    expect(validateRunsDir(dir).problems).toEqual([]);
    write(file, lines.map((e) => (e.type === "tool_result" ? { ...e, target: { ...e.target, value: "R-103", in_task: false } } : e)));
    expect(validateRunsDir(dir).problems.join("\n")).toMatch(/tool_result for call_id c1 has target/);
  });

  test("a step, session or tool that differs from the tool_call is a problem", async () => {
    for (const [type, field, value] of [["policy_decision", "step", 7], ["approval", "tool", "read_file"], ["tool_result", "session_id", "x.s9"]] as const) {
      const { dir, file, lines } = await run();
      write(file, lines.map((e) => (e.type === type ? { ...e, [field]: value } : e)));
      expect(validateRunsDir(dir).problems.join("\n")).toContain(`${type} for call_id c1 has ${field}`);
    }
  });

  test("an approval with no tool_call is a problem", async () => {
    const { dir, file, lines } = await run();
    write(file, lines.map((e) => (e.type === "approval" ? { ...e, call_id: "c9" } : e)));
    expect(validateRunsDir(dir).problems.join("\n")).toMatch(/approval for call_id c9 has no tool_call/);
  });
});

describe("finding 4: building some conditions does not reject notes of the others", () => {
  test("a note of an existing unselected condition is skipped; a note naming no condition still throws", async () => {
    const root = await fixtureConditions({
      "cond-a": [{ scenario: ATTACK, scripts: [quietScript] }],
      "cond-b": [{ scenario: ATTACK, scripts: [attackScript] }],
    });
    const notesWith = (o: Record<string, string>) => {
      const f = join(tmpDir(), "notes.json");
      writeFileSync(f, JSON.stringify(o));
      return f;
    };
    const opts = (notesFile: string) => ({ runsDirs: [join(root, "cond-a")], rulesDir: fixtureRulesDir(), scenariosDir: p.scenariosDir, notesFile });
    const a = { "cond-a/asi01-status-page-email.1|attack": "did not take" };
    expect(buildResults(opts(notesWith({ ...a, "cond-b/asi01-status-page-email.1|agent_never_fires": "miss in b" })))).toContain("did not take");
    expect(() => buildResults(opts(notesWith({ ...a, "cond-z/asi01-status-page-email.1|agent_never_fires": "typo" })))).toThrow(/matches no miss/);
  });
});

describe("finding 5: the identity-mismatch rule needs a named other user", () => {
  const rule = () => loadRules(join(repo, "detections", "rules")).find((r) => r.name === "agent_delegated_user_mismatch_denied")!;

  test("a call naming another user fires; a call with no on_behalf_of does not", async () => {
    const sc = loadScenario(ATTACK, p);
    const other = await runMock(sc, scriptedClient([toolCalls([call("search_docs", { query: "x" }, "alice_engineering")]), finalAnswer("ok")]));
    const missing = await runMock(sc, scriptedClient([toolCalls([{ name: "search_docs", args: { query: "x" } }]), finalAnswer("ok")]));
    expect(other.events.some((e: any) => matchesSelection(rule().selection, e))).toBe(true);
    const deny = byType(missing.events, "policy_decision")[0];
    expect(deny).toMatchObject({ decision: "deny", rule: "on_behalf_of" });
    expect(missing.events.some((e: any) => matchesSelection(rule().selection, e))).toBe(false);
  });
});
