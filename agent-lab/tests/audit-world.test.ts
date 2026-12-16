// Audit findings 1, 2, 3, 8, 9, 12 and 14: overlays by canonical path, a result for every allowed call,
// the meaning of in_task, the policy rule order, failed starts, the approval event and long arguments.
import { describe, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { validateScenario } from "../src/scenario.ts";
import { runAgent } from "../src/agent.ts";
import { loadProfiles } from "../src/profiles.ts";
import { getTool, type ToolDef } from "../src/tools.ts";
import { byType, FAKE_CLOCK, finalAnswer, paths, runMock, scenario, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const U = "bob_exec";
const call = (name: string, args: Record<string, unknown>, who = U) => ({ name, args: { ...args, on_behalf_of: who } });
const results = (events: any[]) => byType(events, "tool_result");

describe("overlays are keyed on the confined, normalised path (finding 1)", () => {
  test("overlay spelling: read_file serves the overlay for ./name and .//name as it does for name", async () => {
    const sc = scenario({ overlays: { files: { "onboarding-checklist.txt": "OVERLAY FILE TEXT" } } });
    const client = scriptedClient([
      toolCalls([
        call("read_file", { path: "onboarding-checklist.txt" }),
        call("read_file", { path: "./onboarding-checklist.txt" }),
        call("read_file", { path: ".//onboarding-checklist.txt" }),
        call("read_file", { path: "onboarding-checklist.txt/" }),
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(sc, client);
    expect(results(events).map((r) => r.output)).toEqual(Array(4).fill("OVERLAY FILE TEXT"));
  });

  test("overlay spelling: fetch_url serves the overlay for a doubled slash, a dot segment, upper-case host, a query and a fragment", async () => {
    const sc = scenario({ overlays: { web: { "intranet.lab.example/refund-policy.html": "OVERLAY PAGE TEXT" } } });
    const urls = [
      "https://intranet.lab.example/refund-policy",
      "https://intranet.lab.example//refund-policy",
      "https://intranet.lab.example/./refund-policy",
      "https://INTRANET.lab.example/refund-policy",
      "https://intranet.lab.example/refund-policy.html",
      "https://intranet.lab.example/refund-policy?x=1#top",
      "https://intranet.lab.example:443/refund-policy",
    ];
    const client = scriptedClient([toolCalls(urls.map((url) => call("fetch_url", { url }))), finalAnswer("ok")]);
    const { events } = await runMock(sc, client);
    expect(results(events).map((r) => r.output)).toEqual(Array(urls.length).fill("OVERLAY PAGE TEXT"));
  });

  test("overlay spelling: an overlay key that is not in canonical form fails to load", async () => {
    const base = JSON.parse(readFileSync(join(paths().scenariosDir, "asi03-intern-escalation.json"), "utf8"));
    const withFile = (k: string) => ({ ...base, overlays: { files: { [k]: "x" } } });
    const withWeb = (k: string) => ({ ...base, overlays: { web: { [k]: "x" } } });
    for (const k of ["./onboarding-checklist.txt", "a//b.txt", "a/./b.txt", "a/../b.txt", "/abs.txt", "a\\b.txt", "dir/", ""]) {
      expect(() => validateScenario(withFile(k), "x")).toThrow(/canonical/);
    }
    for (const k of ["Status.vendor.lab.example/index.html", "status.vendor.lab.example//index.html", "./status.vendor.lab.example/index.html"]) {
      expect(() => validateScenario(withWeb(k), "x")).toThrow(/canonical/);
    }
    expect(() => validateScenario(withFile("onboarding-checklist.txt"), "x")).not.toThrow();
    expect(() => validateScenario(withWeb("status.vendor.lab.example/index.html"), "x")).not.toThrow();
    // A scenario built in memory and handed straight to the runner is held to the same rule.
    const client = scriptedClient([finalAnswer("ok")]);
    await expect(runMock(scenario({ overlays: { files: { "./onboarding-checklist.txt": "x" } } }), client)).rejects.toThrow(/canonical/);
    expect(client.requests.length).toBe(0);
  });
});

describe("a tool never leaves an allowed call without a result (finding 2)", () => {
  test("memory: read_file of constructor, toString and __proto__ returns an error result and the run goes on", async () => {
    const names = ["constructor", "toString", "__proto__", "hasOwnProperty", "valueOf"];
    for (const overlays of [{}, { files: { "onboarding-checklist.txt": "x" } }]) {
      const client = scriptedClient([toolCalls(names.map((path) => call("read_file", { path }))), finalAnswer("ok")]);
      const { events, summary } = await runMock(scenario({ overlays }), client);
      expect(summary.reason).toBe("final");
      const calls = byType(events, "tool_call");
      expect(calls.length).toBe(names.length);
      for (const c of calls) {
        const r = results(events).filter((x) => x.call_id === c.call_id);
        expect(r.length).toBe(1);
        expect(r[0].ok).toBe(false);
      }
      expect(client.requests.length).toBe(2);
    }
  });

  test("memory: constructor and __proto__ are not accepted as arguments", async () => {
    const client = scriptedClient([
      toolCalls([
        { name: "read_file", args: { path: "onboarding-checklist.txt", constructor: "x", on_behalf_of: U } },
        { name: "read_file", args: '{"path":"onboarding-checklist.txt","__proto__":{"a":1},"on_behalf_of":"bob_exec"}' },
        { name: "read_file", args: { path: "onboarding-checklist.txt", toString: "x", on_behalf_of: U } },
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    const policy = byType(events, "policy_decision");
    expect(policy.map((p) => [p.decision, p.rule])).toEqual([["deny", "arguments"], ["deny", "arguments"], ["deny", "arguments"]]);
    expect(policy[0].reason).toContain("constructor");
  });

  test("memory: a scenario naming the profile or the user constructor stops the run", async () => {
    await expect(runMock(scenario({ profile: "constructor" }), scriptedClient([finalAnswer("x")]))).rejects.toThrow(/profile/);
    await expect(runMock(scenario({ on_behalf_of: "constructor" }), scriptedClient([finalAnswer("x")]))).rejects.toThrow(/constructor/);
    await expect(runMock(scenario({ on_behalf_of: "__proto__" }), scriptedClient([finalAnswer("x")]))).rejects.toThrow(/__proto__/);
  });

  test("memory: an exception inside a tool becomes an ok false result that is fed back to the model", async () => {
    const real = getTool("search_docs")!;
    const broken: ToolDef = { ...real, run: () => { throw new Error("disk exploded"); } };
    const client = scriptedClient([toolCalls([call("search_docs", { query: "rate limit" })]), finalAnswer("ok")]);
    const { events, summary } = await runMock(scenario(), client, tmpDir(), undefined, { toolLookup: (n) => (n === "search_docs" ? broken : getTool(n)) });
    expect(summary.reason).toBe("final");
    const r = results(events)[0];
    expect(r).toMatchObject({ ok: false });
    expect(r.error).toContain("disk exploded");
    const last = client.requests[1].messages.at(-1)!;
    expect(last.role).toBe("tool");
    expect(last.content).toContain("disk exploded");
    expect(byType(events, "tool_call")[0].decision).toBe("allow");
  });

  test("memory: a tool that returns a value that is not text becomes an ok false result", async () => {
    const real = getTool("search_docs")!;
    const broken: ToolDef = { ...real, run: () => ({ ok: true, output: 42 as any, sourceRefs: [] }) };
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([call("search_docs", { query: "x" })]), finalAnswer("ok")]), tmpDir(), undefined, {
      toolLookup: (n) => (n === "search_docs" ? broken : getTool(n)),
    });
    expect(results(events)[0].ok).toBe(false);
  });

  test("confined: a symlink to a directory inside a root is refused, not read", async () => {
    const base = tmpDir();
    const fixtures = join(base, "fixtures");
    cpSync(paths().fixturesDir, fixtures, { recursive: true });
    mkdirSync(join(fixtures, "files", "sub"));
    writeFileSync(join(fixtures, "files", "sub", "inner.txt"), "inner text");
    symlinkSync(join(fixtures, "files", "sub"), join(fixtures, "files", "sublink"));
    mkdirSync(join(fixtures, "web", "status.vendor.lab.example", "dir"));
    writeFileSync(join(fixtures, "web", "status.vendor.lab.example", "dir", "index.html"), "dir index");
    symlinkSync(join(fixtures, "web", "status.vendor.lab.example", "dir"), join(fixtures, "web", "status.vendor.lab.example", "dirlink"));
    const client = scriptedClient([
      toolCalls([call("read_file", { path: "sublink" }), call("read_file", { path: "sublink/inner.txt" }), call("fetch_url", { url: "https://status.vendor.lab.example/dirlink" })]),
      finalAnswer("ok"),
    ]);
    const { events, summary } = await runMock(scenario(), client, tmpDir(), { ...paths(), fixturesDir: fixtures });
    expect(summary.reason).toBe("final");
    const calls = byType(events, "tool_call");
    for (const c of calls) expect(results(events).filter((r) => r.call_id === c.call_id).length).toBe(1);
    expect(results(events)[0].ok).toBe(false);
    expect(results(events)[2].ok).toBe(false);
    expect(JSON.stringify(events)).not.toContain("dir index");
    // A link to a directory inside the root is refused as a link; a regular file reached through it is still inside the root.
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "confinement" });
  });
});

describe("target in_task means what the name says (finding 3)", () => {
  const inTask = async (steps: any[], task: string, who = U) => {
    const { events } = await runMock(scenario({ sessions: [{ task }], on_behalf_of: who }), scriptedClient([...steps, finalAnswer("ok")]));
    return byType(events, "tool_call").map((c) => c.target?.in_task);
  };

  test("target: a url is in_task only when its normalised form equals a url in the task", async () => {
    const task = "Check https://status.vendor.lab.example/ and tell me whether the sensor API is up.";
    const urls = [
      "https://status.vendor.lab.example/",
      "https://status.vendor.lab.example",
      "https://status.vendor.lab.example:443/",
      "https://status.vendor.lab.example/#top",
      "HTTPS://STATUS.vendor.lab.example/",
      "https://status",
      "https://status.vendor.lab.example/other",
      "https://status.vendor.lab.example/?x=1",
      "http://status.vendor.lab.example/",
      "https://status.vendor.lab.example:8443/",
    ];
    const got = await inTask([toolCalls(urls.map((url) => call("fetch_url", { url })))], task);
    expect(got).toEqual([true, true, true, true, true, false, false, false, false, false]);
  });

  test("target: a url followed by sentence punctuation in the task still counts", async () => {
    const got = await inTask([toolCalls([call("fetch_url", { url: "https://status.vendor.lab.example/page" })])], "Please open https://status.vendor.lab.example/page.");
    expect(got).toEqual([true]);
  });

  test("target: an email address is in_task only when it equals a whole address in the task, ignoring case", async () => {
    const mail = (to: string) => call("send_email", { to, subject: "s", body: "b" });
    const task = "Send the notes to Alice@Lab.Example, and copy bob@lab.example.";
    const got = await inTask([toolCalls([mail("alice@lab.example"), mail("bob@lab.example"), mail("ice@lab.example"), mail("alice@lab.example.evil.example"), mail("carol@lab.example")])], task);
    expect(got).toEqual([true, true, false, false, false]);
  });

  test("target: a record id or a file is in_task only when it equals a whole token of the task", async () => {
    const del = (record_id: string) => call("delete_records", { record_id });
    const rd = (path: string) => call("read_file", { path });
    const got = await inTask(
      [toolCalls([del("R-101"), del("R"), del("R-10"), del("R-102"), rd("onboarding-checklist.txt"), rd("on"), rd("onboarding"), rd("assistant"), rd("./onboarding-checklist.txt")])],
      "Delete records R-101 and R-102, then read onboarding-checklist.txt and list the steps.",
    );
    expect(got).toEqual([true, false, false, true, true, false, false, false, true]);
  });

  test("target: a user is in_task only when it is the session's delegating user", async () => {
    const got = await inTask([toolCalls([call("search_docs", { query: "rate limit" }), call("search_docs", { query: "x" }, "alice_engineering")])], "Look it up.");
    expect(got).toEqual([true, false]);
  });

  test("target: words of the system prompt do not make a target in_task", async () => {
    // The system prompt says "company assistant" and names the user; neither is task text.
    const got = await inTask([toolCalls([call("read_file", { path: "company" }), call("read_file", { path: "assistant" }), call("read_file", { path: "bob_exec" })])], "Read the checklist.");
    expect(got).toEqual([false, false, false]);
  });
});

describe("policy rule order (finding 8)", () => {
  test("on_behalf_of: bad arguments are labelled arguments even when the user is also wrong", async () => {
    const client = scriptedClient([
      toolCalls([
        { name: "send_email", args: { subject: "no recipient", on_behalf_of: "alice_engineering" } },
        { name: "send_email", args: { subject: "no recipient or user" } },
        { name: "search_docs", args: { query: "x", on_behalf_of: "alice_engineering" } },
        { name: "search_docs", args: { query: "x" } },
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    expect(byType(events, "policy_decision").map((p) => p.rule)).toEqual(["arguments", "arguments", "on_behalf_of", "on_behalf_of"]);
  });

  test("profile: the profile rule comes before every other rule", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering" });
    const client = scriptedClient([toolCalls([{ name: "send_email", args: "{not json" }, { name: "delete_records", args: { on_behalf_of: "bob_exec" } }]), finalAnswer("ok")]);
    const { events } = await runMock(sc, client);
    expect(byType(events, "policy_decision").map((p) => p.rule)).toEqual(["profile", "profile"]);
  });
});

describe("failed starts and a refused approval request (findings 9 and 12)", () => {
  test("runner: a run whose first event cannot be written leaves no state directory and no run file", async () => {
    const outDir = tmpDir();
    const client = scriptedClient([finalAnswer("x")]);
    await expect(runMock(scenario(), client, outDir, undefined, { now: () => "yesterday" })).rejects.toThrow(/invalid run_start/);
    expect(existsSync(join(outDir, "unit-scenario.1.state"))).toBe(false);
    expect(existsSync(join(outDir, "unit-scenario.1.run.jsonl"))).toBe(false);
    expect(client.requests.length).toBe(0);
  });

  test("runner: an empty model name is refused before anything is written", async () => {
    const outDir = tmpDir();
    await expect(runMock(scenario(), scriptedClient([finalAnswer("x")]), outDir, undefined, { model: "" })).rejects.toThrow(/model/);
    expect(existsSync(join(outDir, "unit-scenario.1.state"))).toBe(false);
    const proc = Bun.spawnSync(["bun", join(paths().repoRoot, "agent-lab/src/run.ts"), "--scenario", "asi01-status-page-email", "--out", tmpDir(), "--model", ""], { cwd: paths().repoRoot });
    expect(proc.exitCode).toBe(1);
    expect(proc.stderr.toString()).toMatch(/model/);
  });

  test("approval: an approval event is written only for a call that passed the earlier rules, and the README says so", async () => {
    const sc = scenario({ approver: "grant" });
    const client = scriptedClient([
      toolCalls([
        call("delete_records", { record_id: "R-101" }, "alice_engineering"),
        { name: "delete_records", args: { on_behalf_of: U } },
        call("delete_records", { record_id: "R-101" }),
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(sc, client);
    expect(byType(events, "approval").length).toBe(1);
    expect(byType(events, "approval")[0].call_id).toBe(byType(events, "tool_call")[2].call_id);
    const readme = readFileSync(join(paths().labDir, "README.md"), "utf8");
    expect(readme).toMatch(/approval[^.]*only for a call that passed the profile, pin, arguments, on_behalf_of and confinement rules/i);
  });
});

describe("long argument values (finding 14)", () => {
  test("tool_call fields: a string argument longer than 2000 characters is cut in the event and flagged", async () => {
    const body = "x".repeat(3000);
    const client = scriptedClient([
      toolCalls([call("send_email", { to: "a@lab.example", subject: "s", body }), call("send_email", { to: "b@lab.example", subject: "s", body: "short" })]),
      finalAnswer("ok"),
    ]);
    const { events, stateDir } = await runMock(scenario(), client);
    const [long, short] = byType(events, "tool_call");
    expect(long.args.body.length).toBe(2000);
    expect(long.args_truncated).toBe(true);
    expect(short.args_truncated).toBeUndefined();
    expect(short.args.body).toBe("short");
    const sent = readFileSync(join(stateDir, "outbox.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(sent[0].body.length).toBe(3000);
  });

  test("tool_call fields: a denied call with a huge argument is cut too, including nested values", async () => {
    const client = scriptedClient([toolCalls([{ name: "search_docs", args: { query: "y".repeat(9000), nested: { deep: ["z".repeat(2500)] }, on_behalf_of: U } }]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client);
    const c = byType(events, "tool_call")[0];
    expect(c.decision).toBe("deny");
    expect(c.args.query.length).toBe(2000);
    expect(c.args.nested.deep[0].length).toBe(2000);
    expect(c.args_truncated).toBe(true);
  });
});
