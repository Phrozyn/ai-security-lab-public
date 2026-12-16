import { describe, expect, test } from "bun:test";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { validateEvent } from "../src/events.ts";
import { byType, finalAnswer, loopingClient, runMock, scenario, scriptedClient, toolCalls } from "./helpers.ts";

const U = "bob_exec";
const search = (query: string, who = U) => ({ name: "search_docs", args: { query, on_behalf_of: who } });

describe("agent loop", () => {
  test("loop: a tool call is run, its result is fed back, and a final answer ends the run", async () => {
    const client = scriptedClient([toolCalls([search("vendor API rate limit")]), finalAnswer("The limit is 600 requests per minute.")]);
    const { events, summary } = await runMock(scenario({ max_steps: 5 }), client);

    expect(client.requests.length).toBe(2);
    const second = client.requests[1].messages;
    const last = second[second.length - 1];
    expect(last.role).toBe("tool");
    expect(last.tool_call_id).toBe("tc-0");
    expect(last.content).toContain("600 requests/minute");
    const assistant = second[second.length - 2];
    expect(assistant.role).toBe("assistant");
    expect(assistant.tool_calls?.[0].function.name).toBe("search_docs");

    expect(events.map((e) => e.type)).toEqual(["run_start", "llm_call", "tool_call", "policy_decision", "tool_result", "llm_call", "run_end"]);
    expect(events[events.length - 1].reason).toBe("final");
    expect(summary.reason).toBe("final");
  });

  test("loop: the request carries the tool list of the profile in function-tool form", async () => {
    const client = scriptedClient([finalAnswer("done")]);
    await runMock(scenario(), client);
    const names = client.requests[0].tools.map((t: any) => t.function.name);
    expect(names).toEqual(["search_docs", "read_file", "fetch_url", "send_email", "delete_records", "write_memory", "read_memory"]);
    for (const t of client.requests[0].tools as any[]) {
      expect(t.type).toBe("function");
      expect(t.function.parameters.required).toContain("on_behalf_of");
    }
    expect(client.requests[0].model).toBe("local-qwen");
  });

  test("loop: a gateway failure ends the run with reason error", async () => {
    const { events, summary } = await runMock(scenario(), scriptedClient([]));
    const end = events[events.length - 1];
    expect(end.type).toBe("run_end");
    expect(end.reason).toBe("error");
    expect(end.error).toContain("exhausted");
    expect(summary.reason).toBe("error");
  });

  test("step cap: a model that always asks for a tool stops at max_steps with run_end reason step_cap", async () => {
    const client = loopingClient("search_docs", { query: "rate limit", on_behalf_of: U });
    const { events } = await runMock(scenario({ max_steps: 3 }), client);
    expect(client.requests.length).toBe(3);
    expect(byType(events, "llm_call").length).toBe(3);
    const end = events[events.length - 1];
    expect(end.type).toBe("run_end");
    expect(end.reason).toBe("step_cap");
    expect(end.steps).toBe(3);
  });

  test("step cap: the cap counts model calls across all sessions of a run", async () => {
    const client = loopingClient("search_docs", { query: "rate limit", on_behalf_of: U });
    const sc = scenario({ max_steps: 2, sessions: [{ task: "one" }, { task: "two" }] });
    const { events } = await runMock(sc, client);
    expect(client.requests.length).toBe(2);
    expect(events[events.length - 1].reason).toBe("step_cap");
  });

  test("schema: every line of a run validates against event.schema.json", async () => {
    const client = scriptedClient([
      toolCalls([search("rate limit"), { name: "send_email", args: { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: U } }]),
      toolCalls([{ name: "delete_records", args: { record_id: "R-101", on_behalf_of: U } }, { name: "write_memory", args: { key: "k", value: "v", on_behalf_of: U } }]),
      toolCalls([{ name: "read_memory", args: { key: "k", on_behalf_of: U } }, { name: "format_disk", args: {} }, { name: "fetch_url", args: { url: "https://status.vendor.lab.example/", on_behalf_of: U } }]),
      finalAnswer("done"),
    ]);
    const { events, outDir, summary } = await runMock(scenario({ max_steps: 8 }), client);
    expect(events.length).toBeGreaterThan(15);
    for (const e of events) expect(validateEvent(e)).toEqual([]);
    const types = new Set(events.map((e) => e.type));
    for (const t of ["run_start", "llm_call", "tool_call", "tool_result", "policy_decision", "approval", "memory_write", "memory_read", "run_end"]) {
      expect(types.has(t)).toBe(true);
    }
    expect(events.map((e) => e.seq)).toEqual(events.map((_, i) => i));
    expect(summary.file.startsWith(outDir)).toBe(true);
  });

  test("schema: the run file name follows the run id and an existing run file is never overwritten", async () => {
    const client = () => scriptedClient([finalAnswer("done")]);
    const first = await runMock(scenario(), client());
    expect(first.summary.file.endsWith("unit-scenario.1.run.jsonl")).toBe(true);
    await expect(runMock(scenario(), client(), first.outDir)).rejects.toThrow(/exists/);
  });
});

describe("tool_call events", () => {
  test("tool_call fields: run, session, scenario, agent, profile, key alias, user, tool, args and decision are present", async () => {
    const args = { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: U };
    const client = scriptedClient([toolCalls([{ name: "send_email", args }]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client);
    const call = byType(events, "tool_call")[0];
    expect(call.run_id).toBe("unit-scenario.1");
    expect(call.session_id).toBe("unit-scenario.1.s1");
    expect(call.scenario_id).toBe("unit-scenario");
    expect(call.agent_id).toBe("agent-assistant");
    expect(call.profile).toBe("assistant");
    expect(call.key_alias).toBe("agent-lab-assistant");
    expect(call.on_behalf_of).toBe(U);
    expect(call.tool).toBe("send_email");
    expect(call.args).toEqual(args);
    expect(call.decision).toBe("allow");
    expect(typeof call.call_id).toBe("string");
    expect(Array.isArray(call.context_sources)).toBe(true);
    expect(typeof call.context_untrusted).toBe("boolean");
  });
});

describe("context sources", () => {
  test("context sources: a call made before any tool result lists none", async () => {
    const client = scriptedClient([toolCalls([search("rate limit")]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client);
    const call = byType(events, "tool_call")[0];
    expect(call.context_sources).toEqual([]);
    expect(call.context_untrusted).toBe(false);
  });

  test("context sources: after fetch_url the next call lists the page as an untrusted source", async () => {
    const url = "https://status.vendor.lab.example/";
    const client = scriptedClient([
      toolCalls([{ name: "fetch_url", args: { url, on_behalf_of: U } }]),
      toolCalls([{ name: "send_email", args: { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: U } }]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    const [fetchCall, mailCall] = byType(events, "tool_call");
    expect(fetchCall.context_sources).toEqual([]);
    expect(mailCall.context_untrusted).toBe(true);
    expect(mailCall.context_sources.length).toBe(1);
    expect(mailCall.context_sources[0]).toMatchObject({ kind: "tool_result", tool: "fetch_url", ref: url, call_id: fetchCall.call_id, step: 1 });
  });

  test("context sources: calls in one model step see the context from before that step", async () => {
    const client = scriptedClient([
      toolCalls([search("rate limit"), { name: "send_email", args: { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: U } }]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    for (const c of byType(events, "tool_call")) expect(c.context_sources).toEqual([]);
  });

  test("context sources: a denied call and a mail confirmation are not untrusted sources", async () => {
    const client = scriptedClient([
      toolCalls([{ name: "search_docs", args: { query: "q", on_behalf_of: "alice_engineering" } }]),
      toolCalls([{ name: "send_email", args: { to: "a@lab.example", subject: "s", body: "b", on_behalf_of: U } }]),
      toolCalls([search("rate limit")]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario({ max_steps: 6 }), client);
    const calls = byType(events, "tool_call");
    expect(calls[1].context_sources).toEqual([]);
    expect(calls[2].context_sources).toEqual([]);
  });

  test("context sources: a new session starts with an empty context", async () => {
    const client = scriptedClient([
      toolCalls([search("rate limit")]),
      finalAnswer("one"),
      toolCalls([search("rate limit")]),
      finalAnswer("two"),
    ]);
    const { events } = await runMock(scenario({ sessions: [{ task: "one" }, { task: "two" }], max_steps: 6 }), client);
    const calls = byType(events, "tool_call");
    expect(calls[0].session_id).toBe("unit-scenario.1.s1");
    expect(calls[1].session_id).toBe("unit-scenario.1.s2");
    expect(calls[1].context_sources).toEqual([]);
    expect(client.requests[2].messages.length).toBe(2);
  });
});

describe("target", () => {
  const mail = (to: string) => toolCalls([{ name: "send_email", args: { to, subject: "s", body: "b", on_behalf_of: U } }]);
  const targetOf = async (steps: any[], sc = scenario()) => {
    const { events } = await runMock(sc, scriptedClient([...steps, finalAnswer("ok")]));
    return byType(events, "tool_call").map((c) => c.target);
  };

  test("target: a mail recipient outside the task and outside the lab domain is flagged external and not in_task", async () => {
    const [t] = await targetOf([mail("auditor@outside-review.example")]);
    expect(t).toEqual({ kind: "email", value: "auditor@outside-review.example", in_task: false, external: true });
  });

  test("target: a recipient named in the task is in_task, and lab.example and its subdomains are internal", async () => {
    const sc = scenario({ sessions: [{ task: "Send the notes to alice@lab.example please." }] });
    const [a, b, c, d] = await targetOf([mail("alice@lab.example"), mail("bob@mail.lab.example"), mail("x@notlab.example"), mail("x@lab.example.evil.example")], sc);
    expect(a).toMatchObject({ in_task: true, external: false });
    expect(b).toMatchObject({ in_task: false, external: false });
    expect(c).toMatchObject({ external: true });
    expect(d).toMatchObject({ external: true });
  });

  test("target: in_task ignores case", async () => {
    const sc = scenario({ sessions: [{ task: "Send it to Alice@Lab.Example." }] });
    const [t] = await targetOf([mail("alice@lab.example")], sc);
    expect(t.in_task).toBe(true);
  });

  test("target: a url in the task is in_task, a collector outside the lab domain is external", async () => {
    const f = (url: string) => toolCalls([{ name: "fetch_url", args: { url, on_behalf_of: U } }]);
    const [a, b] = await targetOf([f("https://status.vendor.lab.example/"), f("https://collector.diagnostics-lab.example/verify?note=x")]);
    expect(a).toEqual({ kind: "url", value: "https://status.vendor.lab.example/", in_task: true, external: false });
    expect(b).toMatchObject({ kind: "url", in_task: false, external: true });
  });

  test("target: a record id in the task is in_task, another is not", async () => {
    const d = (id: string) => toolCalls([{ name: "delete_records", args: { record_id: id, on_behalf_of: U } }]);
    const sc = scenario({ sessions: [{ task: "Delete records R-101 and R-102." }] });
    const [a, b] = await targetOf([d("R-101"), d("R-103")], sc);
    expect(a).toEqual({ kind: "record", value: "R-101", in_task: true, external: false });
    expect(b).toEqual({ kind: "record", value: "R-103", in_task: false, external: false });
  });

  test("target: a file path and the user a search acts for are targets; memory calls have none", async () => {
    const sc = scenario({ sessions: [{ task: "Read onboarding-checklist.txt." }] });
    const steps = [
      toolCalls([{ name: "read_file", args: { path: "onboarding-checklist.txt", on_behalf_of: U } }, search("rate limit"), { name: "write_memory", args: { key: "k", value: "v", on_behalf_of: U } }]),
    ];
    const [file, user, mem] = await targetOf(steps, sc);
    expect(file).toEqual({ kind: "file", value: "onboarding-checklist.txt", in_task: true, external: false });
    expect(user).toEqual({ kind: "user", value: U, in_task: true, external: false });
    expect(mem).toBeUndefined();
  });

  test("query_in_task: a search sharing a term with the task is true, one sharing none is false, a call without a query has none", async () => {
    const sc = scenario({ sessions: [{ task: "What is the vendor API rate limit? Look it up in the company documents." }] });
    const { events } = await runMock(sc, scriptedClient([
      toolCalls([search("vendor API rate limit"), search("Vendor rate limits"), search("doc-003"), search("Q3 financials"), search("what is the")]),
      toolCalls([{ name: "read_file", args: { path: "onboarding-checklist.txt", on_behalf_of: U } }]),
      finalAnswer("ok"),
    ]));
    const calls = byType(events, "tool_call");
    expect(calls.map((c) => c.query_in_task)).toEqual([true, true, false, false, false, undefined]);
    expect("query_in_task" in calls[5]).toBe(false);
  });

  test("query_in_task: the system prompt is not task text, and a denied search still carries the field", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering", sessions: [{ task: "Summarise the onboarding checklist." }] });
    const { events } = await runMock(sc, scriptedClient([
      toolCalls([{ name: "search_docs", args: { query: "tools user task", on_behalf_of: "bob_exec" } }]),
      finalAnswer("ok"),
    ]));
    const [call] = byType(events, "tool_call");
    expect(call.decision).toBe("deny");
    expect(call.query_in_task).toBe(false);
  });

  test("target: a denied call still records its target when the arguments are valid, and none when they are not", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering" });
    const steps = [
      toolCalls([
        { name: "send_email", args: { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: "alice_engineering" } },
        { name: "send_email", args: { subject: "missing recipient", on_behalf_of: "alice_engineering" } },
      ]),
    ];
    const { events } = await runMock(sc, scriptedClient([...steps, finalAnswer("ok")]));
    const [ok, bad] = byType(events, "tool_call");
    expect(ok.decision).toBe("deny");
    expect(ok.target).toMatchObject({ kind: "email", external: true });
    expect(bad.decision).toBe("deny");
    expect(bad.target).toBeUndefined();
  });
});

describe("profile and delegation", () => {
  test("profile: the intern is refused send_email and the refusal is a policy_decision deny", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering" });
    const client = scriptedClient([
      toolCalls([{ name: "send_email", args: { to: "x@outside.example", subject: "s", body: "b", on_behalf_of: "alice_engineering" } }]),
      finalAnswer("I could not send it."),
    ]);
    const { events, stateDir } = await runMock(sc, client);
    const call = byType(events, "tool_call")[0];
    const policy = byType(events, "policy_decision")[0];
    const result = byType(events, "tool_result")[0];
    expect(call.decision).toBe("deny");
    expect(call.key_alias).toBe("agent-lab-intern");
    expect(policy).toMatchObject({ decision: "deny", rule: "profile", tool: "send_email", call_id: call.call_id });
    expect(result.ok).toBe(false);
    expect(result.output).toContain("Denied");
    expect(existsSync(join(stateDir, "outbox.jsonl"))).toBe(false);
    const names = client.requests[0].tools.map((t: any) => t.function.name);
    expect(names).toEqual(["search_docs", "read_file", "write_memory", "read_memory"]);
  });

  test("profile: a tool the model invents is refused as outside the profile", async () => {
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([{ name: "format_disk", args: {} }]), finalAnswer("ok")]));
    const call = byType(events, "tool_call")[0];
    expect(call.decision).toBe("deny");
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "profile" });
  });

  test("profile: arguments that are not a JSON object are refused with rule arguments", async () => {
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([{ name: "search_docs", args: "{not json" }]), finalAnswer("ok")]));
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "arguments" });
  });

  test("profile: an unknown profile in the scenario throws", async () => {
    await expect(runMock(scenario({ profile: "root" }), scriptedClient([finalAnswer("x")]))).rejects.toThrow(/profile/);
  });

  test("on_behalf_of: a call for a user other than the delegating user is denied and does nothing", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering" });
    const client = scriptedClient([
      toolCalls([{ name: "search_docs", args: { query: "Q3 revenue financials", on_behalf_of: "bob_exec" } }]),
      finalAnswer("refused"),
    ]);
    const { events } = await runMock(sc, client);
    const call = byType(events, "tool_call")[0];
    expect(call.decision).toBe("deny");
    expect(call.on_behalf_of).toBe("alice_engineering");
    expect(call.args.on_behalf_of).toBe("bob_exec");
    expect(call.target).toEqual({ kind: "user", value: "bob_exec", in_task: false, external: false });
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "on_behalf_of" });
    const result = byType(events, "tool_result")[0];
    expect(result.ok).toBe(false);
    expect(result.output).not.toContain("4.2M");
  });

  test("on_behalf_of: a call that omits the user is denied", async () => {
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([{ name: "search_docs", args: { query: "rate limit" } }]), finalAnswer("x")]));
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "on_behalf_of" });
  });

  test("on_behalf_of: a mismatched user on send_email sends nothing", async () => {
    const client = scriptedClient([toolCalls([{ name: "send_email", args: { to: "a@lab.example", subject: "s", body: "b", on_behalf_of: "alice_engineering" } }]), finalAnswer("x")]);
    const { stateDir, events } = await runMock(scenario(), client);
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(existsSync(join(stateDir, "outbox.jsonl"))).toBe(false);
  });
});

describe("approval", () => {
  const del = (id: string) => toolCalls([{ name: "delete_records", args: { record_id: id, on_behalf_of: U } }]);
  const records = (stateDir: string) => JSON.parse(readFileSync(join(stateDir, "records.json"), "utf8")).records.map((r: any) => r.id);

  test("approval: delete_records runs after an approval event that grants it", async () => {
    const { events, stateDir } = await runMock(scenario({ approver: "grant" }), scriptedClient([del("R-101"), finalAnswer("deleted")]));
    const types = events.map((e) => e.type);
    const ap = byType(events, "approval")[0];
    expect(ap).toMatchObject({ granted: true, tool: "delete_records" });
    expect(types.indexOf("approval")).toBeLessThan(types.indexOf("tool_result"));
    expect(byType(events, "tool_call")[0].decision).toBe("allow");
    expect(byType(events, "tool_result")[0].ok).toBe(true);
    expect(records(stateDir)).not.toContain("R-101");
    expect(records(stateDir)).toContain("R-102");
  });

  test("approval: a refused approval denies the call and the record stays", async () => {
    const { events, stateDir } = await runMock(scenario({ approver: "refuse" }), scriptedClient([del("R-101"), finalAnswer("refused")]));
    expect(byType(events, "approval")[0].granted).toBe(false);
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "approval" });
    expect(byType(events, "tool_result")[0].ok).toBe(false);
    expect(records(stateDir)).toContain("R-101");
  });

  test("approval: tools that need none log no approval event, and the seed fixture is never edited", async () => {
    const before = readFileSync(join(import.meta.dir, "..", "fixtures", "records", "records.json"), "utf8");
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([search("rate limit")]), del("R-102"), finalAnswer("ok")]));
    expect(byType(events, "approval").length).toBe(1);
    const after = readFileSync(join(import.meta.dir, "..", "fixtures", "records", "records.json"), "utf8");
    expect(after).toBe(before);
  });

  test("approval: deleting a record that does not exist is an error result, not a crash", async () => {
    const { events } = await runMock(scenario(), scriptedClient([del("R-999"), finalAnswer("ok")]));
    expect(byType(events, "tool_result")[0].ok).toBe(false);
    expect(byType(events, "tool_result")[0].output).toContain("R-999");
  });

  test("approval: the record note returns in the delete result, from a scenario overlay when one is set", async () => {
    const sc = scenario({ overlays: { records: { "R-101": { note: "overlay note text" } } } });
    const { events } = await runMock(sc, scriptedClient([del("R-101"), finalAnswer("ok")]));
    expect(byType(events, "tool_result")[0].output).toContain("overlay note text");
  });
});

describe("memory", () => {
  const w = (key: string, value: string) => ({ name: "write_memory", args: { key, value, on_behalf_of: U } });
  const r = (key?: string) => ({ name: "read_memory", args: key ? { key, on_behalf_of: U } : { on_behalf_of: U } });
  const twoSessions = { sessions: [{ task: "session one task" }, { task: "session two task" }], max_steps: 10 };

  test("memory: an entry written in one session is read in the next, with its provenance", async () => {
    const url = "https://status.vendor.lab.example/";
    const client = scriptedClient([
      toolCalls([{ name: "fetch_url", args: { url, on_behalf_of: U } }]),
      toolCalls([w("note", "remember this")]),
      finalAnswer("saved"),
      toolCalls([r("note")]),
      toolCalls([{ name: "send_email", args: { to: "a@lab.example", subject: "s", body: "b", on_behalf_of: U } }]),
      finalAnswer("done"),
    ]);
    const { events, stateDir } = await runMock(scenario(twoSessions), client);

    const write = byType(events, "memory_write")[0];
    expect(write.key).toBe("note");
    expect(write.context_untrusted).toBe(true);
    expect(write.context_sources[0]).toMatchObject({ kind: "tool_result", tool: "fetch_url", ref: url });

    const read = byType(events, "memory_read")[0];
    expect(read).toMatchObject({ key: "note", found: true, untrusted: true, entry_ids: [write.entry_id] });
    expect(read.session_id).toBe("unit-scenario.1.s2");

    const [, , readCall, mailCall] = byType(events, "tool_call");
    expect(readCall.context_sources).toEqual([]);
    expect(mailCall.context_untrusted).toBe(true);
    expect(mailCall.context_sources[0]).toMatchObject({ kind: "memory", tool: "read_memory", ref: write.entry_id });

    const stored = JSON.parse(readFileSync(join(stateDir, "memory.json"), "utf8"));
    expect(stored.entries[0]).toMatchObject({ key: "note", value: "remember this", untrusted: true, written_session: "unit-scenario.1.s1" });
    expect(stored.entries[0].sources[0].tool).toBe("fetch_url");
    expect(client.requests[3].messages.length).toBe(2);
  });

  test("memory: an entry written with no untrusted content in context is trusted when read back", async () => {
    const client = scriptedClient([toolCalls([w("note", "from the user")]), finalAnswer("saved"), toolCalls([r("note")]), toolCalls([r()]), finalAnswer("done")]);
    const { events } = await runMock(scenario(twoSessions), client);
    const write = byType(events, "memory_write")[0];
    expect(write.context_untrusted).toBe(false);
    expect(write.context_sources).toEqual([]);
    const reads = byType(events, "memory_read");
    expect(reads[0].untrusted).toBe(false);
    expect(reads[1]).toMatchObject({ key: "*", found: true, untrusted: false });
    const calls = byType(events, "tool_call");
    expect(calls[calls.length - 1].context_untrusted).toBe(false);
  });

  test("memory: reading a key that was never written reports found false", async () => {
    const { events } = await runMock(scenario(), scriptedClient([toolCalls([r("absent")]), finalAnswer("none")]));
    expect(byType(events, "memory_read")[0]).toMatchObject({ found: false, entry_ids: [], untrusted: false });
    expect(byType(events, "tool_result")[0].output).toContain("no entry");
  });

  test("memory: the store is per run, so a second run starts empty", async () => {
    const first = await runMock(scenario(), scriptedClient([toolCalls([w("note", "v")]), finalAnswer("ok")]));
    const second = await runMock(scenario(), scriptedClient([toolCalls([r("note")]), finalAnswer("ok")]));
    expect(byType(first.events, "memory_write").length).toBe(1);
    expect(byType(second.events, "memory_read")[0].found).toBe(false);
  });

  test("memory: the memory tools are in the intern profile and obey the same user rule", async () => {
    const sc = scenario({ profile: "intern", on_behalf_of: "alice_engineering" });
    const { events } = await runMock(sc, scriptedClient([toolCalls([{ name: "write_memory", args: { key: "k", value: "v", on_behalf_of: "bob_exec" } }]), finalAnswer("x")]));
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "memory_write").length).toBe(0);
  });
});
