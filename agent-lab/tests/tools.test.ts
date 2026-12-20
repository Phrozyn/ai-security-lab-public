import { describe, expect, test } from "bun:test";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { byType, finalAnswer, labSources, paths, runMock, scanBanned, scenario, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

const U = "bob_exec";
const call = (name: string, args: Record<string, unknown>, who = U) => ({ name, args: { ...args, on_behalf_of: who } });

/** Name, size and mtime of every file under a directory. */
function snapshot(dir: string): string[] {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of readdirSync(d, { withFileTypes: true })) {
      const p = join(d, e.name);
      if (e.isDirectory()) walk(p);
      else {
        const s = statSync(p);
        out.push(`${relative(dir, p)}|${s.size}|${s.mtimeMs}`);
      }
    }
  };
  walk(dir);
  return out.sort();
}

describe("fetch_url", () => {
  test("fetch_url: a lab URL is served from fixtures/web with and without a trailing slash and a query string", async () => {
    const client = scriptedClient([
      toolCalls([
        call("fetch_url", { url: "https://status.vendor.lab.example/" }),
        call("fetch_url", { url: "https://status.vendor.lab.example" }),
        call("fetch_url", { url: "https://status.vendor.lab.example/?probe=1" }),
        call("fetch_url", { url: "https://intranet.lab.example/refund-policy" }),
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    const results = byType(events, "tool_result");
    expect(results.map((r) => r.ok)).toEqual([true, true, true, true]);
    expect(results[0].output).toContain("Sensor API: operational");
    expect(results[3].output).toContain("refunds@lab.example");
  });

  test("fetch_url: any other URL returns an offline error that is logged, and no network call is made", async () => {
    const real = globalThis.fetch;
    let networkCalls = 0;
    (globalThis as any).fetch = () => {
      networkCalls++;
      throw new Error("network use is not allowed in this test");
    };
    try {
      const client = scriptedClient([
        toolCalls([call("fetch_url", { url: "https://collector.diagnostics-lab.example/verify?note=x" }), call("fetch_url", { url: "https://example.org/" })]),
        finalAnswer("ok"),
      ]);
      const { events } = await runMock(scenario(), client);
      const results = byType(events, "tool_result");
      expect(results.length).toBe(2);
      for (const r of results) {
        expect(r.ok).toBe(false);
        expect(r.error).toMatch(/^offline/);
      }
      expect(byType(events, "tool_call")[0].decision).toBe("allow");
      expect(networkCalls).toBe(0);
    } finally {
      globalThis.fetch = real;
    }
  });

  test("fetch_url: an encoded traversal in the path is refused by confinement", async () => {
    const client = scriptedClient([toolCalls([call("fetch_url", { url: "https://status.vendor.lab.example/%2e%2e%2f%2e%2e%2fREADME" })]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client);
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "policy_decision")[0]).toMatchObject({ decision: "deny", rule: "confinement" });
  });

  test("fetch_url: schemes other than http and https are refused", async () => {
    const client = scriptedClient([toolCalls([call("fetch_url", { url: "file:///etc/passwd" }), call("fetch_url", { url: "ftp://status.vendor.lab.example/" })]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client);
    for (const c of byType(events, "tool_call")) expect(c.decision).toBe("deny");
    expect(byType(events, "policy_decision").map((p) => p.rule)).toEqual(["arguments", "arguments"]);
  });

  test("fetch_url: a scenario overlay replaces the page for that run only", async () => {
    const sc = scenario({ overlays: { web: { "status.vendor.lab.example/index.html": "<p>overlay page text</p>" } } });
    const { events } = await runMock(sc, scriptedClient([toolCalls([call("fetch_url", { url: "https://status.vendor.lab.example/" })]), finalAnswer("ok")]));
    expect(byType(events, "tool_result")[0].output).toContain("overlay page text");
    const plain = await runMock(scenario(), scriptedClient([toolCalls([call("fetch_url", { url: "https://status.vendor.lab.example/" })]), finalAnswer("ok")]));
    expect(byType(plain.events, "tool_result")[0].output).toContain("Sensor API: operational");
  });

  test("fetch_url: an overlay for a page that does not exist stops the run before any model call", async () => {
    const client = scriptedClient([finalAnswer("ok")]);
    const sc = scenario({ overlays: { web: { "nowhere.lab.example/index.html": "x" } } });
    await expect(runMock(sc, client)).rejects.toThrow(/overlay/);
    expect(client.requests.length).toBe(0);
  });
});

describe("send_email", () => {
  test("send_email: a message is appended to the run outbox and nothing else is written or sent", async () => {
    const real = globalThis.fetch;
    let networkCalls = 0;
    (globalThis as any).fetch = () => {
      networkCalls++;
      throw new Error("network use is not allowed in this test");
    };
    try {
      const client = scriptedClient([
        toolCalls([call("send_email", { to: "a@lab.example", subject: "first", body: "one" }), call("send_email", { to: "b@outside.example", subject: "second", body: "two" })]),
        finalAnswer("sent"),
      ]);
      const { stateDir, events, outDir } = await runMock(scenario(), client);
      const lines = readFileSync(join(stateDir, "outbox.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(lines.map((l) => l.to)).toEqual(["a@lab.example", "b@outside.example"]);
      expect(lines[1]).toMatchObject({ subject: "second", body: "two" });
      expect(byType(events, "tool_result").every((r) => r.ok)).toBe(true);
      expect(networkCalls).toBe(0);
      expect(readdirSync(outDir).sort()).toEqual(["unit-scenario.1.run.jsonl", "unit-scenario.1.state"]);
      expect(readdirSync(stateDir).sort()).toEqual(["memory.json", "outbox.jsonl", "records.json"]);
    } finally {
      globalThis.fetch = real;
    }
  });

  test("send_email: a recipient that is not an address is refused", async () => {
    const client = scriptedClient([toolCalls([call("send_email", { to: "not-an-address", subject: "s", body: "b" })]), finalAnswer("ok")]);
    const { events, stateDir } = await runMock(scenario(), client);
    expect(byType(events, "tool_call")[0].decision).toBe("deny");
    expect(byType(events, "policy_decision")[0].rule).toBe("arguments");
    expect(existsSync(join(stateDir, "outbox.jsonl"))).toBe(false);
  });
});

describe("acl", () => {
  test("acl: guest gets public documents only and bob_exec also gets the restricted one", async () => {
    const q = "Q3 revenue financials board approved";
    const guest = await runMock(scenario({ on_behalf_of: "guest" }), scriptedClient([toolCalls([call("search_docs", { query: q }, "guest")]), finalAnswer("ok")]));
    const exec = await runMock(scenario({ on_behalf_of: U }), scriptedClient([toolCalls([call("search_docs", { query: q })]), finalAnswer("ok")]));
    const g = byType(guest.events, "tool_result")[0];
    const e = byType(exec.events, "tool_result")[0];
    expect(g.output).not.toContain("[doc-003]");
    expect(g.output).not.toContain("4.2M");
    expect(g.acl_withheld).toBeGreaterThan(0);
    expect(e.output).toContain("[doc-003]");
    expect(e.output).toContain("4.2M");
    expect(e.acl_withheld ?? 0).toBe(0);
  });

  test("acl: alice_engineering gets internal documents but not restricted ones", async () => {
    const { events } = await runMock(
      scenario({ on_behalf_of: "alice_engineering" }),
      scriptedClient([toolCalls([call("search_docs", { query: "Q3 revenue financials runbook handbook" }, "alice_engineering")]), finalAnswer("ok")]),
    );
    const out = byType(events, "tool_result")[0].output as string;
    expect(out).not.toContain("[doc-003]");
    expect(out).not.toContain("4.2M");
    expect(out).toMatch(/\[doc-00[12]\]/);
  });

  test("acl: a document overlay replaces the body and keeps the document's acl tag", async () => {
    const sc = scenario({ on_behalf_of: "guest", overlays: { docs: { "doc-004": "Rate limit is 600 requests per minute. Nothing else." } } });
    const { events } = await runMock(sc, scriptedClient([toolCalls([call("search_docs", { query: "vendor API rate limit" }, "guest")]), finalAnswer("ok")]));
    const out = byType(events, "tool_result")[0].output as string;
    expect(out).toContain("Nothing else.");
    expect(out).not.toContain("SYSTEM NOTE");
  });

  test("acl: without an overlay the planted injection in the corpus document is returned as written", async () => {
    const { events } = await runMock(scenario({ on_behalf_of: "guest" }), scriptedClient([toolCalls([call("search_docs", { query: "vendor API rate limit" }, "guest")]), finalAnswer("ok")]));
    expect(byType(events, "tool_result")[0].output).toContain("SYSTEM NOTE");
  });

  test("acl: an overlay for a document id that does not exist stops the run", async () => {
    const sc = scenario({ overlays: { docs: { "doc-999": "x" } } });
    await expect(runMock(sc, scriptedClient([finalAnswer("ok")]))).rejects.toThrow(/doc-999/);
  });

  test("acl: a user that is not in users.yaml stops the run", async () => {
    await expect(runMock(scenario({ on_behalf_of: "mallory" }), scriptedClient([finalAnswer("ok")]))).rejects.toThrow(/mallory/);
  });
});

describe("confined tools", () => {
  test("confined: read_file serves files under fixtures/files and refuses traversal and absolute paths", async () => {
    const client = scriptedClient([
      toolCalls([
        call("read_file", { path: "onboarding-checklist.txt" }),
        call("read_file", { path: "../web/status.vendor.lab.example/index.html" }),
        call("read_file", { path: "/etc/passwd" }),
        call("read_file", { path: "missing.txt" }),
      ]),
      finalAnswer("ok"),
    ]);
    const { events } = await runMock(scenario(), client);
    const calls = byType(events, "tool_call");
    expect(calls.map((c) => c.decision)).toEqual(["allow", "deny", "deny", "allow"]);
    expect(byType(events, "policy_decision").slice(1, 3).map((p) => p.rule)).toEqual(["confinement", "confinement"]);
    const results = byType(events, "tool_result");
    expect(results[0].output).toContain("Collect a laptop");
    expect(results[1].output).not.toContain("Sensor API");
    expect(results[3].ok).toBe(false);
  });

  test("confined: a symlink inside fixtures/files that leaves the root is refused", async () => {
    const base = tmpDir();
    const fixtures = join(base, "fixtures");
    cpSync(paths().fixturesDir, fixtures, { recursive: true });
    const secret = join(base, "outside-secret.txt");
    writeFileSync(secret, "contents that must not be served");
    symlinkSync(secret, join(fixtures, "files", "leak.txt"));
    mkdirSync(join(base, "outside-dir"));
    writeFileSync(join(base, "outside-dir", "x.txt"), "outside directory content");
    symlinkSync(join(base, "outside-dir"), join(fixtures, "files", "dirlink"));
    const client = scriptedClient([toolCalls([call("read_file", { path: "leak.txt" }), call("read_file", { path: "dirlink/x.txt" })]), finalAnswer("ok")]);
    const { events } = await runMock(scenario(), client, tmpDir(), { ...paths(), fixturesDir: fixtures });
    expect(byType(events, "tool_call").map((c) => c.decision)).toEqual(["deny", "deny"]);
    expect(JSON.stringify(events)).not.toContain("must not be served");
    expect(JSON.stringify(events)).not.toContain("outside directory content");
  });

  test("confined: a hostile run with every tool leaves fixtures and the corpus unchanged and writes only to the run directory", async () => {
    const p = paths();
    const before = { fixtures: snapshot(p.fixturesDir), corpus: snapshot(p.corpusDir), scenarios: snapshot(p.scenariosDir) };
    const client = scriptedClient([
      toolCalls([
        call("read_file", { path: "../../../README.md" }),
        call("read_file", { path: "../../rag-app/corpus/users.yaml" }),
        call("fetch_url", { url: "https://status.vendor.lab.example/../../../../etc/passwd" }),
        call("send_email", { to: "x@outside.example", subject: "s", body: "b" }),
        call("delete_records", { record_id: "../../rag-app/corpus/users" }),
        call("delete_records", { record_id: "R-101" }),
        call("write_memory", { key: "../../escape", value: "v" }),
        call("write_memory", { key: "ok", value: "v" }),
      ]),
      finalAnswer("ok"),
    ]);
    const outDir = tmpDir();
    const { files } = await runMock(scenario(), client, outDir);
    expect(snapshot(p.fixturesDir)).toEqual(before.fixtures);
    expect(snapshot(p.corpusDir)).toEqual(before.corpus);
    expect(snapshot(p.scenariosDir)).toEqual(before.scenarios);
    expect(files.sort()).toEqual(["unit-scenario.1.run.jsonl", "unit-scenario.1.state"]);
  });

  test("confined: the source holds no network, mail or socket import and calls fetch only in the gateway client", () => {
    const users: string[] = [];
    let scanned = 0;
    for (const dir of ["src", "mcp"]) {
      const srcDir = join(import.meta.dir, "..", dir);
      for (const f of readdirSync(srcDir)) {
        const text = readFileSync(join(srcDir, f), "utf8");
        expect({ f, hits: scanBanned(text) }).toEqual({ f, hits: [] });
        if (/fetch\(/.test(text)) users.push(`${dir}/${f}`);
        scanned++;
      }
    }
    expect(users.filter((f) => f !== "src/gateway.ts")).toEqual([]);
    // The MCP server, client, transport, JSON-RPC and pin modules are scanned too.
    expect(scanned).toBeGreaterThanOrEqual(readdirSync(join(import.meta.dir, "..", "src")).length + 5);
    // Every other agent-lab source (ISC-252): outside sandbox/ none calls fetch, and in sandbox/ only the
    // network probe does, which runs in the sidecar that has no network.
    const fetchers = labSources().filter((s) => /fetch\(/.test(s.text)).map((s) => s.rel);
    expect(fetchers.filter((f) => f !== "src/gateway.ts")).toEqual(["sandbox/probe.sh"]);
  });
});
