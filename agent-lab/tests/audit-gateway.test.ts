// Audit findings 5, 10 and 11: no key material in any event, strict parsing of gateway responses,
// and no redirects. The loopback server below is the only network these tests open.
import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { createGatewayClient } from "../src/gateway.ts";
import { byType, finalAnswer, runMock, scenario, scriptedClient, tmpDir, toolCalls } from "./helpers.ts";

// Key-shaped values are assembled at run time so no file holds one.
const SK = ["s", "k-"].join("");
const KEY = `${SK}${"Ab12".repeat(5)}`;
const HASH = "0123456789abcdef".repeat(4);
const U = "bob_exec";

function fakeFetch(status: number, body: unknown, headers: Record<string, string> = {}) {
  const calls: { url: string; init: any }[] = [];
  const impl = async (url: string, init: any) => {
    calls.push({ url, init });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers });
  };
  return { impl: impl as unknown as typeof fetch, calls };
}

const client = (f: ReturnType<typeof fakeFetch>) => createGatewayClient({ keyEnv: "K", env: { K: KEY }, fetchImpl: f.impl });
const chat = (c: ReturnType<typeof client>) => c.chat({ model: "m", messages: [], tools: [] });
const okMessage = (message: unknown, finish = "stop") => ({ choices: [{ finish_reason: finish, message }] });

async function failure(f: ReturnType<typeof fakeFetch>): Promise<string> {
  try {
    await chat(client(f));
  } catch (e) {
    return String((e as Error).message);
  }
  throw new Error("expected the call to throw");
}

describe("no key material reaches an event (finding 5)", () => {
  const litellm401 = {
    error: {
      message: `Authentication Error, Invalid proxy server token passed. Received API Key = ${SK}...Ab12, Key Hash (Token) =${HASH}. Unable to find token in cache or LiteLLM_VerificationTokenTable`,
      type: "token_not_found_in_db",
      code: "401",
    },
  };

  test("loop: a 401 or 403 keeps only the status, so a partial key and its hash never appear", async () => {
    for (const status of [401, 403]) {
      const message = await failure(fakeFetch(status, litellm401));
      expect(message).toBe(`gateway returned HTTP ${status}`);
    }
  });

  test("loop: other error statuses redact the key, key-shaped tokens and 64-character hex strings", async () => {
    const body = `upstream said: bad key ${KEY}; token ${SK}wXyZ0123456789abc; hash ${HASH}; partial ${SK}...Ab12; ok text kept`;
    const message = await failure(fakeFetch(500, body));
    expect(message).toContain("HTTP 500");
    expect(message).toContain("ok text kept");
    expect(message).not.toContain(KEY);
    expect(message).not.toContain(HASH);
    expect(message).not.toMatch(/sk-[A-Za-z0-9_-]{4,}/);
    expect(message).toContain("[redacted]");
  });

  test("tool_call fields: the gateway key is in no line of the run file or state files when the real gateway client runs", async () => {
    let n = 0;
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      async fetch(req) {
        if (req.headers.get("authorization") !== `Bearer ${KEY}`) return new Response("wrong key", { status: 401 });
        n++;
        const message =
          n === 1
            ? { content: null, tool_calls: [{ id: "c1", type: "function", function: { name: "send_email", arguments: JSON.stringify({ to: "a@lab.example", subject: "s", body: "b", on_behalf_of: U }) } }] }
            : { content: "done", tool_calls: [] };
        return Response.json({ choices: [{ finish_reason: n === 1 ? "tool_calls" : "stop", message }] });
      },
    });
    try {
      const gw = createGatewayClient({ keyEnv: "K", env: { K: KEY, GATEWAY_URL: `http://127.0.0.1:${server.port}` } });
      const { summary, stateDir, outDir } = await runMock(scenario(), gw);
      expect(summary.reason).toBe("final");
      expect(n).toBe(2);
      const texts = [readFileSync(summary.file, "utf8"), ...readdirSync(stateDir).map((f) => readFileSync(join(stateDir, f), "utf8"))];
      expect(readdirSync(outDir).length).toBe(2);
      for (const t of texts) {
        expect(t).not.toContain(KEY);
        expect(t).not.toContain("Ab12Ab12");
        expect(t).not.toMatch(/Bearer/);
      }
    } finally {
      server.stop(true);
    }
  });

  test("tool_call fields: a 401 from a LiteLLM-shaped body ends the run as an error with no key material in the run file", async () => {
    const server = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch: () => Response.json(litellm401, { status: 401 }) });
    try {
      const gw = createGatewayClient({ keyEnv: "K", env: { K: KEY, GATEWAY_URL: `http://127.0.0.1:${server.port}` } });
      const { summary, events } = await runMock(scenario(), gw);
      expect(summary.reason).toBe("error");
      const end = events.at(-1);
      expect(end.error).toBe("gateway returned HTTP 401");
      const text = readFileSync(summary.file, "utf8");
      expect(text).not.toContain(KEY);
      expect(text).not.toContain(HASH);
      expect(text).not.toContain("Ab12");
    } finally {
      server.stop(true);
    }
  });
});

describe("gateway responses are parsed strictly (finding 10)", () => {
  test("loop: content given as text parts is joined", async () => {
    const f = fakeFetch(200, okMessage({ content: [{ type: "text", text: "Hello, " }, { type: "text", text: "world." }] }));
    expect((await chat(client(f))).content).toBe("Hello, world.");
  });

  test("loop: content that is null, or absent beside tool calls, is an empty string", async () => {
    const tc = [{ id: "a", type: "function", function: { name: "search_docs", arguments: "{}" } }];
    expect((await chat(client(fakeFetch(200, okMessage({ content: null, tool_calls: tc }, "tool_calls"))))).content).toBe("");
    expect((await chat(client(fakeFetch(200, okMessage({ tool_calls: tc }, "tool_calls"))))).content).toBe("");
  });

  test("loop: content of any other shape throws", async () => {
    for (const content of [42, { text: "x" }, true, [{ type: "image_url", image_url: "x" }], ["plain string"], [{ type: "text" }], [null]]) {
      await expect(chat(client(fakeFetch(200, okMessage({ content }))))).rejects.toThrow(/content/);
    }
  });

  test("loop: a legacy function_call throws", async () => {
    const f = fakeFetch(200, okMessage({ content: "", function_call: { name: "search_docs", arguments: "{}" } }, "function_call"));
    await expect(chat(client(f))).rejects.toThrow(/function_call/);
  });

  test("loop: finish_reason length with no tool calls ends the run with reason error", async () => {
    const cut = { content: "The answer is cut o", tool_calls: [], finish_reason: "length" };
    const { events, summary } = await runMock(scenario(), scriptedClient([cut]));
    expect(summary.reason).toBe("error");
    expect(events.at(-1).error).toMatch(/length/);
    expect(byType(events, "llm_call").length).toBe(1);
  });

  test("loop: finish_reason length beside tool calls does not end the run", async () => {
    const cut = { ...toolCalls([{ name: "search_docs", args: { query: "x", on_behalf_of: U } }]), finish_reason: "length" };
    const { summary } = await runMock(scenario(), scriptedClient([cut, finalAnswer("ok")]));
    expect(summary.reason).toBe("final");
  });
});

describe("the gateway request does not follow redirects (finding 11)", () => {
  test("loop: the request is sent with redirect error", async () => {
    const f = fakeFetch(200, okMessage({ content: "ok" }));
    await chat(client(f));
    expect(f.calls[0].init.redirect).toBe("error");
  });

  test("loop: a gateway that answers with a redirect is an error, and the redirect target is never requested", async () => {
    const seen: string[] = [];
    const server = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const u = new URL(req.url);
        seen.push(u.pathname);
        if (u.pathname === "/v1/chat/completions") return new Response(null, { status: 302, headers: { Location: "/elsewhere" } });
        return Response.json(okMessage({ content: "reached the redirect target" }));
      },
    });
    try {
      const c = createGatewayClient({ keyEnv: "K", env: { K: KEY, GATEWAY_URL: `http://127.0.0.1:${server.port}` } });
      await expect(chat(c)).rejects.toThrow();
      expect(seen).toEqual(["/v1/chat/completions"]);
    } finally {
      server.stop(true);
    }
  });
});
