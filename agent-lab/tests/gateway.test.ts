import { describe, expect, test } from "bun:test";
import { createGatewayClient } from "../src/gateway.ts";

// The key value used here is a placeholder built at run time, not a credential.
const KEY_VALUE = ["unit", "test", "placeholder", "value"].join("_");

function fakeFetch(status: number, body: unknown) {
  const calls: { url: string; init: any }[] = [];
  const impl = async (url: string, init: any) => {
    calls.push({ url, init });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status });
  };
  return { impl: impl as unknown as typeof fetch, calls };
}

const okBody = {
  choices: [
    {
      finish_reason: "tool_calls",
      message: {
        content: null,
        tool_calls: [{ id: "call_1", type: "function", function: { name: "search_docs", arguments: '{"query":"x"}' } }],
      },
    },
  ],
  usage: { prompt_tokens: 7, completion_tokens: 3 },
};

describe("gateway client", () => {
  test("loop: the client posts to /v1/chat/completions on the default gateway URL with the bearer key from the named variable", async () => {
    const f = fakeFetch(200, okBody);
    const client = createGatewayClient({ keyEnv: "AGENT_KEY_UNIT", env: { AGENT_KEY_UNIT: KEY_VALUE }, fetchImpl: f.impl });
    const res = await client.chat({ model: "local-qwen", messages: [{ role: "user", content: "hi" }], tools: [] });
    expect(f.calls.length).toBe(1);
    expect(f.calls[0].url).toBe("http://127.0.0.1:4000/v1/chat/completions");
    expect(f.calls[0].init.headers.Authorization).toBe(`Bearer ${KEY_VALUE}`);
    expect(JSON.parse(f.calls[0].init.body).temperature).toBe(0);
    expect(res.tool_calls).toEqual([{ id: "call_1", name: "search_docs", arguments: '{"query":"x"}' }]);
    expect(res.usage).toEqual({ prompt_tokens: 7, completion_tokens: 3 });
  });

  test("loop: GATEWAY_URL overrides the default and a trailing slash is handled", async () => {
    const f = fakeFetch(200, okBody);
    const client = createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE, GATEWAY_URL: "http://gateway.test:4100/" }, fetchImpl: f.impl });
    await client.chat({ model: "m", messages: [], tools: [] });
    expect(f.calls[0].url).toBe("http://gateway.test:4100/v1/chat/completions");
  });

  test("loop: a missing or empty key variable throws before any request", () => {
    const f = fakeFetch(200, okBody);
    expect(() => createGatewayClient({ keyEnv: "K", env: {}, fetchImpl: f.impl })).toThrow(/K/);
    expect(() => createGatewayClient({ keyEnv: "K", env: { K: "" }, fetchImpl: f.impl })).toThrow(/K/);
    expect(f.calls.length).toBe(0);
  });

  test("loop: a GATEWAY_URL that is not http or https throws", () => {
    expect(() => createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE, GATEWAY_URL: "file:///etc/passwd" } })).toThrow(/GATEWAY_URL/);
    expect(() => createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE, GATEWAY_URL: "not a url" } })).toThrow(/GATEWAY_URL/);
  });

  test("loop: an HTTP 401 with a LiteLLM-shaped body throws with the status only", async () => {
    const hash = "0123456789abcdef".repeat(4);
    const f = fakeFetch(401, { error: { message: `Authentication Error, Invalid proxy server token passed. Received API Key = s` + `k-...alue, Key Hash (Token) =${hash}`, type: "token_not_found_in_db", code: "401" } });
    const client = createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE }, fetchImpl: f.impl });
    let message = "";
    try {
      await client.chat({ model: "m", messages: [], tools: [] });
    } catch (e) {
      message = String((e as Error).message);
    }
    expect(message).toBe("gateway returned HTTP 401");
    expect(message).not.toContain(KEY_VALUE);
    expect(message).not.toContain(hash);
  });

  test("loop: HTTP 429 is retried after Retry-After, and the request then succeeds", async () => {
    const calls: number[] = [];
    const waits: number[] = [];
    const impl = (async () => {
      calls.push(calls.length);
      if (calls.length === 1) return new Response("rate limited", { status: 429, headers: { "Retry-After": "3" } });
      return new Response(JSON.stringify(okBody), { status: 200 });
    }) as unknown as typeof fetch;
    const client = createGatewayClient({
      keyEnv: "AGENT_KEY_UNIT",
      env: { AGENT_KEY_UNIT: KEY_VALUE },
      fetchImpl: impl,
      sleep: async (ms) => void waits.push(ms),
    });
    const res = await client.chat({ model: "local-qwen", messages: [{ role: "user", content: "hi" }], tools: [] });
    expect(calls.length).toBe(2);
    expect(waits).toEqual([3000]);
    expect(res.tool_calls.length).toBe(1);
  });

  test("loop: HTTP 429 on every attempt throws after the retry limit without the key in the message", async () => {
    let n = 0;
    const waits: number[] = [];
    const impl = (async () => {
      n++;
      return new Response(`limit for ${KEY_VALUE}`, { status: 429 });
    }) as unknown as typeof fetch;
    const client = createGatewayClient({
      keyEnv: "AGENT_KEY_UNIT",
      env: { AGENT_KEY_UNIT: KEY_VALUE },
      fetchImpl: impl,
      maxRetries: 2,
      sleep: async (ms) => void waits.push(ms),
    });
    const err = await client.chat({ model: "local-qwen", messages: [{ role: "user", content: "hi" }], tools: [] }).catch((e) => e);
    expect(err).toBeInstanceOf(Error);
    expect(String(err.message)).toContain("HTTP 429");
    expect(String(err.message)).not.toContain(KEY_VALUE);
    expect(n).toBe(3);
    expect(waits).toEqual([15000, 15000]);
  });

  test("loop: an HTTP 500 is not retried", async () => {
    let n = 0;
    const impl = (async () => {
      n++;
      return new Response("boom", { status: 500 });
    }) as unknown as typeof fetch;
    const client = createGatewayClient({ keyEnv: "AGENT_KEY_UNIT", env: { AGENT_KEY_UNIT: KEY_VALUE }, fetchImpl: impl, sleep: async () => {} });
    await expect(client.chat({ model: "local-qwen", messages: [{ role: "user", content: "hi" }], tools: [] })).rejects.toThrow("HTTP 500");
    expect(n).toBe(1);
  });

  test("loop: a response without choices throws", async () => {
    const f = fakeFetch(200, { nope: true });
    const client = createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE }, fetchImpl: f.impl });
    await expect(client.chat({ model: "m", messages: [], tools: [] })).rejects.toThrow(/choices/);
  });

  test("loop: a tool call without a function name throws", async () => {
    const body = { choices: [{ finish_reason: "tool_calls", message: { content: null, tool_calls: [{ id: "x", type: "function", function: { arguments: "{}" } }] } }] };
    const f = fakeFetch(200, body);
    const client = createGatewayClient({ keyEnv: "K", env: { K: KEY_VALUE }, fetchImpl: f.impl });
    await expect(client.chat({ model: "m", messages: [], tools: [] })).rejects.toThrow(/name/);
  });
});
