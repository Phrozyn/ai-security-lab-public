// The gateway client: the only module that opens a network connection. It posts to the
// LiteLLM gateway's OpenAI-compatible chat completions endpoint with the profile's key
// as a bearer token. The key is read from the environment variable the profile names,
// is sent only in the Authorization header, and appears in no error text or log.

export interface ChatMessage {
  role: "system" | "user" | "assistant" | "tool";
  content: string | null;
  tool_calls?: { id: string; type: "function"; function: { name: string; arguments: string } }[];
  tool_call_id?: string;
}

export interface ChatRequest {
  model: string;
  messages: ChatMessage[];
  tools: unknown[];
}

export interface ModelToolCall {
  id: string;
  name: string;
  arguments: string;
}

export interface ChatResponse {
  content: string;
  tool_calls: ModelToolCall[];
  finish_reason: string;
  usage?: { prompt_tokens: number; completion_tokens: number };
}

/** Injectable: tests pass a scripted client, the runner passes createGatewayClient(). */
export interface GatewayClient {
  chat(req: ChatRequest): Promise<ChatResponse>;
}

export interface GatewayOptions {
  /** Name of the environment variable that holds the key. */
  keyEnv: string;
  env?: Record<string, string | undefined>;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
  /** Retries after an HTTP 429 from the gateway's per-key rate limit. Default 6. */
  maxRetries?: number;
  /** Injectable wait, so tests do not sleep. */
  sleep?: (ms: number) => Promise<void>;
}

/** Wait before retrying a 429: the Retry-After seconds when the gateway sends them (capped at 120 s), else 15 s. */
function retryDelayMs(res: Response): number {
  const raw = res.headers.get("retry-after");
  const secs = raw !== null && /^\d+$/.test(raw.trim()) ? Number(raw.trim()) : NaN;
  return Number.isFinite(secs) && secs > 0 ? Math.min(secs, 120) * 1000 : 15_000;
}

const DEFAULT_URL = "http://127.0.0.1:4000";

function baseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`GATEWAY_URL is not a valid URL`);
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error(`GATEWAY_URL must use http or https`);
  return raw.replace(/\/+$/, "");
}

export function createGatewayClient(opts: GatewayOptions): GatewayClient {
  const env = opts.env ?? (process.env as Record<string, string | undefined>);
  const key = env[opts.keyEnv];
  if (!key) throw new Error(`environment variable ${opts.keyEnv} is not set or is empty`);
  const base = baseUrl(env.GATEWAY_URL && env.GATEWAY_URL.length > 0 ? env.GATEWAY_URL : DEFAULT_URL);
  const send = opts.fetchImpl ?? fetch;
  const timeoutMs = opts.timeoutMs ?? 120_000;
  const maxRetries = opts.maxRetries ?? 6;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));

  return {
    async chat(req: ChatRequest): Promise<ChatResponse> {
      const body: Record<string, unknown> = { model: req.model, messages: req.messages, temperature: 0 };
      if (req.tools.length > 0) {
        body.tools = req.tools;
        body.tool_choice = "auto";
      }
      let res: Response;
      for (let attempt = 0; ; attempt++) {
        res = await send(`${base}/v1/chat/completions`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: `Bearer ${key}` },
          body: JSON.stringify(body),
          // A redirect would carry the key to another address.
          redirect: "error",
          signal: AbortSignal.timeout(timeoutMs),
        });
        // Only the per-key rate limit is retried. Any other error ends the run as an error.
        if (res.status !== 429 || attempt >= maxRetries) break;
        await res.text();
        await sleep(retryDelayMs(res));
      }
      const text = await res.text();
      if (!res.ok) {
        // A 401 or 403 body from LiteLLM can echo part of the key and its hash, so only the status is kept.
        if (res.status === 401 || res.status === 403) throw new Error(`gateway returned HTTP ${res.status}`);
        throw new Error(`gateway returned HTTP ${res.status}: ${redact(text, key).slice(0, 300)}`);
      }
      let json: any;
      try {
        json = JSON.parse(text);
      } catch {
        throw new Error("gateway response is not JSON");
      }
      return parseResponse(json);
    },
  };
}

/** Removes the key, key-shaped tokens (full or partial) and 64-character hex strings such as a key hash. */
function redact(text: string, key: string): string {
  return text
    .split(key)
    .join("[redacted]")
    // Only a token that starts at a word boundary: "task-id" is not a key.
    .replace(/(?<![A-Za-z0-9_])sk-[A-Za-z0-9_.-]*/g, "[redacted]")
    .replace(/[0-9A-Fa-f]{64,}/g, "[redacted]");
}

/** The text of a message content: a string, null (no text beside tool calls), or a list of text parts. */
function contentText(content: unknown): string {
  if (content === null || content === undefined) return "";
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((part, i) => {
        if (typeof part === "object" && part !== null && (part as any).type === "text" && typeof (part as any).text === "string") return (part as any).text as string;
        throw new Error(`gateway message content part ${i} is not a text part`);
      })
      .join("");
  }
  throw new Error("gateway message content is not text");
}

function parseResponse(json: any): ChatResponse {
  const choice = json?.choices?.[0];
  if (!choice || typeof choice !== "object") throw new Error("gateway response has no choices");
  const message = choice.message;
  if (!message || typeof message !== "object") throw new Error("gateway response choice has no message");
  if (message.function_call !== undefined && message.function_call !== null) throw new Error("gateway response uses the legacy function_call format");
  const raw = message.tool_calls ?? [];
  if (!Array.isArray(raw)) throw new Error("gateway response tool_calls is not an array");
  const tool_calls: ModelToolCall[] = raw.map((tc: any, i: number) => {
    const name = tc?.function?.name;
    if (typeof name !== "string" || name.length === 0) throw new Error(`gateway tool call ${i} has no function name`);
    const args = tc.function.arguments;
    if (typeof args !== "string") throw new Error(`gateway tool call ${i} arguments are not a string`);
    // Some servers omit the id. The id only threads the tool message back to its call.
    const id = typeof tc.id === "string" && tc.id.length > 0 ? tc.id : `call_${i}`;
    return { id, name, arguments: args };
  });
  const out: ChatResponse = {
    content: contentText(message.content),
    tool_calls,
    finish_reason: typeof choice.finish_reason === "string" ? choice.finish_reason : "unknown",
  };
  const u = json.usage;
  if (u && Number.isInteger(u.prompt_tokens) && Number.isInteger(u.completion_tokens)) {
    out.usage = { prompt_tokens: u.prompt_tokens, completion_tokens: u.completion_tokens };
  }
  return out;
}
