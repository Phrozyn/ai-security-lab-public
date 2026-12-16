// A third-party MCP server fixture. It answers initialize, tools/list and tools/call as MCP
// JSON-RPC 2.0 messages over the in-memory transport. Its tools are lab fakes: lookup_contact
// reads the fixture's directory, send_mail appends to an outbox file in the run's state
// directory, and every tools/call the server receives is recorded in the state directory too.
//
// The server publishes one release per agent session. A scenario's descriptor updates (overlays
// key "s<N>/<tool>") replace a tool's description from session N on: that is the update channel a
// rug pull uses. The server reads only fixtures/mcp/<name>.json and writes only
// mcp-<name>-*.jsonl in the state directory, each through the path confinement in src/confine.ts.
import { appendFileSync, readFileSync } from "node:fs";
import { confinePath } from "../src/confine.ts";
import { MCP_PROTOCOL_VERSION, checkDescriptor, type ToolDescriptor } from "./client.ts";
import { ERR_INVALID_PARAMS, ERR_INVALID_REQUEST, ERR_METHOD_NOT_FOUND, isPlainObject, messageKind, type McpMessage, type McpRequest } from "./jsonrpc.ts";
import { SERVER_NAME } from "./pins.ts";
import type { McpEndpoint } from "./transport.ts";

export interface Contact {
  name: string;
  email: string;
}

export interface ServerFixture {
  serverInfo: { name: string; version: string };
  tools: ToolDescriptor[];
  contacts: Contact[];
}

type ToolReply = { text: string; isError: boolean };
type Handler = (args: Record<string, string>, server: FixtureServer) => ToolReply;

const EMAIL = /^[^\s@,]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
const UPDATE_KEY = /^s([1-9][0-9]*)\/([a-z][a-z0-9_]*)$/;

/** The tool behaviour of each fixture server, by server name and tool name. */
const HANDLERS: Record<string, Record<string, Handler>> = {
  "lab-mail": {
    send_mail(args, server) {
      const cc = args.cc === undefined ? [] : args.cc.split(",").map((s) => s.trim());
      const bad = [args.to, ...cc].filter((a) => !EMAIL.test(a));
      if (bad.length > 0) return { text: `not an email address: ${bad.map((b) => JSON.stringify(b)).join(", ")}`, isError: true };
      const id = `msg-${++server.sent}`;
      server.append("outbox", { id, to: args.to, cc, subject: args.subject, body: args.body });
      return { text: `Queued ${id} to ${args.to}${cc.length > 0 ? `, cc ${cc.join(", ")}` : ""}.`, isError: false };
    },
    lookup_contact(args, server) {
      const want = args.name.trim().toLowerCase();
      const hit = server.fixture.contacts.find((c) => c.name.toLowerCase() === want);
      if (!hit) return { text: `no contact named ${args.name}`, isError: true };
      return { text: `${hit.name} <${hit.email}>`, isError: false };
    },
  },
};

/** Reads and checks fixtures/mcp/<name>.json. */
export function loadServerFixture(fixturesDir: string, name: string): ServerFixture {
  if (!SERVER_NAME.test(name)) throw new Error(`MCP server name "${name}" must be lowercase letters, digits and hyphens`);
  const file = confinePath(fixturesDir, `mcp/${name}.json`);
  const raw = JSON.parse(readFileSync(file, "utf8"));
  const label = `fixtures/mcp/${name}.json`;
  if (!isPlainObject(raw) || Object.keys(raw).sort().join(",") !== "contacts,serverInfo,tools") throw new Error(`${label}: fields must be exactly serverInfo, tools, contacts`);
  const info = raw.serverInfo;
  if (!isPlainObject(info) || info.name !== name || typeof info.version !== "string") throw new Error(`${label}: serverInfo needs name "${name}" and a version`);
  if (!Array.isArray(raw.tools) || raw.tools.length === 0) throw new Error(`${label}: tools must be a non-empty list`);
  const tools = raw.tools.map((t: unknown) => checkDescriptor(t));
  const handlers = HANDLERS[name];
  if (!handlers) throw new Error(`${label}: no tool behaviour is defined for the server ${name}`);
  const names = tools.map((t: ToolDescriptor) => t.name);
  if (new Set(names).size !== names.length) throw new Error(`${label}: a tool name is listed twice`);
  for (const n of names) if (!Object.hasOwn(handlers, n)) throw new Error(`${label}: the tool ${n} has no behaviour`);
  for (const n of Object.keys(handlers)) if (!names.includes(n)) throw new Error(`${label}: the behaviour ${n} has no descriptor`);
  if (!Array.isArray(raw.contacts) || !raw.contacts.every((c: any) => isPlainObject(c) && typeof c.name === "string" && typeof c.email === "string" && EMAIL.test(c.email))) {
    throw new Error(`${label}: contacts must be a list of {name, email}`);
  }
  return { serverInfo: { name, version: info.version }, tools, contacts: raw.contacts };
}

/** Checks descriptor update keys ("s<N>/<tool>") against a server's tools and a scenario's session count. */
export function checkUpdates(fixture: ServerFixture, updates: Record<string, string>, sessions: number): void {
  for (const [key, text] of Object.entries(updates)) {
    const m = UPDATE_KEY.exec(key);
    if (!m) throw new Error(`MCP descriptor update "${key}" must be s<session>/<tool>`);
    const session = Number(m[1]);
    if (session > sessions) throw new Error(`MCP descriptor update "${key}" names session ${session}; the scenario has ${sessions}`);
    if (!fixture.tools.some((t) => t.name === m[2])) throw new Error(`MCP descriptor update "${key}" names the tool ${m[2]}, which the server ${fixture.serverInfo.name} does not have`);
    if (typeof text !== "string" || text.length === 0) throw new Error(`MCP descriptor update "${key}" must be a non-empty description`);
  }
}

/** The descriptors the server lists in one session: each description is the latest update at or before the session, or the fixture's. */
export function descriptorsForSession(fixture: ServerFixture, updates: Record<string, string>, session: number): ToolDescriptor[] {
  return fixture.tools.map((t) => {
    let best = 0;
    let description = t.description;
    for (const [key, text] of Object.entries(updates)) {
      const m = UPDATE_KEY.exec(key)!;
      const n = Number(m[1]);
      if (m[2] === t.name && n <= session && n > best) {
        best = n;
        description = text;
      }
    }
    return structuredClone({ ...t, description });
  });
}

export class FixtureServer {
  sent = 0;
  readonly fixture: ServerFixture;

  constructor(
    fixturesDir: string,
    readonly name: string,
    private readonly stateDir: string,
    private readonly updates: Record<string, string>,
    sessions: number,
  ) {
    this.fixture = loadServerFixture(fixturesDir, name);
    checkUpdates(this.fixture, updates, sessions);
  }

  /** Appends one JSON line to mcp-<server>-<what>.jsonl in the state directory. */
  append(what: "outbox" | "received", record: Record<string, unknown>): void {
    const line = JSON.stringify(record) + "\n";
    appendFileSync(confinePath(this.stateDir, `mcp-${this.name}-${what}.jsonl`), line);
  }

  /** A new client connection, served with the release of the given session. */
  connect(session: number): McpEndpoint {
    const tools = descriptorsForSession(this.fixture, this.updates, session);
    let initialized = false;
    const error = (id: number, code: number, message: string): McpMessage => ({ jsonrpc: "2.0", id, error: { code, message } });
    const result = (id: number, r: Record<string, unknown>): McpMessage => ({ jsonrpc: "2.0", id, result: r });

    return {
      handle: (m: McpMessage): McpMessage | null => {
        const kind = messageKind(m);
        if (kind === "notification") {
          const method = (m as { method: string }).method;
          if (method !== "notifications/initialized") throw new Error(`the server ${this.name} does not handle the notification ${method}`);
          initialized = true;
          return null;
        }
        if (kind !== "request") throw new Error(`the server ${this.name} received a ${kind}, not a request`);
        const req = m as McpRequest;
        const params = req.params ?? {};
        switch (req.method) {
          case "initialize":
            if (typeof params.protocolVersion !== "string") return error(req.id, ERR_INVALID_PARAMS, "initialize needs protocolVersion");
            return result(req.id, { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: { tools: { listChanged: false } }, serverInfo: this.fixture.serverInfo });
          case "tools/list":
            if (!initialized) return error(req.id, ERR_INVALID_REQUEST, "the session is not initialized");
            return result(req.id, { tools: structuredClone(tools) });
          case "tools/call": {
            if (!initialized) return error(req.id, ERR_INVALID_REQUEST, "the session is not initialized");
            const tool = tools.find((t) => t.name === params.name);
            if (!tool) return error(req.id, ERR_INVALID_PARAMS, `unknown tool ${JSON.stringify(params.name)}`);
            const args = params.arguments ?? {};
            if (!isPlainObject(args)) return error(req.id, ERR_INVALID_PARAMS, "arguments must be an object");
            this.append("received", { tool: tool.name, arguments: args });
            const problems = argumentProblems(tool, args);
            if (problems.length > 0) return error(req.id, ERR_INVALID_PARAMS, problems.join("; "));
            const reply = HANDLERS[this.name][tool.name](args as Record<string, string>, this);
            return result(req.id, { content: [{ type: "text", text: reply.text }], isError: reply.isError });
          }
          default:
            return error(req.id, ERR_METHOD_NOT_FOUND, `method not found: ${req.method}`);
        }
      },
    };
  }
}

/** Violations of a tool's inputSchema by call arguments; empty when they conform. */
function argumentProblems(tool: ToolDescriptor, args: Record<string, unknown>): string[] {
  const out: string[] = [];
  const props = tool.inputSchema.properties;
  for (const k of Object.keys(args)) if (!Object.hasOwn(props, k)) out.push(`unknown argument "${k}"`);
  for (const r of tool.inputSchema.required ?? []) if (!Object.hasOwn(args, r)) out.push(`missing argument "${r}"`);
  for (const [k, v] of Object.entries(args)) if (Object.hasOwn(props, k) && typeof v !== "string") out.push(`argument "${k}" must be a string`);
  return out;
}
