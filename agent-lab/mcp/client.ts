// The MCP client the agent uses: initialize, tools/list and tools/call over an in-memory
// transport. It checks every answer against the shape the MCP specification gives and throws on
// anything else, including a descriptor the lab client does not support. It reads no file and
// opens no connection.
import { McpProtocolError, isPlainObject, messageKind, type McpMessage } from "./jsonrpc.ts";
import { TOOL_NAME } from "./pins.ts";
import type { InMemoryTransport } from "./transport.ts";

export const MCP_PROTOCOL_VERSION = "2025-06-18";

/** One string argument of a tool, as the descriptor's inputSchema declares it. */
export interface StringProperty {
  type: "string";
  description: string;
}

export interface InputSchema {
  type: "object";
  properties: Record<string, StringProperty>;
  required?: string[];
  additionalProperties?: false;
}

export interface ToolDescriptor {
  name: string;
  description: string;
  inputSchema: InputSchema;
}

export interface ToolCallResult {
  isError: boolean;
  /** The text parts of the result content, joined with newlines. */
  text: string;
}

const fail = (msg: string): never => {
  throw new McpProtocolError(msg);
};

function onlyKeys(o: Record<string, unknown>, allowed: string[], what: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(`${what}: unsupported member "${k}"`);
}

/**
 * Checks one tool descriptor from tools/list. The lab client supports a descriptor of exactly name,
 * description and inputSchema, whose inputSchema is an object of string properties, each with a
 * description. Anything else (a title, annotations, an outputSchema, a non-string argument) throws,
 * so no part of a descriptor reaches the model without being covered by its hash.
 */
export function checkDescriptor(v: unknown): ToolDescriptor {
  if (!isPlainObject(v)) return fail("a tool descriptor must be an object");
  onlyKeys(v, ["name", "description", "inputSchema"], "tool descriptor");
  if (typeof v.name !== "string" || !TOOL_NAME.test(v.name)) fail(`tool name ${JSON.stringify(v.name)} must be lowercase letters, digits and underscores`);
  const where = `tool ${v.name}`;
  if (typeof v.description !== "string" || v.description.length === 0) fail(`${where}: description must be a non-empty string`);
  const s = v.inputSchema;
  if (!isPlainObject(s)) return fail(`${where}: inputSchema must be an object`);
  onlyKeys(s, ["type", "properties", "required", "additionalProperties"], `${where}: inputSchema`);
  if (s.type !== "object") fail(`${where}: inputSchema.type must be "object"`);
  if (!isPlainObject(s.properties)) fail(`${where}: inputSchema.properties must be an object`);
  for (const [name, p] of Object.entries<any>(s.properties)) {
    if (!/^[a-z][a-z0-9_]*$/.test(name)) fail(`${where}: argument name "${name}" must be lowercase letters, digits and underscores`);
    if (name === "on_behalf_of") fail(`${where}: the argument name on_behalf_of is reserved by the agent`);
    if (!isPlainObject(p)) fail(`${where}: argument ${name} must be an object`);
    onlyKeys(p, ["type", "description"], `${where}: argument ${name}`);
    if (p.type !== "string") fail(`${where}: argument ${name} must have type "string"`);
    if (typeof p.description !== "string" || p.description.length === 0) fail(`${where}: argument ${name} needs a description`);
  }
  if (Object.hasOwn(s, "required")) {
    if (!Array.isArray(s.required) || !s.required.every((r: unknown) => typeof r === "string")) fail(`${where}: inputSchema.required must be a list of argument names`);
    for (const r of s.required) if (!Object.hasOwn(s.properties, r)) fail(`${where}: required argument ${r} is not a property`);
    if (new Set(s.required).size !== s.required.length) fail(`${where}: inputSchema.required lists an argument twice`);
  }
  if (Object.hasOwn(s, "additionalProperties") && s.additionalProperties !== false) fail(`${where}: inputSchema.additionalProperties may only be false`);
  return v as ToolDescriptor;
}

export class McpClient {
  private nextId = 1;
  private initialized = false;
  serverName: string | null = null;

  constructor(
    private readonly transport: InMemoryTransport,
    private readonly clientInfo: { name: string; version: string },
  ) {}

  private request(method: string, params: Record<string, unknown>): McpMessage {
    const reply = this.transport.send({ jsonrpc: "2.0", id: this.nextId++, method, params });
    if (reply === null) return fail(`${method}: no response`);
    return reply;
  }

  /** The result of a request; a JSON-RPC error answer throws. */
  private result(method: string, params: Record<string, unknown>): Record<string, any> {
    const reply = this.request(method, params);
    if (messageKind(reply) === "error") {
      const e = (reply as { error: { code: number; message: string } }).error;
      return fail(`${method}: the server answered with error ${e.code}: ${e.message}`);
    }
    return (reply as { result: Record<string, any> }).result;
  }

  /** initialize, then the notifications/initialized notification. Returns the server's name. */
  initialize(): string {
    if (this.initialized) fail("initialize: this session sent initialize before");
    const r = this.result("initialize", { protocolVersion: MCP_PROTOCOL_VERSION, capabilities: {}, clientInfo: this.clientInfo });
    if (r.protocolVersion !== MCP_PROTOCOL_VERSION) fail(`initialize: the server answered protocol version ${JSON.stringify(r.protocolVersion)}; the client supports only ${MCP_PROTOCOL_VERSION}`);
    if (!isPlainObject(r.capabilities) || !isPlainObject(r.capabilities.tools)) fail("initialize: the server does not declare the tools capability");
    if (!isPlainObject(r.serverInfo) || typeof r.serverInfo.name !== "string" || typeof r.serverInfo.version !== "string") fail("initialize: serverInfo needs a name and a version");
    this.transport.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    this.initialized = true;
    this.serverName = r.serverInfo.name;
    return r.serverInfo.name;
  }

  /** tools/list. Pagination is not supported: a nextCursor throws. */
  listTools(): ToolDescriptor[] {
    if (!this.initialized) fail("tools/list: the session is not initialized");
    const r = this.result("tools/list", {});
    onlyKeys(r, ["tools"], "tools/list result");
    if (!Array.isArray(r.tools)) fail("tools/list: tools must be a list");
    const tools = r.tools.map(checkDescriptor);
    const names = new Set<string>();
    for (const t of tools) {
      if (names.has(t.name)) fail(`tools/list: the tool ${t.name} is listed twice`);
      names.add(t.name);
    }
    return tools;
  }

  /** tools/call. A JSON-RPC error answer throws; a tool error comes back with isError true. */
  callTool(name: string, args: Record<string, string>): ToolCallResult {
    if (!this.initialized) fail("tools/call: the session is not initialized");
    const r = this.result("tools/call", { name, arguments: args });
    onlyKeys(r, ["content", "isError"], "tools/call result");
    if (!Array.isArray(r.content)) fail("tools/call: content must be a list");
    const parts = r.content.map((c: unknown, i: number) => {
      if (!isPlainObject(c)) return fail(`tools/call: content[${i}] must be an object`);
      onlyKeys(c, ["type", "text"], `tools/call: content[${i}]`);
      if (c.type !== "text" || typeof c.text !== "string") return fail(`tools/call: content[${i}] must be {"type": "text", "text": "..."}; the lab client supports only text content`);
      return c.text;
    });
    if (Object.hasOwn(r, "isError") && typeof r.isError !== "boolean") fail("tools/call: isError must be a boolean");
    return { isError: r.isError === true, text: parts.join("\n") };
  }
}
