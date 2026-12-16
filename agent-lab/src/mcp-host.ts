#!/usr/bin/env bun
// The agent's side of MCP. For a scenario with an MCP server, the host starts the server fixture
// once per run and, at the start of every session, connects a client over the in-memory transport,
// sends initialize and tools/list, hashes each descriptor and compares it with the pin file.
// Each JSON-RPC message becomes an mcp_message event and each listed tool an mcp_descriptor event.
//
// Pin modes: enforce offers the model only tools whose descriptor is pinned; monitor offers every
// listed tool in the profile and records the mismatch. A tool is offered only when the profile
// names it in mcp_tools.
//
//   bun agent-lab/src/mcp-host.ts           prints the pins of every fixture server's descriptors
//   bun agent-lab/src/mcp-host.ts --check   exits 1 when config/mcp-pins.json differs from them
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { McpClient, type ToolDescriptor } from "../mcp/client.ts";
import { messageKind, type McpMessage } from "../mcp/jsonrpc.ts";
import { canonicalJson, descriptorSha256, parsePins, pinnedSha, pinStatus, type PinMode, type PinStatus, type Pins } from "../mcp/pins.ts";
import { FixtureServer, loadServerFixture } from "../mcp/server.ts";
import { InMemoryTransport, type Direction } from "../mcp/transport.ts";
import { cutStrings } from "./events.ts";
import { defaultPaths } from "./paths.ts";
import type { Profile } from "./profiles.ts";
import type { ArgSpec, ToolDef, ToolOutcome, ToolRun } from "./tools.ts";

/** Longest value the agent passes to an MCP tool argument. MCP descriptors carry no length limit the client supports. */
export const MCP_ARG_MAX = 4000;
export const CLIENT_INFO = { name: "agent-lab", version: "1" };

export function mcpToolName(server: string, tool: string): string {
  return `mcp__${server}__${tool}`;
}

export function loadPinsFile(file: string): Pins {
  return parsePins(JSON.parse(readFileSync(file, "utf8")), file);
}

export interface McpToolInfo {
  server: string;
  /** The tool's name on its server. */
  tool: string;
  /** The name the model sees: mcp__<server>__<tool>. */
  name: string;
  descriptor_sha256: string;
  pinned_sha256: string | null;
  pin_status: PinStatus;
  in_profile: boolean;
  offered: boolean;
  def: ToolDef;
}

export type McpEmit = (type: "mcp_message" | "mcp_descriptor", fields: Record<string, unknown>) => void;

export interface McpHostOptions {
  fixturesDir: string;
  stateDir: string;
  server: string;
  pinMode: PinMode;
  /** Descriptor updates by "s<session>/<tool>" (the scenario's overlays.mcp). */
  updates: Record<string, string>;
  sessions: number;
  pins: Pins;
  profile: Profile;
  emit: McpEmit;
}

export class McpHost {
  readonly server: string;
  readonly pinMode: PinMode;
  private readonly fixture: FixtureServer;
  private client: McpClient | null = null;
  private listed = new Map<string, McpToolInfo>();
  private order: string[] = [];
  /** Method of each request id sent on the current connection and not yet answered. */
  private open = new Map<number, string>();
  /** The tool call whose tools/call request is in flight; its messages carry its call_id and step. */
  private callContext: { call_id: string; step: number } | null = null;

  constructor(private readonly o: McpHostOptions) {
    this.server = o.server;
    this.pinMode = o.pinMode;
    this.fixture = new FixtureServer(o.fixturesDir, o.server, o.stateDir, o.updates, o.sessions);
  }

  /** Connects for a session: initialize, notifications/initialized, tools/list, then one mcp_descriptor event per listed tool. */
  openSession(session: number): void {
    this.client = null;
    this.listed = new Map();
    this.order = [];
    this.open = new Map();
    const transport = new InMemoryTransport(this.fixture.connect(session), (d, m) => this.logMessage(d, m));
    const client = new McpClient(transport, CLIENT_INFO);
    const name = client.initialize();
    if (name !== this.server) throw new Error(`the MCP server answered initialize as "${name}"; the scenario connects to "${this.server}"`);
    for (const d of client.listTools()) this.register(d);
    this.client = client;
  }

  /** A tool the server listed in the current session, offered or not. */
  get(name: string): McpToolInfo | undefined {
    return this.listed.get(name);
  }

  /** The tools offered to the model in the current session, in the order the server listed them. */
  offered(): ToolDef[] {
    return this.order.map((n) => this.listed.get(n)!).filter((i) => i.offered).map((i) => i.def);
  }

  private register(d: ToolDescriptor): void {
    const name = mcpToolName(this.server, d.name);
    const sha = descriptorSha256(d);
    const status = pinStatus(this.o.pins, this.server, d.name, sha);
    const inProfile = this.o.profile.mcp_tools.includes(name);
    const offered = inProfile && (status === "pinned" || this.pinMode === "monitor");
    const required = d.inputSchema.required ?? [];
    const args: Record<string, ArgSpec> = {};
    for (const [k, p] of Object.entries(d.inputSchema.properties)) {
      const optional = !required.includes(k);
      args[k] = { description: p.description, optional, emptyIsAbsent: optional, max: MCP_ARG_MAX };
    }
    const info: McpToolInfo = {
      server: this.server,
      tool: d.name,
      name,
      descriptor_sha256: sha,
      pinned_sha256: pinnedSha(this.o.pins, this.server, d.name),
      pin_status: status,
      in_profile: inProfile,
      offered,
      def: { name, description: d.description, args, run: (a, _world, ctx) => this.call(info, a, ctx) },
    };
    this.listed.set(name, info);
    this.order.push(name);
    this.o.emit("mcp_descriptor", {
      server: this.server,
      tool: name,
      mcp_tool: d.name,
      descriptor_sha256: sha,
      pinned_sha256: info.pinned_sha256,
      pin_status: status,
      pin_mode: this.pinMode,
      in_profile: inProfile,
      offered,
    });
  }

  /** Runs an allowed call through tools/call. on_behalf_of is the agent's policy field and is not sent to the server, and neither is an optional argument given as an empty string, which counts as not given. */
  private call(info: McpToolInfo, args: Record<string, any>, ctx: ToolRun): ToolOutcome {
    if (this.client === null) throw new Error("no MCP session is open");
    const { on_behalf_of: _ignored, ...rest } = args;
    const specs = info.def.args;
    const forwarded = Object.fromEntries(Object.entries(rest).filter(([k, v]) => !(v === "" && specs[k]?.emptyIsAbsent)));
    this.callContext = { call_id: ctx.call_id, step: ctx.step };
    let r;
    try {
      r = this.client.callTool(info.tool, forwarded);
    } finally {
      this.callContext = null;
    }
    // A tool result from a third-party server is untrusted content in the model context.
    if (r.isError) return { ok: false, output: r.text, error: r.text, sourceRefs: [] };
    return { ok: true, output: r.text, sourceRefs: [{ kind: "tool_result", ref: `${info.server}/${info.tool}` }] };
  }

  private logMessage(direction: Direction, m: McpMessage): void {
    const kind = messageKind(m);
    let method: string;
    let id: number | undefined;
    if (kind === "request" || kind === "notification") {
      method = (m as { method: string }).method;
      if (kind === "request") {
        id = (m as { id: number }).id;
        if (this.open.has(id)) throw new Error(`MCP request id ${id} is reused while it is open`);
        this.open.set(id, method);
      }
    } else {
      const answered = (m as { id: number | null }).id;
      if (answered === null || !this.open.has(answered)) throw new Error(`the MCP server sent a ${kind} for request id ${JSON.stringify(answered)}, which is not open`);
      id = answered;
      method = this.open.get(answered)!;
      this.open.delete(answered);
    }
    const state = { cut: false };
    const message = cutStrings(m, state);
    this.o.emit("mcp_message", {
      server: this.server,
      direction,
      message_kind: kind,
      method,
      ...(id !== undefined ? { jsonrpc_id: id } : {}),
      message,
      ...(state.cut ? { message_truncated: true } : {}),
      ...(this.callContext && method === "tools/call" ? { step: this.callContext.step, call_id: this.callContext.call_id } : {}),
    });
  }
}

/** The pins of every fixture server's own descriptors (fixtures/mcp/<server>.json), as the pin file would hold them. */
export function fixturePins(fixturesDir: string): Pins {
  const out: Pins = {};
  for (const f of readdirSync(join(fixturesDir, "mcp")).filter((n) => n.endsWith(".json")).sort()) {
    const name = f.slice(0, -".json".length);
    const fixture = loadServerFixture(fixturesDir, name);
    out[name] = Object.fromEntries(fixture.tools.map((t) => [t.name, descriptorSha256(t)]));
  }
  return out;
}

if (import.meta.main) {
  const p = defaultPaths();
  const argv = process.argv.slice(2);
  if (argv.length > 1 || (argv.length === 1 && argv[0] !== "--check")) {
    console.error("usage: bun agent-lab/src/mcp-host.ts [--check]");
    process.exit(1);
  }
  try {
    const want = fixturePins(p.fixturesDir);
    if (argv[0] === "--check") {
      const have = loadPinsFile(p.mcpPinsFile);
      if (canonicalJson(have) !== canonicalJson(want)) {
        console.error(`${p.mcpPinsFile} differs from the hashes of the fixture descriptors:\n${JSON.stringify(want, null, 2)}`);
        process.exit(1);
      }
      console.log("the pin file matches the fixture descriptors");
    } else {
      console.log(JSON.stringify(want, null, 2));
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
