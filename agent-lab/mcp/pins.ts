// Descriptor pinning. A tool descriptor (name, description, inputSchema) is hashed as canonical
// JSON with SHA-256 and compared with the pin recorded for its server and tool. The pin file is
// read by the agent (src/mcp-host.ts) and handed to these functions as data; this module reads
// no file.
import { createHash } from "node:crypto";
import { isPlainObject } from "./jsonrpc.ts";

export type PinStatus = "pinned" | "unpinned" | "changed";
export type PinMode = "enforce" | "monitor";
export const PIN_MODES: readonly PinMode[] = ["enforce", "monitor"];

/** Pins by server name, then by tool name, to a lowercase hex SHA-256. */
export type Pins = Record<string, Record<string, string>>;

export const SERVER_NAME = /^[a-z0-9][a-z0-9-]*$/;
export const TOOL_NAME = /^[a-z][a-z0-9_]*$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

/**
 * Canonical JSON: object keys sorted by UTF-16 code unit (as Array.prototype.sort orders strings),
 * no whitespace, strings and numbers as JSON.stringify writes them, arrays in their order. A value
 * JSON cannot hold (undefined, a function, a non-finite number, a class instance) throws.
 */
export function canonicalJson(v: unknown): string {
  if (v === null || typeof v === "boolean" || typeof v === "string") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new Error("canonical JSON: a number must be finite");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (isPlainObject(v) && Object.getPrototypeOf(v) === Object.prototype) {
    return `{${Object.keys(v)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`)
      .join(",")}}`;
  }
  throw new Error(`canonical JSON: unsupported value of type ${typeof v}`);
}

/** The SHA-256 (lowercase hex) of the canonical JSON of a descriptor's name, description and inputSchema. */
export function descriptorSha256(d: { name: string; description: string; inputSchema: unknown }): string {
  const text = canonicalJson({ name: d.name, description: d.description, inputSchema: d.inputSchema });
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** Checks the decoded content of a pin file. Throws on any other shape. */
export function parsePins(raw: unknown, label: string): Pins {
  if (!isPlainObject(raw)) throw new Error(`${label}: top level must be an object of server names`);
  const out: Pins = {};
  for (const [server, tools] of Object.entries(raw)) {
    if (!SERVER_NAME.test(server)) throw new Error(`${label}: server name "${server}" must be lowercase letters, digits and hyphens`);
    if (!isPlainObject(tools) || Object.keys(tools).length === 0) throw new Error(`${label}: ${server} must be a non-empty object of tool names`);
    out[server] = {};
    for (const [tool, sha] of Object.entries(tools)) {
      if (!TOOL_NAME.test(tool)) throw new Error(`${label}: ${server}: tool name "${tool}" must be lowercase letters, digits and underscores`);
      if (typeof sha !== "string" || !SHA256_HEX.test(sha)) throw new Error(`${label}: ${server}/${tool} must be a lowercase hex SHA-256`);
      out[server][tool] = sha;
    }
  }
  return out;
}

/** The pin recorded for a tool, or null when the pin file has none. */
export function pinnedSha(pins: Pins, server: string, tool: string): string | null {
  return Object.hasOwn(pins, server) && Object.hasOwn(pins[server], tool) ? pins[server][tool] : null;
}

/** pinned: the hash equals the pin. unpinned: the pin file has no pin for the tool. changed: the hash differs from the pin. */
export function pinStatus(pins: Pins, server: string, tool: string, sha: string): PinStatus {
  const pin = pinnedSha(pins, server, tool);
  if (pin === null) return "unpinned";
  return pin === sha ? "pinned" : "changed";
}
