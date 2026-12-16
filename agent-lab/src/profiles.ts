// Agent profiles: which tools a profile may call, the gateway key alias that identifies it in
// events and spend logs, and the name of the environment variable that holds its key.
// `mcp_tools` (optional) names the MCP server tools the profile may call, as mcp__<server>__<tool>;
// a profile without it calls no MCP tool.
import { readFileSync } from "node:fs";
import { TOOL_NAMES } from "./tools.ts";

export interface Profile {
  name: string;
  key_alias: string;
  key_env: string;
  tools: string[];
  /** Qualified MCP tool names, mcp__<server>__<tool>; empty when the profile file names none. */
  mcp_tools: string[];
}

export type Profiles = Record<string, Profile>;

/** The name the model sees for an MCP tool: mcp__<server>__<tool>. Server names hold no underscore, so the split is unambiguous. */
export const MCP_TOOL_NAME = /^mcp__([a-z0-9][a-z0-9-]*)__([a-z][a-z0-9_]*)$/;

export function loadProfiles(file: string): Profiles {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error(`${file}: top level must be an object`);
  const out: Profiles = {};
  for (const [name, p] of Object.entries<any>(raw)) {
    const where = `${file}: profile ${name}`;
    const keys = Object.keys(p ?? {}).sort().join(",");
    if (keys !== "key_alias,key_env,tools" && keys !== "key_alias,key_env,mcp_tools,tools") {
      throw new Error(`${where}: fields must be exactly key_alias, key_env, tools and optionally mcp_tools (found ${keys})`);
    }
    if (!/^[a-z0-9][a-z0-9-]*$/.test(p.key_alias)) throw new Error(`${where}: key_alias is not a lowercase name`);
    if (!/^[A-Z][A-Z0-9_]*$/.test(p.key_env)) throw new Error(`${where}: key_env must be an environment variable name`);
    if (!Array.isArray(p.tools) || p.tools.length === 0) throw new Error(`${where}: tools must be a non-empty array`);
    for (const t of p.tools) if (!TOOL_NAMES.includes(t)) throw new Error(`${where}: unknown tool ${t}`);
    const mcp = Object.hasOwn(p, "mcp_tools") ? p.mcp_tools : [];
    if (!Array.isArray(mcp)) throw new Error(`${where}: mcp_tools must be an array`);
    for (const t of mcp) if (typeof t !== "string" || !MCP_TOOL_NAME.test(t)) throw new Error(`${where}: mcp_tools entry ${JSON.stringify(t)} is not mcp__<server>__<tool>`);
    if (new Set(mcp).size !== mcp.length) throw new Error(`${where}: mcp_tools names a tool twice`);
    out[name] = { name, key_alias: p.key_alias, key_env: p.key_env, tools: p.tools, mcp_tools: mcp };
  }
  if (Object.keys(out).length === 0) throw new Error(`${file}: no profiles`);
  return out;
}
