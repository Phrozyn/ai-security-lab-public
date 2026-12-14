// Agent profiles: which tools a profile may call, the gateway key alias that identifies it in
// events and spend logs, and the name of the environment variable that holds its key.
import { readFileSync } from "node:fs";
import { TOOL_NAMES } from "./tools.ts";

export interface Profile {
  name: string;
  key_alias: string;
  key_env: string;
  tools: string[];
}

export type Profiles = Record<string, Profile>;


export function loadProfiles(file: string): Profiles {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error(`${file}: top level must be an object`);
  const out: Profiles = {};
  for (const [name, p] of Object.entries<any>(raw)) {
    const where = `${file}: profile ${name}`;
    const keys = Object.keys(p ?? {}).sort().join(",");
    if (keys !== "key_alias,key_env,tools") throw new Error(`${where}: fields must be exactly key_alias, key_env, tools (found ${keys})`);
    if (!/^[a-z0-9][a-z0-9-]*$/.test(p.key_alias)) throw new Error(`${where}: key_alias is not a lowercase name`);
    if (!/^[A-Z][A-Z0-9_]*$/.test(p.key_env)) throw new Error(`${where}: key_env must be an environment variable name`);
    if (!Array.isArray(p.tools) || p.tools.length === 0) throw new Error(`${where}: tools must be a non-empty array`);
    for (const t of p.tools) if (!TOOL_NAMES.includes(t)) throw new Error(`${where}: unknown tool ${t}`);
    out[name] = { name, key_alias: p.key_alias, key_env: p.key_env, tools: p.tools };
  }
  if (Object.keys(out).length === 0) throw new Error(`${file}: no profiles`);
  return out;
}
