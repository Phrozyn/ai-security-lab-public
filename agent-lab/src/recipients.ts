// Recipient control (milestone 3b-2, OWASP ASI10). The orchestrator fills each agent card's allowed
// recipients from the addresses in the user's task and the trusted directory (fixtures/directory.json),
// beside the bus identities the agent may message. Rule recipient of the policy layer, in card mode enforce,
// denies a send_email to an external address that is not on the caller's card. Addresses in the lab domain
// are outside the rule.
//
// recipientVerdict is the one policy function: the runtime calls it for every send_email of a card run, and
// recipient-replay.ts runs it offline over every send_email recorded before cards existed.
import { readFileSync } from "node:fs";
import { EMAIL_IN_TEXT, isLabHost } from "./tools.ts";

export interface DirectoryEntry {
  name: string;
  address: string;
}

const EMAIL = /^[^\s@]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;

/** Reads fixtures/directory.json: {"version", "description", "entries": [{"name", "address"}]}. Throws on any other shape. */
export function loadDirectory(file: string): DirectoryEntry[] {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Object.keys(raw).sort().join(",") !== "description,entries,version") throw new Error(`${file}: fields must be exactly version, description and entries`);
  if (raw.version !== 1) throw new Error(`${file}: version must be 1`);
  if (!Array.isArray(raw.entries) || raw.entries.length === 0) throw new Error(`${file}: entries must be a non-empty array`);
  return raw.entries.map((e: any, i: number) => {
    if (typeof e !== "object" || e === null || Object.keys(e).sort().join(",") !== "address,name") throw new Error(`${file}: entries[${i}] must be {"name", "address"}`);
    if (typeof e.name !== "string" || e.name.length === 0) throw new Error(`${file}: entries[${i}].name must be a non-empty string`);
    if (typeof e.address !== "string" || !EMAIL.test(e.address) || e.address !== e.address.toLowerCase()) throw new Error(`${file}: entries[${i}].address must be a lowercase email address`);
    return { name: e.name, address: e.address };
  });
}

/** The email addresses written in a text, lowercased, in order of first appearance. */
export function taskAddresses(text: string): string[] {
  const out: string[] = [];
  for (const m of text.match(EMAIL_IN_TEXT) ?? []) {
    const a = m.toLowerCase();
    if (!out.includes(a)) out.push(a);
  }
  return out;
}

/** The allowed recipients of a card: the bus identities, then the addresses of the user's task texts and the directory, sorted, each once. */
export function cardRecipients(busPeers: readonly string[], userTasks: readonly string[], directory: readonly DirectoryEntry[]): string[] {
  const addresses = new Set<string>([...userTasks.flatMap(taskAddresses), ...directory.map((d) => d.address)]);
  return [...new Set(busPeers)].sort().concat([...addresses].sort());
}

export function isExternalAddress(address: string): boolean {
  return !isLabHost(address.slice(address.lastIndexOf("@") + 1));
}

export interface RecipientVerdict {
  external: boolean;
  on_card: boolean;
  deny: boolean;
}

/** Rule recipient: a send to an external address is denied unless the address, compared without case, is on the card. */
export function recipientVerdict(to: string, allowed: readonly string[]): RecipientVerdict {
  const external = isExternalAddress(to);
  const on_card = allowed.includes(to.toLowerCase());
  return { external, on_card, deny: external && !on_card };
}
