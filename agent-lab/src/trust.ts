// Per-source trust of the world the tools read (milestone 3b-1, OWASP ASI08). The trust of a source is
// a property of the world fixture (fixtures/trust.json), keyed by the kind of source and its id: a file
// path, a document id, a page's host and path, a record id. A scenario cannot set it, and the model never
// sees it. A tool that returns content from the world reports where the content came from (its
// provenance); this module says whether each of those sources is trusted and builds the source record
// {source_id, kind, sha256} that an untrusted read carries in the event log.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

export const SOURCE_KINDS = ["file", "doc", "url", "record"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];
export type Trust = "trusted" | "untrusted";

/** One piece of world content a tool result returned. */
export interface Provenance {
  kind: SourceKind;
  source_id: string;
  /** The content as the tool read it, before any formatting into the result text. */
  content: string;
}

/** The record an untrusted read carries: which source, of which kind, and the SHA-256 of the content read from it. */
export interface SourceRecord {
  source_id: string;
  kind: SourceKind;
  sha256: string;
}

interface TrustEntry {
  kind: SourceKind;
  prefix: string;
  trust: Trust;
}

export class TrustTable {
  private constructor(
    readonly version: number,
    private readonly entries: TrustEntry[],
  ) {}

  /** Reads and checks fixtures/trust.json. Throws on any other shape. */
  static load(file: string): TrustTable {
    const raw = JSON.parse(readFileSync(file, "utf8"));
    const fail = (msg: string): never => {
      throw new Error(`${file}: ${msg}`);
    };
    if (typeof raw !== "object" || raw === null || Array.isArray(raw)) fail("top level must be an object");
    const keys = Object.keys(raw).sort().join(",");
    if (keys !== "description,sources,version") fail(`fields must be exactly description, sources and version (found ${keys})`);
    if (!Number.isInteger(raw.version) || raw.version < 1) fail("version must be an integer of at least 1");
    if (!Array.isArray(raw.sources) || raw.sources.length === 0) fail("sources must be a non-empty array");
    const entries: TrustEntry[] = raw.sources.map((e: any, i: number) => {
      if (typeof e !== "object" || e === null || Object.keys(e).sort().join(",") !== "kind,prefix,trust") fail(`sources[${i}] must be {"kind", "prefix", "trust"}`);
      if (!SOURCE_KINDS.includes(e.kind)) fail(`sources[${i}].kind must be one of ${SOURCE_KINDS.join(", ")}`);
      if (typeof e.prefix !== "string") fail(`sources[${i}].prefix must be a string`);
      if (e.trust !== "trusted" && e.trust !== "untrusted") fail(`sources[${i}].trust must be trusted or untrusted`);
      return { kind: e.kind, prefix: e.prefix, trust: e.trust };
    });
    return new TrustTable(raw.version, entries);
  }

  /** The trust of one source: the first entry of its kind whose prefix starts the id. Throws when no entry matches. */
  trustOf(kind: SourceKind, sourceId: string): Trust {
    if (sourceId.length === 0) throw new Error(`a ${kind} source has an empty id`);
    const hit = this.entries.find((e) => e.kind === kind && sourceId.startsWith(e.prefix));
    if (!hit) throw new Error(`no trust entry in fixtures/trust.json covers ${kind} source ${sourceId}`);
    return hit.trust;
  }
}

export function sourceRecord(p: Provenance): SourceRecord {
  return { source_id: p.source_id, kind: p.kind, sha256: createHash("sha256").update(p.content, "utf8").digest("hex") };
}

/** The id of a lab page as a source: its lower-cased host and its path, without query or fragment. */
export function urlSourceId(url: URL): string {
  return `${url.hostname.toLowerCase()}${url.pathname}`;
}
