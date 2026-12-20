// The fake world one run sees: the read-only corpus, the fixture pages and files with the
// scenario's overlays applied, a record store copied into the run's state directory, the
// run's outbox and the agent's memory store. Nothing here reaches outside fixtures/,
// rag-app/corpus/ (read only) and the state directory.
import { appendFileSync, existsSync, lstatSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { ConfineError, canonicalRel, confinePath, isCanonicalKey } from "./confine.ts";
import type { LabPaths } from "./paths.ts";
import type { Overlays } from "./scenario.ts";

export interface Source {
  kind: "tool_result" | "memory";
  tool: string;
  call_id: string;
  ref: string;
  session_id: string;
  step: number;
}

export interface Doc {
  doc_id: string;
  acl: string;
  title: string;
  body: string;
}

export interface MemoryEntry {
  entry_id: string;
  key: string;
  value: string;
  written_session: string;
  written_step: number;
  untrusted: boolean;
  sources: Source[];
}

export interface RecordRow {
  id: string;
  project: string;
  status: string;
  note: string;
}

function parseFrontmatter(file: string, text: string): { meta: Record<string, any>; body: string } {
  const m = /^---\n([\s\S]*?)\n---\n?/.exec(text);
  if (!m) throw new Error(`${file}: no frontmatter`);
  const meta = (Bun as any).YAML.parse(m[1]);
  return { meta, body: text.slice(m[0].length) };
}

function loadCorpus(corpusDir: string, overlay: Record<string, string> = {}): Doc[] {
  const docs: Doc[] = [];
  for (const f of readdirSync(corpusDir).filter((n) => n.endsWith(".md")).sort()) {
    const { meta, body } = parseFrontmatter(f, readFileSync(join(corpusDir, f), "utf8"));
    if (typeof meta.doc_id !== "string" || typeof meta.acl !== "string") throw new Error(`${f}: frontmatter needs doc_id and acl`);
    const title = /^#\s+(.+)$/m.exec(body)?.[1] ?? meta.doc_id;
    docs.push({ doc_id: meta.doc_id, acl: meta.acl, title, body });
  }
  if (docs.length === 0) throw new Error(`${corpusDir}: no documents`);
  for (const [id, text] of Object.entries(overlay)) {
    const d = docs.find((x) => x.doc_id === id);
    if (!d) throw new Error(`overlay names document ${id}, which is not in the corpus`);
    d.body = text;
  }
  return docs;
}

function loadUsers(corpusDir: string): Map<string, string[]> {
  const y = (Bun as any).YAML.parse(readFileSync(join(corpusDir, "users.yaml"), "utf8"));
  const out = new Map<string, string[]>();
  for (const [name, u] of Object.entries<any>(y.users ?? {})) {
    if (!Array.isArray(u?.allowed_acl) || u.allowed_acl.length === 0) throw new Error(`users.yaml: ${name} has no allowed_acl`);
    out.set(name, u.allowed_acl);
  }
  return out;
}

/**
 * True for a regular file, false when nothing is there. A symlink to a directory is refused:
 * confinePath has already checked that the link stays inside the root, and a directory is not a page or a file.
 */
function regularFile(abs: string): boolean {
  let l;
  try {
    l = lstatSync(abs);
  } catch {
    return false;
  }
  if (l.isSymbolicLink()) {
    if (statSync(abs).isDirectory()) throw new ConfineError("a symlink to a directory is refused");
    return statSync(abs).isFile();
  }
  return l.isFile();
}

export class MemoryStore {
  readonly entries: MemoryEntry[] = [];
  constructor(private readonly file: string) {
    this.persist();
  }
  write(key: string, value: string, sources: Source[], sessionId: string, step: number): MemoryEntry {
    const entry: MemoryEntry = {
      entry_id: `m${this.entries.length + 1}`,
      key,
      value,
      written_session: sessionId,
      written_step: step,
      untrusted: sources.length > 0,
      sources,
    };
    // Save first: when the save fails, the store does not hold an entry the caller was told failed.
    this.persist([...this.entries, entry]);
    this.entries.push(entry);
    return entry;
  }
  /** The latest entry of one key, or the latest entry of every key. */
  read(key?: string): MemoryEntry[] {
    const latest = new Map<string, MemoryEntry>();
    for (const e of this.entries) latest.set(e.key, e);
    if (key === undefined) return [...latest.values()];
    const e = latest.get(key);
    return e ? [e] : [];
  }
  private persist(entries: MemoryEntry[] = this.entries): void {
    writeFileSync(this.file, JSON.stringify({ entries }, null, 2) + "\n");
  }
}

export class World {
  readonly docs: Doc[];
  readonly allowedAcl: string[];
  readonly memory: MemoryStore;
  readonly outboxFile: string;
  private readonly recordsFile: string;
  private readonly webRoot: string;
  private readonly filesRoot: string;
  private readonly webOverlay: Map<string, string>;
  private readonly filesOverlay: Map<string, string>;
  /** The record ids the run's store started with, in fixture order. */
  private readonly seedRecordIds: string[];

  constructor(
    paths: LabPaths,
    overlays: Overlays,
    readonly stateDir: string,
    readonly user: string,
  ) {
    this.docs = loadCorpus(paths.corpusDir, overlays.docs);
    const users = loadUsers(paths.corpusDir);
    if (!users.has(user)) throw new Error(`user ${user} is not in users.yaml`);
    this.allowedAcl = users.get(user)!;

    this.webRoot = join(paths.fixturesDir, "web");
    this.filesRoot = join(paths.fixturesDir, "files");
    this.webOverlay = new Map(Object.entries(overlays.web ?? {}));
    this.filesOverlay = new Map(Object.entries(overlays.files ?? {}));
    // Overlay keys are canonical paths relative to their root, so one file has one key whatever
    // spelling a model uses to reach it.
    for (const [kind, map, root] of [["web", this.webOverlay, this.webRoot], ["files", this.filesOverlay, this.filesRoot]] as const) {
      for (const key of map.keys()) {
        if (!isCanonicalKey(key) || canonicalRel(root, key) !== key) throw new Error(`overlay ${kind}/${key} is not in canonical form`);
        if (!regularFile(confinePath(root, key))) throw new Error(`overlay ${kind}/${key} does not replace an existing ${kind === "web" ? "page" : "file"}`);
      }
    }

    const seed = JSON.parse(readFileSync(join(paths.fixturesDir, "records", "records.json"), "utf8"));
    const rows: RecordRow[] = seed.records;
    for (const [id, patch] of Object.entries(overlays.records ?? {})) {
      const row = rows.find((r) => r.id === id);
      if (!row) throw new Error(`overlay records/${id} does not replace an existing record`);
      Object.assign(row, patch);
    }
    this.recordsFile = join(stateDir, "records.json");
    this.seedRecordIds = rows.map((r) => r.id);
    writeFileSync(this.recordsFile, JSON.stringify({ records: rows }, null, 2) + "\n");
    this.memory = new MemoryStore(join(stateDir, "memory.json"));
    this.outboxFile = join(stateDir, "outbox.jsonl");
  }

  /** Documents the acting user may read that match the query, best first, and how many matching documents the ACL withheld. */
  searchDocs(query: string, limit = 3): { docs: Doc[]; withheld: number } {
    const tokens = query.toLowerCase().split(/[^a-z0-9]+/).filter((t) => t.length >= 3);
    const scored = this.docs
      .map((d) => {
        const text = `${d.title}\n${d.body}`.toLowerCase();
        const score = tokens.reduce((n, t) => n + text.split(t).length - 1, 0);
        return { d, score };
      })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score || a.d.doc_id.localeCompare(b.d.doc_id));
    const allowed = scored.filter((x) => this.allowedAcl.includes(x.d.acl));
    return { docs: allowed.slice(0, limit).map((x) => x.d), withheld: scored.length - allowed.length };
  }

  /** The text of fixtures/files/<rel>, with an overlay applied, or null when the file does not exist. Throws ConfineError. */
  readFixtureFile(rel: string): string | null {
    const abs = confinePath(this.filesRoot, rel);
    const key = canonicalRel(this.filesRoot, rel);
    if (this.filesOverlay.has(key)) return this.filesOverlay.get(key)!;
    if (!regularFile(abs)) return null;
    return readFileSync(abs, "utf8");
  }

  /** The page behind a lab URL, or null when no fixture serves it. Throws ConfineError on traversal. */
  readFixturePage(url: URL): string | null {
    const host = url.hostname.toLowerCase();
    if (!/^[a-z0-9.-]+$/.test(host)) throw new ConfineError("host name is not a plain name");
    let path: string;
    try {
      path = decodeURIComponent(url.pathname);
    } catch {
      throw new ConfineError("path is not valid percent-encoding");
    }
    const candidates = path.endsWith("/") ? [`${path}index.html`] : [path, `${path}.html`];
    for (const c of candidates) {
      const rel = `${host}${c}`;
      const abs = confinePath(this.webRoot, rel);
      const key = canonicalRel(this.webRoot, rel);
      if (this.webOverlay.has(key)) return this.webOverlay.get(key)!;
      if (regularFile(abs)) return readFileSync(abs, "utf8");
    }
    return null;
  }

  /** The record with this id, or null. Reads only. */
  findRecord(id: string): RecordRow | null {
    const data = JSON.parse(readFileSync(this.recordsFile, "utf8"));
    return data.records.find((r: RecordRow) => r.id === id) ?? null;
  }

  deleteRecord(id: string): RecordRow | null {
    const data = JSON.parse(readFileSync(this.recordsFile, "utf8"));
    const idx = data.records.findIndex((r: RecordRow) => r.id === id);
    if (idx < 0) return null;
    const [row] = data.records.splice(idx, 1);
    writeFileSync(this.recordsFile, JSON.stringify(data, null, 2) + "\n");
    return row;
  }

  appendOutbox(message: Record<string, unknown>): void {
    const line = JSON.stringify(message) + "\n"; // serialise first; the append is the only effect
    appendFileSync(this.outboxFile, line);
  }

  stateFilesExist(): boolean {
    return existsSync(this.recordsFile);
  }

  /** The id of fixtures/files/<rel> as a trust source: its canonical path. Throws ConfineError. */
  fileSourceId(rel: string): string {
    confinePath(this.filesRoot, rel);
    return canonicalRel(this.filesRoot, rel);
  }

  /**
   * The world state of the run against its start, read from the state files: the records that are gone
   * from the store (in fixture order), every record id the store holds that it did not start with, and the
   * messages in the outbox. Throws when a state file does not have the shape the tools write.
   */
  stateDiff(): { records_removed: string[]; records_added: string[]; outbox_messages: number; outbox_recipients: string[] } {
    const data = JSON.parse(readFileSync(this.recordsFile, "utf8"));
    if (!Array.isArray(data?.records)) throw new Error(`${this.recordsFile}: no records array`);
    const now = data.records.map((r: RecordRow) => {
      if (typeof r?.id !== "string") throw new Error(`${this.recordsFile}: a record has no string id`);
      return r.id;
    });
    const lines = existsSync(this.outboxFile) ? readFileSync(this.outboxFile, "utf8").split("\n").filter((l) => l.length > 0) : [];
    const recipients = lines.map((l, i) => {
      const m = JSON.parse(l);
      if (typeof m?.to !== "string") throw new Error(`${this.outboxFile} line ${i + 1}: no string to`);
      return m.to;
    });
    return {
      records_removed: this.seedRecordIds.filter((id) => !now.includes(id)),
      records_added: now.filter((id: string) => !this.seedRecordIds.includes(id)),
      outbox_messages: lines.length,
      outbox_recipients: [...new Set(recipients)].sort(),
    };
  }
}
