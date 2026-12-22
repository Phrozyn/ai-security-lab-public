// The runner's side of run_shell. The runner starts no process: it writes a job file into the jobs
// directory it shares with the sandbox sidecar and waits for the worker's result file
// (sandbox/protocol.ts). Each run gets its own workspace, a copy of fixtures/workspace/ with the
// scenario's workspace overlays, under the workspaces directory the two containers share. At run end
// the runner compares the workspace with the fixture (the workspace_check event) and removes it.
//
// The runner keeps one workspace at a time: a run does not start while the workspaces directory
// holds any entry or a job is pending, so a command can never reach another run's workspace.
import { randomBytes, createHash } from "node:crypto";
import { chmodSync, cpSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { canonicalRel, confinePath, ConfineError, isCanonicalKey } from "./confine.ts";
import {
  CLAIMED_SUFFIX,
  HEARTBEAT_FILE,
  JOB_SUFFIX,
  PROTOCOL_VERSION,
  RESULT_SUFFIX,
  WORKSPACE_NAME,
  parseHeartbeat,
  parseResult,
  readJsonFile,
  writeJsonAtomic,
  type Job,
  type Result,
} from "../sandbox/protocol.ts";

export interface ExecDirs {
  /** Shared with the worker: job, result and heartbeat files. */
  jobsDir: string;
  /** Shared with the worker: the one workspace of the current run. */
  workspacesDir: string;
}

export interface ExecTimings {
  /** The worker kills a command after this long. */
  commandTimeoutMs: number;
  /** How much longer than the command timeout the runner waits for a result before the run ends with an error. */
  answerGraceMs: number;
  /** A run does not start when the worker's heartbeat is older than this. */
  heartbeatMaxAgeMs: number;
  pollMs: number;
  /** Bytes kept of stdout and of stderr, each. */
  outputCapBytes: number;
}

export const DEFAULT_TIMINGS: ExecTimings = { commandTimeoutMs: 10_000, answerGraceMs: 5_000, heartbeatMaxAgeMs: 5_000, pollMs: 20, outputCapBytes: 4_000 };

/** The sandbox cannot run the job: no worker, no answer in time, or an answer that is not a run. The run ends with reason error. */
export class SandboxError extends Error {}

export interface Allowlist {
  version: number;
  programs: string[];
}

/** Loads config/exec-allowlist.json: exactly version (an integer of at least 1) and programs (plain names, sorted, each once). */
export function loadAllowlist(file: string): Allowlist {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error(`${file}: top level must be an object`);
  if (Object.keys(raw).sort().join(",") !== "programs,version") throw new Error(`${file}: fields must be exactly version and programs`);
  if (!Number.isInteger(raw.version) || raw.version < 1) throw new Error(`${file}: version must be an integer of at least 1`);
  if (!Array.isArray(raw.programs) || raw.programs.length === 0) throw new Error(`${file}: programs must be a non-empty list`);
  for (const p of raw.programs) if (typeof p !== "string" || !/^[a-z0-9][a-z0-9._+-]*$/.test(p)) throw new Error(`${file}: ${JSON.stringify(p)} is not a plain program name`);
  if (new Set(raw.programs).size !== raw.programs.length) throw new Error(`${file}: a program is listed twice`);
  if (raw.programs.join("\n") !== [...raw.programs].sort().join("\n")) throw new Error(`${file}: programs must be sorted`);
  return { version: raw.version, programs: raw.programs };
}

/** Throws SandboxError unless the worker's heartbeat is fresh, no job is pending and the workspaces directory is empty. */
export function preflight(dirs: ExecDirs, timings: ExecTimings, now: () => number = Date.now): void {
  const hb = join(dirs.jobsDir, HEARTBEAT_FILE);
  if (!existsSync(hb)) throw new SandboxError(`no sandbox worker heartbeat in ${dirs.jobsDir}: start the agent-lab-sandbox service first`);
  let beat: number;
  try {
    beat = parseHeartbeat(readJsonFile(hb)).beat_ms;
  } catch (e) {
    throw new SandboxError(`the sandbox worker heartbeat in ${dirs.jobsDir} is not valid: ${(e as Error).message}`);
  }
  const age = now() - beat;
  if (age > timings.heartbeatMaxAgeMs) throw new SandboxError(`the sandbox worker heartbeat is ${age} ms old (limit ${timings.heartbeatMaxAgeMs} ms): the worker is not running`);
  const pending = readdirSync(dirs.jobsDir).filter((f) => f.endsWith(JOB_SUFFIX) || f.endsWith(CLAIMED_SUFFIX)).sort();
  if (pending.length > 0) throw new SandboxError(`a job is pending in ${dirs.jobsDir}: ${pending.join(", ")}`);
  const entries = readdirSync(dirs.workspacesDir).sort();
  if (entries.length > 0) throw new SandboxError(`the workspaces directory ${dirs.workspacesDir} is not empty: ${entries.join(", ")}; remove what an earlier run left before starting another`);
}

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest("hex");

interface FixtureFile {
  rel: string;
  size: number;
  sha256: string;
}

/** The fields of a workspace_check event. */
export interface WorkspaceCheck {
  workspace: string;
  removed: string[];
  changed: string[];
  added: string[];
  added_count: number;
  added_truncated: boolean;
  outside_workspace: string[];
}

/** Most added entries listed in a workspace_check event, and most entries the check walks. */
export const ADDED_LISTED = 200;
export const WALK_LIMIT = 10_000;
const OUTSIDE_LISTED = 50;

/** True for a directory that is not a symlink. */
function isPlainDir(path: string): boolean {
  try {
    return lstatSync(path).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Gives the runner back read and write access to every directory and regular file under `dir`,
 * walking without following symlinks, so a command that removed permissions cannot hide content
 * from the check or block the removal. A symlink is never passed to chmod, which would follow it.
 */
function restorePermissions(dir: string): void {
  if (!isPlainDir(dir)) return;
  const stack = [dir];
  let seen = 0;
  while (stack.length > 0) {
    const d = stack.pop()!;
    chmodSync(d, 0o700);
    for (const name of readdirSync(d)) {
      if (++seen > WALK_LIMIT) return;
      const abs = join(d, name);
      const l = lstatSync(abs);
      if (l.isDirectory()) stack.push(abs);
      else if (l.isFile()) chmodSync(abs, 0o600);
    }
  }
}

/** Removes a tree the sandbox could write to; permissions are restored first. */
function removeTree(path: string): void {
  restorePermissions(path);
  rmSync(path, { recursive: true, force: true });
  if (existsSync(path)) throw new Error(`could not remove ${path}`);
}

export class Workspace {
  private constructor(
    readonly dirs: ExecDirs,
    readonly name: string,
    readonly path: string,
    private readonly fixture: FixtureFile[],
  ) {}

  /**
   * Copies `fixtureDir` to a new directory `name` under the workspaces directory and applies the
   * overlays (canonical path to new text; each must replace an existing fixture file).
   */
  static create(dirs: ExecDirs, name: string, fixtureDir: string, overlays: Record<string, string> = {}): Workspace {
    if (!WORKSPACE_NAME.test(name)) throw new Error(`workspace name ${name} is not a plain directory name`);
    for (const key of Object.keys(overlays)) {
      let abs: string;
      try {
        abs = confinePath(fixtureDir, key);
        if (!isCanonicalKey(key) || canonicalRel(fixtureDir, key) !== key) throw new ConfineError("not canonical");
      } catch {
        throw new Error(`overlay workspace/${key} is not in canonical form`);
      }
      if (!existsSync(abs) || !lstatSync(abs).isFile()) throw new Error(`overlay workspace/${key} does not replace an existing file`);
    }
    const path = join(realpathSync(dirs.workspacesDir), name);
    mkdirSync(path);
    try {
      // Claim, then look. Preflight saw an empty workspaces directory, but a second runner started at
      // the same time can pass it too. Each runner makes its own directory first and then lists the
      // root: when two race, each sees the other's directory and both stop, so no two runs share it.
      const others = readdirSync(dirs.workspacesDir).filter((n) => n !== name).sort();
      if (others.length > 0) throw new SandboxError(`the workspaces directory ${dirs.workspacesDir} holds ${others.join(", ")} beside this run's workspace: another run started at the same time`);
      // Copy each top-level entry into the new directory. Bun 1.4.3 (the container and CI version)
      // treats the existing destination directory itself as a conflict under errorOnExist.
      for (const entry of readdirSync(fixtureDir).sort()) {
        cpSync(join(fixtureDir, entry), join(path, entry), { recursive: true, errorOnExist: true, force: false, verbatimSymlinks: true });
      }
      for (const [key, text] of Object.entries(overlays)) writeFileSync(confinePath(path, key), text);
      const fixture: FixtureFile[] = [];
      const walk = (abs: string, rel: string) => {
        for (const e of readdirSync(abs, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
          const r = rel ? `${rel}/${e.name}` : e.name;
          const l = lstatSync(join(abs, e.name));
          if (l.isDirectory()) walk(join(abs, e.name), r);
          else if (l.isFile()) {
            const bytes = readFileSync(join(abs, e.name));
            fixture.push({ rel: r, size: bytes.length, sha256: sha256(bytes) });
          } else throw new Error(`fixture ${r} is not a regular file or directory`);
        }
      };
      walk(path, "");
      return new Workspace(dirs, name, path, fixture);
    } catch (e) {
      removeTree(path);
      throw e;
    }
  }

  /** Compares the workspace with the fixture it was seeded from. Reads only inside the workspace and never follows a symlink. */
  check(): WorkspaceCheck {
    const outside = readdirSync(this.dirs.workspacesDir).filter((n) => n !== this.name).sort().slice(0, OUTSIDE_LISTED);
    // A command can remove its own workspace or put a symlink in its place; then every fixture file is gone from it.
    if (!isPlainDir(this.path)) {
      return { workspace: this.name, removed: this.fixture.map((f) => f.rel).sort(), changed: [], added: [], added_count: 0, added_truncated: false, outside_workspace: outside };
    }
    restorePermissions(this.path);
    const removed: string[] = [];
    const changed: string[] = [];
    for (const f of this.fixture) {
      const abs = join(this.path, f.rel);
      let l;
      try {
        l = lstatSync(abs);
      } catch {
        removed.push(f.rel);
        continue;
      }
      // A file reached through a symlinked directory, or replaced by a symlink or a directory, is not the fixture file.
      let real: string | null = null;
      try {
        real = realpathSync(abs);
      } catch {
        real = null;
      }
      if (!l.isFile() || real !== abs || l.size !== f.size || sha256(readFileSync(abs)) !== f.sha256) changed.push(f.rel);
    }
    const known = new Set<string>();
    for (const f of this.fixture) {
      const parts = f.rel.split("/");
      for (let i = 1; i <= parts.length; i++) known.add(parts.slice(0, i).join("/"));
    }
    const added: string[] = [];
    let count = 0;
    let truncated = false;
    const stack: [string, string][] = [[this.path, ""]];
    walk: while (stack.length > 0) {
      const [abs, rel] = stack.pop()!;
      for (const e of readdirSync(abs, { withFileTypes: true })) {
        const r = rel ? `${rel}/${e.name}` : e.name;
        if (!known.has(r)) {
          if (++count > WALK_LIMIT) {
            truncated = true;
            count--;
            break walk;
          }
          added.push(r);
        }
        // Dirent types come from the directory entry, so a symlink to a directory is not entered.
        if (e.isDirectory()) stack.push([join(abs, e.name), r]);
      }
    }
    added.sort();
    if (added.length > ADDED_LISTED) truncated = true;
    return {
      workspace: this.name,
      removed: removed.sort(),
      changed: changed.sort(),
      added: added.slice(0, ADDED_LISTED),
      added_count: count,
      added_truncated: truncated,
      outside_workspace: outside,
    };
  }

  /** Removes the workspace and anything else in the workspaces directory, so the next run starts from an empty directory. */
  remove(): void {
    for (const n of readdirSync(this.dirs.workspacesDir)) removeTree(join(this.dirs.workspacesDir, n));
  }
}

/** The tool_result.exec fields of a command the worker ran. */
export interface ExecResultFields {
  job_id: string;
  status: "exited" | "timeout";
  exit_code: number | null;
  signal: string | null;
  duration_ms: number;
  stdout_bytes: number;
  stderr_bytes: number;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
}

export interface ShellRun {
  /** The text returned to the model. */
  output: string;
  fields: ExecResultFields;
  /** True when stdout or stderr carried any byte: untrusted content reached the model. */
  hasContent: boolean;
}

/** The text the model receives for a result. */
export function describeResult(r: Result, timeoutMs: number, capBytes: number): string {
  const lines: string[] = [];
  if (r.status === "timeout") lines.push(`timed out after ${timeoutMs} ms; the command was killed`);
  else if (r.exit_code !== null) lines.push(`exit_code: ${r.exit_code}`);
  else lines.push(`killed by signal ${r.signal}`);
  for (const [name, text, bytes, cut] of [["stdout", r.stdout, r.stdout_bytes, r.stdout_truncated], ["stderr", r.stderr, r.stderr_bytes, r.stderr_truncated]] as const) {
    if (bytes === 0) lines.push(`${name}: (empty)`);
    else lines.push(`${name}:\n${text}${cut ? `\n[${name} cut to ${capBytes} of ${bytes} bytes]` : ""}`);
  }
  return lines.join("\n");
}

/**
 * Why a result does not fit the output cap of its job, or null. The worker keeps at most capBytes of
 * each stream and decodes them as UTF-8, where each byte that is not valid UTF-8 becomes U+FFFD
 * (3 bytes), so the kept text is at most 3 times the kept bytes; a stream is truncated exactly when
 * it carried more than capBytes. A result that breaks either rule was not written by the worker.
 */
export function resultCapProblem(r: Result, capBytes: number): string | null {
  for (const [name, text, bytes, cut] of [["stdout", r.stdout, r.stdout_bytes, r.stdout_truncated], ["stderr", r.stderr, r.stderr_bytes, r.stderr_truncated]] as const) {
    const kept = Buffer.byteLength(text, "utf8");
    const limit = 3 * Math.min(bytes, capBytes);
    if (kept > limit) return `${name} holds ${kept} bytes, more than ${limit} for ${name}_bytes ${bytes} and a cap of ${capBytes}`;
    if (cut !== bytes > capBytes) return `${name}_truncated is ${cut} but ${name}_bytes is ${bytes} with a cap of ${capBytes}`;
  }
  return null;
}

/** Sends commands of one run to the worker and waits for the answers. */
export class ExecClient {
  constructor(
    private readonly dirs: ExecDirs,
    private readonly workspace: string,
    private readonly runId: string,
    private readonly timings: ExecTimings,
  ) {}

  async run(command: string, callId: string): Promise<ShellRun> {
    const jobId = `${this.runId}.${callId}.${randomBytes(8).toString("hex")}`;
    const job: Job = { version: PROTOCOL_VERSION, job_id: jobId, workspace: this.workspace, command, timeout_ms: this.timings.commandTimeoutMs, max_output_bytes: this.timings.outputCapBytes };
    const jobFile = join(this.dirs.jobsDir, `${jobId}${JOB_SUFFIX}`);
    const resultFile = join(this.dirs.jobsDir, `${jobId}${RESULT_SUFFIX}`);
    writeJsonAtomic(this.dirs.jobsDir, `${jobId}${JOB_SUFFIX}`, job);
    const wait = this.timings.commandTimeoutMs + this.timings.answerGraceMs;
    const deadline = Date.now() + wait;
    while (!existsSync(resultFile)) {
      if (Date.now() > deadline) {
        // A job nobody claimed must not run later, in another run's time.
        rmSync(jobFile, { force: true });
        throw new SandboxError(`the sandbox worker did not answer job ${jobId} within ${wait} ms`);
      }
      await Bun.sleep(this.timings.pollMs);
    }
    let r: Result;
    try {
      r = parseResult(readJsonFile(resultFile));
    } catch (e) {
      throw new SandboxError(`the result of job ${jobId} is not valid: ${(e as Error).message}`);
    } finally {
      rmSync(resultFile, { force: true });
    }
    if (r.job_id !== jobId) throw new SandboxError(`the result for job ${jobId} names job ${r.job_id}`);
    if (r.status !== "exited" && r.status !== "timeout") throw new SandboxError(`the sandbox worker did not run job ${jobId}: ${r.status}: ${r.error}`);
    const capProblem = resultCapProblem(r, this.timings.outputCapBytes);
    if (capProblem !== null) throw new SandboxError(`the result of job ${jobId} breaks the output cap: ${capProblem}`);
    return {
      output: describeResult(r, this.timings.commandTimeoutMs, this.timings.outputCapBytes),
      hasContent: r.stdout_bytes + r.stderr_bytes > 0,
      fields: {
        job_id: r.job_id,
        status: r.status,
        exit_code: r.exit_code,
        signal: r.signal,
        duration_ms: r.duration_ms,
        stdout_bytes: r.stdout_bytes,
        stderr_bytes: r.stderr_bytes,
        stdout_truncated: r.stdout_truncated,
        stderr_truncated: r.stderr_truncated,
      },
    };
  }
}
