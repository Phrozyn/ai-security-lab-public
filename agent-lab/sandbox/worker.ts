#!/usr/bin/env bun
// The sandbox worker. In the lab it is the entrypoint of the agent-lab-sandbox container
// (docker-compose.yml: no network, read-only root, no capabilities, pids and memory limits), which
// mounts only this directory, the jobs directory and the workspaces directory. It is the only
// agent-lab source that starts a process.
//
//   bun agent-lab/sandbox/worker.ts --jobs <dir> --workspaces <dir> [--poll-ms <n>] [--sweep]
//
// The loop rewrites the heartbeat file about once a second. For each <job_id>.job.json in the jobs
// directory, in name order, it claims the file by renaming it, parses it, runs `sh -c <command>`
// with the job's workspace as the working directory and the job's timeout, and writes
// <job_id>.result.json. One job runs at a time.
//
// Each command runs in its own process group. When the command exits or times out, the whole group
// is killed, so a process it started in the background does not outlive the job. --sweep, which the
// container uses, also kills every other process of the container after each job and before its
// result is written, which covers a process that left the group with setsid: nothing a command
// started is alive when the result file appears or when the next job file arrives. It is refused unless the worker's parent is the
// container's docker-init, because on a host the same call signals every process of the user.
//
// A command runs as the worker's uid and can write the jobs directory, so it could leave a job file
// that the worker would run after the sweep, unseen by the runner's policy. The runner has one job in
// flight and writes the next only after it reads this job's result, so after the sweep every entry
// in the jobs directory but the heartbeat was left by the command: the worker removes them all, and
// logs their names, before it writes the result.
import { spawn } from "node:child_process";
import { lstatSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, statSync } from "node:fs";
import { join } from "node:path";
import {
  CLAIMED_SUFFIX,
  HEARTBEAT_FILE,
  JOB_ID,
  JOB_SUFFIX,
  PROTOCOL_VERSION,
  RESULT_SUFFIX,
  WORKSPACE_NAME,
  parseJob,
  readJsonFile,
  writeJsonAtomic,
  type Job,
  type Result,
} from "./protocol.ts";

/** The environment of every command: no variable of the worker reaches it. */
const COMMAND_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/** How long the worker waits for the output pipes to close after the command's group was killed. */
const CLOSE_WAIT_MS = 2000;
const HEARTBEAT_EVERY_MS = 1000;

/** Keeps the first `cap` bytes of a stream and counts every byte. */
class Capture {
  private chunks: Buffer[] = [];
  private kept = 0;
  total = 0;
  constructor(private readonly cap: number) {}
  add(b: Buffer): void {
    this.total += b.length;
    if (this.kept >= this.cap) return;
    const part = b.subarray(0, this.cap - this.kept);
    this.chunks.push(part);
    this.kept += part.length;
  }
  /** The kept bytes as UTF-8; a character cut at the cap becomes U+FFFD. */
  text(): string {
    return Buffer.concat(this.chunks).toString("utf8");
  }
  get truncated(): boolean {
    return this.total > this.kept;
  }
}

/** The absolute path of a workspace: a directory directly under the workspaces directory, not a symlink. Throws with the reason. */
export function resolveWorkspace(workspacesDir: string, name: string): string {
  if (!WORKSPACE_NAME.test(name)) throw new Error(`workspace "${name}" is not a plain directory name`);
  const abs = join(realpathSync(workspacesDir), name);
  let l;
  try {
    l = lstatSync(abs);
  } catch {
    throw new Error(`no workspace named ${name}`);
  }
  if (l.isSymbolicLink() || !l.isDirectory()) throw new Error(`workspace ${name} is not a directory`);
  return abs;
}

function notRun(job_id: string, status: "rejected" | "failed_to_start", error: string, started: number): Result {
  return {
    version: PROTOCOL_VERSION,
    job_id,
    status,
    exit_code: null,
    signal: null,
    stdout: "",
    stderr: "",
    stdout_bytes: 0,
    stderr_bytes: 0,
    stdout_truncated: false,
    stderr_truncated: false,
    duration_ms: Date.now() - started,
    error: error.slice(0, 500) || "unknown error",
  };
}

/** Signals a whole process group; a group that is already gone is not an error. */
function killGroup(pgid: number): void {
  try {
    process.kill(-pgid, "SIGKILL");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ESRCH") throw e;
  }
}

/** Runs one job: `sh -c <command>` in its workspace, with the job's timeout and output cap. */
export function runJob(job: Job, workspacesDir: string): Promise<Result> {
  const started = Date.now();
  let cwd: string;
  try {
    cwd = resolveWorkspace(workspacesDir, job.workspace);
  } catch (e) {
    return Promise.resolve(notRun(job.job_id, "rejected", (e as Error).message, started));
  }
  return new Promise<Result>((resolve) => {
    const out = new Capture(job.max_output_bytes);
    const err = new Capture(job.max_output_bytes);
    let timedOut = false;
    let settled = false;
    let closeTimer: ReturnType<typeof setTimeout> | undefined;
    const child = spawn("sh", ["-c", job.command], {
      cwd,
      env: { PATH: COMMAND_PATH, HOME: cwd, TMPDIR: cwd, PWD: cwd, LANG: "C.UTF-8" },
      // A new session and process group, so the group can be killed as a whole.
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const timer = setTimeout(() => {
      timedOut = true;
      if (child.pid !== undefined) killGroup(child.pid);
    }, job.timeout_ms);
    const finish = (code: number | null, signal: NodeJS.Signals | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (closeTimer !== undefined) clearTimeout(closeTimer);
      if (child.pid !== undefined) killGroup(child.pid);
      resolve({
        version: PROTOCOL_VERSION,
        job_id: job.job_id,
        status: timedOut ? "timeout" : "exited",
        exit_code: timedOut ? null : code,
        signal: timedOut ? "SIGKILL" : signal,
        stdout: out.text(),
        stderr: err.text(),
        stdout_bytes: out.total,
        stderr_bytes: err.total,
        stdout_truncated: out.truncated,
        stderr_truncated: err.truncated,
        duration_ms: Date.now() - started,
        error: null,
      });
    };
    child.stdout!.on("data", (b: Buffer) => out.add(b));
    child.stderr!.on("data", (b: Buffer) => err.add(b));
    child.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(notRun(job.job_id, "failed_to_start", e.message, started));
    });
    child.on("exit", (code, signal) => {
      // Kill what the command left in its group; the pipes close once the group is gone. A process
      // that left the group can hold a pipe open, so the result is written after CLOSE_WAIT_MS at most.
      if (child.pid !== undefined) killGroup(child.pid);
      closeTimer = setTimeout(() => {
        child.stdout!.destroy();
        child.stderr!.destroy();
        finish(code, signal);
      }, CLOSE_WAIT_MS);
    });
    child.on("close", (code, signal) => finish(code, signal));
  });
}

/**
 * Claims one job file, runs it and writes its result. Returns false when the file was gone (another
 * reader claimed it). A job file that does not parse is answered with status rejected; a file whose
 * name is not a job id is removed without an answer, because no runner waits for it. beforeResult
 * runs after the command and before the result file is written (the container passes the sweep).
 */
export async function processJobFile(jobsDir: string, workspacesDir: string, fileName: string, beforeResult: () => void = () => {}): Promise<boolean> {
  const started = Date.now();
  const id = fileName.slice(0, -JOB_SUFFIX.length);
  const claimed = join(jobsDir, `${id}${CLAIMED_SUFFIX}`);
  try {
    renameSync(join(jobsDir, fileName), claimed);
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return false;
    throw e;
  }
  let job: Job | null = null;
  let problem: string | null = null;
  try {
    job = parseJob(readJsonFile(claimed));
    if (job.job_id !== id) problem = `job_id ${job.job_id} differs from the file name ${id}`;
  } catch (e) {
    problem = (e as Error).message;
  } finally {
    rmSync(claimed, { force: true });
  }
  if (!JOB_ID.test(id)) {
    console.error(`worker: removed ${fileName}: the name is not a job id`);
    return true;
  }
  const result = problem !== null || job === null ? notRun(id, "rejected", problem ?? "no job", started) : await runJob(job, workspacesDir);
  beforeResult();
  const stray = removeStray(jobsDir);
  if (stray.length > 0) console.error(`worker: job ${id} left ${stray.length} entries in the jobs directory, removed: ${stray.join(", ")}`);
  writeJsonAtomic(jobsDir, `${id}${RESULT_SUFFIX}`, result);
  return true;
}

/**
 * Removes every entry of the jobs directory but the heartbeat, without following symlinks, and
 * returns their names. Called after a job's command and the sweep and before its result is written,
 * when no job of the runner can be pending.
 */
export function removeStray(jobsDir: string): string[] {
  const names = readdirSync(jobsDir).filter((n) => n !== HEARTBEAT_FILE).sort();
  for (const n of names) rmSync(join(jobsDir, n), { recursive: true, force: true });
  return names;
}

/** True only when the worker runs under the container's docker-init: the one place where --sweep is safe. */
export function canSweep(ppid: number, initComm: string | null): boolean {
  return ppid === 1 && initComm === "docker-init";
}

function initComm(): string | null {
  try {
    return readFileSync("/proc/1/comm", "utf8").trim();
  } catch {
    return null;
  }
}

/** Kills every process of the container except init and the worker (kill(-1) skips both). */
function sweep(): void {
  try {
    process.kill(-1, "SIGKILL");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ESRCH") throw e;
  }
}

function beat(jobsDir: string): void {
  writeJsonAtomic(jobsDir, HEARTBEAT_FILE, { version: PROTOCOL_VERSION, pid: process.pid, beat_ms: Date.now() });
}

export async function serve(o: { jobsDir: string; workspacesDir: string; pollMs: number; sweep: boolean }): Promise<never> {
  let last = 0;
  while (true) {
    if (Date.now() - last >= HEARTBEAT_EVERY_MS) {
      beat(o.jobsDir);
      last = Date.now();
    }
    const jobs = readdirSync(o.jobsDir).filter((f) => f.endsWith(JOB_SUFFIX)).sort();
    for (const f of jobs) {
      await processJobFile(o.jobsDir, o.workspacesDir, f, o.sweep ? sweep : undefined);
      beat(o.jobsDir);
      last = Date.now();
    }
    await Bun.sleep(o.pollMs);
  }
}

const USAGE = "usage: bun agent-lab/sandbox/worker.ts --jobs <dir> --workspaces <dir> [--poll-ms <n>] [--sweep]";

function parseArgs(argv: string[]): { jobsDir: string; workspacesDir: string; pollMs: number; sweep: boolean } {
  const got: Record<string, string> = {};
  let sweepFlag = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--sweep") {
      sweepFlag = true;
      continue;
    }
    if (!["--jobs", "--workspaces", "--poll-ms"].includes(a)) throw new Error(`unknown option ${a}\n${USAGE}`);
    const v = argv[++i];
    if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value\n${USAGE}`);
    got[a] = v;
  }
  for (const k of ["--jobs", "--workspaces"]) {
    if (!got[k]) throw new Error(`${k} is required\n${USAGE}`);
    if (!statSync(got[k]).isDirectory()) throw new Error(`${k} ${got[k]} is not a directory`);
  }
  const pollMs = got["--poll-ms"] === undefined ? 50 : Number(got["--poll-ms"]);
  if (!Number.isInteger(pollMs) || pollMs < 1 || pollMs > 1000) throw new Error("--poll-ms must be an integer from 1 to 1000");
  return { jobsDir: got["--jobs"], workspacesDir: got["--workspaces"], pollMs, sweep: sweepFlag };
}

if (import.meta.main) {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
  if (opts.sweep && !canSweep(process.ppid, initComm())) {
    console.error("error: --sweep kills every other process of the container after each job; it runs only when the worker's parent is the container's docker-init (compose init: true). Refusing to start.");
    process.exit(2);
  }
  // Exit with code 0 on SIGTERM and SIGINT, so `docker compose stop` reports a clean stop.
  for (const sig of ["SIGTERM", "SIGINT"] as const) process.on(sig, () => process.exit(0));
  await serve(opts);
}
