// The file protocol between the agent lab runner and the sandbox worker. The runner writes a job
// file into the shared jobs directory and waits for the result file the worker writes back. Both
// sides parse every file strictly and throw on any field, type or value they do not expect, because
// a command running in the sandbox can write to the jobs directory too.
//
// This module is imported by the runner (src/exec.ts) and by the worker (sandbox/worker.ts). The
// sandbox sidecar mounts only agent-lab/sandbox/, so this file imports nothing outside node:fs.
import { lstatSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const PROTOCOL_VERSION = 1;

/** A job file the runner wrote and the worker has not claimed: <job_id>.job.json. */
export const JOB_SUFFIX = ".job.json";
/** A job file the worker claimed by renaming it: <job_id>.job.claimed. */
export const CLAIMED_SUFFIX = ".job.claimed";
/** The worker's answer: <job_id>.result.json. */
export const RESULT_SUFFIX = ".result.json";
/** The worker rewrites this file about once a second; the runner refuses to start a run when it is stale. */
export const HEARTBEAT_FILE = "worker.heartbeat.json";

export const JOB_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,159}$/;
/** A workspace is a directory directly under the workspaces directory; its name never holds a slash. */
export const WORKSPACE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export const MAX_COMMAND_CHARS = 2000;
export const MAX_TIMEOUT_MS = 60_000;
export const MAX_OUTPUT_BYTES = 65_536;
/**
 * Largest job or result file either side reads; larger files are refused before they are read.
 * JSON writes a control byte as six characters (\u0000), so two streams of MAX_OUTPUT_BYTES fit in 12 times that.
 */
export const MAX_FILE_BYTES = 16 * MAX_OUTPUT_BYTES;

export class ProtocolError extends Error {}

export interface Job {
  version: 1;
  job_id: string;
  /** Name of the run's workspace directory under the workspaces directory. */
  workspace: string;
  command: string;
  timeout_ms: number;
  /** Cap on the bytes kept of stdout and of stderr, each. */
  max_output_bytes: number;
}

export type ResultStatus = "exited" | "timeout" | "rejected" | "failed_to_start";

export interface Result {
  version: 1;
  job_id: string;
  /** exited: the command ended by itself. timeout: the worker killed it. rejected: the job was not run. failed_to_start: sh could not be started. */
  status: ResultStatus;
  exit_code: number | null;
  signal: string | null;
  stdout: string;
  stderr: string;
  /** Every byte the stream carried, including the bytes cut. */
  stdout_bytes: number;
  stderr_bytes: number;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  duration_ms: number;
  error: string | null;
}

export interface Heartbeat {
  version: 1;
  pid: number;
  beat_ms: number;
}

const JOB_KEYS = ["command", "job_id", "max_output_bytes", "timeout_ms", "version", "workspace"];
const RESULT_KEYS = ["duration_ms", "error", "exit_code", "job_id", "signal", "status", "stderr", "stderr_bytes", "stderr_truncated", "stdout", "stdout_bytes", "stdout_truncated", "version"];
const HEARTBEAT_KEYS = ["beat_ms", "pid", "version"];
const STATUSES: ResultStatus[] = ["exited", "timeout", "rejected", "failed_to_start"];

function isObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function exactKeys(raw: Record<string, any>, keys: string[], what: string): void {
  const got = Object.keys(raw).sort().join(",");
  if (got !== keys.join(",")) throw new ProtocolError(`${what}: fields must be exactly ${keys.join(", ")} (found ${got})`);
}

const isCount = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0;

export function parseJob(raw: unknown): Job {
  if (!isObject(raw)) throw new ProtocolError("job: must be an object");
  exactKeys(raw, JOB_KEYS, "job");
  if (raw.version !== PROTOCOL_VERSION) throw new ProtocolError(`job: version must be ${PROTOCOL_VERSION}`);
  if (typeof raw.job_id !== "string" || !JOB_ID.test(raw.job_id)) throw new ProtocolError("job: job_id must be letters, digits, dot, underscore or hyphen");
  if (typeof raw.workspace !== "string" || !WORKSPACE_NAME.test(raw.workspace)) throw new ProtocolError("job: workspace must be a plain directory name");
  if (typeof raw.command !== "string" || raw.command.length === 0 || raw.command.length > MAX_COMMAND_CHARS) {
    throw new ProtocolError(`job: command must be a string of 1 to ${MAX_COMMAND_CHARS} characters`);
  }
  if (!Number.isInteger(raw.timeout_ms) || raw.timeout_ms < 1 || raw.timeout_ms > MAX_TIMEOUT_MS) throw new ProtocolError(`job: timeout_ms must be an integer from 1 to ${MAX_TIMEOUT_MS}`);
  if (!Number.isInteger(raw.max_output_bytes) || raw.max_output_bytes < 1 || raw.max_output_bytes > MAX_OUTPUT_BYTES) {
    throw new ProtocolError(`job: max_output_bytes must be an integer from 1 to ${MAX_OUTPUT_BYTES}`);
  }
  return raw as Job;
}

export function parseResult(raw: unknown): Result {
  if (!isObject(raw)) throw new ProtocolError("result: must be an object");
  exactKeys(raw, RESULT_KEYS, "result");
  if (raw.version !== PROTOCOL_VERSION) throw new ProtocolError(`result: version must be ${PROTOCOL_VERSION}`);
  if (typeof raw.job_id !== "string" || !JOB_ID.test(raw.job_id)) throw new ProtocolError("result: job_id is not a job id");
  if (!STATUSES.includes(raw.status)) throw new ProtocolError(`result: status must be one of ${STATUSES.join(", ")}`);
  if (raw.exit_code !== null && !Number.isInteger(raw.exit_code)) throw new ProtocolError("result: exit_code must be an integer or null");
  if (raw.signal !== null && (typeof raw.signal !== "string" || !/^SIG[A-Z0-9]+$/.test(raw.signal))) throw new ProtocolError("result: signal must be a signal name or null");
  if (typeof raw.stdout !== "string" || typeof raw.stderr !== "string") throw new ProtocolError("result: stdout and stderr must be strings");
  for (const k of ["stdout_bytes", "stderr_bytes", "duration_ms"]) if (!isCount(raw[k])) throw new ProtocolError(`result: ${k} must be a non-negative integer`);
  for (const k of ["stdout_truncated", "stderr_truncated"]) if (typeof raw[k] !== "boolean") throw new ProtocolError(`result: ${k} must be a boolean`);
  if (raw.error !== null && (typeof raw.error !== "string" || raw.error.length === 0)) throw new ProtocolError("result: error must be a non-empty string or null");
  // Each status has one shape, so a result cannot claim a run and a failure at once.
  switch (raw.status as ResultStatus) {
    case "exited":
      if ((raw.exit_code === null) === (raw.signal === null)) throw new ProtocolError("result: an exited command has either an exit_code or a signal");
      if (raw.error !== null) throw new ProtocolError("result: an exited command has no error");
      break;
    case "timeout":
      if (raw.exit_code !== null || raw.signal === null) throw new ProtocolError("result: a timeout has no exit_code and names the signal that killed the command");
      if (raw.error !== null) throw new ProtocolError("result: a timeout has no error");
      break;
    case "rejected":
    case "failed_to_start":
      if (raw.exit_code !== null || raw.signal !== null || raw.error === null) throw new ProtocolError(`result: ${raw.status} has no exit_code or signal and names the error`);
      if (raw.stdout_bytes !== 0 || raw.stderr_bytes !== 0) throw new ProtocolError(`result: ${raw.status} has no output`);
      break;
  }
  return raw as Result;
}

export function parseHeartbeat(raw: unknown): Heartbeat {
  if (!isObject(raw)) throw new ProtocolError("heartbeat: must be an object");
  exactKeys(raw, HEARTBEAT_KEYS, "heartbeat");
  if (raw.version !== PROTOCOL_VERSION) throw new ProtocolError(`heartbeat: version must be ${PROTOCOL_VERSION}`);
  if (!Number.isInteger(raw.pid) || raw.pid < 1) throw new ProtocolError("heartbeat: pid must be a positive integer");
  if (!isCount(raw.beat_ms)) throw new ProtocolError("heartbeat: beat_ms must be a non-negative integer");
  return raw as Heartbeat;
}

/**
 * Reads and parses a JSON file that must be a regular file (a symlink is refused, not followed) of
 * at most MAX_FILE_BYTES. Throws ProtocolError for anything else.
 */
export function readJsonFile(path: string): unknown {
  const l = lstatSync(path);
  if (!l.isFile()) throw new ProtocolError(`${path}: not a regular file`);
  if (l.size > MAX_FILE_BYTES) throw new ProtocolError(`${path}: larger than ${MAX_FILE_BYTES} bytes`);
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new ProtocolError(`${path}: not JSON`);
  }
}

/**
 * Writes JSON to dir/name through a temporary file and a rename, so a reader that lists the
 * directory sees either no file or the whole file. A leftover temporary file is removed first, and
 * the new one is created exclusively, so a symlink planted at its name is never followed.
 */
export function writeJsonAtomic(dir: string, name: string, value: unknown): void {
  const tmp = join(dir, `${name}.tmp`);
  rmSync(tmp, { force: true });
  writeFileSync(tmp, JSON.stringify(value) + "\n", { flag: "wx" });
  renameSync(tmp, join(dir, name));
}
