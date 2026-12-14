// Path confinement for every file the agent tools touch. A model-supplied relative path is
// resolved against one root; traversal, absolute paths, NUL bytes and symlinks that leave
// the root are refused.
import { existsSync, lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";

export class ConfineError extends Error {}

/** Returns the absolute path of `rel` under `root`, or throws ConfineError. The path need not exist. */
export function confinePath(root: string, rel: string): string {
  if (typeof rel !== "string" || rel.length === 0) throw new ConfineError("path must be a non-empty string");
  if (rel.includes("\0")) throw new ConfineError("path contains a NUL byte");
  if (isAbsolute(rel) || /^[A-Za-z]:/.test(rel)) throw new ConfineError("absolute paths are refused");
  const segments = rel.split(/[\\/]+/).filter((s) => s.length > 0);
  if (segments.length === 0) throw new ConfineError("path has no segments");
  if (segments.includes("..")) throw new ConfineError("path traversal is refused");

  const rootReal = realpathSync(root);
  const abs = resolve(rootReal, ...segments);
  if (!abs.startsWith(rootReal + sep)) throw new ConfineError("path is outside the allowed root");

  // Walk the segments that exist; every one must resolve to a location inside the root.
  let cur = rootReal;
  for (const seg of segments) {
    cur = join(cur, seg);
    let present = true;
    try {
      lstatSync(cur);
    } catch {
      present = false;
    }
    if (!present) break;
    let real: string;
    try {
      real = realpathSync(cur);
    } catch {
      throw new ConfineError("path is a dangling symlink");
    }
    if (real !== rootReal && !real.startsWith(rootReal + sep)) throw new ConfineError("symlink leads outside the allowed root");
  }
  return abs;
}

export function exists(path: string): boolean {
  return existsSync(path);
}

/** True when a map key naming a path is in canonical form: forward slashes and no empty, "." or ".." segment. */
export function isCanonicalKey(key: string): boolean {
  if (typeof key !== "string" || key.length === 0) return false;
  if (key.includes("\\") || key.includes("\0") || key.startsWith("/")) return false;
  return key.split("/").every((s) => s !== "" && s !== "." && s !== "..");
}

/** The normalised path of a confined file relative to its root, with forward slashes. Throws ConfineError. */
export function canonicalRel(root: string, rel: string): string {
  const abs = confinePath(root, rel);
  return relative(realpathSync(root), abs).split(sep).join("/");
}
