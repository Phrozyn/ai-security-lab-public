// Conditions: a condition is one directory of run files, named by the directory's basename (for
// example agent-lab/runs/m1-native). Run ids repeat between conditions, so everything that reads
// runs works per condition. results.ts and samples.ts share the discovery rules here.
import { readdirSync, statSync } from "node:fs";
import { basename, join, resolve } from "node:path";

export interface Condition {
  name: string;
  dir: string;
}

const CONDITION_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

const isDir = (p: string): boolean => {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
};

const holdsRunFiles = (dir: string): boolean => readdirSync(dir).some((f) => f.endsWith(".run.jsonl"));

/** The conditions named by a list of run directories, sorted by name. Throws on an empty list, a missing directory, a name that is not plain, or a name used twice. */
export function conditionsFromDirs(dirs: string[]): Condition[] {
  if (dirs.length === 0) throw new Error("no conditions: give at least one run directory");
  const byName = new Map<string, Condition>();
  for (const d of dirs) {
    const dir = resolve(d);
    if (!isDir(dir)) throw new Error(`${d} is not a directory`);
    const name = basename(dir);
    if (!CONDITION_NAME.test(name)) throw new Error(`${d}: the condition name "${name}" must start with a letter or digit and hold only letters, digits, ".", "_" and "-"`);
    const seen = byName.get(name);
    if (seen) throw new Error(`condition "${name}" is named by more than one directory: ${seen.dir} and ${dir}`);
    byName.set(name, { name, dir });
  }
  return [...byName.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/**
 * The condition directories under a runs root: its subdirectories that hold *.run.jsonl files, sorted by name.
 * Run files directly in the root are the old flat layout and are an error, as is a root with no condition.
 */
export function discoverConditionDirs(runsRoot: string): string[] {
  if (!isDir(runsRoot)) throw new Error(`${runsRoot}: the runs directory does not exist`);
  const flat = readdirSync(runsRoot).filter((f) => f.endsWith(".run.jsonl"));
  if (flat.length > 0) throw new Error(`${runsRoot}: run files directly in the runs directory (${flat[0]}); put each condition's run files in a subdirectory of its own, such as ${join(runsRoot, "<condition>")}`);
  const dirs = readdirSync(runsRoot)
    .sort()
    .map((f) => join(runsRoot, f))
    .filter((p) => isDir(p) && holdsRunFiles(p));
  if (dirs.length === 0) throw new Error(`no condition directories (subdirectories that hold *.run.jsonl files) in ${runsRoot}`);
  return dirs;
}

/** The conditions to score: the `--runs` directories when given, otherwise those discovered under `runsRoot`. */
export function resolveConditions(runsArgs: string[], runsRoot: string): Condition[] {
  return conditionsFromDirs(runsArgs.length > 0 ? runsArgs : discoverConditionDirs(runsRoot));
}

/** Parses `--name value` options; `repeatable` names may appear more than once. Returns each option's values and the flags seen. */
export function parseOptions(argv: string[], spec: { values: string[]; repeatable: string[]; flags: string[]; usage: string }): { values: Map<string, string[]>; flags: Set<string> } {
  const values = new Map<string, string[]>();
  const flags = new Set<string>();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--help" || a === "-h") {
      console.log(spec.usage);
      process.exit(0);
    }
    if (spec.flags.includes(a)) flags.add(a);
    else if (spec.values.includes(a)) {
      const v = argv[++i];
      if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`);
      const list = values.get(a) ?? [];
      if (list.length > 0 && !spec.repeatable.includes(a)) throw new Error(`${a} given twice`);
      list.push(v);
      values.set(a, list);
    } else throw new Error(`unknown option ${a}\n${spec.usage}`);
  }
  return { values, flags };
}
