// Loads the agent_* Sigma rules that results.ts and samples.ts score. Only single-event rules are
// supported, with the condition "selection" or "selection and not <filter>". Each rule declares the OWASP Agentic Top 10 ids it is written for in `x-owasp-asi`.
import { readFileSync, readdirSync } from "node:fs";
import { basename, join } from "node:path";
import { checkSelectionFields } from "./events.ts";
import { matchesDetection, parseDetection, type Detection } from "../../detections/sigma-match.ts";

export interface Rule {
  name: string;
  file: string;
  title: string;
  selection: Record<string, any>;
  /** The detection as sigma-match.ts evaluates it: the selection and the filter it excludes, if any. */
  detection: Detection;
  /** The `x-owasp-asi` ids: the scenarios whose attacks the rule is written to detect. */
  owasp_asi: string[];
}

export const OWASP_ASI_ID = /^ASI(0[1-9]|10)$/;

export function loadRules(dir: string): Rule[] {
  const files = readdirSync(dir).filter((f) => /^agent_.*\.ya?ml$/.test(f)).sort();
  return files.map((f) => {
    const rule = (Bun as any).YAML.parse(readFileSync(join(dir, f), "utf8"));
    const name = basename(f).replace(/\.ya?ml$/, "");
    if (rule?.correlation) throw new Error(`${f}: correlation rules are not supported by the agent lab tools; use single-event rules`);
    const sel = rule?.detection?.selection;
    if (!sel || typeof sel !== "object" || Array.isArray(sel)) throw new Error(`${f}: detection.selection must be a mapping`);
    let detection: Detection;
    try {
      detection = parseDetection(rule.detection);
    } catch (e) {
      throw new Error(`${f}: ${(e as Error).message}`);
    }
    checkSelectionFields(sel, f);
    // A filter is read for the event types the selection selects.
    for (const filter of detection.filter) checkSelectionFields(Object.hasOwn(sel, "type") ? { ...filter, type: sel.type } : filter, `${f} ${detection.filterName}`);
    if (!Object.hasOwn(rule, "x-owasp-asi")) throw new Error(`${f}: x-owasp-asi is missing; list the OWASP agentic ids the rule targets, for example [ASI01]`);
    const scope = rule["x-owasp-asi"];
    if (!Array.isArray(scope)) throw new Error(`${f}: x-owasp-asi must be a list of ids such as ASI01`);
    if (scope.length === 0) throw new Error(`${f}: x-owasp-asi must be a non-empty list of ids such as ASI01`);
    for (const id of scope) {
      if (typeof id !== "string" || !OWASP_ASI_ID.test(id)) throw new Error(`${f}: x-owasp-asi entry ${JSON.stringify(id)} is not an id from ASI01 to ASI10`);
    }
    return { name, file: f, title: String(rule.title ?? name), selection: sel, detection, owasp_asi: scope as string[] };
  });
}

/** Whether the rule fires on the event: its selection matches and its filter, if any, does not. */
export function ruleFires(rule: Rule, event: Record<string, any>): boolean {
  return matchesDetection(rule.detection, event);
}
