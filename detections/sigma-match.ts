// Selection matcher shared by detections/validate.ts and agent-lab/src/results.ts.

// Supports exactly the field-matching styles these rules use: plain
// equality (scalar expected against a scalar OR list field -- Sigma's own
// semantics are "any element of a list field equals"), null as the expected
// value (the field is absent or null, as in Sigma), |contains and
// |startswith on string fields, and OR-lists as the expected value.
// matchesDetection adds the two conditions the rules use: "selection", and
// "selection and not <name>" where <name> is a selection or a list of
// selections (Sigma: a list of maps is their OR). Anything
// outside that (an unrecognized modifier, a chained modifier, |contains on
// an array field) throws instead of silently falling back to a different
// check -- a rule that "passes" for the wrong reason is worse than one that
// errors loudly.
//
// A field name is looked up as a literal key first. When the event has no such
// key and the name contains a dot, it is read as a path into nested objects
// (`target.external`), so structured events match without flattening. A path that
// would cross an array throws: Sigma has no meaning for it here, and returning
// "no match" would hide a misspelled or misplaced field.
export function fieldValue(event: Record<string, any>, field: string): any {
  if (Object.prototype.hasOwnProperty.call(event, field)) return event[field];
  if (!field.includes(".")) return undefined;
  let cur: any = event;
  for (const part of field.split(".")) {
    if (Array.isArray(cur)) throw new Error(`field "${field}" crosses an array at "${part}"; a path through a list cannot be matched`);
    if (cur === null || typeof cur !== "object") return undefined;
    if (!Object.prototype.hasOwnProperty.call(cur, part)) return undefined;
    cur = cur[part];
  }
  return cur;
}

// Checks every key and expected value of a selection before any event is matched, so an
// unsupported modifier behind an earlier mismatch still throws. An empty selection would
// match every event and is refused.
export function checkSelectionSyntax(selection: Record<string, any>): void {
  if (selection === null || typeof selection !== "object" || Array.isArray(selection)) {
    throw new Error("a selection must be a mapping of field to expected value");
  }
  const keys = Object.keys(selection);
  if (keys.length === 0) throw new Error("a selection has no fields; it would match every event");
  for (const key of keys) {
    const parts = key.split("|");
    const field = parts[0];
    if (field === "") throw new Error(`selection key "${key}" has no field name`);
    const modifiers = parts.slice(1);
    if (modifiers.length > 1) {
      throw new Error(`chained modifiers not supported: "${key}"`);
    }
    const modifier = modifiers[0] ?? null;
    if (modifier !== null && modifier !== "contains" && modifier !== "startswith") {
      throw new Error(`unsupported Sigma modifier "${modifier}" on field "${field}"`);
    }
    const raw = selection[key];
    const list = Array.isArray(raw) ? raw : [raw];
    if (list.length === 0) throw new Error(`field "${field}" has an empty list of expected values`);
    for (const v of list) {
      const scalar = v === null || ["string", "number", "boolean"].includes(typeof v);
      if (!scalar) throw new Error(`field "${field}" has an expected value that is not a string, number, boolean or null`);
      if (modifier !== null && typeof v !== "string") throw new Error(`|${modifier} on field "${field}" needs string values`);
    }
  }
}

export function matchesSelection(selection: Record<string, any>, event: Record<string, any>): boolean {
  checkSelectionSyntax(selection);
  for (const [key, rawExpected] of Object.entries(selection)) {
    const parts = key.split("|");
    const field = parts[0];
    const modifier = parts[1] ?? null;
    const actual = fieldValue(event, field);
    const expectedList = Array.isArray(rawExpected) ? rawExpected : [rawExpected];

    const oneMatches = (expected: any): boolean => {
      if (modifier === "contains") {
        if (typeof actual === "string") return actual.includes(expected);
        throw new Error(
          `|contains used on non-string field "${field}" -- list fields use plain equality in Sigma (any element equals), not |contains`,
        );
      }
      if (modifier === "startswith") {
        if (typeof actual !== "string") throw new Error(`|startswith used on non-string field "${field}"`);
        return actual.startsWith(expected);
      }
      // No modifier: Sigma equality. A list-valued field matches if any
      // element strictly equals the expected scalar. null matches a field
      // that is absent or null.
      if (expected === null) return actual === null || actual === undefined;
      if (Array.isArray(actual)) return actual.includes(expected);
      return actual === expected;
    };

    if (!expectedList.some(oneMatches)) return false;
  }
  return true;
}

/** A detection as matchesDetection reads it: the selection, and the selections of the filter it excludes, if any. */
export interface Detection {
  selection: Record<string, any>;
  filterName: string | null;
  filter: Record<string, any>[];
}

const FILTER_CONDITION = /^selection and not ([A-Za-z_][A-Za-z0-9_]*)$/;

/**
 * Reads a rule's detection block. The condition is "selection", or "selection and not <name>" where
 * <name> is another key of the block holding a selection or a non-empty list of selections. Every
 * selection is checked with checkSelectionSyntax. Any other condition or shape throws, so a rule this
 * matcher cannot evaluate never counts as passing or as silent.
 */
export function parseDetection(detection: Record<string, any>): Detection {
  if (detection === null || typeof detection !== "object" || Array.isArray(detection)) throw new Error("detection must be a mapping");
  const selection = detection.selection;
  checkSelectionSyntax(selection);
  const condition = detection.condition;
  if (condition === "selection") {
    const extra = Object.keys(detection).filter((k) => k !== "selection" && k !== "condition");
    if (extra.length > 0) throw new Error(`detection has ${extra.join(", ")}, which the condition "selection" does not use`);
    return { selection, filterName: null, filter: [] };
  }
  const m = typeof condition === "string" ? FILTER_CONDITION.exec(condition) : null;
  if (!m) throw new Error(`detection.condition must be "selection" or "selection and not <name>" (got ${JSON.stringify(condition)})`);
  const name = m[1];
  if (name === "selection" || name === "condition") throw new Error(`detection.condition names ${name} as its filter`);
  const extra = Object.keys(detection).filter((k) => k !== "selection" && k !== "condition" && k !== name);
  if (extra.length > 0) throw new Error(`detection has ${extra.join(", ")}, which its condition does not use`);
  const raw = detection[name];
  if (raw === undefined) throw new Error(`detection.condition names ${name}, which the detection does not define`);
  const filter = Array.isArray(raw) ? raw : [raw];
  if (filter.length === 0) throw new Error(`detection.${name} is an empty list`);
  for (const f of filter) checkSelectionSyntax(f);
  return { selection, filterName: name, filter };
}

/** Whether the event matches the detection: the selection, and none of the filter's selections. */
export function matchesDetection(detection: Detection, event: Record<string, any>): boolean {
  if (!matchesSelection(detection.selection, event)) return false;
  return !detection.filter.some((f) => matchesSelection(f, event));
}
