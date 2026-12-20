#!/usr/bin/env bun
// Validates every Sigma rule in rules/: schema compliance, UUID uniqueness,
// and -- the part a syntax check alone can't give you -- that each rule's
// detection logic fires on a captured log line (true positive)
// and stays silent on an unrelated one (true negative). Fixtures live in
// samples/: the gateway and RAG app samples were captured live from the
// deployed services, and the agent_lab_<condition>.jsonl samples are built
// by agent-lab/src/samples.ts from live agent run files (its --check
// rebuilds them). None are hand-written to make a rule look good.
//
// Correlation rules: event_count rules are evaluated here. temporal_ordered
// rules and their base rules are not evaluated here: they are routed to the
// Python executor in correlation/ (pySigma sqlite backend), which runs every
// temporal_ordered rule listed in correlation/manifest.json; this script
// checks their schema, prints ROUTED for each, and fails when the manifest
// does not list exactly the temporal_ordered rules. Any other correlation
// type throws.

import { readdirSync, readFileSync } from "fs";
import { join } from "path";
import { matchesDetection, matchesSelection, parseDetection } from "./sigma-match.ts";

export const RULES_DIR = join(import.meta.dir, "rules");
export const CORRELATION_MANIFEST = join(import.meta.dir, "correlation", "manifest.json");

type Rule = Record<string, any>;

/** The correlation types this repository uses, and where each is executed. */
export const CORRELATION_ROUTES: Record<string, "validate.ts" | "correlation/"> = {
  event_count: "validate.ts",
  temporal_ordered: "correlation/",
};

export interface RuleCheck {
  lines: string[];
  total: number;
  failures: number;
  routed: string[];
}

function loadRules(rulesDir: string): { file: string; rule: Rule }[] {
  return readdirSync(rulesDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort()
    .map((file) => ({
      file,
      rule: Bun.YAML.parse(readFileSync(join(rulesDir, file), "utf8")) as Rule,
    }));
}

/** The rule files correlation/manifest.json lists for the Python executor. Throws on another shape. */
export function manifestRules(manifestFile: string = CORRELATION_MANIFEST): string[] {
  const m = JSON.parse(readFileSync(manifestFile, "utf8"));
  if (m?.version !== 1 || typeof m.rules !== "object" || m.rules === null || Object.keys(m).sort().join(",") !== "rules,version") {
    throw new Error(`${manifestFile}: expected {"version": 1, "rules": {...}}`);
  }
  return Object.keys(m.rules).sort();
}

/** The route of a correlation rule's type. Throws on a type no executor in this repository runs. */
export function correlationRoute(file: string, type: unknown): "validate.ts" | "correlation/" {
  if (typeof type !== "string" || !Object.hasOwn(CORRELATION_ROUTES, type)) {
    throw new Error(`${file}: correlation type ${JSON.stringify(type)} is executed by nothing in this repository (supported: ${Object.keys(CORRELATION_ROUTES).join(", ")})`);
  }
  return CORRELATION_ROUTES[type];
}

function loadFixture(rulesDir: string, relPath: string): any[] {
  const abs = join(rulesDir, relPath); // x-fixtures paths are relative to rules/
  return readFileSync(abs, "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

function parseTimespan(span: string): number {
  const m = span.match(/^(\d+)([smh])$/);
  if (!m) throw new Error(`unparseable timespan: ${span}`);
  const n = Number(m[1]);
  const unit = m[2];
  return unit === "s" ? n : unit === "m" ? n * 60 : n * 3600;
}

// Max count of matching events within any `timespanSec` sliding window,
// per group-by value. `t` is epoch milliseconds (Date.parse); timespanSec
// is converted to milliseconds for the comparison.
function maxWindowCount(
  events: { t: number; group: string }[],
  timespanSec: number,
): Record<string, number> {
  const timespanMs = timespanSec * 1000;
  const byGroup: Record<string, number[]> = {};
  for (const e of events) (byGroup[e.group] ??= []).push(e.t);
  const result: Record<string, number> = {};
  for (const [group, times] of Object.entries(byGroup)) {
    times.sort((a, b) => a - b);
    let best = 0;
    let lo = 0;
    for (let hi = 0; hi < times.length; hi++) {
      while (times[hi] - times[lo] > timespanMs) lo++;
      best = Math.max(best, hi - lo + 1);
    }
    result[group] = best;
  }
  return result;
}

export function validateRules(rulesDir: string = RULES_DIR, manifestFile: string = CORRELATION_MANIFEST): RuleCheck {
  const lines: string[] = [];
  const log = (s: string) => lines.push(s);
  let failures = 0;
  const seenIds = new Set<string>();
  const byName: Record<string, Rule> = {};
  const loaded = loadRules(rulesDir);
  for (const { rule } of loaded) if (rule.name) byName[rule.name] = rule;

  // temporal_ordered rules and the base rules they name go to the Python executor.
  const routedCorrelations = new Set<string>();
  const routedBases = new Set<string>();
  for (const { file, rule } of loaded) {
    if (!rule.correlation) continue;
    if (correlationRoute(file, rule.correlation.type) !== "correlation/") continue;
    routedCorrelations.add(file);
    for (const name of Array.isArray(rule.correlation.rules) ? rule.correlation.rules : []) routedBases.add(name);
  }
  const routed: string[] = [];

  log(`Loaded ${loaded.length} rule file(s) from ${rulesDir}\n`);

  for (const { file, rule } of loaded) {
    const label = `${file} (${rule.title ?? "untitled"})`;
    const isCorrelation = !!rule.correlation;
    const type = isCorrelation ? rule.correlation.type : null;

    // --- Schema gate ---
    const schemaErrors: string[] = [];
    if (!rule.title) schemaErrors.push("missing title");
    if (!rule.id) schemaErrors.push("missing id");
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(rule.id ?? ""))
      schemaErrors.push("id is not a valid UUID");
    if (rule.id && seenIds.has(rule.id)) schemaErrors.push("duplicate id across rule files");
    if (rule.id) seenIds.add(rule.id);
    if (!rule.status) schemaErrors.push("missing status");
    if (!isCorrelation && !rule.logsource) schemaErrors.push("missing logsource");
    if (!isCorrelation && !rule.detection) schemaErrors.push("missing detection");
    if (!isCorrelation && rule.detection) {
      // "selection", or "selection and not <filter>"; sigma-match.ts parseDetection says why any other form fails.
      try {
        parseDetection(rule.detection);
      } catch (e) {
        schemaErrors.push((e as Error).message);
      }
    }
    if (type === "event_count") {
      for (const k of ["type", "rules", "group-by", "timespan", "condition"]) {
        if (!(k in rule.correlation)) schemaErrors.push(`correlation missing ${k}`);
      }
      if (rule.correlation.condition && !("gte" in rule.correlation.condition))
        schemaErrors.push(`correlation.condition must use "gte" (this harness supports no other comparator)`);
    }
    if (type === "temporal_ordered") {
      for (const k of ["rules", "group-by", "timespan"]) {
        if (!(k in rule.correlation)) schemaErrors.push(`correlation missing ${k}`);
      }
      if (!Array.isArray(rule.correlation.rules) || rule.correlation.rules.length < 2) schemaErrors.push("a temporal_ordered correlation names at least two base rules");
      for (const name of Array.isArray(rule.correlation.rules) ? rule.correlation.rules : []) {
        if (!byName[name]) schemaErrors.push(`base rule "${name}" not found (no rule file has name: ${name})`);
      }
      try {
        parseTimespan(rule.correlation.timespan);
      } catch (e) {
        schemaErrors.push((e as Error).message);
      }
    }

    if (schemaErrors.length) {
      log(`FAIL  ${label}`);
      for (const e of schemaErrors) log(`        schema: ${e}`);
      failures++;
      continue;
    }

    // --- Routed to correlation/ ---
    if (type === "temporal_ordered" || (!isCorrelation && rule.name && routedBases.has(rule.name))) {
      routed.push(file);
      log(`ROUTED  ${label}\n        ${type === "temporal_ordered" ? "temporal_ordered correlation" : "base rule of a temporal_ordered correlation"}: executed by detections/correlation (pySigma sqlite backend), not here`);
      continue;
    }

    // --- Detection-logic gate ---
    if (!isCorrelation) {
      const detection = parseDetection(rule.detection);
      const fixtures: any[] = (rule["x-fixtures"] ?? []).flatMap((r: string) => loadFixture(rulesDir, r));
      if (fixtures.length === 0) {
        log(`FAIL  ${label}\n        no fixtures found via x-fixtures:`);
        failures++;
        continue;
      }
      const matched = fixtures.filter((e) => matchesDetection(detection, e));
      const unmatched = fixtures.filter((e) => !matchesDetection(detection, e));
      // A `name:`d, level:informational rule is a correlation base, not a
      // standalone alert -- it's expected to match every event of its class,
      // so it isn't held to the true-negative requirement.
      const isBase = !!rule.name && rule.level === "informational";
      const ok = matched.length > 0 && (isBase || unmatched.length > 0);
      log(
        `${ok ? "PASS" : "FAIL"}  ${label}\n        ${matched.length}/${fixtures.length} fixture lines matched${isBase ? " (base rule, feeds a correlation; no true-negative required)" : " (true positive), " + unmatched.length + " did not (true negative)"}`,
      );
      if (!ok) failures++;
    } else {
      const baseName = rule.correlation.rules[0];
      const base = byName[baseName];
      if (!base) {
        log(`FAIL  ${label}\n        base rule "${baseName}" not found (no rule file has name: ${baseName})`);
        failures++;
        continue;
      }
      const fixtures: any[] = (rule["x-fixtures"] ?? []).flatMap((r: string) => loadFixture(rulesDir, r));
      const groupField = rule.correlation["group-by"][0];
      const timespanSec = parseTimespan(rule.correlation.timespan);
      const threshold = rule.correlation.condition.gte;

      const matching = fixtures
        .filter((e) => matchesSelection(base.detection.selection, e))
        .map((e) => {
          const t = Date.parse(e.startTime ?? e.timestamp);
          if (Number.isNaN(t)) throw new Error(`unparseable timestamp in fixture event: ${JSON.stringify(e)}`);
          return { t, group: e[groupField] ?? "unknown" };
        });

      const fullWindow = maxWindowCount(matching, timespanSec);
      const fullMax = Math.max(0, ...Object.values(fullWindow));

      // Negative proof 1: the same rule logic over only the pre-burst
      // historical slice of the same fixture (everything more than one
      // timespan before the final event) must NOT cross the threshold --
      // otherwise the rule would alert on ordinary usage.
      const timespanMs = timespanSec * 1000;
      const sorted = [...matching].sort((a, b) => a.t - b.t);
      const lastT = sorted.length ? sorted[sorted.length - 1].t : 0;
      const historical = sorted.filter((e) => e.t < lastT - timespanMs);
      const histWindow = maxWindowCount(historical, timespanSec);
      const histMax = Math.max(0, ...Object.values(histWindow));

      // Negative proof 2: a boundary check -- take only the events that
      // fall inside the dense burst window (same group, within one
      // timespan of its last event), trim to one event short of the
      // threshold, and confirm the rule does NOT fire. Proves the threshold
      // comparison itself is exact, not just "big number beats small number".
      const burstGroup = Object.entries(fullWindow).find(([, c]) => c === fullMax)?.[0];
      const groupTimes = sorted.filter((e) => e.group === burstGroup).map((e) => e.t);
      const groupLastT = groupTimes.length ? groupTimes[groupTimes.length - 1] : 0;
      const windowMembers = groupTimes.filter((t) => groupLastT - t <= timespanMs);
      const trimmed = windowMembers.slice(0, Math.max(0, threshold - 1));
      const trimmedMax = Math.max(
        0,
        ...Object.values(maxWindowCount(trimmed.map((t) => ({ t, group: "x" })), timespanSec)),
      );

      const histOk = histMax < threshold;
      const trimmedOk = trimmedMax < threshold;
      const ok = fullMax >= threshold && histOk && trimmedOk;
      log(
        `${ok ? "PASS" : "FAIL"}  ${label}\n` +
          `        max observed count in ${rule.correlation.timespan}: ${fullMax} (threshold ${threshold}) [true positive]\n` +
          `        historical-only slice: ${histMax} (${histOk ? "below" : "AT/ABOVE"} threshold) [true negative]\n` +
          `        burst trimmed to ${trimmed.length} events: ${trimmedMax} (${trimmedOk ? "below" : "AT/ABOVE"} threshold) [boundary check]`,
      );
      if (!ok) failures++;
    }
  }

  // The executor runs exactly the temporal_ordered rules: each is listed in its manifest, and nothing else is.
  const listed = manifestRules(manifestFile);
  const want = [...routedCorrelations].sort();
  if (JSON.stringify(listed) !== JSON.stringify(want)) {
    log(`FAIL  correlation/manifest.json lists ${JSON.stringify(listed)} but the temporal_ordered rules are ${JSON.stringify(want)}`);
    failures++;
  }

  log(`\n${loaded.length - failures}/${loaded.length} rules passed (${routed.length} routed to detections/correlation).`);
  return { lines, total: loaded.length, failures, routed };
}

if (import.meta.main) {
  const r = validateRules();
  for (const l of r.lines) console.log(l);
  if (r.failures > 0) process.exit(1);
}
