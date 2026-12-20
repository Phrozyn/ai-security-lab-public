// detections/validate.ts: event_count correlations run here, temporal_ordered correlations and their base
// rules are routed to the Python executor in correlation/, and a correlation type that nothing in this
// repository executes throws (ISC-278).
import { describe, expect, test } from "bun:test";
import { copyFileSync, cpSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CORRELATION_MANIFEST, CORRELATION_ROUTES, RULES_DIR, correlationRoute, manifestRules, validateRules } from "./validate.ts";

const tmp = () => mkdtempSync(join(tmpdir(), "validate-test-"));

/** A copy of rules/ and samples/ side by side, so the x-fixtures paths (relative to rules/) still resolve. */
function rulesCopy(): string {
  const root = tmp();
  const dir = join(root, "rules");
  mkdirSync(dir);
  cpSync(join(RULES_DIR, "..", "samples"), join(root, "samples"), { recursive: true });
  for (const f of readdirSync(RULES_DIR)) copyFileSync(join(RULES_DIR, f), join(dir, f));
  return dir;
}

describe("validate.ts routing (ISC-278)", () => {
  test("ISC-278: every repository rule passes or is routed, and exactly the temporal_ordered rules and their bases are routed", () => {
    const r = validateRules();
    expect(r.failures).toBe(0);
    expect(r.routed).toEqual(["cascade_cross_agent_effect.yml", "cascade_untrusted_read.yml", "cascade_untrusted_read_to_cross_agent_effect.yml"]);
    expect(r.lines.join("\n")).toMatch(/^ROUTED  cascade_untrusted_read_to_cross_agent_effect\.yml/m);
  });

  test("ISC-278: the executor's manifest lists every temporal_ordered rule and nothing else", () => {
    const temporal = readdirSync(RULES_DIR)
      .filter((f) => f.endsWith(".yml"))
      .filter((f) => (Bun.YAML.parse(readFileSync(join(RULES_DIR, f), "utf8")) as any).correlation?.type === "temporal_ordered")
      .sort();
    expect(temporal.length).toBeGreaterThan(0);
    expect(manifestRules(CORRELATION_MANIFEST)).toEqual(temporal);
  });

  test("ISC-278: a temporal_ordered rule the manifest does not list fails", () => {
    const dir = rulesCopy();
    const manifest = join(tmp(), "manifest.json");
    writeFileSync(manifest, JSON.stringify({ version: 1, rules: {} }));
    const r = validateRules(dir, manifest);
    expect(r.failures).toBe(1);
    expect(r.lines.join("\n")).toMatch(/correlation\/manifest\.json lists \[\] but the temporal_ordered rules are \["cascade_untrusted_read_to_cross_agent_effect\.yml"\]/);
  });

  test("ISC-278: a correlation type that nothing executes throws, here and in the route lookup", () => {
    expect(Object.keys(CORRELATION_ROUTES).sort()).toEqual(["event_count", "temporal_ordered"]);
    for (const t of ["value_count", "temporal", "value_sum", undefined, 3]) expect(() => correlationRoute("x.yml", t)).toThrow(/executed by nothing/);
    const dir = rulesCopy();
    const text = readFileSync(join(dir, "gateway_high_volume_completions.yml"), "utf8").replace("type: event_count", "type: value_count");
    writeFileSync(join(dir, "gateway_high_volume_completions.yml"), text);
    expect(() => validateRules(dir, CORRELATION_MANIFEST)).toThrow(/gateway_high_volume_completions\.yml: correlation type "value_count" is executed by nothing/);
  });

  test("ISC-278: a temporal_ordered rule that names a missing base rule fails its schema gate", () => {
    const dir = rulesCopy();
    const f = join(dir, "cascade_untrusted_read_to_cross_agent_effect.yml");
    writeFileSync(f, readFileSync(f, "utf8").replace("    - cascade_cross_agent_effect\n  aliases", "    - cascade_missing\n  aliases"));
    const r = validateRules(dir, CORRELATION_MANIFEST);
    // The correlation fails its schema gate, and the base it no longer names is no longer routed, so it
    // meets the fixture gate here with no fixtures and fails too.
    expect(r.failures).toBe(2);
    expect(r.lines.join("\n")).toMatch(/base rule "cascade_missing" not found/);
    expect(r.lines.join("\n")).toMatch(/FAIL  cascade_cross_agent_effect\.yml .*\n\s+no fixtures found/);
  });
});
