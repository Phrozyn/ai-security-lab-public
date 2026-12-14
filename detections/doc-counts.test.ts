// The docs state how many rules detections/rules/ holds. Each stated count is checked here
// against the rule files, so adding or removing a rule fails this test until the docs match.
// Each claim must match exactly once: a rewritten sentence fails loud instead of passing unchecked.

import { describe, expect, test } from "bun:test";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const repo = join(import.meta.dir, "..");
const rulesDir = join(import.meta.dir, "rules");

type Rule = { name?: string; correlation?: { rules?: string[] } };
const files = readdirSync(rulesDir).filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"));
const rules = files.map((f) => Bun.YAML.parse(readFileSync(join(rulesDir, f), "utf8")) as Rule);
const correlations = rules.filter((r) => r.correlation);
const bases = new Set(correlations.flatMap((r) => r.correlation?.rules ?? []));
const total = files.length;
const standalone = total - correlations.length - bases.size;

// [file, pattern with one capture group per count, the counts the groups must equal]
const claims: [string, RegExp, () => number[]][] = [
  ["README.md", /\| (\d+) Sigma detection rules for the gateway/g, () => [total]],
  ["AGENTS.md", /rules\/ +(\d+) rules\b/g, () => [total]],
  ["ci-cd/README.md", /The (\d+) Sigma rules fire on captured fixtures/g, () => [total]],
  ["detections/README.md", /(\d+) Sigma rule files: (\d+) standalone alerting rules,\s+(\d+) correlation rules, and the (\d+) base rules/g, () => [total, standalone, correlations.length, bases.size]],
  ["detections/README.md", /all (\d+) rules are also run through/g, () => [total]],
  ["detections/README.md", /(\d+) rules against \d+ components/g, () => [total]],
  ["detections/README.md", /these (\d+) rules use/g, () => [total]],
];

describe("rule counts stated in the docs", () => {
  test("the rule files parse and every correlation names its base rules", () => {
    expect(total).toBeGreaterThan(0);
    for (const name of bases) expect(rules.some((r) => r.name === name)).toBe(true);
  });

  for (const [file, re, expected] of claims) {
    test(`${file}: ${re.source}`, () => {
      const found = [...readFileSync(join(repo, file), "utf8").matchAll(re)];
      expect(found.length).toBe(1);
      expect(found[0].slice(1).map(Number)).toEqual(expected());
    });
  }
});
