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
const agentRules = files.filter((f) => f.startsWith("agent_")).length;
const runsDir = join(repo, "agent-lab", "runs");
const conditions = readdirSync(runsDir, { withFileTypes: true }).filter((d) => d.isDirectory());
const agentRuns = conditions.reduce((n, d) => n + readdirSync(join(runsDir, d.name)).filter((f) => f.endsWith(".run.jsonl")).length, 0);

// [file, pattern with one capture group per count, the counts the groups must equal]
const claims: [string, RegExp, () => number[]][] = [
  ["README.md", /\| (\d+) Sigma detection rules for the gateway/g, () => [total]],
  ["AGENTS.md", /rules\/ +(\d+) rules\b/g, () => [total]],
  ["ci-cd/README.md", /The (\d+) Sigma rules fire on captured fixtures/g, () => [total]],
  ["detections/README.md", /(\d+) Sigma rule files: (\d+) standalone alerting rules,\s+(\d+) correlation rules, and the (\d+) base rules/g, () => [total, standalone, correlations.length, bases.size]],
  ["detections/README.md", /all (\d+) rules are also run through/g, () => [total]],
  ["detections/README.md", /(\d+) rules against \d+ components/g, () => [total]],
  ["detections/README.md", /these (\d+) rules use/g, () => [total]],
  ["detections/README.md", /the (\d+) agent_\* rules cover the agent lab/g, () => [agentRules]],
  ["README.md", /The (\d+) `agent_\*` Sigma rules in `detections\/` are scored on (\d+) recorded runs through the gateway, attack and benign twin, in (\d+) conditions/g, () => [agentRules, agentRuns, conditions.length]],
];

describe("rule counts stated in the docs", () => {
  // Any other sentence that states a number of agent rules must be added to the claims above.
  test("every stated agent rule count in a tracked doc is a checked claim", () => {
    const listed = Bun.spawnSync(["git", "ls-files", "*.md"], { cwd: repo }).stdout.toString().trim().split("\n");
    const counted = /\d+ `?agent_\*`? (Sigma )?rules?\b|\d+ agent (Sigma )?rules\b/;
    const checked = claims.filter(([, re]) => re.source.includes("agent_")).map(([f]) => f);
    const found = listed.filter((f) => f !== "agent-lab/RESULTS.md" && counted.test(readFileSync(join(repo, f), "utf8")));
    expect(found.sort()).toEqual([...new Set(checked)].sort());
  });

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
