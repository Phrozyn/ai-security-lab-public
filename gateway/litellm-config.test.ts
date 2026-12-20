// Route settings in litellm_config.yaml that the agent lab depends on.
//   bun test gateway/litellm-config.test.ts

import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

type Mapping = Record<string, any>;

const yaml = (Bun as unknown as { YAML?: { parse?: (s: string) => unknown } }).YAML;
if (typeof yaml?.parse !== "function") throw new Error("Bun.YAML.parse is not available; use a newer Bun");
const config = yaml.parse(readFileSync(resolve(import.meta.dir, "litellm_config.yaml"), "utf8")) as Mapping;
const route = (name: string): Mapping => {
  const r = (config.model_list as Mapping[]).find((m) => m.model_name === name);
  if (!r) throw new Error(`no route ${name}`);
  return r.litellm_params as Mapping;
};

describe("litellm_config.yaml context window", () => {
  // Without num_ctx Ollama runs at 4096 tokens and cuts gpt-oss answers off
  // (finish_reason length), which ends agent-lab runs in error.
  test("local-gpt-oss sets num_ctx 32768", () => {
    expect(route("local-gpt-oss").num_ctx).toBe(32768);
  });
});
