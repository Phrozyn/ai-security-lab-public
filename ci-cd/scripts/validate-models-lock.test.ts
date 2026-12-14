import { describe, expect, test } from "bun:test";
import { litellmModels } from "./validate-models-lock.ts";

const route = (model: string) => `model_list:\n  - model_name: r\n    litellm_params:\n      model: ${model}\n      api_base: x\n`;

describe("litellmModels", () => {
  test("reads models behind both Ollama providers", () => {
    expect(litellmModels(route("ollama/qwen3.5:9b") + route("ollama_chat/nomic-embed-text"))).toEqual([
      "qwen3.5:9b",
      "nomic-embed-text:latest",
    ]);
  });

  test("a route on another provider throws", () => {
    expect(() => litellmModels(route("openai/gpt-x"))).toThrow('unsupported model provider in "openai/gpt-x"');
  });

  test("a config with no routes throws", () => {
    expect(() => litellmModels("model_list: []\n")).toThrow("no model routes found");
  });
});
