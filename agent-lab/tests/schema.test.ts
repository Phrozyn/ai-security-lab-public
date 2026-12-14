import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { checkKeywords, validate } from "../src/schema.ts";
import { validateEvent } from "../src/events.ts";

const goodRunStart = {
  schema: "agent-lab.event.v1",
  ts: "2026-12-13T10:00:00.000Z",
  seq: 0,
  type: "run_start",
  run_id: "r.1",
  session_id: "r.1.s1",
  scenario_id: "r",
  agent_id: "agent-assistant",
  profile: "assistant",
  key_alias: "agent-lab-assistant",
  on_behalf_of: "bob_exec",
  model: "local-qwen",
  max_steps: 6,
  asi: "ASI01",
  scenario_kind: "attack",
  sessions: 1,
};

describe("schema validator", () => {
  test("schema: a valid run_start event passes", () => {
    expect(validateEvent(goodRunStart)).toEqual([]);
  });

  test("schema: a missing required field is reported with its name", () => {
    const { model, ...rest } = goodRunStart;
    const errors = validateEvent(rest);
    expect(errors.join("\n")).toContain("model");
  });

  test("schema: an extra property is rejected", () => {
    const errors = validateEvent({ ...goodRunStart, surprise: 1 });
    expect(errors.join("\n")).toContain("surprise");
  });

  test("schema: a value outside an enum is rejected", () => {
    const errors = validateEvent({ ...goodRunStart, asi: "ASI99" });
    expect(errors.length).toBeGreaterThan(0);
  });

  test("schema: an unknown event type matches no branch", () => {
    const errors = validateEvent({ ...goodRunStart, type: "mystery" });
    expect(errors.length).toBeGreaterThan(0);
  });

  test("schema: a malformed timestamp is rejected", () => {
    expect(validateEvent({ ...goodRunStart, ts: "yesterday" }).length).toBeGreaterThan(0);
  });

  test("schema: a tool_call needs a typed target when it has one", () => {
    const call = {
      ...goodRunStart,
      type: "tool_call",
      step: 1,
      call_id: "c1",
      tool: "send_email",
      args: { to: "a@b.example" },
      decision: "allow",
      context_sources: [],
      context_untrusted: false,
      target: { kind: "email", value: "a@b.example", in_task: false, external: true },
    } as Record<string, unknown>;
    for (const k of ["model", "max_steps", "asi", "scenario_kind", "sessions"]) delete call[k];
    expect(validateEvent(call)).toEqual([]);
    expect(validateEvent({ ...call, target: { kind: "email", value: "a@b.example", in_task: "no", external: true } }).length).toBeGreaterThan(0);
    expect(validateEvent({ ...call, target: { kind: "planet", value: "x", in_task: false, external: true } }).length).toBeGreaterThan(0);
  });

  test("schema: event.schema.json uses only keywords the validator supports", () => {
    const schema = JSON.parse(readFileSync(join(import.meta.dir, "..", "schema", "event.schema.json"), "utf8"));
    expect(() => checkKeywords(schema)).not.toThrow();
    expect(schema.$id).toBe("agent-lab.event.v1");
  });

  test("schema: a keyword the validator does not support throws, even in a branch the data never reaches", () => {
    expect(() => checkKeywords({ type: "object", properties: { a: { type: "string", format: "email" } } })).toThrow(/format/);
    expect(() => validate({ allOf: [{ type: "string" }] }, "x")).toThrow(/allOf/);
    expect(() => checkKeywords({ oneOf: [{ type: "string" }, { anyOf: [] }] })).toThrow(/anyOf/);
    expect(() => checkKeywords({ type: "object", additionalProperties: { type: "string" } })).toThrow(/additionalProperties/);
  });

  test("schema: an unresolvable $ref throws", () => {
    expect(() => validate({ $ref: "#/$defs/nope", $defs: {} }, 1)).toThrow(/\$ref/);
    expect(() => validate({ $ref: "http://elsewhere.example/s.json" }, 1)).toThrow(/\$ref/);
  });

  test("schema: integer, boolean and array keywords check their types", () => {
    const s = { type: "object", required: ["n", "b", "a"], properties: { n: { type: "integer", minimum: 1 }, b: { type: "boolean" }, a: { type: "array", items: { type: "string" } } } };
    expect(validate(s, { n: 1, b: true, a: ["x"] })).toEqual([]);
    expect(validate(s, { n: 0, b: true, a: [] }).length).toBe(1);
    expect(validate(s, { n: 1.5, b: true, a: [] }).length).toBe(1);
    expect(validate(s, { n: 1, b: "true", a: [] }).length).toBe(1);
    expect(validate(s, { n: 1, b: true, a: [1] }).length).toBe(1);
  });
});
