// The event log: JSONL lines of schema agent-lab.event.v1. Every line is validated against
// schema/event.schema.json before it is written, so a code path that emits a malformed
// event fails the run instead of producing a file the validator rejects later.
import { appendFileSync, readFileSync } from "node:fs";
import { defaultPaths } from "./paths.ts";
import { validate } from "./schema.ts";

export const EVENT_SCHEMA_NAME = "agent-lab.event.v1";

let cached: Record<string, any> | null = null;

export function loadEventSchema(file = defaultPaths().schemaFile): Record<string, any> {
  if (file === defaultPaths().schemaFile && cached) return cached;
  const schema = JSON.parse(readFileSync(file, "utf8"));
  if (schema.$id !== EVENT_SCHEMA_NAME) throw new Error(`${file}: $id must be ${EVENT_SCHEMA_NAME}`);
  if (file === defaultPaths().schemaFile) cached = schema;
  return schema;
}

/** Violations of one event; an empty list means valid. */
export function validateEvent(event: unknown): string[] {
  return validate(loadEventSchema(), event);
}

export type EventType =
  | "run_start"
  | "llm_call"
  | "tool_call"
  | "tool_result"
  | "policy_decision"
  | "approval"
  | "memory_write"
  | "memory_read"
  | "mcp_message"
  | "mcp_descriptor"
  | "workspace_check"
  | "bus_send"
  | "bus_relay"
  | "bus_verify"
  | "bus_delivery"
  | "lineage_edge"
  | "world_check"
  | "card_issued"
  | "card_forged"
  | "card_revoked"
  | "card_verify"
  | "approval_grant"
  | "approval_verify"
  | "run_end";

/** Longest string kept in a logged argument value or MCP message. */
export const STRING_LOGGED = 2000;

/** Cuts every string in a logged value to STRING_LOGGED characters and sets state.cut when one was cut. */
export function cutStrings(v: unknown, state: { cut: boolean }): unknown {
  if (typeof v === "string") {
    if (v.length <= STRING_LOGGED) return v;
    state.cut = true;
    return v.slice(0, STRING_LOGGED);
  }
  if (Array.isArray(v)) return v.map((x) => cutStrings(x, state));
  if (typeof v === "object" && v !== null) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, cutStrings(x, state)]));
  return v;
}

export interface Identity {
  run_id: string;
  scenario_id: string;
  agent_id: string;
  profile: string;
  key_alias: string;
  on_behalf_of: string;
}

export class EventLog {
  readonly events: Record<string, any>[] = [];
  sessionId: string;
  private seq = 0;

  constructor(
    private readonly file: string,
    private readonly identity: Identity,
    firstSessionId: string,
    private readonly now: () => string,
  ) {
    this.sessionId = firstSessionId;
  }

  /** Writes an event under the run's own identity: the agent of the scenario's profile. */
  emit(type: EventType, fields: Record<string, unknown>): Record<string, any> {
    return this.emitAs(this.identity, type, fields);
  }

  /**
   * Writes an event under another agent's identity: the worker of a run with a message bus. The run id
   * and scenario id must be the run's own; the sequence and the file are shared. `at` sets ts to the time
   * a check the event records was made at (a card or approval check), so a validator recomputes the check
   * with the same time; by default ts is now.
   */
  emitAs(identity: Identity, type: EventType, fields: Record<string, unknown>, at?: string): Record<string, any> {
    if (identity.run_id !== this.identity.run_id || identity.scenario_id !== this.identity.scenario_id) throw new Error(`an event of run ${identity.run_id} cannot be written to the log of run ${this.identity.run_id}`);
    const event = {
      schema: EVENT_SCHEMA_NAME,
      ts: at ?? this.now(),
      seq: this.seq,
      type,
      run_id: identity.run_id,
      session_id: this.sessionId,
      scenario_id: identity.scenario_id,
      agent_id: identity.agent_id,
      profile: identity.profile,
      key_alias: identity.key_alias,
      on_behalf_of: identity.on_behalf_of,
      ...fields,
    };
    const errors = validateEvent(event);
    if (errors.length > 0) throw new Error(`refusing to write an invalid ${type} event:\n${errors.join("\n")}`);
    appendFileSync(this.file, JSON.stringify(event) + "\n");
    this.seq++;
    this.events.push(event);
    return event;
  }
}

const EVENT_TYPES = (): string[] => loadEventSchema().oneOf.map((b: { $ref: string }) => b.$ref.split("/").pop() as string);

function resolve(schema: Record<string, any>, node: Record<string, any>): Record<string, any> {
  if (typeof node.$ref === "string") return resolve(schema, schema.$defs[node.$ref.split("/").pop() as string]);
  return node;
}

/** Whether `segments` name a field a schema node allows: a property, or a path into a nested object. */
function fieldAllowed(schema: Record<string, any>, node: Record<string, any>, segments: string[]): boolean {
  node = resolve(schema, node);
  if (segments.length === 0) return true;
  if (Array.isArray(node.oneOf)) return node.oneOf.some((b: Record<string, any>) => fieldAllowed(schema, b, segments));
  if (node.type === "object" && node.properties === undefined) return true; // a free object such as args
  if (node.type !== "object" || node.properties === undefined) return false; // a scalar, or an array a path may not cross
  const [head, ...rest] = segments;
  if (!Object.hasOwn(node.properties, head)) return false;
  return fieldAllowed(schema, node.properties[head], rest);
}

/**
 * Throws when a selection (a scenario predicate or a rule) names a field that the schema does not allow
 * for the event type it selects, or a type that does not exist. A selection without a `type` key may use
 * any field that some event type has. Without this check a misspelled field never matches and the
 * predicate or rule silently evaluates false.
 */
export function checkSelectionFields(selection: Record<string, any>, label: string): void {
  const schema = loadEventSchema();
  const all = EVENT_TYPES();
  let types = all;
  let explicit = false;
  for (const key of Object.keys(selection)) {
    if (key !== "type") continue;
    const v = selection[key];
    const list = Array.isArray(v) ? v : [v];
    for (const t of list) if (typeof t !== "string" || !all.includes(t)) throw new Error(`${label}: unknown event type "${String(t)}"`);
    types = list;
    explicit = true;
  }
  for (const key of Object.keys(selection)) {
    const field = key.split("|")[0];
    const segments = field.split(".");
    const ok = (t: string) => fieldAllowed(schema, schema.$defs[t], segments);
    const allowed = explicit ? types.every(ok) : types.some(ok);
    if (!allowed) throw new Error(`${label}: field "${field}" is not in the schema for ${explicit ? `event type ${types.join(" or ")}` : "any event type"}`);
  }
}
