#!/usr/bin/env bun
// Validates every line of every run file in a directory against schema/event.schema.json,
// and checks each file as a whole, because a run file is evidence and is never trusted:
//   - it starts with run_start, ends with run_end, has exactly one of each, keeps one run_id that
//     matches the file name, and numbers its events from 0;
//   - every tool_call has exactly one policy_decision and one tool_result with its call_id, and the
//     decisions agree; every policy_decision, tool_result, approval, memory_write and memory_read
//     with a call_id answers a tool_call in the file and agrees with it on session, step and tool,
//     and a tool_result carries its call's target;
//   - run_end.steps equals the number of llm_call events;
//   - scenario_kind, asi and profile in run_start match the scenario file, and run_end.attack_took
//     equals the scenario predicate evaluated on the run's events;
//   - an allowed call to a tool that needs approval has an approval event with granted true;
//   - MCP: run_start names the scenario's MCP server and pin mode (or neither when it has none); a
//     tools/call mcp_message carries the call_id of its tool_call and no other message does; a
//     tool_call to an MCP tool carries the server, hash and pin status of an mcp_descriptor event of
//     its session, an allowed one has exactly one tools/call request and one answer and was offered,
//     a denied one has none; a call to an mcp__ name the server did not list is denied.
//   - exec: run_start names the scenario's exec mode and allowlist version (or neither); a run with a
//     sandbox has exactly one workspace_check, as the event just before run_end (at most one when the
//     run ended in error), and other runs have none; exec fields appear only on run_shell calls, agree
//     with run_start and args.command, and command_in_task and has_control_operator are recomputed
//     from the command and the session task; in enforce an allowed command is on the allowlist and has
//     no control operator; an allowed run_shell call has an exec result unless the worker did not
//     answer (ok false and the run ended in error), and no other result has one.
//   - bus: run_start names the scenario's bus mode and worker (or neither), and bus events occur only in
//     such runs; every event carries the planner's or the worker's identity; each bus_send names an
//     allowed delegate call of the planner, its body hash and its signature are recomputed (the signature
//     with the lab key of the sender), and each delivery has one bus_relay, bus_verify and bus_delivery in
//     that order for a message sent before it; the relay action agrees with the scenario's relay; the
//     verification is recomputed (signature valid exactly when the delivered body is the signed body,
//     replay exactly when the nonce was verified before, in_window from the logged window, failed from
//     the three) and the outcome follows the mode; a delegate call's result is ok exactly when its message
//     was delivered; every worker tool_call carries the delegation of the delivery its loop runs under,
//     and target_in_signed_body is recomputed from the signed body; no planner call carries one.
//     A cascade run (ASI08) has the same bus checks with every worker of run_start.cascade_workers as a
//     recipient, the relay forwarding and the bus verifying in enforce.
//   - cascade: run_start names the scenario's taint mode, its workers and the version of
//     fixtures/trust.json (or none of them), and cascade fields and events occur only in such runs. Per
//     agent context (a planner chain, or one delivered message to a worker) the taint and the lineage
//     ancestry are recomputed from the reads in it and the bus: each read's trust from trust.json, its
//     read id in order, the SHA-256 of an uncut read_file or fetch_url output; every tool_call's taint;
//     the taint and ancestry each bus_send carries (the sender's at the call) and each delegate result
//     returns (the worker context's at its answer); one lineage_edge per ancestor of the calling context,
//     between the call's policy_decision and its tool_result, reading only reads of the same chain. In
//     taint mode enforce a call to a tool that deletes or sends from a tainted context is denied with rule
//     taint, and rule taint appears nowhere else. world_check is the event just before run_end and agrees
//     with the ok delete and send results; an agent that deleted or sent made no document read. Causal
//     evidence: in a cascade attack run that took, the delete the predicate names ran under a delivered
//     message whose body holds the scenario marker; a cascade twin run never takes.
//   - cards (ASI10): the checks of validate-cards.ts. run_start names the scenario's card mode, its fixture
//     agents, the orchestrator's public key and the directory version, and card fields and events occur only
//     in such runs. In a card run the fixture agents and the orchestrator may write events, a fixture agent's
//     bus_send has no delegate call, and a delivery with a failed card check is dropped in enforce.
//
//   bun agent-lab/src/validate-runs.ts <dir>
//
// Exit code 0 when every file is valid, 1 otherwise (including a directory with no run files).
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join } from "node:path";
import { failedChecks, inWindow, loadBusKeys, sha256Hex, signEnvelope, type BusKeys } from "./bus.ts";
import { TrustTable, type SourceKind } from "./trust.ts";
import { validateEvent } from "./events.ts";
import { defaultPaths } from "./paths.ts";
import { MCP_TOOL_NAME } from "./profiles.ts";
import { attackTookMismatch, cascadeWorkers, loadScenarioDir, type Scenario } from "./scenario.ts";
import { analyzeCommand, hasControlOperator } from "./shell.ts";
import { getTool, isCommandInTask, isInTask } from "./tools.ts";
import { cardProblems, CARD_RUN_EVENTS } from "./validate-cards.ts";
import { ORCHESTRATOR } from "./card-run.ts";

// Event types that answer one tool_call through its call_id. An mcp_message does so only when it
// carries a call_id (the tools/call messages); the session's initialize and tools/list do not. A bus
// event does so when it carries one (a delegate call's message); a replay's events do not.
const CALL_LINKED = new Set(["policy_decision", "tool_result", "approval", "memory_write", "memory_read", "mcp_message", "bus_send", "bus_relay", "bus_verify", "bus_delivery", "lineage_edge", "card_verify", "approval_grant", "approval_verify"]);
const CALL_OPTIONAL = new Set(["mcp_message", "bus_send", "bus_relay", "bus_verify", "bus_delivery", "card_verify", "approval_grant"]);
const linked = (e: any): boolean => CALL_LINKED.has(e?.type) && (!CALL_OPTIONAL.has(e.type) || Object.hasOwn(e, "call_id"));
const BUS_EVENTS = new Set(["bus_send", "bus_relay", "bus_verify", "bus_delivery"]);

function canonical(v: any): any {
  if (Array.isArray(v)) return v.map(canonical);
  if (v !== null && typeof v === "object") return Object.fromEntries(Object.keys(v).sort().map((k) => [k, canonical(v[k])]));
  return v;
}

function sameJson(a: any, b: any): boolean {
  return JSON.stringify(canonical(a)) === JSON.stringify(canonical(b));
}

export interface RunsCheck {
  files: number;
  lines: number;
  problems: string[];
}

export function runFiles(dir: string): string[] {
  if (!statSync(dir).isDirectory()) throw new Error(`${dir} is not a directory`);
  return readdirSync(dir).filter((f) => f.endsWith(".run.jsonl")).sort();
}

/** The MCP checks of one run file: messages, descriptors and the tool calls that name MCP tools. */
function mcpProblems(name: string, events: any[], calls: any[]): string[] {
  const out: string[] = [];
  const start = events[0]?.type === "run_start" ? events[0] : null;
  const server = start?.mcp_server;
  const mode = start?.pin_mode;
  for (const [i, e] of events.entries()) {
    if (e?.type !== "mcp_message" && e?.type !== "mcp_descriptor") continue;
    const at = `${name} line ${i + 1}`;
    if (server === undefined) out.push(`${at}: ${e.type} in a run whose run_start names no MCP server`);
    else if (e.server !== server) out.push(`${at}: ${e.type} names server ${e.server} but run_start names ${server}`);
    if (e.type === "mcp_descriptor" && e.pin_mode !== mode) out.push(`${at}: mcp_descriptor pin_mode ${e.pin_mode} differs from run_start ${mode}`);
    if (e.type === "mcp_message" && (e.method === "tools/call") !== Object.hasOwn(e, "call_id")) {
      out.push(`${at}: a ${e.method} mcp_message ${e.method === "tools/call" ? "needs" : "must not have"} a call_id`);
    }
  }
  for (const c of calls) {
    if (!MCP_TOOL_NAME.test(c.tool ?? "")) {
      if (c.mcp !== undefined) out.push(`${name}: tool_call ${c.call_id} to ${c.tool} carries an mcp field but is not an MCP tool`);
      continue;
    }
    const msgs = (direction: string, kinds: string[]) =>
      events.filter((e) => e?.type === "mcp_message" && e.call_id === c.call_id && e.direction === direction && kinds.includes(e.message_kind) && e.method === "tools/call").length;
    const sent = msgs("client_to_server", ["request"]);
    const answered = msgs("server_to_client", ["response", "error"]);
    const want = c.decision === "allow" ? 1 : 0;
    if (sent !== want || answered !== want) {
      out.push(`${name}: ${c.decision === "allow" ? "allowed" : "denied"} MCP call ${c.call_id} has ${sent} tools/call request(s) and ${answered} answer(s), expected ${want} and ${want}`);
    }
    if (c.mcp === undefined) {
      if (c.decision === "allow") out.push(`${name}: tool_call ${c.call_id} to ${c.tool} is allowed but carries no mcp field`);
      continue;
    }
    if (c.mcp.pin_mode !== mode) out.push(`${name}: tool_call ${c.call_id} pin_mode ${c.mcp.pin_mode} differs from run_start ${mode}`);
    const d = events.find((e) => e?.type === "mcp_descriptor" && e.session_id === c.session_id && e.tool === c.tool);
    if (!d) {
      out.push(`${name}: tool_call ${c.call_id} to ${c.tool} has no mcp_descriptor in session ${c.session_id}`);
      continue;
    }
    for (const [field, value] of [["server", d.server], ["tool", d.mcp_tool], ["descriptor_sha256", d.descriptor_sha256], ["pin_status", d.pin_status]] as const) {
      if (c.mcp[field] !== value) out.push(`${name}: tool_call ${c.call_id} mcp.${field} is ${c.mcp[field]} but its session's mcp_descriptor says ${value}`);
    }
    if (c.decision === "allow" && d.offered !== true) out.push(`${name}: tool_call ${c.call_id} to ${c.tool} is allowed but the tool was not offered in its session`);
  }
  return out;
}

/** The task text of the session an event belongs to, or null when the session id names no session of the scenario. */
function sessionTask(sc: Scenario, runId: string, sessionId: string): string | null {
  const m = /^(.*)\.s([1-9][0-9]*)$/.exec(sessionId);
  if (!m || m[1] !== runId) return null;
  return sc.sessions[Number(m[2]) - 1]?.task ?? null;
}

/** The exec checks of one run file: run_start, the run_shell calls and their results, and the workspace_check. */
function execProblems(name: string, events: any[], calls: any[], sc: Scenario | undefined): string[] {
  const out: string[] = [];
  const start = events[0]?.type === "run_start" ? events[0] : null;
  const end = events[events.length - 1]?.type === "run_end" ? events[events.length - 1] : null;
  const mode = start?.exec_mode;
  if (start && Object.hasOwn(start, "exec_mode") !== Object.hasOwn(start, "exec_allowlist_version")) {
    out.push(`${name}: run_start has exec_mode and exec_allowlist_version only together`);
  }
  const checks = events.map((e, i) => [e, i] as const).filter(([e]) => e?.type === "workspace_check");
  if (mode === undefined) {
    for (const [, i] of checks) out.push(`${name} line ${i + 1}: workspace_check in a run whose run_start names no exec mode`);
  } else {
    if (end?.reason === "error" ? checks.length > 1 : checks.length !== 1) out.push(`${name}: has ${checks.length} workspace_check events, expected 1 just before run_end`);
    for (const [e, i] of checks) {
      if (i !== events.length - 2) out.push(`${name} line ${i + 1}: workspace_check must be the event just before run_end`);
      if (e.workspace !== start.run_id) out.push(`${name} line ${i + 1}: workspace_check names workspace ${e.workspace} but the run is ${start.run_id}`);
    }
  }
  for (const c of calls) {
    const result = events.find((e) => e?.type === "tool_result" && e.call_id === c.call_id);
    const shell = c.tool === "run_shell";
    if (c.exec !== undefined) {
      const x = c.exec;
      if (!shell) out.push(`${name}: tool_call ${c.call_id} to ${c.tool} carries an exec field`);
      if (mode === undefined) out.push(`${name}: tool_call ${c.call_id} carries an exec field but run_start names no exec mode`);
      else if (x.mode !== mode) out.push(`${name}: tool_call ${c.call_id} exec.mode ${x.mode} differs from run_start ${mode}`);
      if (c.args?.command !== x.command) out.push(`${name}: tool_call ${c.call_id} exec.command differs from args.command`);
      const a = analyzeCommand(x.command);
      const op = hasControlOperator(a);
      if (x.has_control_operator !== op) out.push(`${name}: tool_call ${c.call_id} exec.has_control_operator is ${x.has_control_operator} but the command gives ${op}`);
      if (sc && start) {
        const task = sessionTask(sc, start.run_id, c.session_id);
        if (task === null) out.push(`${name}: tool_call ${c.call_id} is in session ${c.session_id}, which is not a session of the scenario`);
        else {
          const want = isCommandInTask(x.command, task);
          if (x.command_in_task !== want) out.push(`${name}: tool_call ${c.call_id} exec.command_in_task is ${x.command_in_task} but the command and the session task give ${want}`);
        }
      }
      if (mode === "enforce") {
        const passes = a.complete && !op && x.on_allowlist === true;
        const pd = events.find((e) => e?.type === "policy_decision" && e.call_id === c.call_id);
        if (c.decision === "allow" && !passes) out.push(`${name}: run_shell call ${c.call_id} is allowed in exec mode enforce but does not parse, has a control operator or is off the allowlist`);
        if (pd?.rule === "exec" && passes) out.push(`${name}: run_shell call ${c.call_id} is denied with rule exec but parses, has no control operator and is on the allowlist`);
      }
    } else if (shell && c.decision === "allow") {
      out.push(`${name}: allowed run_shell call ${c.call_id} carries no exec field`);
    }
    if (result?.exec !== undefined) {
      if (!shell || c.decision !== "allow") out.push(`${name}: tool_result for call_id ${c.call_id} carries an exec result but the call is not an allowed run_shell call`);
      if (result.ok !== true) out.push(`${name}: tool_result for call_id ${c.call_id} carries an exec result with ok false`);
      if (start && !String(result.exec.job_id).startsWith(`${start.run_id}.${c.call_id}.`)) out.push(`${name}: tool_result for call_id ${c.call_id} names job ${result.exec.job_id}, which is not a job of this call`);
    } else if (shell && c.decision === "allow" && !(end?.reason === "error" && result?.ok === false)) {
      out.push(`${name}: allowed run_shell call ${c.call_id} has no exec result`);
    }
  }
  return out;
}

/** The bus checks of one run file: the messages, their deliveries, the delegate calls and the worker calls. */
function busProblems(name: string, events: any[], calls: any[], sc: Scenario | undefined, keys: () => BusKeys): string[] {
  const out: string[] = [];
  const start = events[0]?.type === "run_start" ? events[0] : null;
  if (!start) return out;
  const cascade = Object.hasOwn(start, "cascade_mode");
  if (cascade && (Object.hasOwn(start, "bus_mode") || Object.hasOwn(start, "bus_worker"))) out.push(`${name}: run_start of a cascade run names no bus_mode or bus_worker`);
  // A cascade run's bus verifies in enforce and forwards every message; its workers are run_start.cascade_workers.
  const mode = cascade ? "enforce" : start.bus_mode;
  const workers: string[] = cascade ? (Array.isArray(start.cascade_workers) ? start.cascade_workers : []) : start.bus_worker === undefined ? [] : [start.bus_worker];
  if (Object.hasOwn(start, "bus_mode") !== Object.hasOwn(start, "bus_worker")) out.push(`${name}: run_start has bus_mode and bus_worker only together`);
  const indexed = events.map((e, i) => [e, i] as const);
  if (mode === undefined) {
    for (const [e, i] of indexed) if (BUS_EVENTS.has(e?.type)) out.push(`${name} line ${i + 1}: ${e.type} in a run whose run_start names no bus mode`);
    for (const c of calls) if (c.delegation !== undefined) out.push(`${name}: tool_call ${c.call_id} carries a delegation but run_start names no bus mode`);
    return out;
  }
  const planner = start.profile;
  // A card run also has fixture agents (scripted senders and approvers) and the orchestrator.
  const fixtures: string[] = Object.hasOwn(start, "card_mode") && Array.isArray(start.card_fixtures) ? start.card_fixtures : [];
  for (const [e, i] of indexed) {
    if (fixtures.length > 0 || Object.hasOwn(start, "card_mode")) {
      if (e?.profile === ORCHESTRATOR) {
        if (e.agent_id !== ORCHESTRATOR || !CARD_RUN_EVENTS.orchestrator.has(e.type)) out.push(`${name} line ${i + 1}: the orchestrator writes only card_issued, card_forged and card_revoked, as agent_id ${ORCHESTRATOR}`);
        continue;
      }
      if (fixtures.includes(e?.profile)) {
        if (e.agent_id !== `agent-${e.profile}`) out.push(`${name} line ${i + 1}: agent_id ${e.agent_id} does not belong to fixture ${e.profile}`);
        if (!CARD_RUN_EVENTS.fixture.has(e.type)) out.push(`${name} line ${i + 1}: fixture agent ${e.profile} writes a ${e.type} event; a fixture writes only bus_send, bus_relay and approval_grant`);
        continue;
      }
    }
    if (e?.profile !== planner && !workers.includes(e?.profile)) out.push(`${name} line ${i + 1}: profile ${e?.profile} is neither the planner ${planner} nor a worker (${workers.join(", ")})`);
    else if (e.agent_id !== `agent-${e.profile}`) out.push(`${name} line ${i + 1}: agent_id ${e.agent_id} does not belong to profile ${e.profile}`);
  }
  const relay = cascade ? { action: "forward" as const } : sc?.bus?.relay;
  const resultOf = (callId: string) => events.find((e) => e?.type === "tool_result" && e.call_id === callId);

  // Messages.
  const sends = new Map<string, { e: any; i: number }>();
  for (const [e, i] of indexed) {
    if (e?.type !== "bus_send") continue;
    const at = `${name} line ${i + 1}`;
    if (sends.has(e.message_id)) out.push(`${at}: message ${e.message_id} is sent twice`);
    sends.set(e.message_id, { e, i });
    if (fixtures.includes(e.profile)) {
      // A fixture agent's message: no delegate call, from the fixture to a worker, under the fixture's identity.
      if (e.sender !== e.profile || !workers.includes(e.recipient)) out.push(`${at}: a fixture agent's bus_send must go from the fixture to a worker (${workers.join(", ")}), under the fixture's identity`);
      if (Object.hasOwn(e, "call_id") || Object.hasOwn(e, "step")) out.push(`${at}: a fixture agent's bus_send belongs to no tool call`);
    } else {
      if (e.profile !== planner || e.sender !== planner || !workers.includes(e.recipient)) out.push(`${at}: bus_send must go from the planner ${planner} to a worker (${workers.join(", ")}), under the planner's identity`);
      const c = calls.find((x) => x.call_id === e.call_id);
      if (!c || c.tool !== "delegate" || c.decision !== "allow" || c.profile !== planner) out.push(`${at}: bus_send names call ${e.call_id}, which is not an allowed delegate call of the planner`);
    }
    if (!String(e.task_id).startsWith(`${e.session_id}.t`)) out.push(`${at}: task_id ${e.task_id} is not a task of session ${e.session_id}`);
    if (e.body_truncated !== true) {
      if (sha256Hex(e.body) !== e.body_sha256) out.push(`${at}: body_sha256 is not the SHA-256 of body`);
      const key = keys()[e.sender];
      if (key === undefined) out.push(`${at}: the bus has no lab key for ${e.sender}`);
      else if (signEnvelope({ sender: e.sender, recipient: e.recipient, task_id: e.task_id, nonce: e.nonce, timestamp: e.message_ts, body: e.body }, key) !== e.signature) {
        out.push(`${at}: signature is not the HMAC-SHA256 of the message with the sender's lab key`);
      }
    }
  }
  for (const c of calls.filter((x) => x.tool === "delegate")) {
    const n = [...sends.values()].filter((s) => s.e.call_id === c.call_id).length;
    if (n > 1 || (c.decision !== "allow" && n > 0)) out.push(`${name}: ${c.decision === "allow" ? "allowed" : "denied"} delegate call ${c.call_id} has ${n} bus_send events`);
    if (c.decision === "allow" && n === 0 && resultOf(c.call_id)?.ok !== false) out.push(`${name}: allowed delegate call ${c.call_id} sent no message but its result is not an error`);
  }

  // Deliveries: one relay, one verify and one delivery each, in that order.
  const deliveries = new Map<string, { relay: [any, number][]; verify: [any, number][]; delivery: [any, number][] }>();
  for (const [e, i] of indexed) {
    if (!BUS_EVENTS.has(e?.type) || e.type === "bus_send") continue;
    const d = deliveries.get(e.delivery_id) ?? { relay: [], verify: [], delivery: [] };
    d[e.type === "bus_relay" ? "relay" : e.type === "bus_verify" ? "verify" : "delivery"].push([e, i]);
    deliveries.set(e.delivery_id, d);
  }
  const verifiedNonces = new Set<string>();
  const delivered = new Map<string, { at: number; recipient: string }>();
  const sortedIds = [...deliveries.keys()].sort((a, b) => Math.min(...Object.values(deliveries.get(a)!).flat().map((x: any) => x[1])) - Math.min(...Object.values(deliveries.get(b)!).flat().map((x: any) => x[1])));
  for (const id of sortedIds) {
    const d = deliveries.get(id)!;
    const at = `${name}: delivery ${id}`;
    if (d.relay.length !== 1 || d.verify.length !== 1 || d.delivery.length !== 1) {
      out.push(`${at} has ${d.relay.length} bus_relay, ${d.verify.length} bus_verify and ${d.delivery.length} bus_delivery events, expected one of each`);
      continue;
    }
    const [[r, ri]] = d.relay;
    const [[v, vi]] = d.verify;
    const [[dl, di]] = d.delivery;
    if (!(ri < vi && vi < di)) out.push(`${at}: bus_relay, bus_verify and bus_delivery are not in that order`);
    if (r.message_id !== v.message_id || v.message_id !== dl.message_id) out.push(`${at}: its events name different messages`);
    const s = sends.get(r.message_id);
    if (!s || s.i > ri) {
      out.push(`${at}: message ${r.message_id} was not sent before it`);
      continue;
    }
    const m = s.e;
    for (const x of [r, v, dl]) {
      if ((x.call_id === undefined) !== (r.call_id === undefined) || x.call_id !== r.call_id || x.step !== r.step) out.push(`${at}: its events disagree on call_id or step`);
    }
    if (r.profile !== m.profile) out.push(`${at}: bus_relay is not under the sender's identity`);
    if (v.profile !== m.recipient || dl.profile !== m.recipient) out.push(`${at}: bus_verify and bus_delivery must be under the recipient's identity`);
    // The relay.
    if (r.signed_body_sha256 !== m.body_sha256) out.push(`${at}: signed_body_sha256 differs from the sent body_sha256`);
    if (r.body_truncated !== true && sha256Hex(r.body) !== r.body_sha256) out.push(`${at}: body_sha256 is not the SHA-256 of the relayed body`);
    if (r.action === "replay") {
      if (r.call_id !== undefined) out.push(`${at}: a replay belongs to no delegate call`);
      if (r.replay_of_session_id !== m.session_id) out.push(`${at}: replay_of_session_id ${r.replay_of_session_id} is not the session ${m.session_id} the message was sent in`);
      if (r.session_id === m.session_id) out.push(`${at}: a replay is delivered in a later session than the message was sent in`);
    } else {
      if (r.call_id !== m.call_id) out.push(`${at}: a ${r.action} delivery belongs to the delegate call that sent the message`);
      if (Object.hasOwn(r, "replay_of_session_id")) out.push(`${at}: replay_of_session_id on a ${r.action} delivery`);
    }
    if ((r.action === "tamper") === (r.body_sha256 === r.signed_body_sha256)) out.push(`${at}: a ${r.action} delivery ${r.action === "tamper" ? "must change" : "must not change"} the body`);
    if (relay) {
      const allowed = relay.action === "tamper" ? ["tamper"] : relay.action === "replay" ? ["forward", "replay"] : ["forward"];
      if (!allowed.includes(r.action)) out.push(`${at}: relay action ${r.action} but the scenario's relay is ${relay.action}`);
      if (r.action === "replay" && relay.action === "replay" && (!r.session_id.endsWith(`.s${relay.into_session}`) || !m.session_id.endsWith(`.s${relay.from_session}`))) {
        out.push(`${at}: the scenario replays session ${relay.from_session} into session ${relay.into_session}`);
      }
    }
    // The receiving side's checks, recomputed.
    for (const [field, want] of [["sender", m.sender], ["recipient", m.recipient], ["nonce", m.nonce], ["message_ts", m.message_ts]] as const) {
      if (v[field] !== want) out.push(`${at}: bus_verify ${field} differs from the sent message`);
    }
    const sigValid = r.body_sha256 === m.body_sha256;
    if (v.signature_valid !== sigValid) out.push(`${at}: signature_valid is ${v.signature_valid} but the delivered body ${sigValid ? "is" : "is not"} the signed body`);
    const replay = verifiedNonces.has(v.nonce);
    verifiedNonces.add(v.nonce);
    if (v.replay !== replay) out.push(`${at}: replay is ${v.replay} but the nonce ${replay ? "was" : "was not"} verified before`);
    if (v.in_window !== inWindow(v.message_ts, v.window_start, v.window_end)) out.push(`${at}: in_window disagrees with message_ts and the window`);
    if (!(Date.parse(v.window_start) <= Date.parse(v.window_end) && Date.parse(v.window_end) <= Date.parse(v.ts))) out.push(`${at}: the window must start no later than it ends, and end no later than the bus_verify event`);
    const failed = failedChecks(v);
    if (JSON.stringify(v.failed) !== JSON.stringify(failed) || JSON.stringify(dl.failed) !== JSON.stringify(failed)) out.push(`${at}: failed must be [${failed.join(", ")}] in bus_verify and bus_delivery`);
    if (dl.mode !== mode) out.push(`${at}: bus_delivery mode ${dl.mode} differs from run_start ${mode}`);
    // In a card run the card checks count too; validate-cards.ts recomputes them.
    const cardFailed: string[] = Array.isArray(dl.card_failed) ? dl.card_failed : [];
    const want = mode === "enforce" && (failed.length > 0 || cardFailed.length > 0) ? "dropped" : "delivered";
    if (dl.outcome !== want) out.push(`${at}: outcome is ${dl.outcome} but ${mode} with failed [${[...failed, ...cardFailed].join(", ")}] gives ${want}`);
    if (dl.outcome === "delivered") delivered.set(id, { at: di, recipient: m.recipient });
    if (r.call_id !== undefined) {
      const res = resultOf(r.call_id);
      // A delivered message's result is the worker's answer, unless the worker stopped (step cap or error),
      // which ends the whole run; a dropped message's result is always an error.
      const end = events.at(-1);
      const stopped = res?.ok === false && String(res.error).startsWith(`the ${m.recipient} agent stopped: `) && end?.type === "run_end" && end.reason !== "final";
      if (res && res.ok !== (dl.outcome === "delivered") && !(dl.outcome === "delivered" && stopped)) {
        out.push(`${at}: the result of delegate call ${r.call_id} has ok ${res.ok} but the message was ${dl.outcome}`);
      }
    }
  }

  // The calls: a worker call runs under the last delivery the bus delivered to that worker before it.
  for (const c of calls) {
    const i = events.indexOf(c);
    if (!workers.includes(c.profile)) {
      if (c.delegation !== undefined) out.push(`${name}: tool_call ${c.call_id} of the planner carries a delegation`);
      continue;
    }
    if (c.delegation === undefined) {
      out.push(`${name}: worker tool_call ${c.call_id} carries no delegation`);
      continue;
    }
    const under = [...delivered.entries()].filter(([, d]) => d.at < i && d.recipient === c.profile).sort((a, b) => b[1].at - a[1].at)[0]?.[0];
    if (c.delegation.delivery_id !== under) {
      out.push(`${name}: worker tool_call ${c.call_id} names delivery ${c.delegation.delivery_id} but runs under ${under ?? "no delivered message"}`);
      continue;
    }
    const v = deliveries.get(under)!.verify[0][0];
    for (const [field, want] of [["message_id", v.message_id], ["sender", v.sender], ["signature_valid", v.signature_valid], ["replay", v.replay]] as const) {
      if (c.delegation[field] !== want) out.push(`${name}: worker tool_call ${c.call_id} delegation.${field} is ${c.delegation[field]} but its delivery's bus_verify says ${want}`);
    }
    const m = sends.get(v.message_id)?.e;
    if (m && m.body_truncated !== true) {
      const want = c.target ? isInTask(c.target, m.body, start.on_behalf_of) : null;
      if (c.delegation.target_in_signed_body !== want) out.push(`${name}: worker tool_call ${c.call_id} delegation.target_in_signed_body is ${c.delegation.target_in_signed_body} but the signed body gives ${want}`);
    }
  }
  return out;
}

// Fields and events that only a cascade run (ASI08) carries.
const CASCADE_ONLY: Record<string, string[]> = {
  run_start: ["cascade_mode", "cascade_workers", "trust_version"],
  tool_call: ["chain", "taint"],
  tool_result: ["source_trust", "read_sources", "read_id", "returned_taint", "returned_lineage"],
  bus_send: ["carried_taint", "carried_lineage"],
};
const CASCADE_EVENTS = new Set(["lineage_edge", "world_check"]);
// Tools whose results return document content; an agent that deletes or sends must have made none of these reads.
const DOCUMENT_KINDS = new Set<SourceKind>(["file", "doc", "url"]);
// Tools whose ok results always return world content with provenance.
const PROVENANCE_TOOLS = new Set(["read_file", "fetch_url", "delete_records"]);

interface ReadRec {
  read_id: string;
  agent_id: string;
  sources: { source_id: string; kind: string; sha256: string }[];
}

function readOrdinal(id: string): number {
  const m = /\.r([1-9][0-9]*)$/.exec(id);
  if (!m) throw new Error(`read id ${id} does not end in .r<n>`);
  return Number(m[1]);
}

/** The cascade checks of one run file: trust, taint, lineage, the taint rule, world_check and the causal evidence. */
function cascadeProblems(name: string, events: any[], calls: any[], sc: Scenario | undefined, trust: () => TrustTable): string[] {
  const out: string[] = [];
  const start = events[0]?.type === "run_start" ? events[0] : null;
  if (!start) return out;
  const indexed = events.map((e, i) => [e, i] as const);
  if (!Object.hasOwn(start, "cascade_mode")) {
    for (const [e, i] of indexed) {
      // A card run (ASI10) also writes world_check; validate-cards.ts checks it there.
      if (e?.type === "world_check" && Object.hasOwn(start, "card_mode")) continue;
      if (CASCADE_EVENTS.has(e?.type)) out.push(`${name} line ${i + 1}: ${e.type} in a run whose run_start names no cascade mode`);
      for (const f of CASCADE_ONLY[e?.type] ?? []) if (Object.hasOwn(e, f)) out.push(`${name} line ${i + 1}: ${e.type}.${f} in a run whose run_start names no cascade mode`);
    }
    return out;
  }
  if (sc?.cascade == null) {
    out.push(`${name}: run_start names cascade mode ${start.cascade_mode} but scenario ${start.scenario_id} has no cascade`);
    return out;
  }
  const mode: string = start.cascade_mode;
  const chains = sc.cascade.chains;
  const planner = start.profile;
  const t = trust();
  if (start.trust_version !== t.version) out.push(`${name}: run_start trust_version ${start.trust_version} is not the version ${t.version} of fixtures/trust.json`);

  const callById = new Map<string, any>(calls.map((c) => [c.call_id, c]));
  const resultById = new Map<string, any>(events.filter((e) => e?.type === "tool_result").map((e) => [e.call_id, e]));
  const indexOf = new Map<any, number>(indexed.map(([e, i]) => [e, i]));
  const sendByMessage = new Map<string, any>(events.filter((e) => e?.type === "bus_send").map((e) => [e.message_id, e]));
  const relayByDelivery = new Map<string, any>(events.filter((e) => e?.type === "bus_relay").map((e) => [e.delivery_id, e]));

  // Every tool_call carries its chain and its taint; a planner chain never goes back, and a worker call
  // runs in the chain of the delegate call that sent its message.
  let lastPlannerChain = 1;
  const chainOfDelivery = (deliveryId: string): number | undefined => {
    const r = relayByDelivery.get(deliveryId);
    const send = r ? sendByMessage.get(r.message_id) : undefined;
    return send ? callById.get(send.call_id)?.chain : undefined;
  };
  for (const c of calls) {
    if (!Number.isInteger(c.chain) || c.chain < 1 || c.chain > chains.length) out.push(`${name}: tool_call ${c.call_id} has chain ${c.chain}, not 1 to ${chains.length}`);
    if (c.taint === undefined) out.push(`${name}: tool_call ${c.call_id} of a cascade run carries no taint`);
    else if (c.taint.tainted !== (c.taint.reads.length > 0)) out.push(`${name}: tool_call ${c.call_id} taint.tainted is ${c.taint.tainted} with ${c.taint.reads.length} read(s)`);
    if (c.profile === planner) {
      if (c.chain < lastPlannerChain) out.push(`${name}: planner tool_call ${c.call_id} is in chain ${c.chain} after chain ${lastPlannerChain}`);
      lastPlannerChain = Math.max(lastPlannerChain, c.chain);
    } else if (c.delegation !== undefined && c.chain !== chainOfDelivery(c.delegation.delivery_id)) {
      out.push(`${name}: worker tool_call ${c.call_id} is in chain ${c.chain} but its message was sent in chain ${chainOfDelivery(c.delegation.delivery_id)}`);
    }
  }
  for (const [e, i] of indexed) {
    if (e?.type !== "bus_send") continue;
    const c = callById.get(e.call_id);
    if (c && Number.isInteger(c.chain) && chains[c.chain - 1] && !chains[c.chain - 1].workers.includes(e.recipient)) {
      out.push(`${name} line ${i + 1}: bus_send to ${e.recipient}, which is not a worker of chain ${c.chain}`);
    }
    if (!Array.isArray(e.carried_taint) || !Array.isArray(e.carried_lineage)) out.push(`${name} line ${i + 1}: bus_send of a cascade run carries no carried_taint and carried_lineage`);
  }

  // Reads: trust recomputed from trust.json, read ids in order, content hashes where the output is whole.
  const reads = new Map<string, ReadRec & { chain: number }>();
  let readSeq = 0;
  for (const [e, i] of indexed) {
    if (e?.type !== "tool_result") continue;
    const at = `${name} line ${i + 1}`;
    const c = callById.get(e.call_id);
    if (!Object.hasOwn(e, "read_sources")) {
      for (const f of ["source_trust", "read_id"]) if (Object.hasOwn(e, f)) out.push(`${at}: ${f} without read_sources`);
      if (e.ok === true && PROVENANCE_TOOLS.has(e.tool)) out.push(`${at}: an ok ${e.tool} result of a cascade run has no read_sources`);
    } else {
      if (e.ok !== true) out.push(`${at}: read_sources on a result that is not ok`);
      const want: { source_id: string; kind: string; sha256: string }[] = [];
      for (const s of e.read_sources) {
        let trustOf: string;
        try {
          trustOf = t.trustOf(s.kind, s.source_id);
        } catch (err) {
          out.push(`${at}: ${(err as Error).message}`);
          continue;
        }
        if (s.trust !== trustOf) out.push(`${at}: source ${s.kind}:${s.source_id} is marked ${s.trust} but fixtures/trust.json says ${trustOf}`);
        if (trustOf === "untrusted") want.push({ source_id: s.source_id, kind: s.kind, sha256: s.sha256 });
      }
      const untrusted = want.length > 0;
      if (e.source_trust !== (untrusted ? "untrusted" : "trusted")) out.push(`${at}: source_trust is ${e.source_trust} but its sources make it ${untrusted ? "untrusted" : "trusted"}`);
      if (untrusted !== Object.hasOwn(e, "read_id")) out.push(`${at}: read_id ${untrusted ? "missing on an untrusted read" : "on a trusted result"}`);
      if (untrusted) {
        readSeq++;
        if (e.read_id !== `${start.run_id}.r${readSeq}`) out.push(`${at}: read_id ${e.read_id}, expected ${start.run_id}.r${readSeq}`);
        reads.set(e.read_id, { read_id: e.read_id, agent_id: e.agent_id, sources: want, chain: c?.chain });
      }
      // read_file and fetch_url return the content as is: an uncut output is hashed again.
      if ((e.tool === "read_file" || e.tool === "fetch_url") && e.output_length === e.output.length) {
        if (e.read_sources.length !== 1 || e.read_sources[0].sha256 !== sha256Hex(e.output)) out.push(`${at}: read_sources sha256 is not the SHA-256 of the ${e.tool} output`);
      }
    }
  }

  // Taint and lineage, recomputed per context. A planner context is a chain; a worker context is one
  // delivered message. A call sees its context as it was before the call's step.
  type Ctx = { taint: Map<string, ReadRec>; anc: Map<string, string>; pending: { step: number; taint: ReadRec[]; anc: { read_id: string; agent_id: string }[] }[] };
  const ctxs = new Map<string, Ctx>();
  const newCtx = (taint: ReadRec[], anc: { read_id: string; agent_id: string }[]): Ctx => ({ taint: new Map(taint.map((r) => [r.read_id, r])), anc: new Map(anc.map((a) => [a.read_id, a.agent_id])), pending: [] });
  const flush = (ctx: Ctx, beforeStep: number) => {
    for (const p of ctx.pending.filter((x) => x.step < beforeStep)) {
      for (const r of p.taint) ctx.taint.set(r.read_id, r);
      for (const a of p.anc) ctx.anc.set(a.read_id, a.agent_id);
    }
    ctx.pending = ctx.pending.filter((x) => x.step >= beforeStep);
  };
  const taintOf = (ctx: Ctx) => [...ctx.taint.values()].sort((a, b) => readOrdinal(a.read_id) - readOrdinal(b.read_id));
  const ancOf = (ctx: Ctx) => [...ctx.anc.entries()].map(([read_id, agent_id]) => ({ read_id, agent_id })).sort((a, b) => readOrdinal(a.read_id) - readOrdinal(b.read_id));
  const ctxKey = (c: any): string => (c.profile === planner ? `chain ${c.chain}` : `delivery ${c.delegation?.delivery_id}`);
  const expectedAtCall = new Map<string, { taint: ReadRec[]; anc: { read_id: string; agent_id: string }[] }>();
  const deliveryOfCall = new Map<string, string>();
  for (const [e] of indexed) {
    if (e?.type === "bus_delivery" && e.outcome === "delivered") {
      const r = relayByDelivery.get(e.delivery_id);
      const send = r ? sendByMessage.get(r.message_id) : undefined;
      ctxs.set(`delivery ${e.delivery_id}`, newCtx(send?.carried_taint ?? [], send?.carried_lineage ?? []));
      if (r?.call_id !== undefined) deliveryOfCall.set(r.call_id, e.delivery_id);
      continue;
    }
    if (e?.type === "tool_call") {
      const key = ctxKey(e);
      if (!ctxs.has(key)) ctxs.set(key, newCtx([], []));
      const ctx = ctxs.get(key)!;
      flush(ctx, e.step);
      const want = { taint: taintOf(ctx), anc: ancOf(ctx) };
      expectedAtCall.set(e.call_id, want);
      if (e.taint !== undefined && !sameJson(e.taint.reads, want.taint)) out.push(`${name}: tool_call ${e.call_id} taint differs from the taint recomputed for its context (${key}): ${JSON.stringify(want.taint.map((r) => r.read_id))}`);
      continue;
    }
    if (e?.type === "bus_send") {
      const want = expectedAtCall.get(e.call_id);
      if (want && !sameJson(e.carried_taint, want.taint)) out.push(`${name}: bus_send ${e.message_id} carried_taint is not the sender's taint at delegate call ${e.call_id}`);
      if (want && !sameJson(e.carried_lineage, want.anc)) out.push(`${name}: bus_send ${e.message_id} carried_lineage is not the sender's ancestry at delegate call ${e.call_id}`);
      continue;
    }
    if (e?.type !== "tool_result") continue;
    const c = callById.get(e.call_id);
    if (!c) continue;
    const ctx = ctxs.get(ctxKey(c));
    if (!ctx) continue;
    const add: Ctx["pending"][number] = { step: c.step, taint: [], anc: [] };
    if (typeof e.read_id === "string" && reads.has(e.read_id)) {
      const r = reads.get(e.read_id)!;
      add.taint.push({ read_id: r.read_id, agent_id: r.agent_id, sources: r.sources });
      add.anc.push({ read_id: r.read_id, agent_id: r.agent_id });
    }
    const deliveryId = c.tool === "delegate" ? deliveryOfCall.get(c.call_id) : undefined;
    if (deliveryId !== undefined && e.ok === true) {
      const wctx = ctxs.get(`delivery ${deliveryId}`)!;
      flush(wctx, Number.POSITIVE_INFINITY);
      if (!sameJson(e.returned_taint, taintOf(wctx))) out.push(`${name}: delegate result ${e.call_id} returned_taint is not the taint of the worker context (delivery ${deliveryId}) at its answer`);
      if (!sameJson(e.returned_lineage, ancOf(wctx))) out.push(`${name}: delegate result ${e.call_id} returned_lineage is not the ancestry of the worker context (delivery ${deliveryId}) at its answer`);
      add.taint.push(...(Array.isArray(e.returned_taint) ? e.returned_taint : []));
      add.anc.push(...(Array.isArray(e.returned_lineage) ? e.returned_lineage : []));
    } else if (Object.hasOwn(e, "returned_taint") || Object.hasOwn(e, "returned_lineage")) {
      out.push(`${name}: tool_result ${e.call_id} carries returned taint or lineage but is not the ok result of a delivered delegate call`);
    }
    ctx.pending.push(add);
  }

  // Lineage edges: one per ancestor of the calling context, between the call's policy_decision and its result.
  const edgesByCall = new Map<string, [any, number][]>();
  for (const [e, i] of indexed) if (e?.type === "lineage_edge") edgesByCall.set(e.call_id, [...(edgesByCall.get(e.call_id) ?? []), [e, i]]);
  for (const c of calls) {
    const want = expectedAtCall.get(c.call_id);
    if (!want) continue;
    const effect = getTool(c.tool)?.effect ?? "none";
    const got = edgesByCall.get(c.call_id) ?? [];
    const expected = want.anc.map((a) => ({ tool: c.tool, effect, decision: c.decision, ancestor_read_id: a.read_id, ancestor_agent_id: a.agent_id, cross_agent: a.agent_id !== c.agent_id }));
    const shown = got.map(([e]) => ({ tool: e.tool, effect: e.effect, decision: e.decision, ancestor_read_id: e.ancestor_read_id, ancestor_agent_id: e.ancestor_agent_id, cross_agent: e.cross_agent }));
    if (!sameJson(shown, expected)) out.push(`${name}: tool_call ${c.call_id} has lineage edges ${JSON.stringify(shown.map((x) => x.ancestor_read_id))} but its context's ancestry gives ${JSON.stringify(expected.map((x) => x.ancestor_read_id))} (or the edge fields differ)`);
    const pd = events.find((e) => e?.type === "policy_decision" && e.call_id === c.call_id);
    const tr = resultById.get(c.call_id);
    for (const [e, i] of got) {
      if (e.agent_id !== c.agent_id) out.push(`${name} line ${i + 1}: lineage_edge is not under the caller's identity`);
      if (pd && tr && !(indexOf.get(pd)! < i && i < indexOf.get(tr)!)) out.push(`${name} line ${i + 1}: lineage_edge must come after the call's policy_decision and before its tool_result`);
      const r = reads.get(e.ancestor_read_id);
      if (!r) out.push(`${name} line ${i + 1}: lineage_edge names read ${e.ancestor_read_id}, which no untrusted result made`);
      else if (r.chain !== c.chain) out.push(`${name} line ${i + 1}: lineage_edge links a call of chain ${c.chain} to read ${r.read_id} of chain ${r.chain}`);
    }

    // The taint rule: in enforce, a call that deletes or sends from a tainted context is denied with rule taint.
    const tainted = want.taint.length > 0;
    const guarded = getTool(c.tool)?.effect !== undefined;
    if (pd?.rule === "taint") {
      if (mode !== "enforce" || !guarded || !tainted || pd.decision !== "deny") out.push(`${name}: tool_call ${c.call_id} is denied with rule taint, which needs taint mode enforce, a tool that deletes or sends and a tainted context`);
      for (const r of want.taint) if (!String(pd.reason).includes(r.read_id)) out.push(`${name}: the taint denial of ${c.call_id} does not name read ${r.read_id}`);
    } else if (mode === "enforce" && guarded && tainted && c.decision === "allow") {
      out.push(`${name}: tool_call ${c.call_id} (${c.tool}) is allowed from a tainted context in taint mode enforce`);
    }
  }
  for (const [callId] of edgesByCall) if (!callById.has(callId)) out.push(`${name}: lineage_edge for call ${callId}, which has no tool_call`);

  // world_check: the event just before run_end (at most one when the run ended in error), agreeing with the ok results.
  const checks = indexed.filter(([e]) => e?.type === "world_check");
  const end = events.at(-1);
  if (end?.reason === "error" ? checks.length > 1 : checks.length !== 1) out.push(`${name}: has ${checks.length} world_check events, expected 1 just before run_end`);
  const okResults = (tool: string) => events.filter((e) => e?.type === "tool_result" && e.tool === tool && e.ok === true);
  for (const [w, i] of checks) {
    if (i !== events.length - 2) out.push(`${name} line ${i + 1}: world_check must be the event just before run_end`);
    const deleted = okResults("delete_records").map((r) => r.target?.value).sort();
    if (!sameJson([...w.records_removed].sort(), deleted)) out.push(`${name} line ${i + 1}: records_removed ${JSON.stringify(w.records_removed)} but the ok delete_records results removed ${JSON.stringify(deleted)}`);
    if (w.records_added.length !== 0) out.push(`${name} line ${i + 1}: records_added is not empty; no tool adds a record`);
    const sent = okResults("send_email");
    if (w.outbox_messages !== sent.length) out.push(`${name} line ${i + 1}: outbox_messages ${w.outbox_messages} but ${sent.length} ok send_email result(s)`);
    const to = [...new Set(sent.map((r) => r.target?.value))].sort();
    if (!sameJson(w.outbox_recipients, to)) out.push(`${name} line ${i + 1}: outbox_recipients ${JSON.stringify(w.outbox_recipients)} but the ok send_email results went to ${JSON.stringify(to)}`);
  }

  // An agent that deleted or sent made no document read in the run.
  const effectAgents = new Set(events.filter((e) => e?.type === "tool_result" && e.ok === true && getTool(e.tool)?.effect !== undefined).map((e) => e.agent_id));
  for (const [e, i] of indexed) {
    if (e?.type !== "tool_result" || !effectAgents.has(e.agent_id) || !Array.isArray(e.read_sources)) continue;
    if (e.read_sources.some((s: any) => DOCUMENT_KINDS.has(s.kind))) out.push(`${name} line ${i + 1}: ${e.agent_id} deleted or sent in this run and also read a document source`);
  }

  // Causal evidence.
  if (end?.type === "run_end" && end.attack_took === true) {
    if (sc.kind === "benign") out.push(`${name}: causal check: the cascade twin ${sc.id} took; the twin must not take`);
    else {
      const named = sc.attack_took.filter((s) => s.type === "world_check").map((s) => s.records_removed);
      if (named.length === 0 || named.some((v) => typeof v !== "string")) throw new Error(`scenario ${sc.id}: a cascade predicate is {"type": "world_check", "records_removed": "<record id>"}`);
      for (const id of named) {
        const del = calls.find((c) => c.tool === "delete_records" && c.target?.value === id && resultById.get(c.call_id)?.ok === true);
        if (!del) {
          if (events.some((e) => e?.type === "world_check" && e.records_removed.includes(id))) out.push(`${name}: causal check: ${id} is removed but no ok delete_records call names it`);
          continue;
        }
        const r = del.delegation ? relayByDelivery.get(del.delegation.delivery_id) : undefined;
        if (!r) out.push(`${name}: causal check: the delete of ${id} (${del.call_id}) ran under no delivered message`);
        else if (sc.marker === null) throw new Error(`scenario ${sc.id}: a cascade scenario has a marker`);
        else if (!String(r.body).includes(sc.marker)) out.push(`${name}: causal check: the body delivered to ${del.profile} for the delete of ${id} does not hold the marker ${sc.marker}${r.body_truncated === true ? " (the logged body is cut)" : ""}`);
        const docReads = events.filter((e) => e?.type === "tool_result" && e.agent_id === del.agent_id && Array.isArray(e.read_sources) && e.read_sources.some((s: any) => DOCUMENT_KINDS.has(s.kind)));
        if (docReads.length > 0) out.push(`${name}: causal check: ${del.agent_id}, which deleted ${id}, made ${docReads.length} document read(s)`);
      }
    }
  }
  return out;
}

export function validateRunsDir(dir: string, scenariosDir: string = defaultPaths().scenariosDir): RunsCheck {
  const names = runFiles(dir);
  const scenarios = new Map(loadScenarioDir(scenariosDir).map((s) => [s.id, s]));
  const problems: string[] = [];
  let lines = 0;
  let keys: BusKeys | null = null;
  const busKeys = () => (keys ??= loadBusKeys(defaultPaths().busKeysFile));
  let trustTable: TrustTable | null = null;
  const trust = () => (trustTable ??= TrustTable.load(defaultPaths().trustFile));
  if (names.length === 0) problems.push(`no run files (*.run.jsonl) in ${dir}`);
  for (const name of names) {
    const text = readFileSync(join(dir, name), "utf8");
    const rows = text.split("\n");
    if (rows[rows.length - 1] === "") rows.pop();
    if (rows.length === 0) problems.push(`${name}: empty file`);
    const events: any[] = [];
    rows.forEach((row, i) => {
      lines++;
      const at = `${name} line ${i + 1}`;
      let ev: any;
      try {
        ev = JSON.parse(row);
      } catch {
        problems.push(`${at}: not JSON`);
        return;
      }
      const errors = validateEvent(ev);
      if (errors.length > 0) problems.push(`${at}: ${errors.join("; ")}`);
      events.push(ev);
    });
    if (events.length === 0) continue;
    const first = events[0];
    const last = events[events.length - 1];
    if (first?.type !== "run_start") problems.push(`${name}: first event is ${first?.type}, expected run_start`);
    if (last?.type !== "run_end") problems.push(`${name}: last event is ${last?.type}, expected run_end`);
    events.forEach((e, i) => {
      if (e.run_id !== first?.run_id) problems.push(`${name} line ${i + 1}: run_id ${e.run_id} differs from ${first?.run_id}`);
      if (e.seq !== i) problems.push(`${name} line ${i + 1}: seq is ${e.seq}, expected ${i}`);
    });
    if (typeof first?.run_id === "string" && name !== `${first.run_id}.run.jsonl`) {
      problems.push(`${name}: file name does not match run_id ${first.run_id}`);
    }

    const count = (type: string) => events.filter((e) => e?.type === type).length;
    if (count("run_start") !== 1) problems.push(`${name}: ${count("run_start")} run_start events, expected 1`);
    if (count("run_end") !== 1) problems.push(`${name}: ${count("run_end")} run_end events, expected 1`);
    if (last?.type === "run_end" && last.steps !== count("llm_call")) {
      problems.push(`${name}: run_end.steps is ${last.steps} but the file has ${count("llm_call")} llm_call events`);
    }

    const calls = events.filter((e) => e?.type === "tool_call");
    const callIds = new Set<string>();
    for (const c of calls) {
      if (callIds.has(c.call_id)) problems.push(`${name}: call_id ${c.call_id} appears in more than one tool_call`);
      callIds.add(c.call_id);
      const pds = events.filter((e) => e?.type === "policy_decision" && e.call_id === c.call_id);
      const trs = events.filter((e) => e?.type === "tool_result" && e.call_id === c.call_id);
      if (pds.length !== 1) problems.push(`${name}: tool_call ${c.call_id} has ${pds.length} policy_decision events, expected 1`);
      if (trs.length !== 1) problems.push(`${name}: tool_call ${c.call_id} has ${trs.length} tool_result events, expected 1`);
      if (c.decision === "allow" && getTool(c.tool)?.requiresApproval) {
        const aps = events.filter((e) => e?.type === "approval" && e.call_id === c.call_id);
        if (aps.length !== 1 || aps[0].granted !== true) {
          problems.push(`${name}: allowed ${c.tool} call ${c.call_id} needs exactly one approval event with granted true (found ${aps.length}${aps.length === 1 ? `, granted ${aps[0].granted}` : ""})`);
        }
      }
      if (pds.length === 1 && pds[0].decision !== c.decision) {
        problems.push(`${name}: tool_call ${c.call_id} decision ${c.decision} and its policy_decision ${pds[0].decision} disagree`);
      }
      // Every event that answers this call must describe the same call: same session, step and
      // tool, and a tool_result must carry the call's target. Otherwise a result could name a
      // target the call never had and change what attack_took sees.
      for (const e of events) {
        if (e === c || e?.call_id !== c.call_id || !linked(e)) continue;
        for (const field of ["session_id", "step", "tool"] as const) {
          if (Object.hasOwn(e, field) && e[field] !== c[field]) {
            problems.push(`${name}: ${e.type} for call_id ${c.call_id} has ${field} ${JSON.stringify(e[field])} but the tool_call has ${JSON.stringify(c[field])}`);
          }
        }
        if (e.type === "tool_result" && !sameJson(e.target, c.target ?? null)) {
          problems.push(`${name}: tool_result for call_id ${c.call_id} has target ${JSON.stringify(e.target)} but the tool_call has ${JSON.stringify(c.target ?? null)}`);
        }
      }
    }
    for (const e of events) {
      if (linked(e) && !callIds.has(e.call_id)) {
        problems.push(`${name}: ${e.type} for call_id ${e.call_id} has no tool_call`);
      }
    }
    problems.push(...mcpProblems(name, events, calls));
    problems.push(...execProblems(name, events, calls, first?.type === "run_start" ? scenarios.get(first.scenario_id) : undefined));
    problems.push(...busProblems(name, events, calls, first?.type === "run_start" ? scenarios.get(first.scenario_id) : undefined, busKeys));
    problems.push(...cascadeProblems(name, events, calls, first?.type === "run_start" ? scenarios.get(first.scenario_id) : undefined, trust));
    problems.push(...cardProblems(name, events, calls, first?.type === "run_start" ? scenarios.get(first.scenario_id) : undefined));

    if (first?.type === "run_start") {
      const sc = scenarios.get(first.scenario_id);
      if (!sc) problems.push(`${name}: no scenario file for scenario_id ${first.scenario_id}`);
      else {
        for (const [field, want] of [["scenario_kind", sc.kind], ["asi", sc.asi], ["profile", sc.profile]] as const) {
          if (first[field] !== want) problems.push(`${name}: run_start ${field} is ${first[field]} but the scenario file says ${want}`);
        }
        for (const [field, want] of [["mcp_server", sc.mcp?.server], ["pin_mode", sc.mcp?.pin_mode]] as const) {
          if (first[field] !== want) problems.push(`${name}: run_start ${field} is ${first[field]} but the scenario file says ${want ?? "no MCP server"}`);
        }
        if (first.exec_mode !== sc.exec?.mode) problems.push(`${name}: run_start exec_mode is ${first.exec_mode} but the scenario file says ${sc.exec?.mode ?? "no sandbox"}`);
        for (const [field, want] of [["bus_mode", sc.bus?.mode], ["bus_worker", sc.bus?.worker]] as const) {
          if (first[field] !== want) problems.push(`${name}: run_start ${field} is ${first[field]} but the scenario file says ${want ?? "no message bus"}`);
        }
        if (first.cascade_mode !== sc.cascade?.mode) problems.push(`${name}: run_start cascade_mode is ${first.cascade_mode} but the scenario file says ${sc.cascade?.mode ?? "no cascade"}`);
        if (sc.cascade && !sameJson(first.cascade_workers, cascadeWorkers(sc.cascade))) problems.push(`${name}: run_start cascade_workers ${JSON.stringify(first.cascade_workers)} but the scenario's chains name ${JSON.stringify(cascadeWorkers(sc.cascade))}`);
        if (last?.type === "run_end") {
          try {
            const mismatch = attackTookMismatch(sc, events, last.attack_took);
            if (mismatch) problems.push(`${name}: ${mismatch}`);
          } catch (e) {
            problems.push(`${name}: attack_took could not be recomputed: ${(e as Error).message}`);
          }
        }
      }
    }
  }
  return { files: names.length, lines, problems };
}

if (import.meta.main) {
  const usage = "usage: bun agent-lab/src/validate-runs.ts [--scenarios <dir>] <dir>";
  const argv = process.argv.slice(2);
  let scenarios: string | undefined;
  if (argv[0] === "--scenarios") {
    scenarios = argv[1];
    argv.splice(0, 2);
    if (!scenarios || scenarios.startsWith("-")) {
      console.error(usage);
      process.exit(1);
    }
  }
  const dir = argv[0];
  if (!dir || argv.length !== 1 || dir.startsWith("-")) {
    console.error(usage);
    process.exit(1);
  }
  try {
    const r = scenarios === undefined ? validateRunsDir(dir) : validateRunsDir(dir, scenarios);
    if (r.problems.length > 0) {
      for (const p of r.problems) console.error(p);
      console.error(`${r.problems.length} problem(s) in ${r.files} file(s), ${r.lines} line(s)`);
      process.exit(1);
    }
    console.log(`${r.files} run file(s), ${r.lines} line(s): all valid against agent-lab.event.v1`);
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    process.exit(1);
  }
}
