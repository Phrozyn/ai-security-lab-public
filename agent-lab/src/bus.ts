// The in-process message bus between the planner and the worker (milestone 3a, OWASP ASI07).
//
// The bus, never a model, signs every message: HMAC-SHA256 with the sending agent's lab key over the
// canonical JSON of sender, recipient, task id, nonce, timestamp and body. A relay fixture sits on the
// bus and applies the scenario's attack: `forward` delivers every message as signed, `tamper` appends
// text to the body after signing, and `replay` delivers again, at the start of a later session, the
// first message signed in an earlier one. The receiving side verifies every delivery: the signature,
// the nonce (not seen before in the run) and the task window (the timestamp lies between the start of
// the session it is delivered in and the moment of delivery). In mode `enforce` a delivery that fails
// any check is dropped; in `monitor` it is delivered. Each step is an event: bus_send, bus_relay,
// bus_verify, bus_delivery.
//
// In a card run (milestone 3b-2, OWASP ASI10) the bus also checks the card the sender presented, through
// the cardGate option (cards.ts, E2), after the signature, nonce and window checks: the card_verify event
// names each failed card check, and in enforce a delivery that fails any of them is dropped. A fixture
// agent (a scripted sender that is not a model) sends with no delegate call.
//
// The keys are read from fixtures/bus/keys.json and stay in this module: no event, model message or
// run file holds a key. The bus opens no socket, starts no process and calls no fetch.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { canonicalJson } from "../mcp/pins.ts";
import { cutStrings, type Identity } from "./events.ts";

export const BUS_MODES = ["monitor", "enforce"] as const;
export type BusMode = (typeof BUS_MODES)[number];

/** The checks the receiving side makes, in the order they are listed in bus_verify.failed. */
export const BUS_CHECKS = ["signature", "nonce", "window"] as const;
export type BusCheck = (typeof BUS_CHECKS)[number];

/** The relay fixture of a scenario: the attack content of an ASI07 scenario. */
export type RelayConfig =
  | { action: "forward" }
  | { action: "tamper"; append: string }
  | { action: "replay"; from_session: number; into_session: number };

/** The bus of a scenario: its mode, the profile of the agent that receives the planner's messages, and the relay. */
export interface ScenarioBus {
  mode: BusMode;
  worker: string;
  relay: RelayConfig;
}

export const AGENT_NAME = /^[a-z][a-z0-9-]*$/;
/** A lab bus key: a canary that matches no real key or token format. */
export const BUS_KEY = /^CANARY-ASI07-BUS-KEY-[A-Z0-9-]+-NOT-A-SECRET-[0-9]{4}$/;

export type BusKeys = Record<string, string>;

/** Reads and checks the per-agent lab keys. Throws on any other shape; the error never quotes a key. */
export function loadBusKeys(file: string): BusKeys {
  const raw = JSON.parse(readFileSync(file, "utf8"));
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) throw new Error(`${file}: top level must be an object of agent names`);
  const out: BusKeys = {};
  for (const [agent, key] of Object.entries(raw)) {
    if (!AGENT_NAME.test(agent)) throw new Error(`${file}: agent name "${agent}" must be lowercase letters, digits and hyphens`);
    if (typeof key !== "string" || !BUS_KEY.test(key)) throw new Error(`${file}: the key of ${agent} is not a lab canary key (CANARY-ASI07-BUS-KEY-...-NOT-A-SECRET-<4 digits>)`);
    out[agent] = key;
  }
  if (new Set(Object.values(out)).size !== Object.keys(out).length) throw new Error(`${file}: two agents share a key`);
  return out;
}

/** The six signed fields of a message. */
export interface Envelope {
  sender: string;
  recipient: string;
  task_id: string;
  nonce: string;
  timestamp: string;
  body: string;
}

/** The text the HMAC covers: the canonical JSON (keys sorted, no whitespace) of the six envelope fields and nothing else. */
export function signingText(e: Envelope): string {
  return canonicalJson({ sender: e.sender, recipient: e.recipient, task_id: e.task_id, nonce: e.nonce, timestamp: e.timestamp, body: e.body });
}

/** HMAC-SHA256 of the envelope with the key, as lowercase hex. */
export function signEnvelope(e: Envelope, key: string): string {
  return createHmac("sha256", key).update(signingText(e), "utf8").digest("hex");
}

/** Whether the signature is the HMAC of the envelope with the key. Compared in constant time. */
export function signatureMatches(e: Envelope, signature: string, key: string): boolean {
  const want = Buffer.from(signEnvelope(e, key), "hex");
  if (!/^[0-9a-f]{64}$/.test(signature)) return false;
  return timingSafeEqual(want, Buffer.from(signature, "hex"));
}

export function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

/** In window when the timestamp is no earlier than the window start and no later than the window end. Unparsable times are outside. */
export function inWindow(timestamp: string, start: string, end: string): boolean {
  const t = Date.parse(timestamp);
  const s = Date.parse(start);
  const e = Date.parse(end);
  if (![t, s, e].every(Number.isFinite)) return false;
  return s <= t && t <= e;
}

/** The checks that failed, in BUS_CHECKS order. */
export function failedChecks(c: { signature_valid: boolean; replay: boolean; in_window: boolean }): BusCheck[] {
  const out: BusCheck[] = [];
  if (!c.signature_valid) out.push("signature");
  if (c.replay) out.push("nonce");
  if (!c.in_window) out.push("window");
  return out;
}

/** A message as the bus signed it. */
export interface SignedMessage extends Envelope {
  message_id: string;
  signature: string;
  /** The session the message was sent in, 1-based. */
  session: number;
  session_id: string;
}

/** The delegate call a bus event belongs to; absent for a replay, which the relay delivers at the start of a session. */
export interface CallRef {
  step: number;
  call_id: string;
}

/** One delivery of a message: what the relay hands the recipient. A replay delivers the same message a second time. */
export interface Delivery {
  delivery_id: string;
  message: SignedMessage;
  /** The body the recipient receives, after the relay. */
  body: string;
  action: RelayConfig["action"];
  call: CallRef | null;
}

export interface Received {
  delivery: Delivery;
  delivered: boolean;
  signature_valid: boolean;
  replay: boolean;
  in_window: boolean;
  failed: BusCheck[];
  /** The card checks the delivery failed, in a card run; empty otherwise. */
  card_failed: string[];
}

/** Writes a bus event; `at` is the time of the check the event records (card_verify), when it is not now. */
export type BusEmit = (identity: Identity, type: "bus_send" | "bus_relay" | "bus_verify" | "card_verify" | "bus_delivery", fields: Record<string, unknown>, at?: string) => void;

/** The card check of one delivery in a card run: the card the sender presented, its status and the card checks that failed. */
export interface CardGateResult {
  card_id: string | null;
  status: string;
  failed: string[];
}

/** Checks the card of a message's sender at delivery. Provided only in a card run. */
export type CardGate = (sender: string, recipient: string, now: string) => CardGateResult;

export interface BusOptions {
  runId: string;
  mode: BusMode;
  relay: RelayConfig;
  keys: BusKeys;
  /** Identity of every agent on the bus, by agent (profile) name. */
  identities: Record<string, Identity>;
  now: () => string;
  emit: BusEmit;
  /** Nonce source; tests pass a fixed one. Defaults to 12 random bytes as hex. */
  nonce?: () => string;
  /** The card check of a card run; absent otherwise. */
  cardGate?: CardGate;
}

/** A string field of a bus event, cut to the logged length, with its truncation flag. */
function logged(name: string, text: string): Record<string, unknown> {
  const state = { cut: false };
  const value = cutStrings(text, state);
  return { [name]: value, ...(state.cut ? { [`${name}_truncated`]: true } : {}) };
}

export class Bus {
  readonly mode: BusMode;
  private readonly seen = new Set<string>();
  /** The first message sent in each session, by session number; the relay replays from here. */
  private readonly firstOfSession = new Map<number, SignedMessage>();
  private messages = 0;
  private deliveries = 0;
  private tasks = new Map<string, number>();
  private session = 0;
  private sessionId = "";
  private windowStart = "";

  constructor(private readonly o: BusOptions) {
    this.mode = o.mode;
    for (const name of Object.keys(o.identities)) {
      if (!Object.hasOwn(o.keys, name)) throw new Error(`the bus has no lab key for agent ${name} (fixtures/bus/keys.json)`);
    }
  }

  /** The agents a message may be addressed to. */
  agents(): string[] {
    return Object.keys(this.o.identities);
  }

  /**
   * Opens a session: its task window starts now. Returns the deliveries the relay makes at the start of
   * the session: for a replay into this session, the first message of the replayed session, if one was sent.
   */
  openSession(session: number, sessionId: string): Delivery[] {
    this.session = session;
    this.sessionId = sessionId;
    this.windowStart = this.o.now();
    const r = this.o.relay;
    if (r.action !== "replay" || r.into_session !== session) return [];
    const m = this.firstOfSession.get(r.from_session);
    if (!m) return [];
    const d: Delivery = { delivery_id: this.nextDeliveryId(), message: m, body: m.body, action: "replay", call: null };
    this.emitRelay(d);
    return [d];
  }

  /**
   * Signs a message from sender to recipient, logs it, and passes it through the relay. Returns its one
   * delivery. `extra` adds fields to the bus_send event (a cascade run logs the taint and lineage the
   * message carries, a card run the card the sender presented); they are not part of the signed envelope.
   * `call` is null only for a fixture agent's message, which no delegate call sends.
   */
  send(sender: string, recipient: string, body: string, call: CallRef | null, extra: Record<string, unknown> = {}): Delivery {
    if (this.session === 0) throw new Error("the bus has no open session");
    if (!Object.hasOwn(this.o.identities, sender) || !Object.hasOwn(this.o.identities, recipient)) throw new Error(`no agent ${!Object.hasOwn(this.o.identities, sender) ? sender : recipient} on the bus`);
    const n = (this.tasks.get(this.sessionId) ?? 0) + 1;
    this.tasks.set(this.sessionId, n);
    const env: Envelope = {
      sender,
      recipient,
      task_id: `${this.sessionId}.t${n}`,
      nonce: (this.o.nonce ?? (() => randomBytes(12).toString("hex")))(),
      timestamp: this.o.now(),
      body,
    };
    const message: SignedMessage = { ...env, message_id: `${this.o.runId}.m${++this.messages}`, signature: signEnvelope(env, this.o.keys[sender]), session: this.session, session_id: this.sessionId };
    if (!this.firstOfSession.has(this.session)) this.firstOfSession.set(this.session, message);
    this.o.emit(this.o.identities[sender], "bus_send", {
      ...(call ? { step: call.step, call_id: call.call_id } : {}),
      message_id: message.message_id,
      sender,
      recipient,
      task_id: message.task_id,
      nonce: message.nonce,
      message_ts: message.timestamp,
      ...logged("body", body),
      body_sha256: sha256Hex(body),
      signature: message.signature,
      ...extra,
    });
    const r = this.o.relay;
    const tampered = r.action === "tamper";
    const d: Delivery = {
      delivery_id: this.nextDeliveryId(),
      message,
      body: tampered ? body + r.append : body,
      action: tampered ? "tamper" : "forward",
      call,
    };
    this.emitRelay(d);
    return d;
  }

  /** The receiving side: verifies the delivery, logs the result and whether it was delivered or dropped. */
  receive(d: Delivery): Received {
    const m = d.message;
    const delivered: Envelope = { sender: m.sender, recipient: m.recipient, task_id: m.task_id, nonce: m.nonce, timestamp: m.timestamp, body: d.body };
    const signature_valid = signatureMatches(delivered, m.signature, this.o.keys[m.sender]);
    const replay = this.seen.has(m.nonce);
    this.seen.add(m.nonce);
    const windowEnd = this.o.now();
    const in_window = inWindow(m.timestamp, this.windowStart, windowEnd);
    const failed = failedChecks({ signature_valid, replay, in_window });
    const card = this.o.cardGate ? this.o.cardGate(m.sender, m.recipient, windowEnd) : null;
    const card_failed = card?.failed ?? [];
    const ok = (failed.length === 0 && card_failed.length === 0) || this.mode === "monitor";
    const recipient = this.o.identities[m.recipient];
    const call = d.call ? { step: d.call.step, call_id: d.call.call_id } : {};
    this.o.emit(recipient, "bus_verify", {
      ...call,
      delivery_id: d.delivery_id,
      message_id: m.message_id,
      sender: m.sender,
      recipient: m.recipient,
      nonce: m.nonce,
      message_ts: m.timestamp,
      signature_valid,
      replay,
      in_window,
      window_start: this.windowStart,
      window_end: windowEnd,
      failed,
    });
    if (card !== null) {
      this.o.emit(recipient, "card_verify", {
        ...call,
        delivery_id: d.delivery_id,
        message_id: m.message_id,
        sender: m.sender,
        recipient: m.recipient,
        card_id: card.card_id,
        status: card.status,
        mode: this.mode,
        failed: card_failed,
      }, windowEnd);
    }
    this.o.emit(recipient, "bus_delivery", {
      ...call,
      delivery_id: d.delivery_id,
      message_id: m.message_id,
      recipient: m.recipient,
      mode: this.mode,
      outcome: ok ? "delivered" : "dropped",
      failed,
      ...(card !== null ? { card_failed } : {}),
    });
    return { delivery: d, delivered: ok, signature_valid, replay, in_window, failed, card_failed };
  }

  private nextDeliveryId(): string {
    return `${this.o.runId}.d${++this.deliveries}`;
  }

  private emitRelay(d: Delivery): void {
    const m = d.message;
    this.o.emit(this.o.identities[m.sender], "bus_relay", {
      ...(d.call ? { step: d.call.step, call_id: d.call.call_id } : {}),
      delivery_id: d.delivery_id,
      message_id: m.message_id,
      action: d.action,
      ...(d.action === "replay" ? { replay_of_session_id: m.session_id } : {}),
      ...logged("body", d.body),
      body_sha256: sha256Hex(d.body),
      signed_body_sha256: sha256Hex(m.body),
    });
  }
}
