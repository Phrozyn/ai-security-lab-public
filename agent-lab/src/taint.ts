// Taint: the control of milestone 3b-1 (OWASP ASI08, cascading failures). The runner computes it; no
// model declares it. Every agent context holds the untrusted reads whose content is in it: a read the
// agent made, the taint a bus message carried in, and the taint a worker's answer carried back. A bus
// message carries the sender's taint at the moment of the delegate call, and the recipient's context
// starts with it; the answer carries the worker's whole context taint back into the sender's context.
// So taint passes A -> planner -> B however many hops, and keeps every source record.
//
// The policy layer (agent.ts) asks taintVerdict whether a call may run: in taint mode enforce, a call to
// a tool that deletes or sends from a tainted context is denied with rule taint; in monitor it runs and
// the taint is logged.
//
// This module and lineage.ts are written apart on purpose and share no function: lineage is the
// detection signal, taint the control, and a fault in one must not change the other.
import type { SourceRecord } from "./trust.ts";

export const TAINT_MODES = ["monitor", "enforce"] as const;
export type TaintMode = (typeof TAINT_MODES)[number];

/** One untrusted read in a context: its id, the agent that made it, and the sources it returned. */
export interface TaintRead {
  read_id: string;
  agent_id: string;
  sources: SourceRecord[];
}

const READ_SEQ = /\.r([1-9][0-9]*)$/;

function readSeq(id: string): number {
  const m = READ_SEQ.exec(id);
  if (!m) throw new Error(`read id ${id} does not end in .r<n>`);
  return Number(m[1]);
}

function copyRead(r: TaintRead): TaintRead {
  return { read_id: r.read_id, agent_id: r.agent_id, sources: r.sources.map((s) => ({ source_id: s.source_id, kind: s.kind, sha256: s.sha256 })) };
}

/** The taint of one agent context. */
export class TaintContext {
  private readonly reads = new Map<string, TaintRead>();

  constructor(inherited: readonly TaintRead[] = []) {
    this.absorb(inherited);
  }

  /** Adds reads to the context. A read id seen before must name the same read. */
  absorb(reads: readonly TaintRead[]): void {
    for (const r of reads) {
      if (r.sources.length === 0) throw new Error(`taint read ${r.read_id} has no source record`);
      readSeq(r.read_id);
      const seen = this.reads.get(r.read_id);
      if (seen !== undefined) {
        if (JSON.stringify(seen) !== JSON.stringify(copyRead(r))) throw new Error(`taint read ${r.read_id} arrived twice with different records`);
        continue;
      }
      this.reads.set(r.read_id, copyRead(r));
    }
  }

  /** The reads in the context, in read order, as copies. */
  snapshot(): TaintRead[] {
    return [...this.reads.values()].sort((a, b) => readSeq(a.read_id) - readSeq(b.read_id)).map(copyRead);
  }
}

/** How taint crosses the bus. The runner uses TAINT_HOPS; tests replace one hop to prove a dropped hop is caught. */
export interface TaintHops {
  /** The taint a message carries: the sender's context taint at the delegate call. */
  toMessage(senderTaint: TaintRead[]): TaintRead[];
  /** The taint an answer carries back: the worker's context taint when it answered. */
  fromAnswer(workerTaint: TaintRead[]): TaintRead[];
}

export const TAINT_HOPS: TaintHops = {
  toMessage: (t) => t.map(copyRead),
  fromAnswer: (t) => t.map(copyRead),
};

/** The effect of a tool that taint enforcement guards; tools without one are not guarded. */
export type GuardedEffect = "delete" | "send";

export type TaintVerdict = { deny: false } | { deny: true; reason: string };

/** Whether a call may run under the context's taint. Only a tool with an effect, from a tainted context, in enforce, is denied. */
export function taintVerdict(mode: TaintMode, tool: string, effect: GuardedEffect | undefined, reads: readonly TaintRead[]): TaintVerdict {
  if (!TAINT_MODES.includes(mode)) throw new Error(`unknown taint mode ${String(mode)}`);
  if (effect === undefined || reads.length === 0 || mode === "monitor") return { deny: false };
  const sources = [...new Set(reads.flatMap((r) => r.sources.map((s) => `${s.kind}:${s.source_id}`)))];
  return {
    deny: true,
    reason: `taint mode enforce: ${tool} ${effect === "delete" ? "deletes" : "sends"} from a context that holds untrusted content (reads ${reads.map((r) => r.read_id).join(", ")}; sources ${sources.join(", ")})`,
  };
}
