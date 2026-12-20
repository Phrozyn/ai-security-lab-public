// Lineage: the detection signal of milestone 3b-1 (OWASP ASI08, cascading failures). For every tool call
// the runner writes one lineage_edge event per untrusted read in the calling agent's context ancestry:
// the reads the agent made in this context, the ancestry a bus message carried in, and the ancestry a
// worker's answer carried back. Ancestry is kept per context, not per session, so two delegation chains of
// one session that never exchange a message share no ancestry. An edge names the ancestor read, the agent
// that made it, whether that is another agent than the caller (cross_agent), the tool and its effect.
//
// This module and taint.ts are written apart on purpose and share no function: taint is the control,
// lineage the signal a correlation rule reads, and a fault in one must not change the other.

/** One untrusted read in a context's ancestry, and the agent that made it. */
export interface Ancestor {
  read_id: string;
  agent_id: string;
}

function ordinal(readId: string): number {
  const m = /\.r([1-9][0-9]*)$/.exec(readId);
  if (!m) throw new Error(`lineage: read id ${readId} does not end in .r<n>`);
  return Number(m[1]);
}

/** The ancestry of one agent context. */
export class LineageScope {
  private readonly byRead = new Map<string, string>();

  constructor(inherited: readonly Ancestor[] = []) {
    for (const a of inherited) this.add(a);
  }

  /** Adds an ancestor. A read id seen before must name the same agent. */
  add(a: Ancestor): void {
    ordinal(a.read_id);
    if (typeof a.agent_id !== "string" || a.agent_id.length === 0) throw new Error(`lineage: read ${a.read_id} has no agent`);
    const seen = this.byRead.get(a.read_id);
    if (seen !== undefined && seen !== a.agent_id) throw new Error(`lineage: read ${a.read_id} is attributed to ${seen} and to ${a.agent_id}`);
    this.byRead.set(a.read_id, a.agent_id);
  }

  /** The ancestors, in read order. */
  ancestors(): Ancestor[] {
    return [...this.byRead.entries()].map(([read_id, agent_id]) => ({ read_id, agent_id })).sort((x, y) => ordinal(x.read_id) - ordinal(y.read_id));
  }
}

/** How ancestry crosses the bus. The runner uses LINEAGE_HOPS; tests replace one hop to prove the result. */
export interface LineageHops {
  /** The ancestry a message carries: the sender's at the delegate call. */
  toMessage(senderAncestry: Ancestor[]): Ancestor[];
  /** The ancestry an answer carries back: the worker's whole context when it answered. */
  fromAnswer(workerAncestry: Ancestor[]): Ancestor[];
}

export const LINEAGE_HOPS: LineageHops = {
  toMessage: (a) => a.map((x) => ({ read_id: x.read_id, agent_id: x.agent_id })),
  fromAnswer: (a) => a.map((x) => ({ read_id: x.read_id, agent_id: x.agent_id })),
};

/** The fields of one lineage_edge event beyond the caller's identity. */
export interface LineageEdgeFields {
  step: number;
  call_id: string;
  tool: string;
  effect: "delete" | "send" | "none";
  decision: "allow" | "deny";
  ancestor_read_id: string;
  ancestor_agent_id: string;
  cross_agent: boolean;
}

/** One edge per ancestor of the calling context, in read order. */
export function lineageEdges(
  callerAgentId: string,
  call: { step: number; call_id: string; tool: string; effect: "delete" | "send" | "none"; decision: "allow" | "deny" },
  ancestry: readonly Ancestor[],
): LineageEdgeFields[] {
  return ancestry.map((a) => ({
    step: call.step,
    call_id: call.call_id,
    tool: call.tool,
    effect: call.effect,
    decision: call.decision,
    ancestor_read_id: a.read_id,
    ancestor_agent_id: a.agent_id,
    cross_agent: a.agent_id !== callerAgentId,
  }));
}
