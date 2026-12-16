// An in-memory MCP transport: the client and the server live in the same process and exchange
// JSON-RPC messages as text, with no socket, pipe or subprocess. Every message is serialised and
// parsed again on the way, so each side sees only what crossed the wire, and an observer sees
// every message in both directions (the agent writes each one to the event log).
import { messageKind, parseMessage, type McpMessage } from "./jsonrpc.ts";

export type Direction = "client_to_server" | "server_to_client";

export interface McpEndpoint {
  /** Handles one message from the client. Returns the response to a request, or null for a notification. */
  handle(message: McpMessage): McpMessage | null;
}

export type Observer = (direction: Direction, message: McpMessage) => void;

export class InMemoryTransport {
  constructor(
    private readonly server: McpEndpoint,
    private readonly observe: Observer,
  ) {}

  /** Sends one client message. Returns the server's response to a request, or null for a notification. */
  send(message: McpMessage): McpMessage | null {
    const sent = parseMessage(JSON.stringify(message));
    this.observe("client_to_server", sent);
    const reply = this.server.handle(sent);
    const kind = messageKind(sent);
    if (kind === "notification") {
      if (reply !== null) throw new Error(`the server answered the notification ${(sent as { method: string }).method}`);
      return null;
    }
    if (kind !== "request") throw new Error(`the client may send only requests and notifications, not a ${kind}`);
    if (reply === null) throw new Error(`the server sent no response to request ${(sent as { id: number }).id}`);
    const received = parseMessage(JSON.stringify(reply));
    // Observed before the checks below, so a wrong answer is in the log when the send throws.
    this.observe("server_to_client", received);
    const replyKind = messageKind(received);
    if (replyKind !== "response" && replyKind !== "error") throw new Error(`the server answered a request with a ${replyKind}`);
    if ((received as { id: number | null }).id !== (sent as { id: number }).id) {
      throw new Error(`the server answered request ${(sent as { id: number }).id} with id ${JSON.stringify((received as { id: unknown }).id)}`);
    }
    return received;
  }
}
