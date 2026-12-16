// JSON-RPC 2.0 messages as the Model Context Protocol uses them. Every message that crosses the
// in-memory transport is parsed here from its wire text; a message of any other shape throws.
// This module has no file, process or network access.

export class McpProtocolError extends Error {}

export interface McpRequest {
  jsonrpc: "2.0";
  id: number;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpNotification {
  jsonrpc: "2.0";
  method: string;
  params?: Record<string, unknown>;
}

export interface McpResult {
  jsonrpc: "2.0";
  id: number;
  result: Record<string, unknown>;
}

export interface McpErrorResponse {
  jsonrpc: "2.0";
  id: number | null;
  error: { code: number; message: string; data?: unknown };
}

export type McpMessage = McpRequest | McpNotification | McpResult | McpErrorResponse;
export type MessageKind = "request" | "notification" | "response" | "error";

/** JSON-RPC 2.0 error codes the lab server uses. */
export const ERR_INVALID_REQUEST = -32600;
export const ERR_METHOD_NOT_FOUND = -32601;
export const ERR_INVALID_PARAMS = -32602;

export function isPlainObject(v: unknown): v is Record<string, any> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

const fail = (msg: string): never => {
  throw new McpProtocolError(msg);
};

function onlyKeys(o: Record<string, unknown>, allowed: string[], what: string): void {
  for (const k of Object.keys(o)) if (!allowed.includes(k)) fail(`${what}: unexpected member "${k}"`);
}

/** The kind of a message that checkMessage has accepted. */
export function messageKind(m: McpMessage): MessageKind {
  if ("method" in m) return "id" in m ? "request" : "notification";
  return "error" in m ? "error" : "response";
}

/**
 * Checks one decoded JSON-RPC 2.0 message and returns it typed. The lab client numbers its
 * requests with integers, so an id must be an integer (or null on an error response, as JSON-RPC
 * allows when the request id could not be read).
 */
export function checkMessage(v: unknown): McpMessage {
  if (!isPlainObject(v)) return fail("a JSON-RPC message must be an object");
  if (v.jsonrpc !== "2.0") fail(`jsonrpc must be "2.0", got ${JSON.stringify(v.jsonrpc)}`);
  const hasId = Object.hasOwn(v, "id");
  if (Object.hasOwn(v, "method")) {
    if (typeof v.method !== "string" || v.method.length === 0) fail("method must be a non-empty string");
    if (Object.hasOwn(v, "params") && !isPlainObject(v.params)) fail(`${v.method}: params must be an object`);
    if (hasId) {
      if (!Number.isInteger(v.id)) fail(`${v.method}: a request id must be an integer`);
      onlyKeys(v, ["jsonrpc", "id", "method", "params"], `request ${v.method}`);
    } else {
      onlyKeys(v, ["jsonrpc", "method", "params"], `notification ${v.method}`);
    }
    return v as McpMessage;
  }
  if (!hasId) return fail("a message without a method must be a response with an id");
  if (Object.hasOwn(v, "result") === Object.hasOwn(v, "error")) fail("a response holds exactly one of result and error");
  if (Object.hasOwn(v, "result")) {
    if (!Number.isInteger(v.id)) fail("a response id must be an integer");
    if (!isPlainObject(v.result)) fail("result must be an object");
    onlyKeys(v, ["jsonrpc", "id", "result"], "response");
    return v as McpMessage;
  }
  if (v.id !== null && !Number.isInteger(v.id)) fail("an error response id must be an integer or null");
  const e = v.error;
  if (!isPlainObject(e)) return fail("error must be an object");
  if (!Number.isInteger(e.code)) fail("error.code must be an integer");
  if (typeof e.message !== "string") fail("error.message must be a string");
  onlyKeys(e, ["code", "message", "data"], "error");
  onlyKeys(v, ["jsonrpc", "id", "error"], "error response");
  return v as McpMessage;
}

/** Parses the wire text of one message. */
export function parseMessage(text: string): McpMessage {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return fail("message is not valid JSON");
  }
  return checkMessage(v);
}
