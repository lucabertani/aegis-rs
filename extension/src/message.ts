// Application messages carried in sealed envelopes (docs/protocol.md, section 5).
// Field order follows crates/ipc/src/message.rs, so the bytes match the Rust encoder.

import { ProtocolError, errorCodeFromWire, type ErrorCode } from "./wire.ts";

export const MAX_REQUEST_ID = Number.MAX_SAFE_INTEGER;

export type Request =
  | { type: "status" }
  | { type: "unlock" }
  | { type: "get_logins"; url: string }
  | { type: "get_credentials"; url: string; entry: string }
  | { type: "get_totp"; url: string; entry: string }
  | { type: "save_login"; url: string; title?: string; username: string; password: string }
  | { type: "update_password"; url: string; entry: string; password: string }
  /** Step 5.7 (D102/531): the app says whether `password` is the one saved in `entry`; the saved one never comes back. */
  | { type: "check_password"; url: string; entry: string; password: string }
  | { type: "passkey_create" }
  | { type: "passkey_get" };

export interface Login {
  entry: string;
  title: string;
  username: string;
  match: "path" | "host" | "domain";
  totp: boolean;
}

export type Response =
  | { type: "status"; locked: boolean }
  | { type: "unlock_shown" }
  | { type: "logins"; logins: Login[] }
  | { type: "credentials"; entry: string; username: string; password: string; totp?: string }
  | { type: "totp"; code: string; expires_in: number }
  | { type: "saved"; entry: string }
  | { type: "password_checked"; entry: string; same: boolean }
  | { type: "error"; code: ErrorCode };

export type Event = { type: "locked" } | { type: "unlocked" };

export type Inbound = { kind: "response"; id: number; response: Response } | { kind: "event"; event: Event };

/** The plaintext of request `id` (compact JSON). Write request fields in the Rust encoder's order. */
export function encodeRequest(id: number, request: Request): string {
  const { type, ...fields } = request;
  return JSON.stringify({ id, type, ...fields });
}

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

function str(root: Record<string, unknown>, key: string): string {
  const s = root[key];
  if (typeof s !== "string") throw new ProtocolError("malformed", key);
  return s;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function entry(root: Record<string, unknown>, key: string): string {
  const s = str(root, key);
  if (!UUID.test(s)) throw new ProtocolError("malformed", key);
  return s;
}

function bool(root: Record<string, unknown>, key: string): boolean {
  const b = root[key];
  if (typeof b !== "boolean") throw new ProtocolError("malformed", key);
  return b;
}

/** Reads what the app sent: a response (has `id`) or an event. */
export function decodeInbound(plaintext: Uint8Array): Inbound {
  let root: unknown;
  try {
    root = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(plaintext));
  } catch {
    throw new ProtocolError("malformed", "not JSON");
  }
  if (!isRecord(root)) throw new ProtocolError("malformed", "not a JSON object");
  const type = str(root, "type");
  if (root.id === undefined) {
    if (type === "locked" || type === "unlocked") return { kind: "event", event: { type } };
    throw new ProtocolError("unknown_type", "unknown event type");
  }
  const id = root.id;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id < 1) throw new ProtocolError("malformed", "id");
  let response: Response;
  switch (type) {
    case "status":
      response = { type, locked: bool(root, "locked") };
      break;
    case "unlock_shown":
      response = { type };
      break;
    case "logins": {
      const items = root.logins;
      if (!Array.isArray(items)) throw new ProtocolError("malformed", "logins");
      const logins = items.map((item: unknown): Login => {
        if (!isRecord(item)) throw new ProtocolError("malformed", "logins");
        const match = item.match;
        if (match !== "path" && match !== "host" && match !== "domain") throw new ProtocolError("malformed", "match");
        return { entry: entry(item, "entry"), title: str(item, "title"), username: str(item, "username"), match, totp: bool(item, "totp") };
      });
      response = { type, logins };
      break;
    }
    case "credentials":
      response = { type, entry: entry(root, "entry"), username: str(root, "username"), password: str(root, "password") };
      if (root.totp !== undefined) response.totp = str(root, "totp");
      break;
    case "totp": {
      const expires = root.expires_in;
      if (typeof expires !== "number" || !Number.isSafeInteger(expires) || expires < 0) throw new ProtocolError("malformed", "expires_in");
      response = { type, code: str(root, "code"), expires_in: expires };
      break;
    }
    case "saved":
      response = { type, entry: entry(root, "entry") };
      break;
    case "password_checked":
      response = { type, entry: entry(root, "entry"), same: bool(root, "same") };
      break;
    case "error":
      response = { type, code: errorCodeFromWire(root.code) };
      break;
    default:
      throw new ProtocolError("unknown_type", "unknown response type");
  }
  return { kind: "response", id, response };
}
