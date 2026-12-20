// Application messages carried in sealed envelopes (docs/protocol.md, section 5).
// Field order follows crates/ipc/src/message.rs, so the bytes match the Rust encoder.

import { fromBase64, type Bytes } from "./bytes.ts";
import { ProtocolError, errorCodeFromWire, type ErrorCode } from "./wire.ts";

export const MAX_REQUEST_ID = Number.MAX_SAFE_INTEGER;

export type Request =
  | { type: "status" }
  | { type: "unlock" }
  | { type: "get_logins"; url: string }
  | { type: "get_credentials"; url: string; entry: string }
  | { type: "get_totp"; url: string; entry: string }
  /** `group` (step 6.20, D137): the group the entry goes to, one of `get_groups`; absent: the database's default. */
  | { type: "save_login"; url: string; title?: string; username: string; password: string; group?: string }
  /** Step 6.20 (D137): the groups a saved login can go to, and the database's default one. */
  | { type: "get_groups" }
  | { type: "update_password"; url: string; entry: string; password: string }
  /** Step 5.7 (D102/531): the app says whether `password` is the one saved in `entry`; the saved one never comes back. */
  | { type: "check_password"; url: string; entry: string; password: string }
  /** D151: a new password from the app's generator (a new account, a password change); no URL, nothing of the database. */
  | { type: "generate_password" }
  | PasskeyCreateRequest
  | PasskeyGetRequest;

/** WebAuthn's `userVerification` (docs/protocol.md §5.2). */
export type UserVerification = "required" | "preferred" | "discouraged";

/**
 * `passkey_create` (step 7.2, sent since step 7.3). Binary fields are standard base64; `algorithms` are COSE
 * identifiers as canonical decimal strings. Build it with the fields in this order: it is the Rust encoder's.
 */
export interface PasskeyCreateRequest {
  type: "passkey_create";
  url: string;
  rp_id?: string;
  rp_name: string;
  user_id: string;
  user_name: string;
  challenge: string;
  algorithms: string[];
  exclude: string[];
  user_verification: UserVerification;
  cross_origin: boolean;
}

/** `passkey_get`: `allow` empty means any passkey of the rp id (discoverable credentials). */
export interface PasskeyGetRequest {
  type: "passkey_get";
  url: string;
  rp_id?: string;
  challenge: string;
  allow: string[];
  user_verification: UserVerification;
  cross_origin: boolean;
}

/** `passkey_created`: the bytes of the new credential, as the app built them (clientDataJSON included). */
export interface PasskeyCreated {
  type: "passkey_created";
  credential_id: Bytes;
  client_data_json: Bytes;
  authenticator_data: Bytes;
  attestation_object: Bytes;
  public_key: Bytes;
  algorithm: number;
}

/** `passkey_asserted`: the assertion; `user_handle` absent when the passkey has none. */
export interface PasskeyAsserted {
  type: "passkey_asserted";
  credential_id: Bytes;
  client_data_json: Bytes;
  authenticator_data: Bytes;
  signature: Bytes;
  user_handle?: Bytes;
}

/** Longest credential id (WebAuthn: 1023 bytes), user handle (64) and other binary field of a passkey response. */
export const MAX_CREDENTIAL_ID_LEN = 1023;
export const MAX_USER_HANDLE_LEN = 64;
const MAX_PASSKEY_FIELD = 64 * 1024;

export interface Login {
  entry: string;
  title: string;
  username: string;
  match: "path" | "host" | "domain";
  totp: boolean;
}

/** A group of `groups`: its UUID and its path from the root ("Mail/Work"; the root is shown by its name). */
export interface GroupInfo {
  group: string;
  path: string;
}

export type Response =
  | { type: "status"; locked: boolean }
  | { type: "groups"; groups: GroupInfo[]; default: string }
  | { type: "unlock_shown" }
  | { type: "logins"; logins: Login[] }
  | { type: "credentials"; entry: string; username: string; password: string; totp?: string }
  | { type: "totp"; code: string; expires_in: number }
  | { type: "saved"; entry: string }
  | { type: "password_checked"; entry: string; same: boolean }
  | { type: "generated"; password: string }
  | PasskeyCreated
  | PasskeyAsserted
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

/** A non-empty canonical base64 field of at most `max` bytes. */
function binary(root: Record<string, unknown>, key: string, max: number): Bytes {
  const s = root[key];
  const out = typeof s === "string" ? fromBase64(s) : null;
  if (out === null || out.length === 0) throw new ProtocolError("malformed", key);
  if (out.length > max) throw new ProtocolError("too_large", key);
  return out;
}

/** A COSE algorithm identifier: a decimal integer in canonical form (`"-7"`, never `"-07"` or `"+7"`). */
export function coseAlgorithm(s: unknown): number | null {
  if (typeof s !== "string" || !/^-?(0|[1-9][0-9]{0,15})$/.test(s) || s === "-0") return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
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
    case "groups": {
      const items = root.groups;
      if (!Array.isArray(items)) throw new ProtocolError("malformed", "groups");
      const groups = items.map((item: unknown): GroupInfo => {
        if (!isRecord(item)) throw new ProtocolError("malformed", "groups");
        return { group: entry(item, "group"), path: str(item, "path") };
      });
      response = { type, groups, default: entry(root, "default") };
      break;
    }
    case "password_checked":
      response = { type, entry: entry(root, "entry"), same: bool(root, "same") };
      break;
    case "generated":
      response = { type, password: str(root, "password") };
      break;
    case "passkey_created": {
      const algorithm = coseAlgorithm(root.algorithm);
      if (algorithm === null) throw new ProtocolError("malformed", "algorithm");
      response = {
        type,
        credential_id: binary(root, "credential_id", MAX_CREDENTIAL_ID_LEN),
        client_data_json: binary(root, "client_data_json", MAX_PASSKEY_FIELD),
        authenticator_data: binary(root, "authenticator_data", MAX_PASSKEY_FIELD),
        attestation_object: binary(root, "attestation_object", MAX_PASSKEY_FIELD),
        public_key: binary(root, "public_key", MAX_PASSKEY_FIELD),
        algorithm,
      };
      break;
    }
    case "passkey_asserted":
      response = {
        type,
        credential_id: binary(root, "credential_id", MAX_CREDENTIAL_ID_LEN),
        client_data_json: binary(root, "client_data_json", MAX_PASSKEY_FIELD),
        authenticator_data: binary(root, "authenticator_data", MAX_PASSKEY_FIELD),
        signature: binary(root, "signature", MAX_PASSKEY_FIELD),
      };
      if (root.user_handle !== undefined) response.user_handle = binary(root, "user_handle", MAX_USER_HANDLE_LEN);
      break;
    case "error":
      response = { type, code: errorCodeFromWire(root.code) };
      break;
    default:
      throw new ProtocolError("unknown_type", "unknown response type");
  }
  return { kind: "response", id, response };
}
