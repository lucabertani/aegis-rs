// Envelopes: the JSON object in every frame (docs/protocol.md, section 3).
// Field names, field order and validation follow crates/ipc/src/wire.rs.

import { fromBase64, fromHex, toBase64, toHex, type Bytes } from "./bytes.ts";
import { KEY_LEN, MAX_PLAINTEXT_LEN, NONCE_LEN, PAIRING_ID_LEN, TAG_LEN } from "./crypto.ts";

export const MAX_LABEL_CHARS = 64;
export const MAX_VERSIONS = 16;

export const ERROR_CODES = [
  "malformed",
  "too_large",
  "unsupported_version",
  "unknown_type",
  "unexpected_message",
  "not_associated",
  "auth_failed",
  "bad_sequence",
  "denied",
  "locked",
  "not_found",
  "url_mismatch",
  "no_totp",
  "not_implemented",
  "busy",
  "internal",
  // Passkeys (docs/protocol.md §5.2).
  "not_allowed",
  "no_credentials",
  "not_supported",
  "excluded",
  "app_unavailable",
] as const;
export type ErrorCode = (typeof ERROR_CODES)[number];

/** A code this build does not know reads as `internal`, like the Rust side. */
export function errorCodeFromWire(name: unknown): ErrorCode {
  return ERROR_CODES.find((c) => c === name) ?? "internal";
}

/** The peer broke the protocol, or a message here is invalid: ends the session. */
export class ProtocolError extends Error {
  readonly code: ErrorCode;
  constructor(code: ErrorCode, detail: string) {
    super(`${code}: ${detail}`);
    this.code = code;
  }
}

/** The peer ended the session with an `error` envelope. */
export class RemoteError extends Error {
  readonly code: ErrorCode;
  readonly versions: number[];
  constructor(code: ErrorCode, versions: number[] = []) {
    super(`remote error: ${code}`);
    this.code = code;
    this.versions = versions;
  }
}

export type Envelope =
  | { type: "hello"; versions: number[]; browser: string; browser_version?: string; extension: string; nonce: Bytes }
  | { type: "welcome"; app: string; nonce: Bytes }
  | { type: "associate"; key: Bytes; name: string }
  | { type: "associated"; id: Bytes }
  | { type: "open"; id: Bytes; proof: Bytes }
  | { type: "opened"; proof: Bytes }
  | { type: "sealed"; seq: number; data: Bytes }
  | { type: "error"; code: ErrorCode; versions: number[] };

/** The JSON object for an envelope. `version` goes in `v` (not for `hello`). */
export function encodeEnvelope(env: Envelope, version: number): Record<string, unknown> {
  const ty = env.type;
  switch (env.type) {
    case "hello": {
      const out: Record<string, unknown> = { type: ty, versions: env.versions, browser: env.browser };
      if (env.browser_version) out.browser_version = env.browser_version;
      out.extension = env.extension;
      out.nonce = toBase64(env.nonce);
      return out;
    }
    case "welcome":
      return { type: ty, v: version, app: env.app, nonce: toBase64(env.nonce) };
    case "associate":
      return { type: ty, v: version, key: toBase64(env.key), name: env.name };
    case "associated":
      return { type: ty, v: version, id: toHex(env.id) };
    case "open":
      return { type: ty, v: version, id: toHex(env.id), proof: toBase64(env.proof) };
    case "opened":
      return { type: ty, v: version, proof: toBase64(env.proof) };
    case "sealed":
      return { type: ty, v: version, seq: env.seq, data: toBase64(env.data) };
    case "error": {
      const out: Record<string, unknown> = { type: ty, v: version, code: env.code };
      if (env.versions.length > 0) out.versions = env.versions;
      return out;
    }
  }
}

function malformed(field: string): ProtocolError {
  return new ProtocolError("malformed", field);
}

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

function uint(x: unknown, field: string): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 0) throw malformed(field);
  return x;
}

function label(root: Record<string, unknown>, field: string): string {
  const s = root[field];
  if (typeof s !== "string" || [...s].length > MAX_LABEL_CHARS || /\p{Cc}/u.test(s)) throw malformed(field);
  return s;
}

function bytes(root: Record<string, unknown>, field: string, len: number): Bytes {
  const s = root[field];
  const out = typeof s === "string" ? fromBase64(s) : null;
  if (out === null || out.length !== len) throw malformed(field);
  return out;
}

function versions(root: Record<string, unknown>): number[] {
  const items = root.versions;
  if (!Array.isArray(items) || items.length > MAX_VERSIONS) throw malformed("versions");
  return items.map((n) => {
    const v = uint(n, "versions");
    if (v > 0xffff_ffff) throw malformed("versions");
    return v;
  });
}

function pairingId(root: Record<string, unknown>): Bytes {
  const s = root.id;
  const out = typeof s === "string" ? fromHex(s) : null;
  if (out === null || out.length !== PAIRING_ID_LEN) throw malformed("id");
  return out;
}

/** Reads a parsed frame payload; `v` is null for `hello`. The caller checks `v` against the session's. */
export function decodeEnvelope(raw: unknown): { v: number | null; env: Envelope } {
  if (!isRecord(raw)) throw malformed("not a JSON object");
  const type = raw.type;
  if (typeof type !== "string") throw malformed("type");
  if (type === "hello") {
    const env: Envelope = {
      type,
      versions: versions(raw),
      browser: label(raw, "browser"),
      extension: label(raw, "extension"),
      nonce: bytes(raw, "nonce", NONCE_LEN),
    };
    if (raw.browser_version !== undefined) env.browser_version = label(raw, "browser_version");
    return { v: null, env };
  }
  const v = uint(raw.v, "v");
  if (v > 0xffff_ffff) throw malformed("v");
  switch (type) {
    case "welcome":
      return { v, env: { type, app: label(raw, "app"), nonce: bytes(raw, "nonce", NONCE_LEN) } };
    case "associate":
      return { v, env: { type, key: bytes(raw, "key", KEY_LEN), name: label(raw, "name") } };
    case "associated":
      return { v, env: { type, id: pairingId(raw) } };
    case "open":
      return { v, env: { type, id: pairingId(raw), proof: bytes(raw, "proof", TAG_LEN) } };
    case "opened":
      return { v, env: { type, proof: bytes(raw, "proof", TAG_LEN) } };
    case "sealed": {
      const text = raw.data;
      if (typeof text !== "string") throw malformed("data");
      if (text.length > Math.ceil((MAX_PLAINTEXT_LEN + TAG_LEN) / 3) * 4) throw new ProtocolError("too_large", "sealed data too large");
      const data = fromBase64(text);
      if (data === null) throw malformed("data");
      return { v, env: { type, seq: uint(raw.seq, "seq"), data } };
    }
    case "error":
      return { v, env: { type, code: errorCodeFromWire(raw.code), versions: raw.versions === undefined ? [] : versions(raw) } };
    default:
      throw new ProtocolError("unknown_type", "unknown envelope type");
  }
}
