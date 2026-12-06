// Passkeys (step 7.3): the messages between the script in the page's main world (shim.ts), the content script
// that relays them (relay.ts) and the background (passkeys.ts).
//
// main world ──CustomEvent REQUEST_EVENT (JSON text)──▶ relay (isolated world, top frame)
//            ◀──CustomEvent REPLY_EVENT (JSON text)───        │ runtime.sendMessage {kind: "aegis.passkey"}
//                                                             ▼
//                                                  background: URL = sender.url, never the message's
//
// Nothing on this path is secret from the page: the options are the page's own, and the answer is the credential
// the page asked for, for its own origin (the app checks the rp id against the URL the BROWSER reports). A page
// that forges messages can only fool itself. Frames of other origins cannot dispatch events in this document, and
// the background serves only the top frame (D94/403).

import type { UserVerification } from "../message.ts";

export type { UserVerification };

/** Page → relay: `detail` is the JSON text of a `PageRequest`. */
export const REQUEST_EVENT = "aegis-passkey-request";
/** Relay → page: `detail` is the JSON text of a `PageReply`. */
export const REPLY_EVENT = "aegis-passkey-reply";

/** What `navigator.credentials.create({publicKey})` asks, reduced to what the app takes (docs/protocol.md §5.2). Binary: standard base64. */
export interface CreateOptions {
  rpId?: string;
  rpName: string;
  userId: string;
  userName: string;
  challenge: string;
  /** `pubKeyCredParams[].alg` of type `public-key`; empty = the WebAuthn default. */
  algorithms: number[];
  exclude: string[];
  userVerification: UserVerification;
  /** The page's `timeout` hint, in milliseconds. */
  timeout?: number;
}

/** What `navigator.credentials.get({publicKey})` asks. */
export interface GetOptions {
  rpId?: string;
  challenge: string;
  allow: string[];
  userVerification: UserVerification;
  timeout?: number;
}

/** Relay → background. */
export type PasskeyAsk = { kind: "aegis.passkey"; op: "create"; options: CreateOptions } | { kind: "aegis.passkey"; op: "get"; options: GetOptions };

/** The `DOMException` names the page may receive instead of a credential. */
export type ErrorName = "NotAllowedError" | "InvalidStateError";

/** Background → relay → page. */
export type PasskeyReply =
  | {
      state: "created";
      credentialId: string;
      clientDataJSON: string;
      authenticatorData: string;
      attestationObject: string;
      publicKey: string;
      algorithm: number;
    }
  | { state: "asserted"; credentialId: string; clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string | null }
  /** Aegis does not serve this request: the page's call goes to the browser's own authenticator. */
  | { state: "fallback" }
  | { state: "error"; name: ErrorName };

/** Relay → background: the page gave up (its `AbortSignal` fired) on the request in flight (D126). */
export type PasskeyCancel = { kind: "aegis.passkey.cancel" };

/** Page → relay. `cancel`: the page's `AbortSignal` fired; the answer, if any, is dropped. */
export type PageRequest = { id: number; op: "create"; options: CreateOptions } | { id: number; op: "get"; options: GetOptions } | { id: number; op: "cancel" };

/** Relay → page. `ack` is sent at once (synchronously): without it the page script knows nobody listens and falls back. */
export type PageReply = { id: number; ack: true } | { id: number; reply: PasskeyReply };

/** Limits of docs/protocol.md §5.2. */
export const LIMITS = {
  rpId: 253,
  /** Text fields (`rp_name`, `user_name`), in UTF-8 bytes. */
  text: 16 * 1024,
  userId: 64,
  challenge: 32 * 1024,
  credentialId: 1023,
  credentialList: 64,
  algorithms: 32,
} as const;

/** An rp id as the app takes it: lowercase ASCII (Punycode) labels, no trailing dot. */
export const RP_ID = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/** Bytes encoded by standard base64 (length only: the background decodes canonically). */
function b64Len(s: string): number {
  return (s.length / 4) * 3 - (s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0);
}

function b64(x: unknown, max: number): x is string {
  return typeof x === "string" && x.length > 0 && BASE64.test(x) && b64Len(x) <= max;
}

function utf8Len(s: string): number {
  return new TextEncoder().encode(s).length;
}

function text(x: unknown): x is string {
  return typeof x === "string" && utf8Len(x) <= LIMITS.text;
}

function idList(x: unknown): x is string[] {
  return Array.isArray(x) && x.length <= LIMITS.credentialList && x.every((id) => b64(id, LIMITS.credentialId));
}

function verification(x: unknown): x is UserVerification {
  return x === "required" || x === "preferred" || x === "discouraged";
}

function timeout(x: unknown): x is number | undefined {
  return x === undefined || (typeof x === "number" && Number.isFinite(x) && x >= 0);
}

function normalizeRpId(x: unknown): string | undefined | null {
  if (x === undefined) return undefined;
  if (typeof x !== "string") return null;
  const lower = x.toLowerCase();
  return RP_ID.test(lower) ? lower : null;
}

/** Strict reading of the options of a `create`: anything unexpected gives null. Unknown fields are dropped. */
export function parseCreateOptions(o: unknown): CreateOptions | null {
  if (!isRecord(o)) return null;
  const { rpId: id, rpName, userId, userName, challenge, algorithms, exclude, userVerification, timeout: t } = o;
  const normalizedId = normalizeRpId(id);
  if (normalizedId === null || !text(rpName) || !b64(userId, LIMITS.userId) || !text(userName) || !b64(challenge, LIMITS.challenge)) return null;
  if (!Array.isArray(algorithms) || algorithms.length > LIMITS.algorithms || !algorithms.every((a) => Number.isSafeInteger(a))) return null;
  if (!idList(exclude) || !verification(userVerification) || !timeout(t)) return null;
  const out: CreateOptions = { rpName, userId, userName, challenge, algorithms: [...(algorithms as number[])], exclude: [...exclude], userVerification };
  if (normalizedId !== undefined) out.rpId = normalizedId;
  if (t !== undefined) out.timeout = t;
  return out;
}

export function parseGetOptions(o: unknown): GetOptions | null {
  if (!isRecord(o)) return null;
  const { rpId: id, challenge, allow, userVerification, timeout: t } = o;
  const normalizedId = normalizeRpId(id);
  if (normalizedId === null || !b64(challenge, LIMITS.challenge) || !idList(allow) || !verification(userVerification) || !timeout(t)) return null;
  const out: GetOptions = { challenge, allow: [...allow], userVerification };
  if (normalizedId !== undefined) out.rpId = normalizedId;
  if (t !== undefined) out.timeout = t;
  return out;
}

/** Reads a message for the background; null when it is not a well-formed passkey request. */
export function parsePasskeyAsk(message: unknown): PasskeyAsk | null {
  if (!isRecord(message) || message.kind !== "aegis.passkey") return null;
  if (message.op === "create") {
    const options = parseCreateOptions(message.options);
    return options ? { kind: "aegis.passkey", op: "create", options } : null;
  }
  if (message.op === "get") {
    const options = parseGetOptions(message.options);
    return options ? { kind: "aegis.passkey", op: "get", options } : null;
  }
  return null;
}

const ERROR_NAMES: readonly string[] = ["NotAllowedError", "InvalidStateError"];
const NOT_ALLOWED: PasskeyReply = { state: "error", name: "NotAllowedError" };

const field = (x: unknown) => typeof x === "string" && x.length > 0 && BASE64.test(x);

/**
 * Reads the background's answer (in the relay and again in the page script). Anything malformed is a
 * `NotAllowedError`: the request may have reached the app, so the browser's authenticator is not asked as well.
 */
export function parsePasskeyReply(reply: unknown): PasskeyReply {
  if (!isRecord(reply)) return NOT_ALLOWED;
  switch (reply.state) {
    case "fallback":
      return { state: "fallback" };
    case "error":
      return typeof reply.name === "string" && ERROR_NAMES.includes(reply.name) ? { state: "error", name: reply.name as ErrorName } : NOT_ALLOWED;
    case "created": {
      const { credentialId, clientDataJSON, authenticatorData, attestationObject, publicKey, algorithm } = reply;
      if (![credentialId, clientDataJSON, authenticatorData, attestationObject, publicKey].every(field) || !Number.isSafeInteger(algorithm)) return NOT_ALLOWED;
      return {
        state: "created",
        credentialId: credentialId as string,
        clientDataJSON: clientDataJSON as string,
        authenticatorData: authenticatorData as string,
        attestationObject: attestationObject as string,
        publicKey: publicKey as string,
        algorithm: algorithm as number,
      };
    }
    case "asserted": {
      const { credentialId, clientDataJSON, authenticatorData, signature, userHandle } = reply;
      if (![credentialId, clientDataJSON, authenticatorData, signature].every(field)) return NOT_ALLOWED;
      if (userHandle !== null && !field(userHandle)) return NOT_ALLOWED;
      return {
        state: "asserted",
        credentialId: credentialId as string,
        clientDataJSON: clientDataJSON as string,
        authenticatorData: authenticatorData as string,
        signature: signature as string,
        userHandle: userHandle as string | null,
      };
    }
    default:
      return NOT_ALLOWED;
  }
}

/** Reads the JSON text of a page event; null for anything else. */
export function parseJson(detail: unknown): Record<string, unknown> | null {
  if (typeof detail !== "string" || detail.length > 1024 * 1024) return null;
  try {
    const v: unknown = JSON.parse(detail);
    return isRecord(v) ? v : null;
  } catch {
    return null;
  }
}

/** Reads a page request (relay side). */
export function parsePageRequest(detail: unknown): PageRequest | null {
  const m = parseJson(detail);
  if (!m || typeof m.id !== "number" || !Number.isSafeInteger(m.id) || m.id < 1) return null;
  const id = m.id;
  if (m.op === "cancel") return { id, op: "cancel" };
  if (m.op === "create") {
    const options = parseCreateOptions(m.options);
    return options ? { id, op: "create", options } : null;
  }
  if (m.op === "get") {
    const options = parseGetOptions(m.options);
    return options ? { id, op: "get", options } : null;
  }
  return null;
}
