// The background's side of passkeys (step 7.3): turns a page's `navigator.credentials.create/get`, relayed by the
// content script of the TOP frame, into `passkey_create` / `passkey_get` for the app (docs/protocol.md §5.2), and
// the app's answer into what the page script needs to build a `PublicKeyCredential`.
//
// - The URL sent to the app is `sender.url`, the browser's, never a field of the message: the app derives the origin
//   from it, checks the rp id against it and builds `clientDataJSON` itself (D94/400). A page cannot ask for the
//   passkeys of another site.
// - Only the top frame of a tab on http(s) is served; requests from other frames go to the browser's own
//   authenticator (D94/403), and so do requests Aegis cannot or may not serve (see `outcome`).
// - The app answers at once, with no Windows Hello and no dialog: the user verification is the unlock of the database
//   (D122, D124; the answer still sets the "user verified" flag).

import { fromBase64, toBase64, toBase64Url } from "./bytes.ts";
import { isServedUrl, type Link, type Sender } from "./gateway.ts";
import type { PasskeyCreateRequest, PasskeyGetRequest, Response } from "./message.ts";
import { parsePasskeyAsk, type CreateOptions, type GetOptions, type PasskeyReply } from "./passkey/channel.ts";
import type { ErrorCode } from "./wire.ts";

export interface PasskeysOptions {
  /** A connection to the app, opened when needed. */
  connect: () => Promise<Link>;
  /** This extension's id: messages from anything else are ignored. */
  extensionId: string;
}

/** How long the app may take to answer (it answers at once; this is only the patience): the page's `timeout`, within these bounds. */
export const DEFAULT_TIMEOUT_MS = 5 * 60_000;
export const MIN_TIMEOUT_MS = 30_000;
export const MAX_TIMEOUT_MS = 10 * 60_000;

export function requestTimeout(timeout: number | undefined): number {
  if (timeout === undefined) return DEFAULT_TIMEOUT_MS;
  return Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, Math.round(timeout)));
}

const FALLBACK: PasskeyReply = { state: "fallback" };
const NOT_ALLOWED: PasskeyReply = { state: "error", name: "NotAllowedError" };

/**
 * What the page gets for an error of the app.
 * - `excluded`: the user already has one of `excludeCredentials` in Aegis: `InvalidStateError`, as WebAuthn says.
 * - `busy`: the app cannot take the request now (the protocol keeps the code; the app no longer sends it for passkeys since D122): `NotAllowedError`.
 * - everything else (refused or failed confirmation `not_allowed`, `no_credentials`, `locked`, `not_supported`,
 *   `url_mismatch`, an app that does not know passkeys, `internal`…): the browser's own authenticator.
 */
export function outcome(code: ErrorCode): PasskeyReply {
  switch (code) {
    case "excluded":
      return { state: "error", name: "InvalidStateError" };
    case "busy":
      return NOT_ALLOWED;
    default:
      return FALLBACK;
  }
}

function utf8(bytes: Uint8Array): string | null {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

/**
 * Defence in depth: the `clientDataJSON` the app built names this operation, this challenge and the origin of the
 * URL the browser reported, and is not cross-origin (only top frames are served).
 */
export function clientDataMatches(bytes: Uint8Array, type: "webauthn.create" | "webauthn.get", challenge: Uint8Array, url: string): boolean {
  const text = utf8(bytes);
  if (text === null) return false;
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return false;
  }
  if (typeof data !== "object" || data === null) return false;
  const d = data as Record<string, unknown>;
  return d.type === type && d.challenge === toBase64Url(challenge) && d.origin === new URL(url).origin && (d.crossOrigin === undefined || d.crossOrigin === false);
}

function createRequest(url: string, o: CreateOptions): PasskeyCreateRequest {
  // The Rust encoder's field order (docs/protocol.md §5.2; extension/test/vectors.json).
  return {
    type: "passkey_create",
    url,
    ...(o.rpId !== undefined ? { rp_id: o.rpId } : {}),
    rp_name: o.rpName,
    user_id: o.userId,
    user_name: o.userName,
    challenge: o.challenge,
    algorithms: o.algorithms.map(String),
    exclude: o.exclude,
    user_verification: o.userVerification,
    cross_origin: false,
  };
}

function getRequest(url: string, o: GetOptions): PasskeyGetRequest {
  return {
    type: "passkey_get",
    url,
    ...(o.rpId !== undefined ? { rp_id: o.rpId } : {}),
    challenge: o.challenge,
    allow: o.allow,
    user_verification: o.userVerification,
    cross_origin: false,
  };
}

export class Passkeys {
  readonly #options: PasskeysOptions;

  constructor(options: PasskeysOptions) {
    this.#options = options;
  }

  /** Answers `aegis.passkey` from a content script; null when the message is not ours. */
  async handle(message: unknown, sender: Sender): Promise<PasskeyReply | null> {
    if (sender.id !== this.#options.extensionId) return null;
    if (typeof message !== "object" || message === null || (message as { kind?: unknown }).kind !== "aegis.passkey") return null;
    const ask = parsePasskeyAsk(message);
    // Options the app would refuse as malformed: the browser decides (and raises the right TypeError).
    if (!ask) return FALLBACK;
    const { url, frameId, tab } = sender;
    // Only the top frame of a tab (D94/403); prerendered pages have another frame id until they are shown (S14).
    if (frameId !== 0 || typeof tab?.id !== "number" || !isServedUrl(url)) return FALLBACK;
    let link: Link;
    try {
      link = await this.#options.connect();
    } catch {
      // The app is off (`app_unavailable`) or cannot be reached: the browser's authenticator.
      return FALLBACK;
    }
    const challenge = fromBase64(ask.options.challenge);
    if (!challenge) return FALLBACK;
    const request = ask.op === "create" ? createRequest(url, ask.options) : getRequest(url, ask.options);
    let response: Response;
    try {
      response = await link.request(request, { timeoutMs: requestTimeout(ask.options.timeout) });
    } catch (e) {
      // Timed out: the app may still be asking the user, so no second dialog. A connection that closed before an
      // answer did nothing (the app drops a request whose connection is gone): the browser's authenticator.
      return /timed out/.test((e as Error).message) ? NOT_ALLOWED : FALLBACK;
    }
    if (response.type === "error") return outcome(response.code);
    if (ask.op === "create" && response.type === "passkey_created") {
      if (!clientDataMatches(response.client_data_json, "webauthn.create", challenge, url)) return NOT_ALLOWED;
      return {
        state: "created",
        credentialId: toBase64(response.credential_id),
        clientDataJSON: toBase64(response.client_data_json),
        authenticatorData: toBase64(response.authenticator_data),
        attestationObject: toBase64(response.attestation_object),
        publicKey: toBase64(response.public_key),
        algorithm: response.algorithm,
      };
    }
    if (ask.op === "get" && response.type === "passkey_asserted") {
      if (!clientDataMatches(response.client_data_json, "webauthn.get", challenge, url)) return NOT_ALLOWED;
      // With an allow list, the credential used must be one of it.
      const id = toBase64(response.credential_id);
      if (ask.options.allow.length > 0 && !ask.options.allow.includes(id)) return NOT_ALLOWED;
      return {
        state: "asserted",
        credentialId: id,
        clientDataJSON: toBase64(response.client_data_json),
        authenticatorData: toBase64(response.authenticator_data),
        signature: toBase64(response.signature),
        userHandle: response.user_handle ? toBase64(response.user_handle) : null,
      };
    }
    // An answer of the wrong kind: something is broken; the app may have done something, so no second dialog.
    return NOT_ALLOWED;
  }
}
