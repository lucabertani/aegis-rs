// The background's side of passkeys (step 7.3): turns a page's `navigator.credentials.create/get`, relayed by the
// content script of the TOP frame, into `passkey_create` / `passkey_get` for the app (docs/protocol.md §5.2), and
// the app's answer into what the page script needs to build a `PublicKeyCredential`.
//
// - The URL sent to the app is `sender.url`, the browser's, never a field of the message: the app derives the origin
//   from it, checks the rp id against it and builds `clientDataJSON` itself (D94/400). A page cannot ask for the
//   passkeys of another site.
// - Only the top frame of a tab on http(s) is served; requests from other frames go to the browser's own
//   authenticator (D94/403), and so do requests Aegis cannot or may not serve (see `outcome`).
// - The app asks the user in a small window of its own (D126, no Windows Hello): confirming or choosing the account
//   there is the user verification (D124; the answer sets the "user verified" flag). The user cancelling is
//   `not_allowed`: `NotAllowedError` for the page, never the browser's authenticator. When the page gives up (its
//   timeout, an `AbortSignal`, the tab closed) the connection to the app is closed, which closes the window there.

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

/** How long the app may take to answer (the user decides in its window): the page's `timeout`, within these bounds. */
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
 * - `not_allowed`: the user cancelled in the app's window (D126): `NotAllowedError`, and the browser's authenticator is not asked.
 * - `busy`: the app is already asking about another request: `NotAllowedError`.
 * - everything else (`no_credentials`, `locked`, `not_supported`, `url_mismatch`, an app that does not know passkeys,
 *   `internal`…): the browser's own authenticator.
 */
export function outcome(code: ErrorCode): PasskeyReply {
  switch (code) {
    case "excluded":
      return { state: "error", name: "InvalidStateError" };
    case "not_allowed":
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

/** What is in flight for a tab: the page can give up on it (even while `connect()` is still running). */
interface InFlight {
  controller: AbortController;
  link: Link | null;
}

export class Passkeys {
  readonly #options: PasskeysOptions;
  /** The request each tab is waiting for (a document has one at a time). */
  readonly #inflight = new Map<number, InFlight>();

  constructor(options: PasskeysOptions) {
    this.#options = options;
  }

  /**
   * The page gave up on its request (D126), or the tab went away: nobody waits for the answer. The connection to the app
   * is closed, so that the app closes its window and makes nothing; the next request opens a new connection.
   */
  cancelTab(tabId: number): void {
    const flight = this.#inflight.get(tabId);
    if (!flight) return;
    this.#inflight.delete(tabId);
    flight.controller.abort();
    flight.link?.close?.();
  }

  /** Answers `aegis.passkey` from a content script; null when the message is not ours. */
  async handle(message: unknown, sender: Sender): Promise<PasskeyReply | null> {
    if (sender.id !== this.#options.extensionId) return null;
    const kind = typeof message === "object" && message !== null ? (message as { kind?: unknown }).kind : undefined;
    if (kind === "aegis.passkey.cancel") {
      if (typeof sender.tab?.id === "number" && sender.frameId === 0) this.cancelTab(sender.tab.id);
      return null;
    }
    if (kind !== "aegis.passkey") return null;
    const ask = parsePasskeyAsk(message);
    // Options the app would refuse as malformed: the browser decides (and raises the right TypeError).
    if (!ask) return FALLBACK;
    const { url, frameId, tab } = sender;
    // Only the top frame of a tab (D94/403); prerendered pages have another frame id until they are shown (S14).
    if (frameId !== 0 || typeof tab?.id !== "number" || !isServedUrl(url)) return FALLBACK;
    const challenge = fromBase64(ask.options.challenge);
    if (!challenge) return FALLBACK;
    const request = ask.op === "create" ? createRequest(url, ask.options) : getRequest(url, ask.options);
    // Cancel any existing inflight request for this tab and register a placeholder before awaiting `connect()`.
    this.cancelTab(tab.id);
    const controller = new AbortController();
    const flight: InFlight = { controller, link: null };
    this.#inflight.set(tab.id, flight);
    let link: Link;
    try {
      link = await this.#options.connect();
    } catch {
      if (this.#inflight.get(tab.id) === flight) this.#inflight.delete(tab.id);
      if (controller.signal.aborted) return NOT_ALLOWED;
      // The app is off (`app_unavailable`) or cannot be reached: the browser's authenticator.
      return FALLBACK;
    }
    if (controller.signal.aborted || this.#inflight.get(tab.id) !== flight) {
      if (this.#inflight.get(tab.id) === flight) this.#inflight.delete(tab.id);
      return NOT_ALLOWED;
    }
    flight.link = link;
    let response: Response;
    try {
      response = await link.request(request, { timeoutMs: requestTimeout(ask.options.timeout), signal: controller.signal });
    } catch (e) {
      if (controller.signal.aborted) return NOT_ALLOWED;
      // Timed out: the page's patience is over while the app may still be asking the user. The connection is closed so
      // that the app closes its window and makes nothing (D126); the page gets NotAllowedError, no second dialog.
      // A connection that closed before an answer did nothing (the app drops a request whose connection is gone): the
      // browser's authenticator.
      if (/timed out/.test((e as Error).message)) {
        if (this.#inflight.get(tab.id) === flight) this.#inflight.delete(tab.id);
        link.close?.();
        return NOT_ALLOWED;
      }
      return FALLBACK;
    } finally {
      if (this.#inflight.get(tab.id) === flight) this.#inflight.delete(tab.id);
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
