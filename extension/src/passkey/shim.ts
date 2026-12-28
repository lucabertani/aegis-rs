// The page script of passkeys (step 7.3), injected in the page's MAIN world of the top frame at document_start,
// before the page's own scripts: replaces `navigator.credentials.create/get` so that a passkey request reaches
// Aegis (through relay.ts and the background), and builds a `PublicKeyCredential` from the app's answer.
//
// Rules (docs/protocol.md §5.2, step 7.3):
// - Only `publicKey` requests Aegis can serve are taken; everything else, and every request Aegis does not serve
//   (no passkey for the site, app off, database locked…), goes to the browser's own
//   function, called with the page's original arguments (the system authenticator).
// - The page is hostile: nothing here is trusted by the background (it takes the URL from the browser), and nothing
//   the page could learn from this script is more than what it passed in or asked for its own origin.
// - The original functions and the intrinsics used are taken at install time, before any page script runs.

import { fromBase64, toBase64 } from "../bytes.ts";
import {
  LIMITS,
  REPLY_EVENT,
  REQUEST_EVENT,
  RP_ID,
  parseJson,
  parsePasskeyReply,
  type CreateOptions,
  type GetOptions,
  type PageRequest,
  type PasskeyReply,
  type UserVerification,
} from "./channel.ts";

/** The part of a window the shim needs (the page's, or jsdom's in the tests). */
export interface ShimWindow {
  isSecureContext: boolean;
  navigator: { credentials?: unknown };
  CredentialsContainer?: { prototype: Record<string, unknown> };
  PublicKeyCredential?: { prototype: object };
  AuthenticatorAttestationResponse?: { prototype: object };
  AuthenticatorAssertionResponse?: { prototype: object };
  CustomEvent: typeof CustomEvent;
  DOMException: typeof DOMException;
  addEventListener: EventTarget["addEventListener"];
  dispatchEvent: EventTarget["dispatchEvent"];
}

/** COSE ES256: the only algorithm the app has (D94/351). */
const ES256 = -7;
const NOT_ALLOWED_MESSAGE = "The operation either timed out or was not allowed.";
const MESSAGES: Record<string, string> = {
  NotAllowedError: NOT_ALLOWED_MESSAGE,
  InvalidStateError: "The user attempted to register an authenticator that contains one of the credentials already registered with the relying party.",
};

/** What the page asked, once read: the options for the app, and what the answer needs. */
interface Read<T> {
  options: T;
  signal: AbortSignal | null;
  credProps: boolean;
}

function isObject(x: unknown): x is Record<string, unknown> {
  return (typeof x === "object" || typeof x === "function") && x !== null;
}

const toStringTag = Object.prototype.toString;

/** A copy of a BufferSource's bytes (WebIDL copies them at the call), or null. */
function bytesOf(x: unknown): Uint8Array | null {
  if (ArrayBuffer.isView(x)) return new Uint8Array(x.buffer.slice(x.byteOffset, x.byteOffset + x.byteLength));
  if (toStringTag.call(x) === "[object ArrayBuffer]") return new Uint8Array((x as ArrayBuffer).slice(0));
  return null;
}

function binary(x: unknown, max: number): string | null {
  const b = bytesOf(x);
  return b && b.length >= 1 && b.length <= max ? toBase64(b) : null;
}

function textOf(x: unknown): string | null {
  return typeof x === "string" && new TextEncoder().encode(x).length <= LIMITS.text ? x : null;
}

function verificationOf(x: unknown): UserVerification {
  // WebIDL: an unknown value of this enum-like string is ignored, i.e. the default.
  return x === "required" || x === "discouraged" ? x : "preferred";
}

function timeoutOf(x: unknown): number | undefined {
  return typeof x === "number" && Number.isFinite(x) && x >= 0 ? x : undefined;
}

/** `excludeCredentials` / `allowCredentials`: the ids of type `public-key`; null when Aegis cannot take them. */
function idsOf(x: unknown): string[] | null {
  if (x === undefined) return [];
  if (!Array.isArray(x) || x.length > LIMITS.credentialList) return null;
  const out: string[] = [];
  for (const d of x) {
    if (!isObject(d)) return null;
    if (d.type !== "public-key") continue;
    const id = binary(d.id, LIMITS.credentialId);
    if (id === null) return null;
    out.push(id);
  }
  return out;
}

/** WebAuthn `hints`: a page that asks only for a security key or another device goes to the browser. */
function hintsAllow(x: unknown): boolean {
  if (x === undefined) return true;
  if (!Array.isArray(x)) return false;
  return x.length === 0 || x.includes("client-device");
}

function signalOf(options: Record<string, unknown>): AbortSignal | null | undefined {
  const s = options.signal;
  if (s === undefined || s === null) return null;
  if (!isObject(s) || typeof (s as { aborted?: unknown }).aborted !== "boolean") return undefined;
  return s as unknown as AbortSignal;
}

/** Mediation Aegis serves: a modal request. `conditional` (autofill) and `silent` go to the browser. */
function modal(mediation: unknown): boolean {
  return mediation === undefined || mediation === "optional" || mediation === "required";
}

/** Reads `create()`'s options; null when the request goes to the browser as it is. */
export function readCreate(options: unknown): Read<CreateOptions> | null {
  if (!isObject(options) || !isObject(options.publicKey) || !modal(options.mediation)) return null;
  const signal = signalOf(options);
  if (signal === undefined || signal?.aborted) return null;
  const pk = options.publicKey;
  const { rp, user } = pk;
  if (!isObject(rp) || !isObject(user)) return null;
  let rpId: string | undefined;
  if (rp.id !== undefined) {
    if (typeof rp.id !== "string") return null;
    rpId = rp.id.toLowerCase();
    if (!RP_ID.test(rpId)) return null;
  }
  const rpName = textOf(rp.name);
  const userName = textOf(user.name);
  const userId = binary(user.id, LIMITS.userId);
  const challenge = binary(pk.challenge, LIMITS.challenge);
  if (rpName === null || userName === null || userId === null || challenge === null) return null;
  const params = pk.pubKeyCredParams;
  if (!Array.isArray(params) || params.length > LIMITS.algorithms) return null;
  const algorithms: number[] = [];
  for (const p of params) {
    if (!isObject(p)) return null;
    if (p.type === "public-key" && Number.isSafeInteger(p.alg)) algorithms.push(p.alg as number);
  }
  // The page accepts only algorithms the app does not have (or none of type public-key): the browser.
  if (params.length > 0 && !algorithms.includes(ES256)) return null;
  const exclude = idsOf(pk.excludeCredentials);
  if (exclude === null) return null;
  const selection = pk.authenticatorSelection;
  if (selection !== undefined && !isObject(selection)) return null;
  // A roaming authenticator (security key, phone) was asked for: not Aegis.
  if (selection?.authenticatorAttachment === "cross-platform") return null;
  if (!hintsAllow(pk.hints)) return null;
  const ext = pk.extensions;
  if (ext !== undefined && !isObject(ext)) return null;
  // A large blob the site requires cannot be stored by Aegis.
  if (isObject(ext?.largeBlob) && (ext.largeBlob as Record<string, unknown>).support === "required") return null;
  const out: CreateOptions = { rpName, userId, userName, challenge, algorithms, exclude, userVerification: verificationOf(selection?.userVerification) };
  if (rpId !== undefined) out.rpId = rpId;
  const timeout = timeoutOf(pk.timeout);
  if (timeout !== undefined) out.timeout = timeout;
  return { options: out, signal, credProps: ext?.credProps === true };
}

/** Other kinds of credential that `get()` can ask for together with a passkey: the browser handles those. */
const OTHER_KINDS = ["password", "federated", "identity", "otp", "digital"];

/** Reads `get()`'s options; null when the request goes to the browser as it is. */
export function readGet(options: unknown): Read<GetOptions> | null {
  if (!isObject(options) || !isObject(options.publicKey) || !modal(options.mediation)) return null;
  if (OTHER_KINDS.some((k) => options[k] !== undefined && options[k] !== false)) return null;
  const signal = signalOf(options);
  if (signal === undefined || signal?.aborted) return null;
  const pk = options.publicKey;
  let rpId: string | undefined;
  if (pk.rpId !== undefined) {
    if (typeof pk.rpId !== "string") return null;
    rpId = pk.rpId.toLowerCase();
    if (!RP_ID.test(rpId)) return null;
  }
  const challenge = binary(pk.challenge, LIMITS.challenge);
  if (challenge === null) return null;
  const allow = idsOf(pk.allowCredentials);
  // Every allowed credential is of another type: nothing Aegis could use.
  if (allow === null || (Array.isArray(pk.allowCredentials) && pk.allowCredentials.length > 0 && allow.length === 0)) return null;
  if (!hintsAllow(pk.hints)) return null;
  if (pk.extensions !== undefined && !isObject(pk.extensions)) return null;
  const out: GetOptions = { challenge, allow, userVerification: verificationOf(pk.userVerification) };
  if (rpId !== undefined) out.rpId = rpId;
  const timeout = timeoutOf(pk.timeout);
  if (timeout !== undefined) out.timeout = timeout;
  return { options: out, signal, credProps: false };
}

/**
 * Installs the shim in `win`. Returns false (and changes nothing) where WebAuthn is not available (an insecure
 * context, an old browser).
 */
export function installPasskeyShim(win: ShimWindow): boolean {
  const Container = win.CredentialsContainer;
  const Credential = win.PublicKeyCredential;
  const Attestation = win.AuthenticatorAttestationResponse;
  const Assertion = win.AuthenticatorAssertionResponse;
  const container = win.navigator.credentials;
  if (!win.isSecureContext || !Container || !Credential || !Attestation || !Assertion || !isObject(container)) return false;
  const proto = Container.prototype;
  const createDescriptor = Object.getOwnPropertyDescriptor(proto, "create");
  const getDescriptor = Object.getOwnPropertyDescriptor(proto, "get");
  const originalCreate = createDescriptor?.value;
  const originalGet = getDescriptor?.value;
  if (typeof originalCreate !== "function" || typeof originalGet !== "function") return false;

  // Taken now, before the page can replace them.
  const { apply } = Reflect;
  const { create: newObject, defineProperty, entries, freeze } = Object;
  const Custom = win.CustomEvent;
  const Exception = win.DOMException;
  const dispatch = win.dispatchEvent;
  const listen = win.addEventListener;
  const PromiseCtor = Promise;
  const stringify = JSON.stringify;
  const strReplaceAll = String.prototype.replaceAll;
  const strCharCodeAt = String.prototype.charCodeAt;
  const strSlice = String.prototype.slice;

  interface Waiting {
    ack: boolean;
    onReply: (reply: PasskeyReply) => void;
  }
  const waiting = new Map<number, Waiting>();
  let nextId = 1;
  let busy = false;

  apply(listen, win, [
    REPLY_EVENT,
    (event: Event) => {
      const m = parseJson((event as CustomEvent).detail);
      if (!m || typeof m.id !== "number") return;
      const w = waiting.get(m.id);
      if (!w) return;
      if (m.ack === true) w.ack = true;
      else if ("reply" in m) w.onReply(parsePasskeyReply(m.reply));
    },
    true,
  ]);

  const send = (message: PageRequest) => apply(dispatch, win, [new Custom(REQUEST_EVENT, { detail: stringify(message) })]);
  const exception = (name: string) => new Exception(MESSAGES[name] ?? NOT_ALLOWED_MESSAGE, name);

  const buffer = (b64: string): ArrayBuffer => {
    const b = fromBase64(b64);
    if (!b) throw exception("NotAllowedError");
    return b.buffer;
  };
  const url64 = (b64: string): string => {
    let end = b64.length;
    while (end > 0 && apply(strCharCodeAt, b64, [end - 1]) === 61 /* '=' */) end--;
    let s = end === b64.length ? b64 : apply(strSlice, b64, [0, end]);
    s = apply(strReplaceAll, s, ["+", "-"]);
    return apply(strReplaceAll, s, ["/", "_"]);
  };
  const copy = (ab: ArrayBuffer) => () => ab.slice(0);
  // WebIDL attributes live as enumerable getters on the prototype chain (so `for...in` sees them while `Object.keys(cred)` stays `[]`),
  // and WebIDL operations are writable so libraries like `@github/webauthn-json` (GitHub) can assign `cred.toJSON = ...`.
  const withProto = (base: object, props: Record<string, unknown>) => {
    const layer = newObject(base);
    for (const [key, value] of entries(props)) {
      if (typeof value === "function") {
        defineProperty(layer, key, { value, enumerable: true, writable: true, configurable: true });
      } else {
        defineProperty(layer, key, { get: () => value, enumerable: true, configurable: true });
      }
    }
    return newObject(layer);
  };

  /** A `PublicKeyCredential` the page cannot tell from the browser's by its prototype chain or its members. */
  function credential(reply: Extract<PasskeyReply, { state: "created" | "asserted" }>, credProps: boolean): object {
    const rawId = buffer(reply.credentialId);
    const id = url64(reply.credentialId);
    const clientDataJSON = buffer(reply.clientDataJSON);
    const authenticatorData = buffer(reply.authenticatorData);
    const extensions = () => (credProps ? { credProps: { rk: true } } : {});
    let response: object;
    let responseJson: Record<string, unknown>;
    if (reply.state === "created") {
      const attestationObject = buffer(reply.attestationObject);
      const publicKey = buffer(reply.publicKey);
      const algorithm = reply.algorithm;
      response = withProto(Attestation!.prototype, {
        clientDataJSON,
        attestationObject,
        getAuthenticatorData: copy(authenticatorData),
        getPublicKey: copy(publicKey),
        getPublicKeyAlgorithm: () => algorithm,
        getTransports: () => ["internal"],
      });
      responseJson = {
        clientDataJSON: url64(reply.clientDataJSON),
        authenticatorData: url64(reply.authenticatorData),
        transports: ["internal"],
        publicKey: url64(reply.publicKey),
        publicKeyAlgorithm: algorithm,
        attestationObject: url64(reply.attestationObject),
      };
    } else {
      const userHandle = reply.userHandle === null ? null : buffer(reply.userHandle);
      response = withProto(Assertion!.prototype, { clientDataJSON, authenticatorData, signature: buffer(reply.signature), userHandle });
      responseJson = {
        clientDataJSON: url64(reply.clientDataJSON),
        authenticatorData: url64(reply.authenticatorData),
        signature: url64(reply.signature),
        ...(reply.userHandle === null ? {} : { userHandle: url64(reply.userHandle) }),
      };
    }
    freeze(responseJson);
    return withProto(Credential!.prototype, {
      id,
      rawId,
      type: "public-key",
      response,
      authenticatorAttachment: "platform",
      getClientExtensionResults: extensions,
      toJSON: () => ({ id, rawId: id, response: { ...responseJson }, authenticatorAttachment: "platform", clientExtensionResults: extensions(), type: "public-key" }),
    });
  }

  function settleWith(fallback: () => unknown, resolve: (v: unknown) => void, reject: (e: unknown) => void): void {
    try {
      resolve(fallback());
    } catch (e) {
      reject(e);
    }
  }

  function serve(op: "create" | "get", read: Read<CreateOptions> | Read<GetOptions>, fallback: () => unknown): Promise<unknown> {
    return new PromiseCtor((resolve, reject) => {
      // One request at a time per document, as the browsers do.
      if (busy) return reject(exception("NotAllowedError"));
      const id = nextId++;
      const { signal } = read;
      let done = false;
      const onAbort = () => {
        if (done) return;
        finish();
        send({ id, op: "cancel" });
        reject(signal?.reason ?? new Exception("The operation was aborted.", "AbortError"));
      };
      const finish = () => {
        done = true;
        busy = false;
        waiting.delete(id);
        signal?.removeEventListener("abort", onAbort);
      };
      waiting.set(id, {
        ack: false,
        onReply: (reply) => {
          if (done) return;
          finish();
          if (reply.state === "fallback") return settleWith(fallback, resolve, reject);
          if (reply.state === "error") return reject(exception(reply.name));
          if ((op === "create") !== (reply.state === "created")) return reject(exception("NotAllowedError"));
          try {
            resolve(credential(reply, read.credProps));
          } catch (e) {
            reject(e);
          }
        },
      });
      busy = true;
      send(op === "create" ? { id, op, options: read.options as CreateOptions } : { id, op, options: read.options as GetOptions });
      // Nobody answered at once: the extension's relay is not there (or refused the message). The browser decides.
      if (!waiting.get(id)?.ack) {
        if (!done) {
          finish();
          settleWith(fallback, resolve, reject);
        }
        return;
      }
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  function replace(name: "create" | "get", original: Function, descriptor: PropertyDescriptor, read: (options: unknown) => Read<CreateOptions> | Read<GetOptions> | null): void {
    const wrapper = {
      [name](this: unknown, ...args: unknown[]): unknown {
        let parsed: Read<CreateOptions> | Read<GetOptions> | null = null;
        if (this === container) {
          try {
            parsed = read(args[0]);
          } catch {
            parsed = null; // a getter of the page threw: the browser reads the options again and says what is wrong
          }
        }
        if (!parsed) return apply(original, this, args);
        return serve(name, parsed, () => apply(original, container, args));
      },
    }[name]!;
    defineProperty(proto, name, { ...descriptor, value: wrapper });
  }

  replace("create", originalCreate, createDescriptor!, readCreate);
  replace("get", originalGet, getDescriptor!, readGet);
  return true;
}
