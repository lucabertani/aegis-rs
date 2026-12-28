// Passkeys (step 7.3): the page script in the main world (shim), the relay in the content script, the
// background (Passkeys) and the app, end to end with the fake app; plus the hostile cases.

import assert from "node:assert/strict";
import { test } from "node:test";

import { JSDOM } from "jsdom";

import { fromBase64, toBase64, toBase64Url } from "../src/bytes.ts";
import type { Request, Response } from "../src/message.ts";
import { Connection, ConnectionLost } from "../src/native.ts";
import { REPLY_EVENT, REQUEST_EVENT, parsePasskeyReply } from "../src/passkey/channel.ts";
import { Relay } from "../src/passkey/relay.ts";
import { installPasskeyShim, type ShimWindow } from "../src/passkey/shim.ts";
import { DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, MIN_TIMEOUT_MS, Passkeys, clientDataMatches, outcome, requestTimeout } from "../src/passkeys.ts";
import type { Link, Sender } from "../src/gateway.ts";
import { RemoteError } from "../src/wire.ts";
import { FakeApp, MemoryStorage } from "./fake-app.ts";

const EXT = "aegis-test-extension";
const PAGE = "https://example.test/login";
const top = (url = PAGE): Sender => ({ id: EXT, url, frameId: 0, tab: { id: 1 } });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const CRED = new Uint8Array(16).fill(0x11);
const HANDLE = new Uint8Array([1, 2, 3, 4]);

/** The answer of a working app: clientDataJSON built from the request, as the app does (D94/400). */
function appAnswer(request: Request): Response {
  const clientData = (type: string, challenge: string, url: string) =>
    new TextEncoder().encode(JSON.stringify({ type, challenge: toBase64Url(fromBase64(challenge)!), origin: new URL(url).origin, crossOrigin: false }));
  if (request.type === "passkey_create") {
    return {
      type: "passkey_created",
      credential_id: CRED,
      client_data_json: clientData("webauthn.create", request.challenge, request.url),
      authenticator_data: new Uint8Array(37).fill(0x22),
      attestation_object: new Uint8Array([0xa3, 1, 2]),
      public_key: new Uint8Array(91).fill(0x44),
      algorithm: -7,
    };
  }
  if (request.type === "passkey_get") {
    return {
      type: "passkey_asserted",
      credential_id: CRED,
      client_data_json: clientData("webauthn.get", request.challenge, request.url),
      authenticator_data: new Uint8Array(37).fill(0x22),
      signature: new Uint8Array(70).fill(0x55),
      user_handle: HANDLE,
    };
  }
  return { type: "status", locked: false };
}

/** Responses on the wire carry base64: the fake app sends what `encode` makes of a typed response. */
function wire(response: Response): Response {
  const out: Record<string, unknown> = { ...response };
  for (const [k, v] of Object.entries(out)) if (v instanceof Uint8Array) out[k] = toBase64(v);
  if (typeof out.algorithm === "number") out.algorithm = String(out.algorithm);
  return out as unknown as Response;
}

interface World {
  requests: Request[];
  connects: number;
  passkeys: Passkeys;
  /** What the app answers; default: a working app. */
  answer: (request: Request) => Response | null;
  off: boolean;
}

async function world(): Promise<World> {
  const w: World = { requests: [], connects: 0, answer: appAnswer, off: false, passkeys: null as unknown as Passkeys };
  const app = new FakeApp({
    respond: (request) => {
      const { id: _id, ...rest } = request as Request & { id: number };
      w.requests.push(rest as Request);
      const r = w.answer(rest as Request);
      return r ? wire(r) : null;
    },
  });
  let connection: Promise<Connection> | null = null;
  w.passkeys = new Passkeys({
    extensionId: EXT,
    connect: () => {
      w.connects++;
      if (w.off) return Promise.reject(new RemoteError("app_unavailable"));
      connection ??= Connection.open({ connect: () => app, storage: new MemoryStorage(), browser: "firefox", extension: "0.1.0", pairingName: "Firefox" });
      return connection;
    },
  });
  return w;
}

// ---- the page (jsdom) with a fake WebAuthn of the browser ----------------------------------------------------

interface Page {
  win: ShimWindow & Window & typeof globalThis;
  dom: JSDOM;
  /** Calls of the browser's own create/get (the system authenticator). */
  system: { op: string; self: unknown; args: unknown[] }[];
  focused: boolean;
  /** Messages the relay sent to the background. */
  sent: unknown[];
}

function page(w: World | null, { secure = true, relay = true, url = PAGE, sender }: { secure?: boolean; relay?: boolean; url?: string; sender?: Sender } = {}): Page {
  const dom = new JSDOM("<!doctype html><title>t</title>", { url, pretendToBeVisual: true });
  const win = dom.window as unknown as Page["win"];
  const p: Page = { win, dom, system: [], focused: true, sent: [] };
  class CredentialsContainer {}
  class PublicKeyCredential {}
  class AuthenticatorResponse {}
  class AuthenticatorAttestationResponse extends AuthenticatorResponse {}
  class AuthenticatorAssertionResponse extends AuthenticatorResponse {}
  for (const op of ["create", "get"]) {
    Object.defineProperty(CredentialsContainer.prototype, op, {
      value: function (this: unknown, ...args: unknown[]) {
        p.system.push({ op, self: this, args });
        if (!(this instanceof CredentialsContainer)) return Promise.reject(new TypeError("Illegal invocation"));
        return Promise.resolve(`system-${op}`);
      },
      writable: true,
      enumerable: true,
      configurable: true,
    });
  }
  Object.assign(win, { CredentialsContainer, PublicKeyCredential, AuthenticatorAttestationResponse, AuthenticatorAssertionResponse });
  Object.defineProperty(win, "isSecureContext", { value: secure, configurable: true });
  Object.defineProperty(win.navigator, "credentials", { value: new CredentialsContainer(), configurable: true });
  Object.defineProperty(win.document, "hasFocus", { value: () => p.focused, configurable: true });
  if (relay) {
    new Relay({
      win: win as unknown as Window,
      send: (message) => {
        p.sent.push(message);
        if (!w) return Promise.reject(new Error("no background"));
        return w.passkeys.handle(JSON.parse(JSON.stringify(message)), sender ?? top(url)).then((r) => JSON.parse(JSON.stringify(r ?? { state: "fallback" })));
      },
    }).start();
  }
  installPasskeyShim(win);
  return p;
}

const bytes = (...xs: number[]) => new Uint8Array(xs);
const CHALLENGE = new Uint8Array(32).map((_, i) => i);

function createOptions(extra: Record<string, unknown> = {}, pk: Record<string, unknown> = {}) {
  return {
    publicKey: {
      rp: { id: "example.test", name: "Example" },
      user: { id: bytes(1, 2, 3, 4), name: "alice@example.test", displayName: "Alice" },
      challenge: CHALLENGE,
      pubKeyCredParams: [
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ],
      authenticatorSelection: { residentKey: "required", userVerification: "required" },
      timeout: 60_000,
      ...pk,
    },
    ...extra,
  };
}

function getOptions(extra: Record<string, unknown> = {}, pk: Record<string, unknown> = {}) {
  return { publicKey: { rpId: "example.test", challenge: CHALLENGE, userVerification: "preferred", ...pk }, ...extra };
}

const creds = (p: Page) => p.win.navigator.credentials as { create(o?: unknown): Promise<any>; get(o?: unknown): Promise<any> };

// ---- end to end ------------------------------------------------------------------------------------------------

test("create: the page gets a PublicKeyCredential built from the app's bytes; the app gets the page's options and the browser's URL", async () => {
  const w = await world();
  const p = page(w);
  const cred = await creds(p).create(createOptions());
  assert.equal(p.system.length, 0, "the system authenticator was not asked");
  assert.deepEqual(w.requests, [
    {
      type: "passkey_create",
      url: PAGE,
      rp_id: "example.test",
      rp_name: "Example",
      user_id: toBase64(bytes(1, 2, 3, 4)),
      user_name: "alice@example.test",
      challenge: toBase64(CHALLENGE),
      algorithms: ["-7", "-257"],
      exclude: [],
      user_verification: "required",
      cross_origin: false,
    },
  ]);
  assert.ok(cred instanceof (p.win.PublicKeyCredential as any));
  assert.ok(cred.response instanceof (p.win.AuthenticatorAttestationResponse as any));
  assert.equal(cred.type, "public-key");
  assert.equal(cred.id, toBase64Url(CRED));
  assert.deepEqual(new Uint8Array(cred.rawId), CRED);
  assert.equal(cred.authenticatorAttachment, "platform");
  const clientData = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
  assert.deepEqual(clientData, { type: "webauthn.create", challenge: toBase64Url(CHALLENGE), origin: "https://example.test", crossOrigin: false });
  assert.deepEqual(new Uint8Array(cred.response.attestationObject), bytes(0xa3, 1, 2));
  assert.equal(cred.response.getPublicKeyAlgorithm(), -7);
  assert.equal(new Uint8Array(cred.response.getPublicKey()).length, 91);
  assert.equal(new Uint8Array(cred.response.getAuthenticatorData()).length, 37);
  assert.notEqual(cred.response.getPublicKey(), cred.response.getPublicKey(), "a fresh copy each time");
  assert.deepEqual(cred.response.getTransports(), ["internal"]);
  assert.deepEqual(cred.getClientExtensionResults(), {});
  assert.deepEqual(Object.keys(cred), [], "members are not enumerable, like the browser's");
  const json = JSON.parse(JSON.stringify(cred));
  assert.equal(json.id, cred.id);
  assert.equal(json.rawId, cred.id);
  assert.equal(json.type, "public-key");
  assert.equal(json.response.publicKeyAlgorithm, -7);
  assert.equal(json.response.attestationObject, toBase64Url(bytes(0xa3, 1, 2)));
  assert.deepEqual(json.response.transports, ["internal"]);
});

test("create: credProps is answered (Aegis passkeys are discoverable); a view with an offset is read exactly", async () => {
  const w = await world();
  const p = page(w);
  const big = new Uint8Array([9, 9, 1, 2, 3, 9]);
  const cred = await creds(p).create(createOptions({}, { user: { id: big.subarray(2, 5), name: "a" }, extensions: { credProps: true } }));
  assert.deepEqual(cred.getClientExtensionResults(), { credProps: { rk: true } });
  assert.equal((w.requests[0] as { user_id: string }).user_id, toBase64(bytes(1, 2, 3)));
});

test("get: an assertion with the user handle; allowCredentials and the URL of the browser", async () => {
  const w = await world();
  const p = page(w);
  const cred = await creds(p).get(getOptions({}, { allowCredentials: [{ type: "public-key", id: CRED.buffer.slice(0) }] }));
  assert.equal(p.system.length, 0);
  assert.deepEqual(w.requests, [
    { type: "passkey_get", url: PAGE, rp_id: "example.test", challenge: toBase64(CHALLENGE), allow: [toBase64(CRED)], user_verification: "preferred", cross_origin: false },
  ]);
  assert.ok(cred instanceof (p.win.PublicKeyCredential as any));
  assert.ok(cred.response instanceof (p.win.AuthenticatorAssertionResponse as any));
  assert.deepEqual(new Uint8Array(cred.response.userHandle), HANDLE);
  assert.equal(new Uint8Array(cred.response.signature).length, 70);
  assert.equal(JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON)).type, "webauthn.get");
  const json = cred.toJSON();
  assert.equal(json.response.userHandle, toBase64Url(HANDLE));
  assert.equal(json.response.signature, toBase64Url(new Uint8Array(70).fill(0x55)));
});

test("get without rpId and allowCredentials: the app picks among the site's passkeys; no user handle is null", async () => {
  const w = await world();
  w.answer = (r) => {
    const a = appAnswer(r) as Extract<Response, { type: "passkey_asserted" }>;
    const { user_handle: _u, ...rest } = a;
    return rest;
  };
  const p = page(w);
  const cred = await creds(p).get({ publicKey: { challenge: CHALLENGE } });
  assert.deepEqual(w.requests[0], { type: "passkey_get", url: PAGE, challenge: toBase64(CHALLENGE), allow: [], user_verification: "preferred", cross_origin: false });
  assert.equal(cred.response.userHandle, null);
  assert.equal("userHandle" in cred.toJSON().response, false);
});

test("get: large multi-kilobyte challenge (e.g. Google / YouTube ~5 KiB) is served by Aegis", async () => {
  const w = await world();
  const p = page(w);
  const largeChallenge = new Uint8Array(5044);
  for (let i = 0; i < largeChallenge.length; i++) largeChallenge[i] = i & 0xff;
  const cred = await creds(p).get(getOptions({}, { challenge: largeChallenge }));
  assert.equal(p.system.length, 0, "served by Aegis, not system authenticator");
  const clientData = JSON.parse(new TextDecoder().decode(cred.response.clientDataJSON));
  assert.equal(clientData.challenge, toBase64Url(largeChallenge));
});

// ---- what goes to the browser's own authenticator ---------------------------------------------------------------

test("refused or impossible in Aegis: the browser's own function with the page's very arguments", async () => {
  for (const code of ["no_credentials", "locked", "url_mismatch", "not_supported", "internal", "unknown_type", "malformed"] as const) {
    const w = await world();
    w.answer = () => ({ type: "error", code });
    const p = page(w);
    const options = createOptions();
    assert.equal(await creds(p).create(options), "system-create", code);
    assert.equal(p.system.length, 1);
    assert.equal(p.system[0]!.args[0], options, "the same object");
    assert.equal(p.system[0]!.self, p.win.navigator.credentials);
    const g = getOptions();
    assert.equal(await creds(p).get(g), "system-get", code);
    assert.equal(p.system[1]!.args[0], g);
  }
});

test("the app is not running (app_unavailable): the browser's authenticator", async () => {
  const w = await world();
  w.off = true;
  const p = page(w);
  assert.equal(await creds(p).create(createOptions()), "system-create");
  assert.equal(await creds(p).get(getOptions()), "system-get");
  assert.equal(w.requests.length, 0);
});

test("the user cancelled in the app's window (not_allowed): NotAllowedError, the system authenticator is not asked (D126)", async () => {
  const w = await world();
  const p = page(w);
  w.answer = () => ({ type: "error", code: "not_allowed" });
  await assert.rejects(creds(p).create(createOptions()), (e: any) => e.name === "NotAllowedError");
  await assert.rejects(creds(p).get(getOptions()), (e: any) => e.name === "NotAllowedError");
  assert.equal(p.system.length, 0);
});

test("excluded: InvalidStateError; busy: NotAllowedError; neither asks the system authenticator", async () => {
  const w = await world();
  const p = page(w);
  w.answer = () => ({ type: "error", code: "excluded" });
  await assert.rejects(creds(p).create(createOptions({}, { excludeCredentials: [{ type: "public-key", id: CRED }] })), (e: any) => e.name === "InvalidStateError");
  assert.deepEqual((w.requests[0] as { exclude: string[] }).exclude, [toBase64(CRED)]);
  w.answer = () => ({ type: "error", code: "busy" });
  await assert.rejects(creds(p).get(getOptions()), (e: any) => e.name === "NotAllowedError");
  assert.equal(p.system.length, 0);
});

test("requests Aegis does not take go to the browser untouched, without contacting the app", async () => {
  const w = await world();
  const p = page(w);
  const cases: [string, "create" | "get", unknown][] = [
    ["no publicKey (a password credential)", "get", { password: true }],
    ["no options", "get", undefined],
    ["conditional mediation (autofill)", "get", getOptions({ mediation: "conditional" })],
    ["silent mediation", "get", getOptions({ mediation: "silent" })],
    ["conditional create", "create", createOptions({ mediation: "conditional" })],
    ["a passkey together with a password", "get", getOptions({ password: true })],
    ["a security key asked for", "create", createOptions({}, { authenticatorSelection: { authenticatorAttachment: "cross-platform" } })],
    ["hints without client-device", "create", createOptions({}, { hints: ["security-key"] })],
    ["hints without client-device (get)", "get", getOptions({}, { hints: ["hybrid"] })],
    ["only RS256", "create", createOptions({}, { pubKeyCredParams: [{ type: "public-key", alg: -257 }] })],
    ["no public-key parameter", "create", createOptions({}, { pubKeyCredParams: [{ type: "other", alg: -7 }] })],
    ["an rp id with an empty label", "create", createOptions({}, { rp: { id: "example..test", name: "E" } })],
    ["an rp id with a trailing dot", "get", getOptions({}, { rpId: "example.test." })],
    ["a challenge longer than 32 KiB", "get", getOptions({}, { challenge: new Uint8Array(32 * 1024 + 1) })],
    ["an empty challenge", "create", createOptions({}, { challenge: new Uint8Array(0) })],
    ["a challenge that is not a BufferSource", "get", getOptions({}, { challenge: "abc" })],
    ["a user id of 65 bytes", "create", createOptions({}, { user: { id: new Uint8Array(65), name: "a" } })],
    ["65 excluded credentials", "create", createOptions({}, { excludeCredentials: Array.from({ length: 65 }, () => ({ type: "public-key", id: CRED })) })],
    ["only allowed credentials of another type", "get", getOptions({}, { allowCredentials: [{ type: "other", id: CRED }] })],
    ["a large blob the site requires", "create", createOptions({}, { extensions: { largeBlob: { support: "required" } } })],
    ["a user name over 16 KiB", "create", createOptions({}, { user: { id: bytes(1), name: "x".repeat(16 * 1024 + 1) } })],
    ["a signal already aborted", "get", getOptions({ signal: AbortSignal.abort() })],
    ["a getter of the page that throws", "create", { get publicKey(): never { throw new Error("boom"); } }],
  ];
  for (const [name, op, options] of cases) {
    const before = p.system.length;
    const got = await (op === "create" ? creds(p).create(options) : creds(p).get(options)).catch((e: Error) => `threw ${e.message}`);
    assert.equal(p.system.length, before + 1, name);
    assert.equal(p.system[before]!.args[0], options, name);
    assert.ok(got === `system-${op}` || /boom/.test(String(got)), `${name}: ${got}`);
  }
  assert.equal(w.requests.length, 0);
  assert.equal(p.sent.length, 0, "the relay was not even asked");
});

test("a document without the focus, or hidden, is not served (the browser refuses it)", async () => {
  const w = await world();
  const p = page(w);
  p.focused = false;
  assert.equal(await creds(p).get(getOptions()), "system-get");
  assert.equal(w.requests.length, 0);
});

test("without the relay (extension reloaded, other world missing) the page falls back at once", async () => {
  const p = page(null, { relay: false });
  assert.equal(await creds(p).create(createOptions()), "system-create");
  assert.equal(await creds(p).get(getOptions()), "system-get");
});

test("the relay sent the request but the background never answered: NotAllowedError, no second dialog", async () => {
  const p = page(null);
  await assert.rejects(creds(p).get(getOptions()), (e: any) => e.name === "NotAllowedError");
  assert.equal(p.system.length, 0);
});

test("insecure context: nothing is replaced", () => {
  const p = page(null, { secure: false, url: "http://example.test/" });
  const proto = (p.win.CredentialsContainer as any).prototype;
  assert.equal(proto.create.name, "value");
});

test("called on another object: the browser's function, which refuses it", async () => {
  const w = await world();
  const p = page(w);
  const create = creds(p).create;
  await assert.rejects(create.call({}, createOptions()), /Illegal invocation/);
  assert.equal(w.requests.length, 0);
});

// ---- AbortSignal, timeouts, one at a time ------------------------------------------------------------------

test("AbortSignal: the call rejects with the signal's reason at once; the late answer is dropped", async () => {
  const w = await world();
  let release: () => void = () => undefined;
  const held = new Promise<void>((r) => (release = r));
  const p = page(w);
  w.answer = (r) => appAnswer(r);
  const original = w.passkeys.handle.bind(w.passkeys);
  w.passkeys.handle = async (m, s) => {
    await held;
    return original(m, s);
  };
  const ctl = new AbortController();
  const pending = creds(p).get(getOptions({ signal: ctl.signal }));
  await sleep(5);
  ctl.abort(new Error("user went away"));
  await assert.rejects(pending, /user went away/);
  release();
  await sleep(30);
  assert.equal(p.system.length, 0);
  // A new request works once the first is gone.
  const again = await creds(p).get(getOptions());
  assert.equal(again.type, "public-key");
});

test("one request at a time per document: a second one while the first waits is NotAllowedError", async () => {
  const w = await world();
  const p = page(w);
  const first = creds(p).create(createOptions());
  await assert.rejects(creds(p).get(getOptions()), (e: any) => e.name === "NotAllowedError");
  assert.equal((await first).type, "public-key");
});

test("the wait for the app follows the page's timeout, within bounds (Windows Hello takes time)", async () => {
  assert.equal(requestTimeout(undefined), DEFAULT_TIMEOUT_MS);
  assert.equal(requestTimeout(1000), MIN_TIMEOUT_MS);
  assert.equal(requestTimeout(120_000), 120_000);
  assert.equal(requestTimeout(10 ** 12), MAX_TIMEOUT_MS);
  const seen: (number | undefined)[] = [];
  let closes = 0;
  const link: Link = {
    close: () => closes++,
    request: async (r, o) => {
      seen.push(o?.timeoutMs);
      if (r.type === "passkey_get") throw new Error("timed out waiting for the app");
      return { type: "error", code: "not_allowed" };
    },
  };
  const passkeys = new Passkeys({ extensionId: EXT, connect: async () => link });
  const ask = { kind: "aegis.passkey", op: "get", options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred", timeout: 90_000 } };
  assert.deepEqual(await passkeys.handle(ask, top()), { state: "error", name: "NotAllowedError" }, "timed out: the app may still be asking");
  assert.deepEqual(seen, [90_000]);
  assert.equal(closes, 1, "timed out: the connection is closed so that the app closes its window (D126)");
  const closed: Link = { request: async () => Promise.reject(new Error("native host disconnected")) };
  const p2 = new Passkeys({ extensionId: EXT, connect: async () => closed });
  assert.deepEqual(await p2.handle(ask, top()), { state: "fallback" }, "the connection ended: the app did nothing");
});

test("the page gives up while the app asks the user: the connection is closed and the request is not made again (D126)", async () => {
  let closes = 0;
  const seen: AbortSignal[] = [];
  const pending: { reject: (e: Error) => void }[] = [];
  const link: Link = {
    close: () => {
      closes++;
      pending.forEach((p) => p.reject(new ConnectionLost("closed by the extension")));
    },
    request: (_r, o) =>
      new Promise((_resolve, reject) => {
        seen.push(o!.signal!);
        pending.push({ reject });
      }),
  };
  const passkeys = new Passkeys({ extensionId: EXT, connect: async () => link });
  const ask = { kind: "aegis.passkey", op: "get", options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" } };
  const waiting = passkeys.handle(ask, top());
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(seen.length, 1);
  // a cancel from another tab, from a frame that is not the top one or from another extension does nothing
  assert.equal(await passkeys.handle({ kind: "aegis.passkey.cancel" }, { id: EXT, url: PAGE, frameId: 0, tab: { id: 99 } }), null);
  assert.equal(await passkeys.handle({ kind: "aegis.passkey.cancel" }, { id: EXT, url: PAGE, frameId: 3, tab: { id: 1 } }), null);
  assert.equal(await passkeys.handle({ kind: "aegis.passkey.cancel" }, { id: "other", url: PAGE, frameId: 0, tab: { id: 1 } }), null);
  assert.equal(closes, 0);
  assert.equal(await passkeys.handle({ kind: "aegis.passkey.cancel" }, top()), null);
  assert.equal(closes, 1);
  assert.equal(seen[0]!.aborted, true);
  assert.deepEqual(await waiting, { state: "error", name: "NotAllowedError" });
  assert.equal(seen.length, 1, "no second request");
  // nothing in flight: a late cancel and the closing of the tab do nothing
  passkeys.cancelTab(1);
  assert.equal(closes, 1);
});

test("the tab closes while the app asks the user: the same as the page giving up", async () => {
  let closes = 0;
  const link: Link = { close: () => closes++, request: () => new Promise(() => undefined) };
  const passkeys = new Passkeys({ extensionId: EXT, connect: async () => link });
  const ask = { kind: "aegis.passkey", op: "get", options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" } };
  void passkeys.handle(ask, top());
  await new Promise((r) => setTimeout(r, 5));
  passkeys.cancelTab(1);
  assert.equal(closes, 1);
});

test("the relay tells the background when the page's AbortSignal fires", async () => {
  const w = await world();
  const p = page(w);
  w.answer = () => new Promise<never>(() => undefined) as never;
  const controller = new AbortController();
  const outcome = creds(p).get({ ...getOptions(), signal: controller.signal });
  await new Promise((r) => setTimeout(r, 5));
  controller.abort();
  await assert.rejects(outcome, (e: any) => e.name === "AbortError");
  assert.deepEqual(p.sent.at(-1), { kind: "aegis.passkey.cancel" });
});

test("the page is left while the app asks the user: the relay gives the request up", async () => {
  const w = await world();
  const p = page(w);
  w.answer = () => new Promise<never>(() => undefined) as never;
  void creds(p).get(getOptions()).catch(() => undefined);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(p.sent.length, 1);
  p.win.dispatchEvent(new p.win.Event("pagehide"));
  assert.deepEqual(p.sent.at(-1), { kind: "aegis.passkey.cancel" });
  // nothing in flight any more: leaving again sends nothing
  p.win.dispatchEvent(new p.win.Event("pagehide"));
  assert.equal(p.sent.length, 2);
});

// ---- hostile pages ------------------------------------------------------------------------------------------

test("hostile: the URL is the browser's; fields a page adds to its request are dropped", async () => {
  const w = await world();
  const p = page(w);
  // The page talks to the relay directly, with the URL and origin of a bank.
  const replies: string[] = [];
  p.win.addEventListener(REPLY_EVENT, (e) => replies.push((e as CustomEvent).detail));
  const detail = JSON.stringify({
    id: 77,
    op: "get",
    url: "https://bank.test/",
    origin: "https://bank.test",
    options: { rpId: "bank.test", challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred", url: "https://bank.test/", crossOrigin: false },
  });
  p.win.dispatchEvent(new p.win.CustomEvent(REQUEST_EVENT, { detail }));
  await until(() => replies.length === 2);
  assert.deepEqual(w.requests[0], { type: "passkey_get", url: PAGE, rp_id: "bank.test", challenge: toBase64(CHALLENGE), allow: [], user_verification: "preferred", cross_origin: false });
  // (The app compares rp_id with the URL and answers url_mismatch: here the fake app does not, see the next test.)
});

test("hostile: an answer for another origin, challenge or operation never reaches the page", async () => {
  const w = await world();
  const p = page(w);
  const bad: ((r: Request) => Response)[] = [
    (r) => withClientData(appAnswer(r), { origin: "https://bank.test" }),
    (r) => withClientData(appAnswer(r), { challenge: "AAAA" }),
    (r) => withClientData(appAnswer(r), { type: "webauthn.create" }),
    (r) => withClientData(appAnswer(r), { crossOrigin: true }),
    (r) => ({ ...(appAnswer(r) as object), client_data_json: new TextEncoder().encode("not json") }) as Response,
    () => ({ type: "status", locked: false }),
  ];
  for (const answer of bad) {
    w.answer = answer;
    await assert.rejects(creds(p).get(getOptions()), (e: any) => e.name === "NotAllowedError");
  }
  // An assertion by a credential outside allowCredentials.
  w.answer = appAnswer;
  await assert.rejects(creds(p).get(getOptions({}, { allowCredentials: [{ type: "public-key", id: bytes(7, 7, 7) }] })), (e: any) => e.name === "NotAllowedError");
  assert.equal(p.system.length, 0);
});

function withClientData(response: Response, change: Record<string, unknown>): Response {
  const r = response as Extract<Response, { type: "passkey_asserted" }>;
  const data = { ...JSON.parse(new TextDecoder().decode(r.client_data_json)), ...change };
  return { ...r, client_data_json: new TextEncoder().encode(JSON.stringify(data)) };
}

async function until(check: () => boolean): Promise<void> {
  for (let i = 0; i < 400 && !check(); i++) await sleep(5);
  assert.ok(check(), "timed out");
}

test("hostile: sub-frames, other schemes, other senders are not served and the app is not contacted", async () => {
  const w = await world();
  const ask = { kind: "aegis.passkey", op: "get", options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" } };
  assert.deepEqual(await w.passkeys.handle(ask, { id: EXT, url: PAGE, frameId: 4, tab: { id: 1 } }), { state: "fallback" }, "a frame (D94/403)");
  assert.deepEqual(await w.passkeys.handle(ask, { id: EXT, url: PAGE, frameId: 0 }), { state: "fallback" }, "no tab");
  for (const url of ["about:blank", "file:///c:/x.html", "data:text/html,x", "chrome-extension://abc/x.html", "not a url"]) {
    assert.deepEqual(await w.passkeys.handle(ask, top(url)), { state: "fallback" }, url);
  }
  assert.equal(await w.passkeys.handle(ask, { ...top(), id: "another-extension" }), null);
  assert.equal(await w.passkeys.handle({ ...ask, kind: "aegis.logins" }, top()), null);
  assert.equal(w.connects, 0, "not even a connection");
});

test("hostile: malformed requests reaching the background are not sent to the app", async () => {
  const w = await world();
  const good = { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" };
  const bad: unknown[] = [
    { ...good, challenge: "not base64!" },
    { ...good, challenge: toBase64(new Uint8Array(32 * 1024 + 1)) },
    { ...good, rpId: "example..test" },
    { ...good, rpId: "a".repeat(254) },
    { ...good, allow: Array.from({ length: 65 }, () => toBase64(CRED)) },
    { ...good, allow: [toBase64(new Uint8Array(1024))] },
    { ...good, userVerification: "always" },
    { ...good, timeout: -1 },
    { ...good, challenge: "AB==" }, // not canonical: non-zero padding bits
  ];
  for (const options of bad) assert.deepEqual(await w.passkeys.handle({ kind: "aegis.passkey", op: "get", options }, top()), { state: "fallback" }, JSON.stringify(options));
  const create = { rpName: "E", userId: toBase64(bytes(1)), userName: "a", challenge: toBase64(CHALLENGE), algorithms: [-7], exclude: [], userVerification: "preferred" };
  for (const options of [{ ...create, userId: toBase64(new Uint8Array(65)) }, { ...create, algorithms: [1.5] }, { ...create, rpName: 5 }, { ...create, exclude: "x" }]) {
    assert.deepEqual(await w.passkeys.handle({ kind: "aegis.passkey", op: "create", options }, top()), { state: "fallback" }, JSON.stringify(options));
  }
  assert.deepEqual(await w.passkeys.handle({ kind: "aegis.passkey", op: "delete", options: good }, top()), { state: "fallback" });
  assert.equal(w.requests.length, 0);
});

test("hostile: the page replacing globals after the shim is installed does not change what it sends", async () => {
  const w = await world();
  const p = page(w);
  const win = p.win as any;
  win.CustomEvent = function () {
    throw new Error("hijacked");
  };
  win.dispatchEvent = () => true;
  win.addEventListener = () => undefined;
  const cred = await creds(p).create(createOptions());
  assert.equal(cred.type, "public-key");
  assert.equal(w.requests.length, 1);
});

test("hostile: the relay ignores what is not a well-formed request (no acknowledgement)", async () => {
  const w = await world();
  const p = page(w);
  const replies: string[] = [];
  p.win.addEventListener(REPLY_EVENT, (e) => replies.push((e as CustomEvent).detail));
  for (const detail of [null, 5, "{", "[]", JSON.stringify({ id: 0, op: "get" }), JSON.stringify({ id: 1, op: "get", options: {} }), JSON.stringify({ id: 2, op: "steal" })]) {
    p.win.dispatchEvent(new p.win.CustomEvent(REQUEST_EVENT, { detail }));
  }
  await sleep(20);
  assert.deepEqual(replies, []);
  assert.equal(p.sent.length, 0);
});

// ---- small pieces -------------------------------------------------------------------------------------------

test("error codes map to the page's outcome", () => {
  assert.deepEqual(outcome("excluded"), { state: "error", name: "InvalidStateError" });
  assert.deepEqual(outcome("busy"), { state: "error", name: "NotAllowedError" });
  // the user cancelled in the app's window (D126): NotAllowedError, never the browser's authenticator
  assert.deepEqual(outcome("not_allowed"), { state: "error", name: "NotAllowedError" });
  for (const c of ["no_credentials", "locked", "url_mismatch", "not_supported", "internal", "unknown_type", "app_unavailable"] as const) assert.deepEqual(outcome(c), { state: "fallback" }, c);
});

test("clientDataJSON check", () => {
  const cd = (o: object) => new TextEncoder().encode(JSON.stringify(o));
  const ok = { type: "webauthn.get", challenge: toBase64Url(CHALLENGE), origin: "https://example.test" };
  assert.ok(clientDataMatches(cd(ok), "webauthn.get", CHALLENGE, "https://example.test/a?b"));
  assert.ok(clientDataMatches(cd({ ...ok, origin: "http://localhost:8080" }), "webauthn.get", CHALLENGE, "http://localhost:8080/x"));
  assert.ok(!clientDataMatches(cd({ ...ok, origin: "https://example.test:444" }), "webauthn.get", CHALLENGE, "https://example.test/"));
  assert.ok(!clientDataMatches(new Uint8Array([0xff]), "webauthn.get", CHALLENGE, "https://example.test/"));
});

test("replies from the background are read strictly", () => {
  assert.deepEqual(parsePasskeyReply(null), { state: "error", name: "NotAllowedError" });
  assert.deepEqual(parsePasskeyReply({ state: "error", name: "SyntaxError" }), { state: "error", name: "NotAllowedError" });
  assert.deepEqual(parsePasskeyReply({ state: "fallback", extra: 1 }), { state: "fallback" });
  assert.deepEqual(parsePasskeyReply({ state: "created", credentialId: "AA==" }), { state: "error", name: "NotAllowedError" });
  assert.deepEqual(parsePasskeyReply({ state: "asserted", credentialId: "AA==", clientDataJSON: "AA==", authenticatorData: "AA==", signature: "AA==", userHandle: 5 }), {
    state: "error",
    name: "NotAllowedError",
  });
});

test("EXT-B07: shimmed credential supports for...in enumeration while keeping Object.keys(cred) empty", async () => {
  const w = await world();
  const p = page(w);
  const created = await creds(p).create(createOptions());
  assert.deepEqual(Object.keys(created), []);
  assert.deepEqual(Object.keys(created.response), []);
  const credKeys: string[] = [];
  for (const k in created) credKeys.push(k);
  for (const expected of ["id", "rawId", "type", "response", "authenticatorAttachment", "getClientExtensionResults", "toJSON"]) {
    assert.ok(credKeys.includes(expected), `for...in on created credential includes ${expected}`);
  }
  const attKeys: string[] = [];
  for (const k in created.response) attKeys.push(k);
  for (const expected of ["clientDataJSON", "attestationObject", "getAuthenticatorData", "getPublicKey", "getPublicKeyAlgorithm", "getTransports"]) {
    assert.ok(attKeys.includes(expected), `for...in on attestation response includes ${expected}`);
  }

  const asserted = await creds(p).get(getOptions());
  assert.deepEqual(Object.keys(asserted), []);
  assert.deepEqual(Object.keys(asserted.response), []);
  const assertKeys: string[] = [];
  for (const k in asserted.response) assertKeys.push(k);
  for (const expected of ["clientDataJSON", "authenticatorData", "signature", "userHandle"]) {
    assert.ok(assertKeys.includes(expected), `for...in on assertion response includes ${expected}`);
  }
});

test("EXT-B07: uppercase rpId is normalized to lowercase in create and get", async () => {
  const w = await world();
  const p = page(w);
  const c = await creds(p).create(createOptions({}, { rp: { id: "Example.Test", name: "Example" } }));
  assert.equal(c.type, "public-key");
  assert.equal((w.requests[0] as { rp_id?: string }).rp_id, "example.test");

  const g = await creds(p).get(getOptions({}, { rpId: "EXAMPLE.TEST" }));
  assert.equal(g.type, "public-key");
  assert.equal((w.requests[1] as { rp_id?: string }).rp_id, "example.test");
});

test("EXT-B07: cancelTab during connect() aborts before sending any request to the desktop app", async () => {
  let resolveConnect!: (link: Link) => void;
  let sentRequests = 0;
  let closes = 0;
  const link: Link = {
    close: () => closes++,
    request: async () => {
      sentRequests++;
      return { type: "error", code: "not_allowed" };
    },
  };
  const passkeys = new Passkeys({
    extensionId: EXT,
    connect: () => new Promise<Link>((r) => (resolveConnect = r)),
  });
  const ask = { kind: "aegis.passkey", op: "get", options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" } };
  const pending = passkeys.handle(ask, top());
  await sleep(5);
  // Tab navigates or closes while connect() is still in flight.
  passkeys.cancelTab(1);
  resolveConnect(link);
  assert.deepEqual(await pending, { state: "error", name: "NotAllowedError" });
  assert.equal(sentRequests, 0, "request was never sent to the desktop app after cancelTab during connect()");
  assert.equal(closes, 0);
});

test("EXT-D08: Relay does nothing in an insecure context", async () => {
  const w = await world();
  const p = page(w, { secure: false, url: "http://example.test/" });
  const replies: string[] = [];
  p.win.addEventListener(REPLY_EVENT, (e) => replies.push((e as CustomEvent).detail));
  const detail = JSON.stringify({
    id: 1,
    op: "get",
    options: { challenge: toBase64(CHALLENGE), allow: [], userVerification: "preferred" },
  });
  p.win.dispatchEvent(new p.win.CustomEvent(REQUEST_EVENT, { detail }));
  await sleep(20);
  assert.deepEqual(replies, [], "relay ignored events on insecure context");
  assert.equal(p.sent.length, 0);
});

test("GitHub @github/webauthn-json: assigning cred.toJSON and derived fields works in strict mode", async () => {
  const w = await world();
  const p = page(w);

  const created = (await creds(p).create(createOptions())) as Record<string, unknown> & {
    response: Record<string, unknown> & { getTransports: () => string[] };
    getClientExtensionResults: () => Record<string, unknown>;
  };
  created.toJSON = () => ({ id: created.id, type: created.type });
  created.clientExtensionResults = created.getClientExtensionResults();
  created.response.transports = created.response.getTransports();
  assert.equal((created.toJSON as () => { id: string })().id, created.id);

  const asserted = (await creds(p).get(getOptions())) as Record<string, unknown> & {
    getClientExtensionResults: () => Record<string, unknown>;
  };
  asserted.toJSON = () => ({ id: asserted.id, type: asserted.type });
  asserted.clientExtensionResults = asserted.getClientExtensionResults();
  assert.equal((asserted.toJSON as () => { id: string })().id, asserted.id);
});
