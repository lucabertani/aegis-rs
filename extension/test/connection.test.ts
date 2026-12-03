// Handshake and session against a fake app written in TypeScript (test/fake-app.ts).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { toHex } from "../src/bytes.ts";
import { Connection, ConnectionLost, appStateAfter, isAppUnavailable, retryingConnect, type ConnectOptions, type NativePort } from "../src/native.ts";
import { ProtocolError, RemoteError } from "../src/wire.ts";
import { FakeApp, MemoryStorage } from "./fake-app.ts";

function options(app: FakeApp, storage: MemoryStorage, extra: Partial<ConnectOptions> = {}): ConnectOptions {
  return {
    connect: () => app,
    storage,
    browser: "firefox",
    extension: "0.1.0",
    pairingName: "Firefox",
    handshakeTimeoutMs: 500,
    approvalTimeoutMs: 500,
    requestTimeoutMs: 500,
    ...extra,
  };
}

test("first connection associates, stores the pairing, opens and pings", async () => {
  const pairings = new Map();
  const storage = new MemoryStorage();
  const codes: (string | null)[] = [];
  const app = new FakeApp({ pairings });
  const conn = await Connection.open(options(app, storage, { onPairingCode: (c) => codes.push(c) }));
  assert.deepEqual(await conn.ping(), { locked: false });
  assert.equal(codes.length, 2);
  assert.match(codes[0] ?? "", /^\d{4} \d{4}$/);
  assert.equal(codes[0], app.codeShown, "the user sees the same code in both places");
  assert.equal(codes[1], null);
  assert.ok(storage.pairing);
  assert.equal(pairings.size, 1);
  assert.deepEqual(pairings.get(toHex(storage.pairing.id)), storage.pairing.key);
  assert.equal(app.browser, "firefox");
  conn.close();
});

test("a later connection opens straight away, with no new association", async () => {
  const pairings = new Map();
  const storage = new MemoryStorage();
  (await Connection.open(options(new FakeApp({ pairings }), storage))).close();
  const second = new FakeApp({ pairings, approve: () => assert.fail("must not ask again") });
  const conn = await Connection.open(options(second, storage));
  assert.deepEqual(await conn.ping(), { locked: false });
  assert.equal(second.codeShown, null);
  conn.close();
});

test("the user refuses the association: error denied, nothing stored", async () => {
  const storage = new MemoryStorage();
  const codes: (string | null)[] = [];
  await assert.rejects(
    Connection.open(options(new FakeApp({ approve: () => false }), storage, { onPairingCode: (c) => codes.push(c) })),
    (e: unknown) => e instanceof RemoteError && e.code === "denied",
  );
  assert.equal(storage.pairing, null);
  assert.equal(codes.at(-1), null, "the code is withdrawn");
});

test("the approval wait times out", async () => {
  await assert.rejects(Connection.open(options(new FakeApp({ approve: () => new Promise(() => {}) }), new MemoryStorage(), { approvalTimeoutMs: 30 })), /timed out/);
});

test("a pairing the app forgot is dropped and made again", async () => {
  const storage = new MemoryStorage();
  (await Connection.open(options(new FakeApp(), storage))).close();
  const old = storage.pairing;
  const fresh = new Map();
  // A new connection to an app that knows no pairings (each attempt is a new connection).
  const conn = await Connection.open(options(new FakeApp(), storage, { connect: () => new FakeApp({ pairings: fresh }) }));
  assert.ok(storage.pairing && old && toHex(storage.pairing.id) !== toHex(old.id));
  assert.deepEqual(await conn.ping(), { locked: false });
  conn.close();
});

test("a server proof that does not verify ends the connection", async () => {
  const storage = new MemoryStorage();
  await assert.rejects(Connection.open(options(new FakeApp({ badProof: true }), storage)), (e: unknown) => e instanceof ProtocolError && e.code === "auth_failed");
});

test("a welcome for a version the extension did not offer is refused", async () => {
  await assert.rejects(Connection.open(options(new FakeApp({ welcomeVersion: 2 }), new MemoryStorage())), (e: unknown) => e instanceof ProtocolError && e.code === "unsupported_version");
});

test("responses are matched by id; several requests in flight keep their order", async () => {
  const app = new FakeApp({
    respond: (request, id) => (request.type === "get_logins" ? { type: "logins", logins: [] } : request.type === "status" ? { type: "status", locked: id % 2 === 0 } : null),
  });
  const conn = await Connection.open(options(app, new MemoryStorage()));
  const answers = await Promise.all([
    conn.request({ type: "status" }),
    conn.request({ type: "get_logins", url: "https://example.com/" }),
    conn.request({ type: "status" }),
    conn.request({ type: "status" }),
  ]);
  assert.deepEqual(answers.map((a) => a.type), ["status", "logins", "status", "status"]);
  assert.deepEqual(answers.filter((a) => a.type === "status").map((a) => a.locked), [false, false, true]); // ids 1, 3, 4
  assert.deepEqual(app.requests.map((r) => r.type), ["status", "get_logins", "status", "status"]);
  conn.close();
});

test("an error response keeps the session open; events reach the handler", async () => {
  const events: string[] = [];
  const app = new FakeApp({ respond: (request) => (request.type === "unlock" ? { type: "error", code: "locked" } : { type: "status", locked: true }) });
  const conn = await Connection.open(options(app, new MemoryStorage(), { onEvent: (e) => events.push(e.type) }));
  assert.deepEqual(await conn.request({ type: "unlock" }), { type: "error", code: "locked" });
  await app.sendSealed(null, { type: "unlocked" });
  assert.deepEqual(await conn.ping(), { locked: true });
  assert.deepEqual(events, ["unlocked"]);
  conn.close();
});

test("a request with no answer times out and the connection closes when the app hangs up", async () => {
  const app = new FakeApp({ respond: () => null });
  const closed: (Error | null)[] = [];
  const conn = await Connection.open(options(app, new MemoryStorage(), { requestTimeoutMs: 30, onClose: (r) => closed.push(r) }));
  await assert.rejects(conn.ping(), /timed out/);
  const pending = conn.ping().then(() => "answered", (e: Error) => e.message);
  setTimeout(() => app.hangUp(), 5);
  assert.match(await pending, /closed|disconnected|timed out/);
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(conn.closed);
  assert.equal(closed.length, 1);
  await assert.rejects(conn.ping(), /closed/);
});

test("a request that loses its connection (the app restarted) is made again on a new one, once (step 7.7)", async () => {
  const pairings = new Map();
  const storage = new MemoryStorage();
  const apps = [new FakeApp({ pairings, respond: () => null }), new FakeApp({ pairings }), new FakeApp({ pairings })];
  let opened = 0;
  let current: Promise<Connection> | null = null;
  // what background.ts does: one connection, forgotten when it closes
  const connect = () => (current ??= Connection.open(options(apps[opened++] ?? assert.fail("a third connection"), storage, { onClose: () => (current = null) })));
  const link = await retryingConnect(connect)();
  const pending = link.request({ type: "status" });
  setTimeout(() => apps[0]?.hangUp(), 5);
  assert.deepEqual(await pending, { type: "status", locked: false });
  assert.equal(opened, 2, "a second connection was opened, with the same pairing and no new approval");
  assert.equal(apps[1]?.codeShown, null);
  // a request on a connection that was closed before it was asked is made again too
  const second = await connect();
  second.close();
  assert.deepEqual(await link.request({ type: "status" }), { type: "status", locked: false });
  assert.equal(opened, 3);
});

test("a request that fails for another reason, or on the new connection too, is not made again", async () => {
  let asked = 0;
  const failing: { request: () => Promise<never> } = { request: () => (asked++, Promise.reject(new Error("timed out waiting for the app"))) };
  await assert.rejects(retryingConnect(async () => failing)().then((l) => l.request({ type: "status" })), /timed out/);
  assert.equal(asked, 1);
  let tries = 0;
  const lost = { request: () => (tries++, Promise.reject(new ConnectionLost("native host disconnected"))) };
  await assert.rejects(retryingConnect(async () => lost)().then((l) => l.request({ type: "status" })), (e: unknown) => e instanceof ConnectionLost);
  assert.equal(tries, 2, "one more try on a new connection, then the error");
});

test("a sealed message out of sequence closes the connection", async () => {
  const app = new FakeApp({ badSeq: true });
  const conn = await Connection.open(options(app, new MemoryStorage()));
  await assert.rejects(conn.ping(), (e: unknown) => e instanceof ProtocolError && e.code === "bad_sequence");
  assert.ok(app.disconnected);
});

// What `nm-host` does with the app off: every `hello` gets the frame generated by the Rust crate
// (extension/test/vectors.json, frames.app_unavailable). It never reads the message.
const vectors = JSON.parse(readFileSync(new URL("./vectors.json", import.meta.url), "utf8")) as { frames: { app_unavailable: string } };

function hostWithAppOff(): NativePort & { hellos: number; disconnected: boolean } {
  let onMessage: ((m: unknown) => void) | null = null;
  const port = {
    hellos: 0,
    disconnected: false,
    postMessage(_message: unknown) {
      port.hellos += 1;
      setTimeout(() => onMessage?.(JSON.parse(vectors.frames.app_unavailable)), 1);
    },
    disconnect() {
      port.disconnected = true;
    },
    onMessage: { addListener: (l: (m: unknown) => void) => void (onMessage = l) },
    onDisconnect: { addListener: () => {} },
  };
  return port;
}

test("with the app off the connection fails with app_unavailable, keeps the pairing, and the next try can succeed", async () => {
  const storage = new MemoryStorage();
  const paired = new FakeApp();
  (await Connection.open(options(paired, storage))).close();
  const saved = storage.pairing;
  assert.ok(saved);

  const off = hostWithAppOff();
  const error = await Connection.open(options(paired, storage, { connect: () => off })).then(
    () => null,
    (e: unknown) => e,
  );
  assert.ok(isAppUnavailable(error));
  assert.ok(error instanceof RemoteError && error.versions.length === 0);
  assert.equal(appStateAfter(error), "app_unavailable");
  assert.equal(off.hellos, 1, "no automatic retry and no association attempt");
  assert.ok(off.disconnected);
  assert.equal(storage.pairing, saved, "app_unavailable is not not_associated: the pairing stays");

  // The app is started: the next attempt (a new connection, a new hello) works.
  const up = new FakeApp({ pairings: paired.pairings });
  const conn = await Connection.open(options(up, storage));
  assert.deepEqual(await conn.ping(), { locked: false });
  conn.close();
});

test("the app state after an attempt", () => {
  assert.equal(appStateAfter(null), "connected");
  assert.equal(appStateAfter(new RemoteError("app_unavailable")), "app_unavailable");
  assert.equal(appStateAfter(new RemoteError("busy")), "error");
  assert.equal(appStateAfter(new Error("native host disconnected")), "error");
});
