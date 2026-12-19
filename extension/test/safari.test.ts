// The port of Safari against a fake Safari: one answer per message, and a component that holds the connection to the
// fake app (what crates/nm-host/src/exchange.rs does).

import assert from "node:assert/strict";
import { test } from "node:test";

import { Connection, ConnectionLost, retryingConnect, type ConnectOptions } from "../src/native.ts";
import { MessageBudget, SafariPort, type SafariRuntime } from "../src/safari.ts";
import { FakeApp, MemoryStorage, type AppOptions } from "./fake-app.ts";

const soon = (ms = 0) => new Promise<void>((resolve) => setTimeout(resolve, ms));

interface Line {
  app: FakeApp;
  frames: string[];
  closed: boolean;
  arrived: (() => void) | null;
}

class FakeSafari implements SafariRuntime {
  readonly lines = new Map<string, Line>();
  /** Every message, the ones to stay awake included, with the time it came. */
  readonly messages: { text: string; at: number }[] = [];
  awakeOpen = 0;
  /** Answers instead of the component. */
  intercept: ((text: string) => Promise<unknown> | undefined) | null = null;
  /** How long a `receive` waits before it says "wait". */
  patience = 1_000;
  readonly #makeApp: () => FakeApp;
  #awakeEnds: (() => void)[] = [];

  constructor(options: AppOptions | (() => FakeApp) = {}) {
    this.#makeApp = typeof options === "function" ? options : () => new FakeApp(options);
  }

  said(word: string): string[] {
    return this.messages.map((m) => m.text).filter((text) => text.startsWith(word));
  }

  async sendNativeMessage(_application: string, text: string): Promise<unknown> {
    this.messages.push({ text, at: performance.now() });
    const instead = this.intercept?.(text);
    if (instead) return instead;
    await soon();
    const [head = "", ...rest] = text.split("\n");
    const [word, id = ""] = head.split(" ");
    if (word === "send") {
      const line = this.lines.get(id) ?? this.#open(id);
      if (line.closed) return "closed";
      line.app.postMessage(JSON.parse(rest.join("\n")));
      return "ok";
    }
    const line = this.lines.get(id);
    if (word === "receive") {
      if (line && !line.closed && line.frames.length === 0) await Promise.race([new Promise<void>((resolve) => (line.arrived = resolve)), soon(this.patience)]);
      const frame = line?.frames.shift();
      return frame !== undefined ? `frame\n${frame}` : !line || line.closed ? "closed" : "wait";
    }
    if (word === "close" && line) this.#shut(line);
    return "ok";
  }

  connectNative() {
    this.awakeOpen++;
    let open = true;
    return {
      postMessage: (text: string) => void (open && this.messages.push({ text, at: performance.now() })),
      disconnect: () => {
        if (open) this.awakeOpen--;
        open = false;
      },
      onDisconnect: { addListener: (listener: () => void) => void this.#awakeEnds.push(listener) },
    };
  }

  /** Safari ends the port that keeps the script awake. */
  endAwake(): void {
    this.awakeOpen--;
    for (const listener of this.#awakeEnds.splice(0)) listener();
  }

  #open(id: string): Line {
    const line: Line = { app: this.#makeApp(), frames: [], closed: false, arrived: null };
    line.app.onMessage.addListener((message) => {
      line.frames.push(JSON.stringify(message));
      line.arrived?.();
    });
    line.app.onDisconnect.addListener(() => this.#shut(line));
    this.lines.set(id, line);
    return line;
  }

  #shut(line: Line): void {
    line.closed = true;
    line.arrived?.();
  }
}

function options(safari: FakeSafari, storage = new MemoryStorage(), extra: Partial<ConnectOptions> = {}): ConnectOptions {
  return {
    connect: () => new SafariPort(safari, new MessageBudget(10_000)),
    storage,
    browser: "safari",
    extension: "0.1.0",
    pairingName: "Safari",
    handshakeTimeoutMs: 1_000,
    approvalTimeoutMs: 1_000,
    requestTimeoutMs: 1_000,
    ...extra,
  };
}

test("safari: the whole handshake, requests and their answers", async () => {
  const safari = new FakeSafari();
  const connection = await Connection.open(options(safari));
  assert.deepEqual(await connection.ping(), { locked: false });
  assert.equal([...safari.lines.values()][0]?.app.browser, "safari");
  connection.close();
});

test("safari: many requests at once reach the app one at a time and in order", async () => {
  const safari = new FakeSafari();
  const connection = await Connection.open(options(safari));
  let open = 0;
  let most = 0;
  const send = safari.sendNativeMessage.bind(safari);
  safari.sendNativeMessage = async (application, text) => {
    if (!text.startsWith("send")) return send(application, text);
    most = Math.max(most, ++open);
    return send(application, text).finally(() => open--);
  };
  // a frame out of its place has a wrong number, and the fake app ends the connection
  await Promise.all(Array.from({ length: 60 }, () => connection.ping()));
  assert.equal(most, 1);
  connection.close();
});

test("safari: an event of the app arrives unasked, also after a receive that found nothing", async () => {
  const safari = new FakeSafari();
  safari.patience = 5;
  const port = new SafariPort(safari, new MessageBudget(10_000));
  const got: unknown[] = [];
  port.onMessage.addListener((message) => got.push(message));
  port.postMessage({ type: "hello", versions: [1], browser: "safari", extension: "1", nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" });
  while (safari.said("receive").length < 4) await soon(1);
  assert.equal(got.length, 1, "the welcome");
  const line = [...safari.lines.values()][0];
  line?.frames.push('{"n":1}', '{"n":2}');
  line?.arrived?.();
  while (got.length < 3) await soon(1);
  assert.deepEqual(got.slice(1), [{ n: 1 }, { n: 2 }]);
  port.disconnect();
});

test("safari: the app restarted, and the next request goes through on a new connection", async () => {
  const pairings = new Map();
  const safari = new FakeSafari({ pairings });
  const storage = new MemoryStorage();
  let closed = 0;
  let current: Promise<Connection> | null = null;
  const connect = retryingConnect(() => (current ??= Connection.open(options(safari, storage, { onClose: () => ((current = null), closed++) }))));
  const link = await connect();
  assert.equal((await link.request({ type: "status" })).type, "status");
  [...safari.lines.values()][0]?.app.hangUp();
  while (closed === 0) await soon(1);
  assert.equal((await link.request({ type: "status" })).type, "status");
  assert.equal(safari.lines.size, 2);
  assert.equal(safari.awakeOpen, 1, "only the living connection keeps the script awake");
  link.close?.();
  assert.equal(safari.awakeOpen, 0);
});

test("safari: closing tells the component, after what was on its way, and not the listeners", async () => {
  const safari = new FakeSafari();
  const port = new SafariPort(safari, new MessageBudget(10_000));
  let ends = 0;
  port.onDisconnect.addListener(() => ends++);
  port.postMessage({ type: "x" });
  port.disconnect();
  port.disconnect();
  assert.throws(() => port.postMessage({ type: "y" }), /closed/);
  while (safari.said("close").length === 0) await soon(1);
  await soon(5);
  assert.equal(ends, 0);
  assert.equal(safari.said("close").length, 1);
  assert.equal(safari.said("receive").length, 0);
});

for (const [name, answer] of [
  ["Safari refuses the message", () => Promise.reject(new Error("SFErrorDomain error 3"))],
  ["the component says closed", () => Promise.resolve("closed")],
  ["the answer is not text", () => Promise.resolve({ frame: 1 })],
  ["the frame is not JSON", () => Promise.resolve("frame\n{")],
] as const) {
  test(`safari: ${name}: the port ends, once, and a request waiting is told the connection was lost`, async () => {
    const safari = new FakeSafari({ respond: () => null });
    const connection = await Connection.open(options(safari));
    const waiting = assert.rejects(connection.ping(), ConnectionLost);
    while ([...safari.lines.values()][0]?.app.requests.length !== 1) await soon(1);
    const line = [...safari.lines.values()][0];
    safari.intercept = (text) => (text.startsWith("receive") ? answer() : undefined);
    line?.frames.push("{}"); // ends the receive that is open: an empty message is a protocol error for the session
    safari.lines.forEach((l) => ((l.frames.length = 0), l.arrived?.()));
    await waiting;
    assert.equal(connection.closed, true);
    assert.equal(safari.awakeOpen, 0);
  });
}

test("safari: no more messages than the budget in its time, the others wait for their turn", async () => {
  const safari = new FakeSafari();
  const port = new SafariPort(safari, new MessageBudget(10, 60), 15);
  safari.intercept = (text) => (text.startsWith("send") ? Promise.resolve("ok") : text.startsWith("receive") ? new Promise(() => {}) : undefined);
  for (let n = 0; n < 35; n++) port.postMessage({ n });
  while (safari.said("send").length < 35) await soon(1);
  port.disconnect();
  assert.deepEqual(
    safari.said("send").map((text) => JSON.parse(text.split("\n")[1] ?? "").n),
    Array.from({ length: 35 }, (_, n) => n),
  );
  // the first message to stay awake is the one that opens the port: it is not held back
  const times = safari.messages.slice(1).map((m) => m.at);
  for (let i = 10; i < times.length; i++) assert.ok((times[i] ?? 0) - (times[i - 10] ?? 0) >= 55, `messages ${i - 10} to ${i} in ${(times[i] ?? 0) - (times[i - 10] ?? 0)} ms`);
});

test("safari: the script is kept awake while the port is open, also after Safari ended the port for it", async () => {
  const safari = new FakeSafari();
  const port = new SafariPort(safari, new MessageBudget(10_000), 5);
  while (safari.said("awake").length < 3) await soon(1);
  assert.equal(safari.awakeOpen, 1);
  safari.endAwake();
  assert.equal(safari.awakeOpen, 0);
  while (safari.awakeOpen === 0) await soon(1);
  port.disconnect();
  const beats = safari.said("awake").length;
  await soon(25);
  assert.equal(safari.said("awake").length, beats);
  assert.equal(safari.awakeOpen, 0);
});
