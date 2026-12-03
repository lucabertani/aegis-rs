// A fake app in TypeScript: the server side of the protocol over a fake port, written from
// docs/protocol.md and the Rust ServerSession, for the extension's tests.

import { toHex, type Bytes } from "../src/bytes.ts";
import { SessionKeys, pairingCode, randomBytes, NONCE_LEN } from "../src/crypto.ts";
import type { Request, Response } from "../src/message.ts";
import type { NativePort, Pairing, PairingStorage } from "../src/native.ts";
import { decodeEnvelope, encodeEnvelope, type Envelope, type ErrorCode } from "../src/wire.ts";

export class MemoryStorage implements PairingStorage {
  pairing: Pairing | null = null;
  async load() {
    return this.pairing;
  }
  async save(p: Pairing) {
    this.pairing = p;
  }
  async clear() {
    this.pairing = null;
  }
}

export interface AppOptions {
  /** Approved pairings, by id in hex. */
  pairings?: Map<string, Bytes>;
  /** Decides an association; default: approve. Gets the code the app would show. */
  approve?: (info: { name: string; browser: string; code: string }) => boolean | Promise<boolean>;
  respond?: (request: Request, id: number) => Response | null;
  version?: number;
  /** Breaks the server proof in `opened`. */
  badProof?: boolean;
  /** Seals responses with this sequence number instead of the right one. */
  badSeq?: boolean;
  /** Writes a wrong `v` in `welcome`. */
  welcomeVersion?: number;
}

type ServerState =
  | { kind: "await_hello" }
  | { kind: "await_auth"; clientNonce: Bytes }
  | { kind: "await_approval" }
  | { kind: "open"; keys: SessionKeys; recv: number; send: number }
  | { kind: "closed" };

/** One connection from the app's side; also the `NativePort` the extension talks to. */
export class FakeApp implements NativePort {
  readonly options: AppOptions;
  readonly pairings: Map<string, Bytes>;
  readonly serverNonce = randomBytes(NONCE_LEN);
  state: ServerState = { kind: "await_hello" };
  version = 1;
  browser = "";
  disconnected = false;
  codeShown: string | null = null;
  /** Requests the app received, in order. */
  readonly requests: Request[] = [];
  #queue: Promise<unknown> = Promise.resolve();
  #listeners: ((m: unknown) => void)[] = [];
  #disconnects: (() => void)[] = [];

  constructor(options: AppOptions = {}) {
    this.options = options;
    this.pairings = options.pairings ?? new Map();
  }

  // ---- the port, as the extension sees it
  onMessage = { addListener: (l: (m: unknown) => void) => void this.#listeners.push(l) };
  onDisconnect = { addListener: (l: () => void) => void this.#disconnects.push(l) };

  postMessage(message: unknown): void {
    // A real host delivers JSON over a pipe: a copy, later.
    const copy = JSON.parse(JSON.stringify(message)) as unknown;
    // Frames are handled one at a time, in arrival order, like the app's connection loop.
    this.#queue = this.#queue.then(() => new Promise((r) => setTimeout(r, 0))).then(() => this.#handle(copy)).catch((e) => this.#fail("internal", e));
  }

  disconnect(): void {
    this.disconnected = true;
  }

  /** The app closes the pipe. */
  hangUp(): void {
    this.state = { kind: "closed" };
    for (const l of this.#disconnects) l();
  }

  send(env: Envelope): void {
    const frame = encodeEnvelope(env, this.version);
    setTimeout(() => this.#listeners.forEach((l) => l(JSON.parse(JSON.stringify(frame)))), 0);
  }

  #fail(code: ErrorCode, _detail?: unknown): void {
    this.state = { kind: "closed" };
    this.send({ type: "error", code, versions: code === "unsupported_version" ? [1] : [] });
    setTimeout(() => this.hangUp(), 1);
  }

  async #handle(raw: unknown): Promise<void> {
    if (this.state.kind === "closed") return;
    let decoded;
    try {
      decoded = decodeEnvelope(raw);
    } catch (e) {
      return this.#fail((e as { code?: ErrorCode }).code ?? "malformed");
    }
    const { v, env } = decoded;
    const state = this.state;
    if (state.kind === "await_hello" && env.type === "hello") {
      const version = env.versions.filter((x) => x === 1).sort().pop();
      if (version === undefined) return this.#fail("unsupported_version");
      this.version = this.options.version ?? version;
      this.browser = env.browser;
      this.state = { kind: "await_auth", clientNonce: env.nonce };
      const saved = this.version;
      this.version = this.options.welcomeVersion ?? saved;
      this.send({ type: "welcome", app: "0.0.0-test", nonce: this.serverNonce });
      this.version = saved;
      return;
    }
    if (v !== this.version) return this.#fail("unsupported_version");
    if (state.kind === "await_auth" && env.type === "associate") {
      const code = await pairingCode(env.key, state.clientNonce, this.serverNonce);
      this.codeShown = code;
      this.state = { kind: "await_approval" };
      const ok = await (this.options.approve?.({ name: env.name, browser: this.browser, code }) ?? true);
      if (this.state.kind !== "await_approval") return;
      if (!ok) return this.#fail("denied");
      const id = randomBytes(16);
      this.pairings.set(toHex(id), env.key);
      this.state = { kind: "await_auth", clientNonce: state.clientNonce };
      this.send({ type: "associated", id });
      return;
    }
    if (state.kind === "await_auth" && env.type === "open") {
      const key = this.pairings.get(toHex(env.id));
      if (!key) return this.#fail("not_associated");
      const keys = await SessionKeys.derive(key, this.version, state.clientNonce, this.serverNonce, env.id);
      if (!(await keys.verifyProof("c2s", env.proof))) return this.#fail("auth_failed");
      const proof = await keys.serverProof();
      if (this.options.badProof) proof[0] = (proof[0] ?? 0) ^ 1;
      this.state = { kind: "open", keys, recv: 0, send: 0 };
      this.send({ type: "opened", proof });
      return;
    }
    if (state.kind === "open" && env.type === "sealed") {
      if (env.seq !== state.recv) return this.#fail("bad_sequence");
      let plain: Bytes;
      try {
        plain = await state.keys.open("c2s", env.seq, env.data);
      } catch {
        return this.#fail("auth_failed");
      }
      state.recv += 1;
      const request = JSON.parse(new TextDecoder().decode(plain)) as Request & { id: number };
      this.requests.push(request);
      const response = this.options.respond ? this.options.respond(request, request.id) : defaultResponse(request);
      if (response) await this.sendSealed(request.id, response);
      return;
    }
    this.#fail("unexpected_message");
  }

  /** Seals a response (or, with `id` null, an event) for the extension. */
  async sendSealed(id: number | null, message: Response | { type: "locked" | "unlocked" }): Promise<void> {
    const state = this.state;
    if (state.kind !== "open") throw new Error("not open");
    const body = id === null ? message : { id, ...message };
    // Take the sequence number now and send in call order: a test's event (`unlocked`) can be sealed while the
    // response to the request it just saw is still being sealed; without this both got the same number, or the
    // event went out first, and the extension closed the connection (bad sequence).
    const seq = this.options.badSeq ? state.send + 1 : state.send;
    state.send += 1;
    const sealed = state.keys.seal("s2c", seq, new TextEncoder().encode(JSON.stringify(body)));
    const turn = this.#outbox.then(async () => {
      const data = await sealed;
      this.send({ type: "sealed", seq, data });
    });
    this.#outbox = turn.catch(() => undefined);
    await turn;
  }
  #outbox: Promise<void> = Promise.resolve();
}

function defaultResponse(request: Request): Response {
  switch (request.type) {
    case "status":
      return { type: "status", locked: false };
    default:
      return { type: "error", code: "not_implemented" };
  }
}
