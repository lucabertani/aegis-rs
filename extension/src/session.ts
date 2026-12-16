// The extension's end of a session: a state machine over parsed envelopes, the TypeScript twin of
// `ClientSession` in crates/ipc/src/session.rs. It does no I/O: feed it what the port delivers
// and post what it returns.
//
//   hello {versions, nonce_c}  ->        <- welcome {v, nonce_s}
//   associate {key, name}      ->        <- associated {id}        (first time only)
//   open {id, proof_c}         ->        <- opened {proof_s}
//   sealed {seq, data}        <->        sealed {seq, data}

import { type Bytes } from "./bytes.ts";
import { MAX_PLAINTEXT_LEN, MAX_SEQ, NONCE_LEN, SessionKeys, pairingCode, randomBytes } from "./crypto.ts";
import { decodeInbound, encodeRequest, type Inbound, type Request } from "./message.ts";
import { ProtocolError, RemoteError, decodeEnvelope, encodeEnvelope, type Envelope } from "./wire.ts";

/** Protocol versions this build speaks, oldest first. */
export const SUPPORTED_VERSIONS: readonly number[] = [1];

/** Runs tasks one at a time, in call order, whatever happens to earlier ones. */
class Serial {
  #tail: Promise<unknown> = Promise.resolve();
  run<T>(task: () => Promise<T>): Promise<T> {
    const result = this.#tail.then(task);
    this.#tail = result.catch(() => undefined);
    return result;
  }
}

type State =
  | { kind: "await_welcome" }
  | { kind: "ready"; serverNonce: Bytes }
  | { kind: "await_associated"; serverNonce: Bytes }
  | { kind: "await_opened"; keys: SessionKeys }
  | { kind: "open"; keys: SessionKeys; recv: number; send: number }
  | { kind: "closed" };

export interface ClientOptions {
  versions?: readonly number[];
  browser: string;
  browserVersion?: string;
  extension: string;
  /** Only for tests: a nonce must never repeat. */
  nonce?: Bytes;
}

export class ClientSession {
  readonly #nonce: Bytes;
  readonly #versions: readonly number[];
  #version = 0;
  #state: State = { kind: "await_welcome" };
  #nextId = 1;
  readonly #sending = new Serial();
  readonly #receiving = new Serial();

  /** The session and its `hello` (a JSON object ready to post). */
  static create(options: ClientOptions): { session: ClientSession; hello: Record<string, unknown> } {
    const versions = options.versions ?? SUPPORTED_VERSIONS;
    const nonce = options.nonce ?? randomBytes(NONCE_LEN);
    const hello = encodeEnvelope(
      {
        type: "hello",
        versions: [...versions],
        browser: options.browser,
        ...(options.browserVersion ? { browser_version: options.browserVersion } : {}),
        extension: options.extension,
        nonce,
      },
      0,
    );
    return { session: new ClientSession(nonce, versions), hello };
  }

  private constructor(nonce: Bytes, versions: readonly number[]) {
    this.#nonce = nonce;
    this.#versions = versions;
  }

  /** The negotiated version (0 before `welcome`). */
  get version(): number {
    return this.#version;
  }

  get isOpen(): boolean {
    return this.#state.kind === "open";
  }

  #fail(error: Error): never {
    this.#state = { kind: "closed" };
    throw error;
  }

  /** Decodes an envelope after `welcome`: an `error` envelope ends the session, `v` must match. */
  #decode(raw: unknown): Envelope {
    let decoded;
    try {
      decoded = decodeEnvelope(raw);
    } catch (e) {
      return this.#fail(e as Error);
    }
    const { v, env } = decoded;
    if (env.type === "error") return this.#fail(new RemoteError(env.code, env.versions));
    if (v !== this.#version) return this.#fail(new ProtocolError("unsupported_version", "wrong v"));
    return env;
  }

  #unexpected(env: Envelope): never {
    return this.#fail(new ProtocolError("unexpected_message", `unexpected ${env.type}`));
  }

  /** Handles `welcome`. */
  onWelcome(raw: unknown): void {
    let decoded;
    try {
      decoded = decodeEnvelope(raw);
    } catch (e) {
      return this.#fail(e as Error);
    }
    const { v, env } = decoded;
    if (env.type === "error") return this.#fail(new RemoteError(env.code, env.versions));
    if (this.#state.kind !== "await_welcome" || env.type !== "welcome") return this.#unexpected(env);
    if (v === null || !this.#versions.includes(v)) return this.#fail(new ProtocolError("unsupported_version", "welcome v"));
    this.#version = v;
    this.#state = { kind: "ready", serverNonce: env.nonce };
  }

  /** Starts an association with a new key: the confirmation code to show, and the `associate` frame. */
  async associate(key: Bytes, name: string): Promise<{ code: string; frame: Record<string, unknown> }> {
    if (this.#state.kind !== "ready") throw new ProtocolError("unexpected_message", "not ready to associate");
    const serverNonce = this.#state.serverNonce;
    const code = await pairingCode(key, this.#nonce, serverNonce);
    this.#state = { kind: "await_associated", serverNonce };
    return { code, frame: encodeEnvelope({ type: "associate", key, name }, this.#version) };
  }

  /** Handles `associated`: the id to store with the key. */
  onAssociated(raw: unknown): Bytes {
    const env = this.#decode(raw);
    if (this.#state.kind !== "await_associated" || env.type !== "associated") return this.#unexpected(env);
    this.#state = { kind: "ready", serverNonce: this.#state.serverNonce };
    return env.id;
  }

  /** The `open` frame for an existing pairing. */
  async open(id: Bytes, key: Bytes): Promise<Record<string, unknown>> {
    if (this.#state.kind !== "ready") throw new ProtocolError("unexpected_message", "not ready to open");
    const keys = await SessionKeys.derive(key, this.#version, this.#nonce, this.#state.serverNonce, id);
    const proof = await keys.clientProof();
    this.#state = { kind: "await_opened", keys };
    return encodeEnvelope({ type: "open", id, proof }, this.#version);
  }

  /** Handles `opened`: checks the server's proof (the app knows the key too). */
  async onOpened(raw: unknown): Promise<void> {
    const env = this.#decode(raw);
    const state = this.#state;
    if (state.kind !== "await_opened" || env.type !== "opened") return this.#unexpected(env);
    this.#state = { kind: "closed" };
    if (!(await state.keys.verifyProof("s2c", env.proof))) {
      throw new ProtocolError("auth_failed", "server proof");
    }
    this.#state = { kind: "open", keys: state.keys, recv: 0, send: 0 };
  }

  /**
   * Seals a request and hands the frame to `send`. Sequence numbers and posts happen in call
   * order, so concurrent requests cannot reach the app out of sequence. Returns the request id.
   */
  request(request: Request, send: (frame: Record<string, unknown>, id: number) => void): Promise<number> {
    return this.#sending.run(async () => {
      const state = this.#state;
      if (state.kind !== "open") throw new ProtocolError("unexpected_message", "session is not open");
      if (state.send > MAX_SEQ) throw new ProtocolError("internal", "sequence exhausted");
      const plaintext = new TextEncoder().encode(encodeRequest(this.#nextId, request));
      if (plaintext.length > MAX_PLAINTEXT_LEN) throw new ProtocolError("too_large", "message too large");
      const seq = state.send;
      const data = await state.keys.seal("c2s", seq, plaintext);
      if (this.#state !== state) throw new ProtocolError("unexpected_message", "session closed");
      state.send = seq + 1;
      const id = this.#nextId++;
      send(encodeEnvelope({ type: "sealed", seq, data }, this.#version), id);
      return id;
    });
  }

  /** Handles a sealed frame from the app: a response or an event. */
  receive(raw: unknown): Promise<Inbound> {
    return this.#receiving.run(async () => {
      const env = this.#decode(raw);
      const state = this.#state;
      if (state.kind !== "open") return this.#fail(new ProtocolError("unexpected_message", "session is not open"));
      if (env.type !== "sealed") return this.#unexpected(env);
      if (env.seq !== state.recv) return this.#fail(new ProtocolError("bad_sequence", "server seq"));
      let plain: Bytes;
      try {
        plain = await state.keys.open("s2c", env.seq, env.data);
      } catch (e) {
        return this.#fail(e as Error);
      }
      state.recv += 1;
      try {
        return decodeInbound(plain);
      } catch (e) {
        return this.#fail(e as Error);
      }
    });
  }

  /** Ends the session locally (the port closed). */
  close(): void {
    this.#state = { kind: "closed" };
  }
}
