// The connection to the native host: opens the port, runs the handshake (association the first
// time, `open` afterwards), then matches responses to requests. Browser APIs come in through
// small interfaces so the tests can drive it with a fake server.

import type { Bytes } from "./bytes.ts";
import { KEY_LEN, randomBytes } from "./crypto.ts";
import type { Event, Request, Response } from "./message.ts";
import { ClientSession } from "./session.ts";
import { ProtocolError, RemoteError } from "./wire.ts";

/** Name of the native messaging host; the host's manifest (step 5.4) registers the same name. */
export const HOST_NAME = "com.aegis.nm";

/** The part of `runtime.Port` used here. Messages are the parsed JSON of one frame. */
export interface NativePort {
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
}

export interface Pairing {
  id: Bytes;
  key: Bytes;
}

export interface PairingStorage {
  load(): Promise<Pairing | null>;
  save(pairing: Pairing): Promise<void>;
  clear(): Promise<void>;
}

export interface ConnectOptions {
  connect: () => NativePort;
  storage: PairingStorage;
  /** `firefox`, `chrome`, `edge` or `safari`: goes in `hello`. */
  browser: string;
  /** Browser version (e.g. `136.0`), optional: goes in `hello`. */
  browserVersion?: string;
  /** Extension version: goes in `hello`. */
  extension: string;
  /** Name shown in the app's approval dialog (`Firefox`). */
  pairingName: string;
  /** Called with the confirmation code while an association waits for the user, then with null. */
  onPairingCode?: (code: string | null) => void;
  onEvent?: (event: Event) => void;
  /** Called once when the connection ends, whatever the reason. */
  onClose?: (reason: Error | null) => void;
  /** Milliseconds to wait for each handshake answer. */
  handshakeTimeoutMs?: number;
  /** Milliseconds to wait for the user to approve an association in the app. */
  approvalTimeoutMs?: number;
  /** Milliseconds to wait for the answer to a request. */
  requestTimeoutMs?: number;
  /** Only for tests. */
  nonce?: Bytes;
}

/**
 * A request that did not get its answer because the connection to the app ended: the app was closed or restarted, or
 * the browser's port to the native host went away. Not an answer, not a protocol error: the request can be made again
 * on a new connection (see `retryingConnect`).
 */
/** The native host said nothing within the time allowed. */
class InboxTimeout extends Error {
  constructor() {
    super("timed out waiting for the native host");
    this.name = "InboxTimeout";
  }
}

/** Nobody approved the association in the app within the time allowed (the popup says so, EXT-B01). */
export class ApprovalTimeout extends Error {
  constructor() {
    super("timed out waiting for the approval in the app");
    this.name = "ApprovalTimeout";
  }
}

export class ConnectionLost extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ConnectionLost";
  }
}

/** The part of a connection that sends requests. */
export interface Requester {
  /**
   * `signal`: when it is aborted the request is not made again on a new connection (see `retryingConnect`). Passkeys
   * use it when the page gave up while the app was asking the user (D126).
   */
  request(request: Request, options?: { timeoutMs?: number; signal?: AbortSignal }): Promise<Response>;
  /** Closes the connection the last request used. The app learns that nobody is waiting (D126). */
  close?(): void;
}

/**
 * Makes a request that finds its connection closed (the app was restarted since the connection was opened, and the
 * browser had not told the extension yet, or told it while the request was waiting) go through again on a new one.
 * Once: when the new connection fails too, or the request fails for another reason (a timeout, a protocol error), the
 * error is the caller's. The extension must not stop working because the app was restarted.
 */
export function retryingConnect<L extends Requester>(connect: () => Promise<L>): () => Promise<Requester> {
  return async () => {
    const first = await connect();
    let last: L = first;
    return {
      async request(request, options) {
        try {
          return await first.request(request, options);
        } catch (e) {
          // a request the caller gave up on (the page aborted while the app asked the user) is not made again
          if (!(e instanceof ConnectionLost) || options?.signal?.aborted) throw e;
          last = await connect();
          return last.request(request, options);
        }
      },
      close() {
        last.close?.();
      },
    };
  };
}

/** A queue of port messages that handshake steps can wait on. */
class Inbox {
  #items: unknown[] = [];
  #waiter: { resolve: (m: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> | undefined } | null = null;
  #error: Error | null = null;

  push(message: unknown): void {
    const waiter = this.#waiter;
    if (waiter) {
      this.#waiter = null;
      clearTimeout(waiter.timer);
      waiter.resolve(message);
    } else {
      this.#items.push(message);
    }
  }

  fail(error: Error): void {
    this.#error ??= error;
    const waiter = this.#waiter;
    if (waiter) {
      this.#waiter = null;
      clearTimeout(waiter.timer);
      waiter.reject(this.#error);
    }
  }

  next(timeoutMs: number | null): Promise<unknown> {
    if (this.#items.length > 0) return Promise.resolve(this.#items.shift());
    if (this.#error) return Promise.reject(this.#error);
    return new Promise((resolve, reject) => {
      const timer = timeoutMs === null ? undefined : setTimeout(() => this.fail(new InboxTimeout()), timeoutMs);
      this.#waiter = { resolve, reject, timer };
    });
  }
}

interface Pending {
  resolve: (r: Response) => void;
  reject: (e: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

export class Connection {
  readonly #port: NativePort;
  readonly #session: ClientSession;
  readonly #options: ConnectOptions;
  readonly #pending = new Map<number, Pending>();
  #closed = false;

  private constructor(port: NativePort, session: ClientSession, options: ConnectOptions) {
    this.#port = port;
    this.#session = session;
    this.#options = options;
  }

  get closed(): boolean {
    return this.#closed;
  }

  /**
   * Connects and runs the handshake; resolves with an open session. A pairing the app does not
   * know (`not_associated`, for example after the user removed this browser in the app) is
   * dropped and the association is done again, once.
   */
  static async open(options: ConnectOptions): Promise<Connection> {
    try {
      return await Connection.#attempt(options);
    } catch (e) {
      if (e instanceof RemoteError && e.code === "not_associated" && (await options.storage.load())) {
        await options.storage.clear();
        return Connection.#attempt(options);
      }
      throw e;
    }
  }

  static async #attempt(options: ConnectOptions): Promise<Connection> {
    const handshakeMs = options.handshakeTimeoutMs ?? 10_000;
    const approvalMs = options.approvalTimeoutMs ?? 120_000;
    const port = options.connect();
    const inbox = new Inbox();
    // The port can close while the handshake runs or after it: remember it for both.
    const live: { connection: Connection | null; closeReason: Error | null } = { connection: null, closeReason: null };
    port.onMessage.addListener((m) => inbox.push(m));
    port.onDisconnect.addListener(() => {
      const reason = new Error("native host disconnected");
      inbox.fail(reason);
      live.closeReason = reason;
      if (live.connection) live.connection.#end(reason);
    });
    const { session, hello } = ClientSession.create({
      browser: options.browser,
      browserVersion: options.browserVersion,
      extension: options.extension,
      nonce: options.nonce,
    });
    try {
      port.postMessage(hello);
      session.onWelcome(await inbox.next(handshakeMs));
      let pairing = await options.storage.load();
      if (!pairing) {
        const key = randomBytes(KEY_LEN);
        const { code, frame } = await session.associate(key, options.pairingName);
        options.onPairingCode?.(code);
        try {
          port.postMessage(frame);
          let approval: unknown;
          try {
            approval = await inbox.next(approvalMs);
          } catch (e) {
            throw e instanceof InboxTimeout ? new ApprovalTimeout() : e;
          }
          const id = session.onAssociated(approval);
          pairing = { id, key };
          await options.storage.save(pairing);
        } finally {
          options.onPairingCode?.(null);
        }
      }
      port.postMessage(await session.open(pairing.id, pairing.key));
      await session.onOpened(await inbox.next(handshakeMs));
    } catch (e) {
      session.close();
      port.disconnect();
      throw e;
    }
    const connection = new Connection(port, session, options);
    live.connection = connection;
    if (live.closeReason) connection.#end(live.closeReason);
    void connection.#pump(inbox);
    return connection;
  }

  async #pump(inbox: Inbox): Promise<void> {
    try {
      for (;;) {
        const inbound = await this.#session.receive(await inbox.next(null));
        if (inbound.kind === "event") {
          this.#options.onEvent?.(inbound.event);
          continue;
        }
        const pending = this.#pending.get(inbound.id);
        if (!pending) throw new ProtocolError("unexpected_message", "response to an unknown request");
        this.#pending.delete(inbound.id);
        clearTimeout(pending.timer);
        pending.resolve(inbound.response);
      }
    } catch (e) {
      this.#end(e as Error);
      this.#port.disconnect();
    }
  }

  #end(reason: Error): void {
    if (this.#closed) return;
    this.#closed = true;
    this.#session.close();
    // a protocol error stays itself; a disconnection (the app closed or restarted) says the request can be made again
    const lost = reason instanceof ProtocolError ? reason : new ConnectionLost(reason.message);
    for (const pending of this.#pending.values()) {
      clearTimeout(pending.timer);
      pending.reject(lost);
    }
    this.#pending.clear();
    this.#options.onClose?.(reason);
  }

  /**
   * Sends a request and resolves with the app's response (which may be an `error` response). `timeoutMs`
   * overrides the connection's wait for this request (passkeys wait for the page's timeout, step 7.3).
   */
  async request(request: Request, options: { timeoutMs?: number } = {}): Promise<Response> {
    if (this.#closed) throw new ConnectionLost("connection closed");
    const timeoutMs = options.timeoutMs ?? this.#options.requestTimeoutMs ?? 30_000;
    return new Promise<Response>((resolve, reject) => {
      this.#session
        .request(request, (frame, id) => {
          const timer = setTimeout(() => {
            this.#pending.delete(id);
            reject(new Error("timed out waiting for the app"));
          }, timeoutMs);
          this.#pending.set(id, { resolve, reject, timer });
          this.#port.postMessage(frame);
        })
        .catch(reject);
    });
  }

  /** `status` as a ping: resolves with whether the database is locked. */
  async ping(): Promise<{ locked: boolean }> {
    const response = await this.request({ type: "status" });
    if (response.type !== "status") throw new ProtocolError("unexpected_message", `ping answered with ${response.type}`);
    return { locked: response.locked };
  }

  close(): void {
    this.#end(new Error("closed by the extension"));
    this.#port.disconnect();
  }
}

/** What the popup (step 6.5) shows about the app. */
export type AppState = "connected" | "app_unavailable" | "error";

/**
 * True when `nm-host` answered with `error app_unavailable`: the app is not running (D94/390).
 * Nothing is wrong with the pairing or the protocol: the extension shows "app not running" and
 * connects again on the next use (every `hello` makes `nm-host` try the pipe again, so an app
 * started later is found without restarting the browser).
 */
export function isAppUnavailable(e: unknown): boolean {
  return e instanceof RemoteError && e.code === "app_unavailable";
}

/** The state to show after a connection attempt ended with `e` (null: it succeeded). */
export function appStateAfter(e: unknown): AppState {
  if (e === null) return "connected";
  return isAppUnavailable(e) ? "app_unavailable" : "error";
}
