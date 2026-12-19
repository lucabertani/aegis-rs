// The port to the app in Safari (M5.3 of PLAN-MACOS.md). Safari has no port that can carry our frames: each message of
// the extension is a request to the native component inside Aegis.app, and has one answer. The component holds the
// connection to the app, and these are the requests (crates/nm-host/src/exchange.rs is the other side):
//
//   send <port>\n<frame>   hands a frame to the app; the first one opens the connection  -> "ok" or "closed"
//   receive <port>         waits for the next frame of the app  -> "frame\n<frame>", "wait" (none yet) or "closed"
//   close <port>           ends the connection                                                -> "ok"
//
// What Safari does, as measured in M5.1: it refuses a message after 150 in 5 seconds, and puts the background script
// away after 2 minutes without traffic on a port of `connectNative`, whatever requests are open. Messages sent all at
// once through such a port are lost or mixed up, so it is used only to keep the script awake.

import { HOST_NAME, type NativePort } from "./native.ts";

/** Fewer than Safari takes, over a longer time: its clock is not ours. */
const MAX_MESSAGES = 140;
const WINDOW_MS = 5_500;
/** Often enough for the 2 minutes, also when one is late. */
const AWAKE_MS = 45_000;

const FRAME = "frame\n";

/** The part of `runtime` used here. */
export interface SafariRuntime {
  sendNativeMessage(application: string, message: string): Promise<unknown>;
  connectNative(application: string): { postMessage(message: string): void; disconnect(): void; onDisconnect: { addListener(listener: () => void): void } };
}

/** Holds back, in order, the messages Safari would refuse. One for the whole extension: that is how Safari counts. */
export class MessageBudget {
  readonly #max: number;
  readonly #windowMs: number;
  #sent: number[] = [];
  #turn: Promise<void> = Promise.resolve();

  constructor(max = MAX_MESSAGES, windowMs = WINDOW_MS) {
    this.#max = max;
    this.#windowMs = windowMs;
  }

  /** Resolves when one more message may be sent. */
  take(): Promise<void> {
    this.#turn = this.#turn.then(() => this.#wait());
    return this.#turn;
  }

  async #wait(): Promise<void> {
    for (;;) {
      const now = performance.now();
      this.#sent = this.#sent.filter((at) => now - at < this.#windowMs);
      const oldest = this.#sent[0];
      if (oldest === undefined || this.#sent.length < this.#max) {
        this.#sent.push(now);
        return;
      }
      await new Promise((resolve) => setTimeout(resolve, oldest + this.#windowMs - now));
    }
  }
}

const everyMessage = new MessageBudget();

export class SafariPort implements NativePort {
  readonly #runtime: SafariRuntime;
  readonly #budget: MessageBudget;
  readonly #id = crypto.randomUUID();
  readonly #onMessage: ((message: unknown) => void)[] = [];
  readonly #onDisconnect: (() => void)[] = [];
  readonly #beat: ReturnType<typeof setInterval>;
  #awake: ReturnType<SafariRuntime["connectNative"]> | null = null;
  #sending: Promise<void> = Promise.resolve();
  #receiving = false;
  #ended = false;

  readonly onMessage = { addListener: (listener: (message: unknown) => void) => void this.#onMessage.push(listener) };
  readonly onDisconnect = { addListener: (listener: () => void) => void this.#onDisconnect.push(listener) };

  constructor(runtime: SafariRuntime, budget = everyMessage, awakeMs = AWAKE_MS) {
    this.#runtime = runtime;
    this.#budget = budget;
    this.#stayAwake();
    this.#beat = setInterval(() => void this.#budget.take().then(() => this.#stayAwake()), awakeMs);
  }

  postMessage(message: unknown): void {
    if (this.#ended) throw new Error("the port to the app is closed");
    const frame = JSON.stringify(message);
    // one at a time: the app numbers what it receives, and Safari promises no order
    this.#sending = this.#sending.then(() => this.#send(frame));
  }

  disconnect(): void {
    this.#stop();
  }

  async #send(frame: string): Promise<void> {
    if (this.#ended) return;
    if ((await this.#ask(`send ${this.#id}\n${frame}`)) !== "ok") return this.#end();
    if (this.#receiving) return;
    this.#receiving = true;
    void this.#receive();
  }

  async #receive(): Promise<void> {
    while (!this.#ended) {
      const answer = await this.#ask(`receive ${this.#id}`);
      if (this.#ended) return;
      if (answer === "wait") continue;
      let message: unknown;
      try {
        if (!answer?.startsWith(FRAME)) return this.#end();
        message = JSON.parse(answer.slice(FRAME.length));
      } catch {
        return this.#end();
      }
      for (const listener of this.#onMessage) listener(message);
    }
  }

  /** Null when the component did not answer: Safari refused the message, or the component is gone. */
  async #ask(text: string): Promise<string | null> {
    await this.#budget.take();
    try {
      const answer = await this.#runtime.sendNativeMessage(HOST_NAME, text);
      return typeof answer === "string" ? answer : null;
    } catch {
      return null;
    }
  }

  #stayAwake(): void {
    if (this.#ended) return;
    if (!this.#awake) {
      const port = this.#runtime.connectNative(HOST_NAME);
      port.onDisconnect.addListener(() => {
        if (this.#awake === port) this.#awake = null;
      });
      this.#awake = port;
    }
    this.#awake.postMessage("awake");
  }

  /** The other side ended: like a port of the browsers, it tells its listeners, once. */
  #end(): void {
    if (this.#ended) return;
    this.#stop();
    for (const listener of this.#onDisconnect) listener();
  }

  #stop(): void {
    if (this.#ended) return;
    this.#ended = true;
    clearInterval(this.#beat);
    const awake = this.#awake;
    this.#awake = null;
    awake?.disconnect();
    // what was already on its way goes first; the app learns at once that nobody is waiting (D126)
    void this.#sending.then(() => this.#ask(`close ${this.#id}`));
  }
}
