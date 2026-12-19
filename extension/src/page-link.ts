// How the background reaches a page in Safari. There `tabs.sendMessage` never arrives in some tabs, and its promise
// resolves with `undefined` as if it had (measured on 27.3). A port that the page opened does arrive, so the page opens
// one and the background writes to it: `locked` / `unlocked`, the proposals, the login chosen in the popup and the
// keyboard command. The other browsers keep `tabs.sendMessage` and open no port.
//
//   background -> page   { id, body }    `body` is what `tabs.sendMessage` would have carried
//   page -> background   { id, reply }   the answer, or no `reply` when the message is not for this frame
//
// Safari puts the background away when nothing uses it, and the ports with it. The page does not open its port again
// at once, which would keep the background awake for every open page: it waits for the user to come back to it, or to
// leave it, as one does to reach the button of the extension.

export const PAGE_PORT = "aegis.page";

/** The part of `runtime.Port` used here. */
export interface PagePort {
  readonly name: string;
  readonly sender?: { id?: string; frameId?: number; tab?: { id?: number } };
  postMessage(message: unknown): void;
  disconnect(): void;
  onMessage: { addListener(listener: (message: unknown) => void): void };
  onDisconnect: { addListener(listener: () => void): void };
}

const numbered = (message: unknown): { id: number; body?: unknown; reply?: unknown } | null =>
  typeof message === "object" && message !== null && typeof (message as { id?: unknown }).id === "number" ? (message as { id: number }) : null;

/** The page's side, one for each frame. */
export class PageLink {
  readonly #connect: () => PagePort;
  readonly #receive: (message: unknown) => Promise<unknown> | null;
  #port: PagePort | null = null;

  /** `receive` answers a message like a listener of `runtime.onMessage`: null when it has nothing to say. */
  constructor(connect: () => PagePort, receive: (message: unknown) => Promise<unknown> | null) {
    this.#connect = connect;
    this.#receive = receive;
  }

  /** Opens the port, unless it is open. */
  readonly open = (): void => {
    if (this.#port) return;
    let port: PagePort;
    try {
      port = this.#connect();
    } catch {
      return; // the extension was updated or turned off: this page has no background any more
    }
    this.#port = port;
    port.onDisconnect.addListener(() => {
      if (this.#port === port) this.#port = null;
    });
    port.onMessage.addListener((message) => void this.#answer(port, message));
  };

  readonly close = (): void => {
    const port = this.#port;
    this.#port = null;
    port?.disconnect();
  };

  /** Opens the port when the user comes to the page or leaves it; in the main frame also as soon as the page is shown. */
  start(view: Window, mainFrame: boolean): void {
    for (const type of ["focus", "blur"]) view.addEventListener(type, this.open);
    view.document.documentElement.addEventListener("mouseleave", this.open);
    // A page kept for "Back" has no use for it, and a port would not survive there.
    view.addEventListener("pagehide", this.close);
    if (!mainFrame) return;
    view.addEventListener("pageshow", this.open);
    if (view.document.readyState === "complete") this.open();
  }

  async #answer(port: PagePort, message: unknown): Promise<void> {
    const asked = numbered(message);
    if (!asked) return;
    const reply = await Promise.resolve(this.#receive(asked.body)).catch(() => ({ state: "error" }));
    try {
      port.postMessage(reply === null || reply === undefined ? { id: asked.id } : { id: asked.id, reply });
    } catch {
      // closed in the meantime: the background knows
    }
  }
}

interface Open {
  readonly tabId: number;
  readonly port: PagePort;
  readonly waiting: Map<number, { resolve(reply: unknown): void; reject(e: Error): void }>;
}

/** The background's side: the ports the pages opened. */
export class PagePorts {
  readonly #extensionId: string;
  readonly #open = new Map<string, Open>();
  #next = 1;

  constructor(extensionId: string) {
    this.#extensionId = extensionId;
  }

  /** A listener of `runtime.onConnect`: keeps the port of a frame in place of its older one. */
  readonly accept = (port: PagePort): void => {
    const tabId = port.sender?.tab?.id;
    const frameId = port.sender?.frameId;
    if (port.name !== PAGE_PORT || port.sender?.id !== this.#extensionId || typeof tabId !== "number" || typeof frameId !== "number") return;
    const key = `${tabId}:${frameId}`;
    const open: Open = { tabId, port, waiting: new Map() };
    const older = this.#open.get(key);
    this.#open.set(key, open);
    if (older) this.#gone(older);
    port.onMessage.addListener((message) => {
      const answer = numbered(message);
      if (!answer) return;
      open.waiting.get(answer.id)?.resolve(answer.reply);
      open.waiting.delete(answer.id);
    });
    port.onDisconnect.addListener(() => {
      if (this.#open.get(key) === open) this.#open.delete(key);
      this.#gone(open);
    });
  };

  /** Like `tabs.sendMessage` to one frame; null when that frame has no port. */
  send(tabId: number, frameId: number, body: unknown): Promise<unknown> | null {
    const open = this.#open.get(`${tabId}:${frameId}`);
    return open ? this.#ask(open, body) : null;
  }

  /** Like `tabs.sendMessage` to every frame of a tab; null when none of them has a port. */
  sendAll(tabId: number, body: unknown): Promise<unknown> | null {
    const frames = [...this.#open.values()].filter((open) => open.tabId === tabId);
    if (frames.length === 0) return null;
    return Promise.allSettled(frames.map((open) => this.#ask(open, body))).then((all) =>
      all.map((one) => (one.status === "fulfilled" ? one.value : undefined)).find((reply) => reply !== undefined),
    );
  }

  #ask(open: Open, body: unknown): Promise<unknown> {
    const id = this.#next++;
    return new Promise((resolve, reject) => {
      open.waiting.set(id, { resolve, reject });
      try {
        open.port.postMessage({ id, body });
      } catch (e) {
        open.waiting.delete(id);
        reject(e as Error);
      }
    });
  }

  #gone(open: Open): void {
    for (const { reject } of open.waiting.values()) reject(new Error("the page is gone"));
    open.waiting.clear();
  }
}
