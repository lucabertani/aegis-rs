// The background's side of the content script's requests: checks who is asking, turns the request
// into protocol requests with the URL of the sender's frame, and strips what the content script
// must not get. It also remembers, per tab, the entry chosen on the first step of a two-step login,
// and pushes the app's `locked` / `unlocked` events to the frames that have a menu open.

import { parseToBackground, type CredentialsReply, type LoginsReply, type Problem, type Push, type ToBackground } from "./bridge.ts";
import type { Event, Request, Response } from "./message.ts";
import { isAppUnavailable } from "./native.ts";

/** The part of a `runtime.MessageSender` used here. */
export interface Sender {
  id?: string;
  url?: string;
  frameId?: number;
  tab?: { id?: number };
}

/** The part of `Connection` used here. */
export interface Link {
  request(request: Request): Promise<Response>;
}

export interface Target {
  tabId: number;
  frameId: number;
}

export interface GatewayOptions {
  /** A connection to the app, opened when needed (a failure here is "app not running" or an error). */
  connect: () => Promise<Link>;
  /** This extension's id: messages from anything else are ignored. */
  extensionId: string;
  /** Delivers a push to a frame (`tabs.sendMessage`); errors are the caller's to swallow. */
  push: (target: Target, push: Push) => void;
  /** How long the choice made on a first step is remembered. */
  rememberMs?: number;
  now?: () => number;
}

const REMEMBER_MS = 10 * 60 * 1000;
/** The most frames with a menu open that are tracked. */
const MAX_LISTENING = 64;

const targetKey = (t: Target) => `${t.tabId}:${t.frameId}`;

interface Where {
  url: string;
  target: Target;
}

export class Gateway {
  readonly #options: GatewayOptions;
  readonly #listening = new Map<string, Target>();
  readonly #remembered = new Map<number, { entry: string; until: number }>();

  constructor(options: GatewayOptions) {
    this.#options = options;
  }

  /**
   * Answers a message from a content script, or null when it is not for us. The URL used
   * for the app is `sender.url`: the browser's, never a field of the message.
   */
  async handle(message: unknown, sender: Sender): Promise<LoginsReply | CredentialsReply | null> {
    if (sender.id !== this.#options.extensionId) return null;
    const parsed = parseToBackground(message);
    if (!parsed) return null;
    const where = this.#where(sender);
    if (parsed.kind === "aegis.close") {
      if (where) this.#listening.delete(targetKey(where.target));
      return { state: "ok" };
    }
    if (!where) return { state: "blocked" };
    return parsed.kind === "aegis.logins" ? this.#logins(parsed, where) : this.#credentials(parsed, where);
  }

  /**
   * The frame a request may be served for: the top frame of a tab, on `http(s)`. Frames inside
   * another page are not served for now (question 500).
   */
  #where(sender: Sender): Where | null {
    const { url, frameId, tab } = sender;
    if (frameId !== 0 || typeof tab?.id !== "number" || typeof url !== "string") return null;
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      return null;
    }
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return { url, target: { tabId: tab.id, frameId } };
  }

  async #connect(): Promise<Link | Problem> {
    try {
      return await this.#options.connect();
    } catch (e) {
      return isAppUnavailable(e) ? "app_unavailable" : "error";
    }
  }

  async #logins(message: Extract<ToBackground, { kind: "aegis.logins" }>, where: Where): Promise<LoginsReply> {
    const link = await this.#connect();
    if (typeof link === "string") return { state: link };
    this.#listen(where.target);
    let response: Response;
    try {
      response = await link.request({ type: "get_logins", url: where.url });
    } catch {
      return { state: "error" };
    }
    if (response.type === "error") {
      if (response.code !== "locked") return { state: "error" };
      if (message.unlock) {
        try {
          await link.request({ type: "unlock" });
        } catch {
          // The menu says "unlock in the app" either way.
        }
      }
      return { state: "locked" };
    }
    if (response.type !== "logins") return { state: "error" };
    const logins = response.logins.map(({ entry, title, username }) => ({ entry, title, username }));
    const remembered = this.#recall(where.target.tabId);
    return { state: "ok", logins, remembered: remembered !== null && logins.some((l) => l.entry === remembered) ? remembered : null };
  }

  async #credentials(message: Extract<ToBackground, { kind: "aegis.credentials" }>, where: Where): Promise<CredentialsReply> {
    const link = await this.#connect();
    if (typeof link === "string") return { state: link };
    let response: Response;
    try {
      response = await link.request({ type: "get_credentials", url: where.url, entry: message.entry });
    } catch {
      return { state: "error" };
    }
    if (response.type === "error") return { state: response.code === "locked" ? "locked" : "error" };
    if (response.type !== "credentials" || response.entry !== message.entry) return { state: "error" };
    // Only what this step needs leaves the background.
    const out: CredentialsReply = { state: "ok" };
    if (message.part !== "password") out.username = response.username;
    if (message.part !== "username") {
      out.password = response.password;
      this.#remembered.delete(where.target.tabId); // the second step is being filled: done
    }
    if (message.remember) {
      this.#remembered.set(where.target.tabId, { entry: message.entry, until: this.#now() + (this.#options.rememberMs ?? REMEMBER_MS) });
    }
    return out;
  }

  #now(): number {
    return (this.#options.now ?? Date.now)();
  }

  #recall(tabId: number): string | null {
    const item = this.#remembered.get(tabId);
    if (!item) return null;
    if (this.#now() > item.until) {
      this.#remembered.delete(tabId);
      return null;
    }
    return item.entry;
  }

  #listen(target: Target): void {
    if (this.#listening.size >= MAX_LISTENING && !this.#listening.has(targetKey(target))) {
      const oldest = this.#listening.keys().next().value;
      if (oldest !== undefined) this.#listening.delete(oldest);
    }
    this.#listening.set(targetKey(target), target);
  }

  /** An event from the app: the frames with a menu open hear about it. */
  onAppEvent(event: Event): void {
    const push: Push = { kind: event.type === "locked" ? "aegis.locked" : "aegis.unlocked" };
    for (const target of this.#listening.values()) {
      try {
        this.#options.push(target, push);
      } catch {
        // The frame is gone.
      }
    }
  }

  /** A tab closed: forget what was kept for it. */
  forgetTab(tabId: number): void {
    this.#remembered.delete(tabId);
    for (const [key, target] of this.#listening) if (target.tabId === tabId) this.#listening.delete(key);
  }
}
