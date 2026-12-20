// The background's side of the content script's requests: checks who is asking, turns the request
// into protocol requests with the URL of the sender's frame, and strips what the content script
// must not get. It also remembers, per tab, the entry chosen on the first step of a two-step login,
// and pushes the app's `locked` / `unlocked` events to the frames that have a menu open.

import {
  parseToBackground,
  type AnswerReply,
  type CaptureReply,
  type CredentialsReply,
  type GenerateReply,
  type LoginsReply,
  type PageSite,
  type Problem,
  type ProposalReply,
  type Push,
  type ToBackground,
  type TotpReply,
} from "./bridge.ts";
import type { Event, Request, Response } from "./message.ts";
import { isAppUnavailable } from "./native.ts";
import type { NeverStore } from "./never.ts";
import type { OnceFlag } from "./once.ts";
import { Proposals } from "./proposals.ts";
import { MemoryRemembered, type RememberedStore } from "./remembered.ts";

/** The part of a `runtime.MessageSender` used here. */
export interface Sender {
  id?: string;
  url?: string;
  frameId?: number;
  tab?: { id?: number };
}

/** The part of `Connection` used here. */
export interface Link {
  request(request: Request, options?: { timeoutMs?: number; signal?: AbortSignal }): Promise<Response>;
  /** Closes the connection (passkeys: nobody is waiting for the answer any more, D126). Optional. */
  close?(): void;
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
  /** Delivers a push to a frame (`tabs.sendMessage`). A rejected promise means the frame has no receiver. */
  push: (target: Target, push: Push) => void | Promise<unknown>;
  /** How long the choice made on a first step is remembered. */
  rememberMs?: number;
  now?: () => number;
  /** Where the first-step choice is kept (default: memory; the background uses `storage.session`). */
  remembered?: RememberedStore;
  /** Step 6.6, for tests: how long the credentials of a proposal wait, and how long a navigation can still bring the bar. */
  pendingMs?: number;
  navigationMs?: number;
  retryMs?: number;
  /** "Aegis is not running" shown once per browser session (D102/536; default: memory, the background uses `storage.session`). */
  unavailableOnce?: OnceFlag;
  /** The sites the user said "never" to (step 8.2). */
  never?: NeverStore;
}

const REMEMBER_MS = 10 * 60 * 1000;
/**
 * Whether the entry chosen on a login page is remembered for the tab when it has a TOTP, so that the next
 * page (the code of the second factor) fills without asking again. Off: only the first step of a two-step
 * login is remembered, as in step 6.5 (question 540).
 */
const KEEP_FOR_TOTP = true;
/** The most frames with a menu open that are tracked. */
const MAX_LISTENING = 64;

/** Only pages on `http(s)` are served. */
export function isServedUrl(url: unknown): url is string {
  if (typeof url !== "string") return false;
  try {
    const { protocol } = new URL(url);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
}

/**
 * The page as the menu may name it (D108/610): `URL.host` of the sender's URL, which the URL parser
 * gives in Punycode (`xn--…`) with the port when it is not the default, and whether it is `https`.
 */
export function siteOf(url: string): PageSite {
  const parsed = new URL(url);
  return { host: parsed.host, secure: parsed.protocol === "https:" };
}

const targetKey = (t: Target) => `${t.tabId}:${t.frameId}`;

export interface Where {
  url: string;
  target: Target;
}

export class Gateway {
  readonly #options: GatewayOptions;
  readonly #listening = new Map<string, Target>();
  readonly #remembered: RememberedStore;
  readonly #proposals: Proposals;

  constructor(options: GatewayOptions) {
    this.#options = options;
    this.#remembered = options.remembered ?? new MemoryRemembered();
    this.#proposals = new Proposals({
      connect: options.connect,
      push: options.push,
      now: () => this.#now(),
      recall: (tabId) => this.#recall(tabId),
      pendingMs: options.pendingMs,
      navigationMs: options.navigationMs,
      retryMs: options.retryMs,
      unavailableOnce: options.unavailableOnce,
      never: options.never,
    });
  }

  /** The proposals of step 6.6 (tests look at what is held). */
  get proposals(): Proposals {
    return this.#proposals;
  }

  /**
   * Answers a message from a content script, or null when it is not for us. The URL used
   * for the app is `sender.url`: the browser's, never a field of the message.
   */
  async handle(message: unknown, sender: Sender): Promise<LoginsReply | CredentialsReply | TotpReply | GenerateReply | CaptureReply | ProposalReply | AnswerReply | null> {
    if (sender.id !== this.#options.extensionId) return null;
    const parsed = parseToBackground(message);
    if (!parsed) return null;
    const where = this.#where(sender);
    if (parsed.kind === "aegis.close") {
      if (where) this.#listening.delete(targetKey(where.target));
      return { state: "ok" };
    }
    if (!where) return { state: "blocked" };
    switch (parsed.kind) {
      case "aegis.logins":
        return this.#logins(parsed, where);
      case "aegis.credentials":
        return this.#credentials(parsed, where);
      case "aegis.totp":
        return this.#totp(parsed, where);
      case "aegis.generate":
        return this.#generate();
      case "aegis.capture":
        return this.#proposals.capture(where, parsed);
      case "aegis.capture-step":
        return this.#proposals.captureStep(where, parsed.username);
      case "aegis.pending":
        return this.#proposals.view(where);
      case "aegis.answer":
        return this.#proposals.answer(where, parsed);
    }
  }

  /**
   * The frame a request may be served for: the top frame of a tab, on `http(s)`. Frames inside
   * another page are not served for now (question 500).
   */
  #where(sender: Sender): Where | null {
    const { url, frameId, tab } = sender;
    if (frameId !== 0 || typeof tab?.id !== "number" || !isServedUrl(url)) return null;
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
    const logins = response.logins.map(({ entry, title, username, totp, match }) => ({ entry, title, username, totp, match }));
    // D110/621, D111/640: the remembered entry fills at once only on https and on the host (and port) of the first
    // step; otherwise it is not offered, so the rule of D108/610 applies (menu with the host).
    const remembered = await this.#recallOnSameHost(where);
    return {
      state: "ok",
      logins,
      remembered: remembered !== null && logins.some((l) => l.entry === remembered) ? remembered : null,
      site: siteOf(where.url),
    };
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
    // `totp` present: a code page may follow this one (step 6.7), so the choice is kept (`KEEP_FOR_TOTP`).
    const codeMayFollow = KEEP_FOR_TOTP && response.totp !== undefined;
    if (message.part !== "username") {
      out.password = response.password;
      if (!codeMayFollow) await this.#remembered.delete(where.target.tabId).catch(() => undefined); // the second step is being filled: done
    }
    if (message.remember || codeMayFollow) {
      const now = this.#now();
      await this.#remembered.set(where.target.tabId, message.entry, now + (this.#options.rememberMs ?? REMEMBER_MS), now, siteOf(where.url).host).catch(() => undefined);
    }
    return out;
  }

  /**
   * A password from the app's generator (D151), for the new password of a form in the top frame. It does not need
   * the database, so a locked one still answers; an app older than the request answers `unknown_type`: `error`.
   * Nothing is kept here.
   */
  async #generate(): Promise<GenerateReply> {
    const link = await this.#connect();
    if (typeof link === "string") return { state: link };
    let response: Response;
    try {
      response = await link.request({ type: "generate_password" });
    } catch {
      return { state: "error" };
    }
    if (response.type !== "generated" || response.password === "") return { state: "error" };
    return { state: "ok", password: response.password };
  }

  /** The code of an entry, for the field of a second factor. The URL is the sender's; nothing is kept here. */
  async #totp(message: Extract<ToBackground, { kind: "aegis.totp" }>, where: Where): Promise<TotpReply> {
    const link = await this.#connect();
    if (typeof link === "string") return { state: link };
    let response: Response;
    try {
      response = await link.request({ type: "get_totp", url: where.url, entry: message.entry });
    } catch {
      return { state: "error" };
    }
    if (response.type === "error") {
      if (response.code === "locked") return { state: "locked" };
      return { state: response.code === "no_totp" ? "no_totp" : "error" };
    }
    if (response.type !== "totp") return { state: "error" };
    await this.#remembered.delete(where.target.tabId).catch(() => undefined); // the code is out: the login is done
    return { state: "ok", code: response.code, expiresIn: response.expires_in };
  }

  #now(): number {
    return (this.#options.now ?? Date.now)();
  }

  async #recall(tabId: number): Promise<string | null> {
    try {
      return await this.#remembered.get(tabId, this.#now());
    } catch {
      return null;
    }
  }

  async #recallOnSameHost(where: Where): Promise<string | null> {
    try {
      const now = this.#now();
      const site = siteOf(where.url);
      if (!site.secure) return null; // D111/640: never at once on a page without https
      const host = await this.#remembered.getHost(where.target.tabId, now);
      return host !== null && host === site.host ? await this.#remembered.get(where.target.tabId, now) : null;
    } catch {
      return null;
    }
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
    void this.#proposals.onAppEvent(event);
    for (const target of this.#listening.values()) {
      try {
        Promise.resolve(this.#options.push(target, push)).catch(() => undefined);
      } catch {
        // The frame is gone.
      }
    }
  }

  /** A page finished loading in a tab: a proposal that waits for it is shown there. */
  tabLoaded(tabId: number): void {
    void this.#proposals.tabLoaded(tabId);
  }

  /** A tab closed: forget what was kept for it. */
  forgetTab(tabId: number): void {
    this.#proposals.forget(tabId);
    void this.#remembered.delete(tabId).catch(() => undefined);
    for (const [key, target] of this.#listening) if (target.tabId === tabId) this.#listening.delete(key);
  }
}
