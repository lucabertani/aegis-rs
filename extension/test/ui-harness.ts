// Shared set-up for the icon / menu tests: a jsdom page, the real detector, the real controller and
// overlay, the real gateway and connection, and the fake app at the far end.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import type { Bridge, Push, ToBackground } from "../src/bridge.ts";
import { FieldDetector } from "../src/detect/detector.ts";
import { Gateway, type Sender, type Target } from "../src/gateway.ts";
import type { Login, Request, Response } from "../src/message.ts";
import { Connection } from "../src/native.ts";
import { Controller } from "../src/ui/controller.ts";
import { RemoteError } from "../src/wire.ts";
import { FakeApp, MemoryStorage } from "./fake-app.ts";

export const pages = join(dirname(fileURLToPath(import.meta.url)), "pages");
export const EXTENSION_ID = "aegis-test-extension";

export const A = "11111111-1111-4111-8111-111111111111";
export const B = "22222222-2222-4222-8222-222222222222";

export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Waits until `check` is true (the fake app answers after a few timer hops). */
export async function until(check: () => boolean, what: string, timeoutMs = 2000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > end) throw new Error(`timed out waiting for: ${what}`);
    await sleep(5);
  }
}

export const login = (entry: string, title: string, username: string): Login => ({ entry, title, username, match: "domain", totp: false });

export const TWO = [login(A, "Example work", "alice@work.test"), login(B, "Example home", "bob@home.test")];

/** What the app does: the state tests change while they run. */
export class AppState {
  locked = false;
  logins: Login[] = TWO;
  /** Make the connection fail like `nm-host` does when the app is off. */
  off = false;
  connects = 0;
  respond = (request: Request): Response => {
    if (request.type === "unlock") return { type: "unlock_shown" };
    if (this.locked) return { type: "error", code: "locked" };
    switch (request.type) {
      case "get_logins":
        return { type: "logins", logins: this.logins };
      case "get_credentials":
        return { type: "credentials", entry: request.entry, username: `user-of-${request.entry.slice(0, 1)}`, password: `secret-of-${request.entry.slice(0, 1)}` };
      case "status":
        return { type: "status", locked: false };
      default:
        return { type: "error", code: "not_implemented" };
    }
  };
}

/** One "browser": a fake app, a gateway, and tabs that pages can be loaded into. */
export class Browser {
  readonly state = new AppState();
  readonly app = new FakeApp({ respond: (request) => this.state.respond(request) });
  readonly pushes: { target: Target; push: Push }[] = [];
  readonly pushListeners = new Map<string, (push: Push) => void>();
  readonly gateway: Gateway;
  #connection: Promise<Connection> | null = null;
  #now = 1_000;

  constructor() {
    this.gateway = new Gateway({
      extensionId: EXTENSION_ID,
      now: () => this.#now,
      connect: () => this.#connect(),
      push: (target, push) => {
        this.pushes.push({ target, push });
        this.pushListeners.get(`${target.tabId}:${target.frameId}`)?.(push);
      },
    });
  }

  advance(ms: number): void {
    this.#now += ms;
  }

  #connect(): Promise<Connection> {
    this.state.connects++;
    if (this.state.off) return Promise.reject(new RemoteError("app_unavailable"));
    this.#connection ??= Connection.open({
      connect: () => this.app,
      storage: new MemoryStorage(),
      browser: "firefox",
      extension: "0.1.0",
      pairingName: "Firefox",
      handshakeTimeoutMs: 1000,
      requestTimeoutMs: 1000,
      onEvent: (event) => this.gateway.onAppEvent(event),
    });
    return this.#connection;
  }

  /** Loads a test page as the top frame of a tab. */
  async open(page: string, options: PageOptions = {}): Promise<Page> {
    const url = options.url ?? `https://example.test/${page}`;
    const dom = await JSDOM.fromFile(join(pages, page), { url, runScripts: "dangerously" });
    await sleep(10);
    return new Page(this, dom, url, options);
  }
}

export interface PageOptions {
  url?: string;
  tabId?: number;
  frameId?: number;
  language?: string;
  /** Default true: the test's events count as the user's. */
  trusted?: () => boolean;
  /** Called with every message the content script sends, and the reply. */
  spy?: (message: ToBackground, reply: unknown) => void;
}

export class Page {
  readonly win: JSDOM["window"];
  readonly doc: Document;
  readonly detector: FieldDetector;
  readonly controller: Controller;
  readonly root: ShadowRoot;
  readonly sent: ToBackground[] = [];
  readonly replies: unknown[] = [];
  trusted = true;
  readonly #browser: Browser;

  constructor(browser: Browser, dom: JSDOM, url: string, options: PageOptions) {
    this.#browser = browser;
    this.win = dom.window;
    this.doc = dom.window.document;
    // The page cannot reach a closed shadow root; the test spies on `attachShadow` to look inside.
    const box: { root: ShadowRoot | null } = { root: null };
    const original = this.win.Element.prototype.attachShadow;
    this.win.Element.prototype.attachShadow = function (this: Element, init: ShadowRootInit) {
      const root = original.call(this, init);
      box.root = root;
      return root;
    };
    const tabId = options.tabId ?? 1;
    const frameId = options.frameId ?? 0;
    const sender: Sender = { id: EXTENSION_ID, url, frameId, tab: { id: tabId } };
    const bridge: Bridge = {
      send: async (message) => {
        this.sent.push(message);
        const reply = await browser.gateway.handle(message, sender);
        this.replies.push(reply);
        options.spy?.(message, reply);
        return reply;
      },
    };
    this.detector = new FieldDetector(this.doc, { debounceMs: 15, maxWaitMs: 80 });
    this.detector.start();
    this.controller = new Controller({
      doc: this.doc,
      detector: this.detector,
      bridge,
      language: options.language ?? "en",
      isTrusted: options.trusted === undefined ? () => this.trusted : options.trusted,
      loadingDelayMs: 100_000,
    });
    this.controller.start();
    if (box.root === null) {
      // No field, no overlay element yet: the host is created in the constructor, so this is a bug.
      throw new Error("the overlay did not attach a shadow root");
    }
    this.root = box.root;
    browser.pushListeners.set(`${tabId}:${frameId}`, (push) => this.controller.onPush(push));
  }

  get host(): HTMLElement {
    return this.controller.overlay.host;
  }

  get icons(): Element[] {
    return [...this.root.querySelectorAll(".icon")];
  }

  get menu(): Element | null {
    return this.root.querySelector(".menu");
  }

  get menuText(): string {
    return this.menu?.textContent ?? "";
  }

  get items(): Element[] {
    return [...this.root.querySelectorAll(".item")];
  }

  field(selector: string): HTMLInputElement {
    const el = this.doc.querySelector(selector);
    if (!el) throw new Error(`no ${selector}`);
    return el as HTMLInputElement;
  }

  /** The icon of a field: icons are in field order (username before password). */
  iconOf(field: Element): Element {
    const fields: Element[] = [];
    for (const g of this.detector.groups()) fields.push(...[g.username, g.password].filter((f): f is HTMLInputElement => f !== null));
    const icon = this.icons[fields.indexOf(field)];
    if (!icon) throw new Error("no icon for that field");
    return icon;
  }

  click(el: Element): void {
    el.dispatchEvent(new this.win.MouseEvent("click", { bubbles: true, composed: true, cancelable: true }));
  }

  key(target: EventTarget, key: string, init: KeyboardEventInit = {}): KeyboardEvent {
    const e = new this.win.KeyboardEvent("keydown", { key, bubbles: true, composed: true, cancelable: true, ...init });
    target.dispatchEvent(e);
    return e;
  }

  /** The requests the fake app got, other than the ones that open the session. */
  get requests(): Request[] {
    return this.#browser.app.requests;
  }
}
