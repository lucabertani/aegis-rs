// Shared set-up for the icon / menu tests: a jsdom page, the real detector, the real controller and
// overlay, the real gateway and connection, and the fake app at the far end.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import type { Bridge, Push, ToBackground } from "../src/bridge.ts";
import { FieldDetector } from "../src/detect/detector.ts";
import { Gateway, type Sender, type Target } from "../src/gateway.ts";
import type { Login, Request, Response } from "../src/message.ts";
import { Connection, type PairingStorage } from "../src/native.ts";
import { PopupService, type PairingWatch } from "../src/popup-service.ts";
import { PopupView } from "../src/popup/view.ts";
import { MemoryRemembered, type RememberedStore } from "../src/remembered.ts";
import type { Bytes } from "../src/bytes.ts";
import type { PopupRequest } from "../src/popup-protocol.ts";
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

export interface BrowserOptions {
  /** The browser was associated before: no approval window on the first connection. */
  paired?: boolean;
  /** Decides an association (see `FakeApp`). */
  approve?: () => boolean | Promise<boolean>;
  /** Where the gateway keeps the first-step choice (default: memory). */
  remembered?: RememberedStore;
}

export const POPUP_URL = "moz-extension://aegis-test/popup.html";
export const POPUP_ORIGIN = "moz-extension://aegis-test/";

/** What a tab is, for the popup's `activeTab` and `tellTab`. */
export interface FakeTab {
  url: string;
  page: Page | null;
  /** Whether the browser reveals the tab's URL (the `activeTab` grant). Default true. */
  granted: boolean;
}

/** One "browser": a fake app, a gateway, and tabs that pages can be loaded into. */
export class Browser {
  readonly state = new AppState();
  readonly app: FakeApp;
  readonly pushes: { target: Target; push: Push }[] = [];
  readonly pushListeners = new Map<string, (push: Push) => void>();
  readonly gateway: Gateway;
  readonly tabs = new Map<number, FakeTab>();
  activeTabId = 1;
  readonly storage: PairingStorage = new MemoryStorage();
  readonly pairings = new Map<string, Bytes>();
  readonly popup: PopupService;
  readonly popups: PopupView[] = [];
  readonly pairingCodes: (string | null)[] = [];
  #pairingCode: string | null = null;
  readonly #pairingListeners = new Set<(code: string | null) => void>();
  readonly #options: BrowserOptions;
  #primed = false;
  #connection: Promise<Connection> | null = null;
  #now = 1_000;

  constructor(options: BrowserOptions = {}) {
    this.#options = options;
    this.app = new FakeApp({ pairings: this.pairings, approve: options.approve, respond: (request) => this.state.respond(request) });
    const pairing: PairingWatch = {
      current: () => this.#pairingCode,
      subscribe: (listener) => {
        this.#pairingListeners.add(listener);
        return () => void this.#pairingListeners.delete(listener);
      },
    };
    this.popup = new PopupService({
      connect: () => this.#connect(),
      extensionId: EXTENSION_ID,
      extensionOrigin: POPUP_ORIGIN,
      pairing,
      activeTab: async () => {
        const tab = this.tabs.get(this.activeTabId);
        return tab ? { id: this.activeTabId, url: tab.granted ? tab.url : undefined } : null;
      },
      tellTab: async (tabId, command) => {
        const page = this.tabs.get(tabId)?.page;
        if (!page) throw new Error("no receiving end");
        return page.controller.onCommand(command) ?? undefined;
      },
    });
    this.gateway = new Gateway({
      extensionId: EXTENSION_ID,
      now: () => this.#now,
      remembered: options.remembered,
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
    this.#connection ??= this.#open();
    return this.#connection;
  }

  async #open(): Promise<Connection> {
    if (this.#options.paired && !this.#primed) {
      this.#primed = true;
      (await Connection.open({ connect: () => new FakeApp({ pairings: this.pairings }), storage: this.storage, browser: "firefox", extension: "0.1.0", pairingName: "Firefox" })).close();
    }
    return Connection.open({
      connect: () => this.app,
      storage: this.storage,
      browser: "firefox",
      extension: "0.1.0",
      pairingName: "Firefox",
      handshakeTimeoutMs: 1000,
      approvalTimeoutMs: 3000,
      requestTimeoutMs: 1000,
      onPairingCode: (code) => {
        this.#pairingCode = code;
        this.pairingCodes.push(code);
        for (const listener of [...this.#pairingListeners]) listener(code);
        if (code === null) for (const view of this.popups) void view.refresh();
      },
      onEvent: (event) => {
        this.gateway.onAppEvent(event);
        for (const view of this.popups) void view.refresh();
      },
    });
  }

  /** Opens the popup page against the real popup service, and waits for its first state. */
  async openPopup(options: { language?: string } = {}): Promise<PopupPage> {
    const dom = new JSDOM("<!doctype html><html><head></head><body></body></html>", { url: POPUP_URL });
    const closed = { count: 0 };
    const view = new PopupView(dom.window.document, {
      language: options.language ?? "en",
      close: () => void closed.count++,
      bridge: { send: (request: PopupRequest) => this.popup.handle(request, { id: EXTENSION_ID, url: POPUP_URL }) },
    });
    this.popups.push(view);
    const page = new PopupPage(dom.window, view, closed);
    await view.refresh();
    return page;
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
    browser.tabs.set(options.tabId ?? 1, { url, page: this, granted: true });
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

/** The popup page, as the tests look at it. */
export class PopupPage {
  readonly win: JSDOM["window"];
  readonly view: PopupView;
  readonly closed: { count: number };

  constructor(win: JSDOM["window"], view: PopupView, closed: { count: number }) {
    this.win = win;
    this.view = view;
    this.closed = closed;
  }

  get doc(): Document {
    return this.win.document;
  }

  get text(): string {
    return this.doc.body.textContent ?? "";
  }

  get state(): string {
    return this.doc.querySelector<HTMLElement>("[data-state]")?.dataset.state ?? "";
  }

  get buttons(): HTMLButtonElement[] {
    return [...this.doc.querySelectorAll("button")];
  }

  get logins(): HTMLButtonElement[] {
    return [...this.doc.querySelectorAll<HTMLButtonElement>("button.login")];
  }

  button(label: RegExp): HTMLButtonElement {
    const b = this.buttons.find((x) => label.test(x.textContent ?? ""));
    if (!b) throw new Error(`no button ${label}`);
    return b;
  }

  key(key: string): void {
    this.doc.dispatchEvent(new this.win.KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
  }
}
