// Shared set-up for the icon / menu tests: a jsdom page, the real detector, the real controller and
// overlay, the real gateway and connection, and the fake app at the far end.

import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import type { Bridge, Push, ToBackground } from "../src/bridge.ts";
import { Capture } from "../src/capture.ts";
import { FieldDetector } from "../src/detect/detector.ts";
import { Gateway, type Sender, type Target } from "../src/gateway.ts";
import type { Login, Request, Response } from "../src/message.ts";
import { ApprovalTimeout, Connection, type PairingStorage } from "../src/native.ts";
import { MemoryNever } from "../src/never.ts";
import type { OnceFlag } from "../src/once.ts";
import { PopupService, type PairingError, type PairingWatch } from "../src/popup-service.ts";
import { PopupView } from "../src/popup/view.ts";
import { MemoryRemembered, type RememberedStore } from "../src/remembered.ts";
import type { Bytes } from "../src/bytes.ts";
import type { PopupRequest } from "../src/popup-protocol.ts";
import { Controller } from "../src/ui/controller.ts";
import { FilledRegistry } from "../src/ui/fill.ts";
import { ProposalController } from "../src/ui/proposal.ts";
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

/** A login of the very host of the test pages (`match: "host"`); `match` changes how well it matches (D108/610). */
export const login = (entry: string, title: string, username: string, match: Login["match"] = "host"): Login => ({ entry, title, username, match, totp: false });

/** A login whose entry has a TOTP (the app tells it in `get_logins`; the code is asked for separately). */
export const loginTotp = (entry: string, title: string, username: string): Login => ({ ...login(entry, title, username), totp: true });

export const TWO = [login(A, "Example work", "alice@work.test"), login(B, "Example home", "bob@home.test")];

/** What the app does: the state tests change while they run. */
export class AppState {
  locked = false;
  logins: Login[] = TWO;
  /** Make the connection fail like `nm-host` does when the app is off. */
  off = false;
  connects = 0;
  /** The password saved for an entry: what `get_credentials` answers, and what `check_password` compares with (steps 6.6, 5.7). */
  passwordOf = (entry: string): string => `secret-of-${entry.slice(0, 1)}`;
  /** The TOTP the app answers for an entry (`get_totp`); an entry that is not here has none (`no_totp`). */
  totps = new Map<string, { code: string; expires_in: number }>();
  /** `get_totp` requests, for tests that check when the code was asked for. */
  totpAsked: string[] = [];
  /** `save_login` and `update_password` the app accepted, in order. */
  stored: Request[] = [];
  /** The passwords `generate_password` answered (D151), in order. Null: an app older than the request. */
  generated: string[] | null = [];
  respond = (request: Request): Response => {
    if (request.type === "unlock") return { type: "unlock_shown" };
    // D151: no database needed, so a locked one answers too
    if (request.type === "generate_password") {
      if (this.generated === null) return { type: "error", code: "unknown_type" };
      const password = `Gen-${this.generated.length + 1}-x7#Qm2!pZ9vR4&kT`;
      this.generated.push(password);
      return { type: "generated", password };
    }
    if (this.locked) return { type: "error", code: "locked" };
    switch (request.type) {
      case "save_login":
        this.stored.push(withoutId(request));
        return { type: "saved", entry: "33333333-3333-4333-8333-333333333333" };
      case "update_password":
        this.stored.push(withoutId(request));
        return { type: "saved", entry: request.entry };
      case "get_logins":
        return { type: "logins", logins: this.logins };
      case "get_credentials":
        return {
          type: "credentials",
          entry: request.entry,
          username: `user-of-${request.entry.slice(0, 1)}`,
          password: this.passwordOf(request.entry),
          ...(this.totps.has(request.entry) ? { totp: this.totps.get(request.entry)!.code } : {}),
        };
      case "check_password":
        return { type: "password_checked", entry: request.entry, same: request.password === this.passwordOf(request.entry) };
      case "get_totp": {
        this.totpAsked.push(request.entry);
        const t = this.totps.get(request.entry);
        return t ? { type: "totp", code: t.code, expires_in: t.expires_in } : { type: "error", code: "no_totp" };
      }
      case "status":
        return { type: "status", locked: false };
      default:
        return { type: "error", code: "not_implemented" };
    }
  };
}

/** A request as the app decoded it carries the wire's `id`; tests compare the rest. */
function withoutId(request: Request): Request {
  const { id: _id, ...rest } = request as Request & { id?: number };
  return rest as Request;
}

export interface BrowserOptions {
  /** The browser was associated before: no approval window on the first connection. */
  paired?: boolean;
  /** Decides an association (see `FakeApp`). */
  approve?: () => boolean | Promise<boolean>;
  /** Where the gateway keeps the first-step choice (default: memory). */
  remembered?: RememberedStore;
  /** How long a proposal's credentials wait for an answer (default: the real value). */
  pendingMs?: number;
  /** How long after a submission a page load still brings the bar. */
  navigationMs?: number;
  /** "Aegis is not running" once per browser session (default: memory, fresh for each `Browser`). */
  unavailableOnce?: OnceFlag;
  /** How long an association waits for approval in the app (default: 3000ms in tests). */
  approvalTimeoutMs?: number;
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
  app: FakeApp;
  readonly pushes: { target: Target; push: Push }[] = [];
  readonly pushListeners = new Map<string, (push: Push) => void>();
  /** Safari, in some tabs: a push does not reach the page and its promise resolves with `undefined` all the same. */
  losesPushes = false;
  readonly gateway: Gateway;
  readonly tabs = new Map<number, FakeTab>();
  activeTabId = 1;
  readonly storage: PairingStorage = new MemoryStorage();
  /** The "Never for this site" list, shared by the proposals and the popup (step 8.2). */
  readonly never = new MemoryNever();
  readonly pairings = new Map<string, Bytes>();
  readonly popup: PopupService;
  readonly popups: PopupView[] = [];
  readonly pairingCodes: (string | null)[] = [];
  #pairingCode: string | null = null;
  #lastPairingError: PairingError | null = null;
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
      lastError: () => this.#lastPairingError,
      clearError: () => {
        this.#lastPairingError = null;
      },
    };
    this.popup = new PopupService({
      connect: () => this.#connect(),
      extensionId: EXTENSION_ID,
      extensionOrigin: POPUP_ORIGIN,
      pairing,
      never: this.never,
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
      pendingMs: options.pendingMs,
      navigationMs: options.navigationMs,
      unavailableOnce: options.unavailableOnce,
      never: this.never,
      retryMs: 5,
      connect: () => this.#connect(),
      push: (target, push) => {
        this.pushes.push({ target, push });
        if (this.losesPushes) return Promise.resolve(undefined);
        this.pushListeners.get(`${target.tabId}:${target.frameId}`)?.(push);
      },
    });
  }

  advance(ms: number): void {
    this.#now += ms;
  }

  /** A page finished loading in the tab: what `tabs.onUpdated` tells the background. */
  tabLoaded(tabId = 1): void {
    this.gateway.tabLoaded(tabId);
  }

  #connect(): Promise<Connection> {
    this.state.connects++;
    if (this.state.off) return Promise.reject(new RemoteError("app_unavailable"));
    if (!this.#connection) {
      let hadPairingCode = false;
      const pending = this.#open(() => {
        hadPairingCode = true;
      }).then(
        (opened) => {
          this.#lastPairingError = null;
          if (hadPairingCode) for (const view of this.popups) void view.refresh();
          return opened;
        },
        (e: unknown) => {
          if (this.#connection === pending) this.#connection = null;
          if (e instanceof RemoteError && e.code === "denied") {
            this.#lastPairingError = "denied";
          } else if (hadPairingCode && e instanceof ApprovalTimeout) {
            this.#lastPairingError = "timeout";
          }
          if (hadPairingCode) for (const view of this.popups) void view.refresh();
          throw e;
        },
      );
      this.#connection = pending;
    }
    return this.#connection;
  }

  async #open(onHadPairingCode: () => void): Promise<Connection> {
    if (this.#options.paired && !this.#primed) {
      this.#primed = true;
      (await Connection.open({ connect: () => new FakeApp({ pairings: this.pairings }), storage: this.storage, browser: "firefox", extension: "0.1.0", pairingName: "Firefox" })).close();
    }
    if (this.app.state.kind !== "await_hello") {
      this.app = new FakeApp({ pairings: this.pairings, approve: this.#options.approve, respond: (request) => this.state.respond(request) });
    }
    return Connection.open({
      connect: () => this.app,
      storage: this.storage,
      browser: "firefox",
      extension: "0.1.0",
      pairingName: "Firefox",
      handshakeTimeoutMs: 1000,
      approvalTimeoutMs: this.#options.approvalTimeoutMs ?? 3000,
      requestTimeoutMs: 1000,
      onPairingCode: (code) => {
        if (code !== null) onHadPairingCode();
        this.#pairingCode = code;
        this.pairingCodes.push(code);
        for (const listener of [...this.#pairingListeners]) listener(code);
      },
      onEvent: (event) => {
        this.gateway.onAppEvent(event);
        for (const view of this.popups) void view.refresh();
      },
    });
  }

  /** Opens the popup page against the real popup service, and waits for its first state. */
  async openPopup(options: { language?: string; safari?: boolean } = {}): Promise<PopupPage> {
    const dom = new JSDOM("<!doctype html><html><head></head><body></body></html>", { url: POPUP_URL });
    const closed = { count: 0 };
    const view = new PopupView(dom.window.document, {
      ...(options.safari === undefined ? {} : { safari: options.safari }),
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
  /** Step 6.7: seconds left under which a code is not written (default: the real one). */
  minCodeSeconds?: number;
  /** Step 6.7: extra wait before the next code is asked for, in ms (default: the real one). */
  codeSlackMs?: number;
  /** Default true: the test's events count as the user's. */
  trusted?: () => boolean;
  /** Time within which a second trigger of the same submission is ignored (default: the real one). */
  dedupeMs?: number;
  /** Called with every message the content script sends, and the reply. */
  spy?: (message: ToBackground, reply: unknown) => void;
  /** Runs on the page's window before the content script starts (step 6.13: stubs of the top layer). */
  beforeStart?: (win: JSDOM["window"]) => void;
}

export class Page {
  readonly win: JSDOM["window"];
  readonly doc: Document;
  readonly detector: FieldDetector;
  readonly controller: Controller;
  readonly proposals: ProposalController;
  readonly capture: Capture;
  readonly filled: FilledRegistry;
  /** Every shadow root the content script made, in creation order. */
  readonly roots: ShadowRoot[] = [];
  readonly #rootsByHost = new WeakMap<Element, ShadowRoot>();
  readonly sent: ToBackground[] = [];
  readonly replies: unknown[] = [];
  trusted = true;
  readonly #browser: Browser;

  constructor(browser: Browser, dom: JSDOM, url: string, options: PageOptions) {
    this.#browser = browser;
    browser.tabs.set(options.tabId ?? 1, { url, page: this, granted: true });
    this.win = dom.window;
    this.doc = dom.window.document;
    options.beforeStart?.(this.win);
    // The page cannot reach a closed shadow root; the test spies on `attachShadow` to look inside.
    const roots = this.roots;
    const rootsByHost = this.#rootsByHost;
    const original = this.win.Element.prototype.attachShadow;
    this.win.Element.prototype.attachShadow = function (this: Element, init: ShadowRootInit) {
      const root = original.call(this, init);
      rootsByHost.set(this, root);
      roots.push(root);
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
    const isTrusted = options.trusted === undefined ? () => this.trusted : options.trusted;
    this.filled = new FilledRegistry(isTrusted);
    this.controller = new Controller({
      doc: this.doc,
      detector: this.detector,
      bridge,
      language: options.language ?? "en",
      isTrusted,
      filled: this.filled,
      loadingDelayMs: 100_000,
      minCodeSeconds: options.minCodeSeconds,
      codeSlackMs: options.codeSlackMs,
    });
    this.controller.start();
    this.proposals = new ProposalController({ doc: this.doc, detector: this.detector, bridge, language: options.language ?? "en", isTrusted, watchMs: 400, pollMs: 10, savedMs: 300 });
    this.capture = new Capture({ doc: this.doc, detector: this.detector, bridge, filled: this.filled, isTrusted, onPending: (p) => this.proposals.watch(p), dedupeMs: options.dedupeMs });
    this.capture.start();
    browser.pushListeners.set(`${tabId}:${frameId}`, (push) => {
      this.controller.onPush(push);
      this.proposals.onPush(push);
    });
  }

  /** The overlay's shadow root, once created (null on pages with no login fields). */
  get root(): ShadowRoot | null {
    const h = this.controller.overlay.host;
    return h ? (this.#rootsByHost.get(h) ?? null) : null;
  }

  /** The bar's root, once it was drawn. */
  get barRoot(): ShadowRoot | null {
    const h = this.proposals.bar.host;
    return h ? (this.#rootsByHost.get(h) ?? null) : null;
  }

  get bar(): Element | null {
    return this.barRoot?.querySelector(".bar") ?? null;
  }

  get barText(): string {
    return this.bar?.textContent ?? "";
  }

  get barButtons(): HTMLButtonElement[] {
    return [...(this.barRoot?.querySelectorAll("button") ?? [])];
  }

  barButton(label: RegExp): HTMLButtonElement {
    const b = this.barButtons.find((x) => label.test(x.textContent ?? ""));
    if (!b) throw new Error(`no bar button ${label}; the bar says: ${this.barText}`);
    return b;
  }

  /** The user types `value` into a field: the value and the `input` event, like a keystroke would leave them. */
  type(selector: string, value: string): HTMLInputElement {
    const el = this.field(selector);
    el.value = value;
    el.dispatchEvent(new this.win.Event("input", { bubbles: true, composed: true }));
    return el;
  }

  /** The `submit` event of a form, as the browser fires it after a click or Enter. */
  submit(selector: string): void {
    const form = this.doc.querySelector(selector);
    if (!form) throw new Error(`no ${selector}`);
    form.dispatchEvent(new this.win.Event("submit", { bubbles: true, cancelable: true }));
  }

  get host(): HTMLElement {
    const h = this.controller.overlay.host;
    if (!h) throw new Error("overlay host not created");
    return h;
  }

  get icons(): Element[] {
    return [...(this.root?.querySelectorAll(".icon") ?? [])];
  }

  get menu(): Element | null {
    return this.root?.querySelector(".menu") ?? null;
  }

  get menuText(): string {
    return this.menu?.textContent ?? "";
  }

  get items(): Element[] {
    return [...(this.root?.querySelectorAll(".item") ?? [])];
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
    for (const g of this.detector.otpGroups()) fields.push(g.fields[0]!);
    for (const f of this.detector.forms()) fields.push(...[f.fresh, f.confirm].filter((x): x is HTMLInputElement => x !== null));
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
