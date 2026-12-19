// The popup page: the state of the connection, the locked database, and the logins of the active
// tab's site. It holds no secret: titles and usernames only. Built with DOM calls and `textContent`
// (never `innerHTML`), so nothing from the app or the page is ever read as markup.

import type { FillReply } from "../bridge.ts";
import { parseNeverReply, parseSnapshot, parseUnlockReply, type PopupRequest, type Snapshot } from "../popup-protocol.ts";
import { parseFillReply } from "../bridge.ts";
import { popupStringsFor, type PopupStrings } from "../ui/popup-strings.ts";
import { stringsFor, type Strings } from "../ui/strings.ts";

export interface PopupBridge {
  send(request: PopupRequest): Promise<unknown>;
}

export interface PopupOptions {
  bridge: PopupBridge;
  /** The browser's UI language. */
  language?: string;
  /** Safari: a page the extension cannot see may be a website the user has not allowed yet. */
  safari?: boolean;
  /** Closes the popup after a successful fill. */
  close?: () => void;
}

export class PopupView {
  readonly #doc: Document;
  readonly #options: PopupOptions;
  readonly #s: PopupStrings;
  readonly #strings: Strings;
  readonly #body: HTMLElement;
  readonly #note: HTMLElement;
  readonly #never: HTMLElement;
  #token = 0;
  #shown = "";

  constructor(doc: Document, options: PopupOptions) {
    this.#doc = doc;
    this.#options = options;
    this.#strings = stringsFor(options.language);
    this.#s = popupStringsFor(options.language);
    doc.documentElement.lang = /^it(\b|-|_)/i.test(options.language ?? "") ? "it" : "en";
    doc.title = this.#s.title;
    const main = doc.createElement("main");
    const h1 = doc.createElement("h1");
    h1.textContent = this.#s.title;
    this.#body = doc.createElement("section");
    this.#body.setAttribute("aria-live", "polite");
    this.#note = doc.createElement("p");
    this.#note.className = "note";
    this.#note.setAttribute("role", "status");
    // The "Never for this site" list (step 8.2): empty (and hidden) until a site is on it.
    this.#never = doc.createElement("section");
    this.#never.className = "never";
    this.#never.hidden = true;
    main.append(h1, this.#body, this.#never, this.#note);
    doc.body.replaceChildren(main);
    doc.addEventListener("keydown", (e) => this.#onKey(e));
  }

  /** Asks the background for the state and draws it. Safe to call again (the app's events do). */
  async refresh(retry = false): Promise<void> {
    const token = ++this.#token;
    if (this.#shown === "") this.#draw("loading", (box) => box.append(this.#p(this.#s.connecting)));
    const request: PopupRequest = retry ? { kind: "aegis.popup.snapshot", retry: true } : { kind: "aegis.popup.snapshot" };
    const snapshot = parseSnapshot(await this.#send(request));
    if (token !== this.#token) return;
    this.#render(snapshot);
    this.#drawNever(snapshot.never);
  }

  /** The sites the user said "never" to, each with a button that takes it off the list. */
  #drawNever(sites: readonly string[]): void {
    const s = this.#s;
    this.#never.hidden = sites.length === 0;
    if (sites.length === 0) return void this.#never.replaceChildren();
    const list = this.#doc.createElement("ul");
    list.className = "never-list";
    list.setAttribute("aria-label", s.neverList);
    for (const site of sites) {
      const li = this.#doc.createElement("li");
      const name = this.#doc.createElement("span");
      name.className = "never-site";
      name.textContent = site;
      const remove = this.#button(s.neverRemove, () => void this.#removeNever(site), "never-remove");
      remove.setAttribute("aria-label", s.neverRemoveFor(site));
      li.append(name, remove);
      list.append(li);
    }
    const title = this.#p(s.neverTitle, "title");
    this.#never.replaceChildren(title, this.#p(s.neverHint, "hint"), list);
  }

  async #removeNever(site: string): Promise<void> {
    const reply = await this.#send({ kind: "aegis.popup.never_remove", site });
    this.#drawNever(parseNeverReply(reply).never);
  }

  #send(request: PopupRequest): Promise<unknown> {
    return this.#options.bridge.send(request).catch((): unknown => null);
  }

  #p(text: string, className?: string): HTMLElement {
    const p = this.#doc.createElement("p");
    if (className) p.className = className;
    p.textContent = text;
    return p;
  }

  #button(label: string, onClick: () => void, className = ""): HTMLButtonElement {
    const b = this.#doc.createElement("button");
    b.type = "button";
    b.className = className;
    b.textContent = label;
    b.addEventListener("click", onClick);
    return b;
  }

  /** Replaces the body. The focus moves to the first button only when the kind of state changed. */
  #draw(kind: string, build: (box: HTMLElement) => void): void {
    const box = this.#doc.createElement("div");
    box.dataset.state = kind;
    build(box);
    this.#body.replaceChildren(box);
    if (kind !== this.#shown) {
      this.#note.textContent = "";
      this.#shown = kind;
      box.querySelector("button")?.focus();
    }
  }

  #retry(): HTMLElement {
    return this.#button(this.#s.retry, () => void this.refresh(true), "primary");
  }

  #render(snapshot: Snapshot): void {
    const s = this.#s;
    switch (snapshot.conn) {
      case "app_unavailable":
        return this.#draw("app_unavailable", (box) => box.append(this.#p(this.#strings.unavailableTitle, "title"), this.#p(this.#strings.unavailableBody), this.#retry()));
      case "pairing":
        return this.#draw("pairing", (box) => {
          const code = this.#p(snapshot.code, "code");
          code.setAttribute("aria-label", `${s.pairingCode} ${snapshot.code}`);
          box.append(this.#p(s.pairingTitle, "title"), this.#p(s.pairingBody), code);
        });
      case "denied":
        return this.#draw("denied", (box) => box.append(this.#p(s.deniedTitle, "title"), this.#p(s.deniedBody), this.#retry()));
      case "error":
        return this.#draw("error", (box) => box.append(this.#p(s.errorTitle, "title"), this.#p(s.errorBody), this.#retry()));
      case "connected":
        break;
    }
    if (snapshot.locked) {
      return this.#draw("locked", (box) => {
        const unlock = this.#button(s.unlock, () => void this.#unlock(unlock), "primary");
        box.append(this.#p(this.#strings.lockedTitle, "title"), this.#p(this.#strings.lockedBody), unlock);
      });
    }
    if (snapshot.site === null) {
      return this.#draw("unsupported", (box) => {
        if (this.#options.safari) box.append(this.#p(s.safariPageTitle, "title"), this.#p(s.safariPageBody));
        else box.append(this.#p(s.unsupportedPage));
      });
    }
    const { site, logins } = snapshot;
    if (logins.length === 0) return this.#draw("empty", (box) => box.append(this.#p(s.loginsFor(site), "title"), this.#p(s.noLogins)));
    this.#draw("logins", (box) => {
      const list = this.#doc.createElement("ul");
      list.setAttribute("aria-label", s.list);
      for (const login of logins) {
        const li = this.#doc.createElement("li");
        const b = this.#doc.createElement("button");
        b.type = "button";
        b.className = "login";
        b.dataset.entry = login.entry;
        const head = this.#doc.createElement("span");
        head.className = "login-head";
        const title = this.#doc.createElement("span");
        title.className = "login-title";
        title.textContent = login.title;
        head.append(title);
        if (login.totp) {
          // D104/548: the entry has a TOTP. Only the flag of `get_logins` is used, never the secret.
          const badge = this.#doc.createElement("span");
          badge.className = "login-2fa";
          badge.textContent = s.twoFactor;
          badge.title = s.twoFactorHint;
          head.append(badge);
        }
        const user = this.#doc.createElement("span");
        user.className = "login-user";
        user.textContent = login.username === "" ? this.#strings.noUsername : login.username;
        b.append(head, user);
        b.addEventListener("click", () => void this.#fill(login.entry));
        li.append(b);
        list.append(li);
      }
      box.append(this.#p(s.loginsFor(site), "title"), list);
    });
  }

  async #unlock(button: HTMLButtonElement): Promise<void> {
    button.disabled = true;
    this.#note.textContent = this.#s.unlockWaiting;
    const reply = parseUnlockReply(await this.#send({ kind: "aegis.popup.unlock" }));
    button.disabled = false;
    if (reply.state === "ok") return; // the app's `unlocked` event refreshes the popup
    if (reply.state === "app_unavailable") return void (await this.refresh());
    this.#note.textContent = this.#s.unlockFailed;
  }

  async #fill(entry: string): Promise<void> {
    const reply = parseFillReply(await this.#send({ kind: "aegis.popup.fill", entry }));
    this.#showFill(reply);
  }

  #showFill(reply: FillReply): void {
    const s = this.#s;
    switch (reply.state) {
      case "ok":
        return this.#options.close?.();
      case "kept":
        this.#note.textContent = this.#strings.alreadyFilled;
        return;
      case "no_fields":
        this.#note.textContent = s.noFields;
        return;
      case "no_totp":
        this.#note.textContent = s.noTotp;
        return;
      case "too_long":
        this.#note.textContent = this.#strings.tooLong(reply.limit);
        return;
      case "locked":
        this.#note.textContent = s.lockedAgain;
        void this.refresh();
        return;
      case "app_unavailable":
        void this.refresh();
        return;
      case "blocked":
        this.#note.textContent = this.#strings.blocked;
        return;
      case "error":
        this.#note.textContent = s.fillFailed;
        return;
    }
  }

  /** Arrow keys move between the logins; Enter and Space activate the button with the focus. */
  #onKey(e: KeyboardEvent): void {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const buttons = [...this.#doc.querySelectorAll<HTMLButtonElement>("button.login")];
    if (buttons.length === 0) return;
    const at = buttons.indexOf(this.#doc.activeElement as HTMLButtonElement);
    const next = e.key === "ArrowDown" ? (at + 1) % buttons.length : (at <= 0 ? buttons.length : at) - 1;
    e.preventDefault();
    buttons[next]?.focus();
  }
}
