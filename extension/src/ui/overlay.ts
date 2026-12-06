// The icon and the menu, drawn in ONE host element per document with a CLOSED shadow root.
//
// What this guarantees against the page:
// - the page cannot reach the nodes inside (`host.shadowRoot` is null, the texts are not in any
//   tree it can query), nor style them (own stylesheet, `all: initial` on the host with !important);
// - the page cannot drive the menu: every click and key that acts on it must be `isTrusted`;
//   events the page dispatches (`dispatchEvent`, `click()`) are ignored;
// - the page cannot have it clicked unseen: a click or a key acts only while the host is a child of
//   `<html>` (or of the page's open modal dialog, step 6.13) and nothing makes it see-through (`guard.ts`,
//   step 6.8), nor while the page is above it in the top layer after a ping-pong (step 6.16);
// - the host is in the top layer (a `popover="manual"`, `layer.ts`, step 6.13): nothing of the page is drawn
//   above it, and while the page has a modal `<dialog>` open the host is inside it, so it stays usable (also a
//   dialog in one of the page's shadow roots, step 6.14); then only the icons of the fields inside that dialog are
//   drawn: the others are inert under it (D112/664);
// - no global, no `postMessage`, no custom event: nothing here is announced to the page.
// What the page can still see: that a childless element exists (with only `popover="manual"`, since 6.13),
// hit-testing at the icon and the menu, the `toggle` events of the host, and the focus staying on its own field. Titles and usernames are rendered only
// here, after the user chose to open the menu; passwords never get here.

import { mayAct } from "./guard.ts";
import { HostLayer, within } from "./layer.ts";
import type { Strings } from "./strings.ts";

export interface MenuItem {
  id: string;
  title: string;
  username: string;
}

export type MenuView =
  | { kind: "loading" }
  /**
   * `host`: the page's host, written above the list (D108/610) when a single login was not filled at
   * once because it matches only by domain or the page is `http`. In Punycode, as the background gives it.
   */
  | { kind: "items"; items: readonly MenuItem[]; host?: string }
  | { kind: "empty" }
  | { kind: "no_totp" }
  | { kind: "no_code" }
  | { kind: "locked" }
  | { kind: "app_unavailable" }
  | { kind: "blocked" }
  | { kind: "too_long"; limit: number }
  | { kind: "kept" }
  | { kind: "error" };

export interface OverlayHandlers {
  /** A trusted click on the icon of `field`. */
  onIcon(field: Element): void;
  /** A trusted choice of a login in the menu. */
  onChoose(id: string): void;
  /** The overlay closed the menu by itself (Esc, Tab, a click elsewhere). */
  onDismiss(): void;
}

export interface OverlayOptions {
  strings: Strings;
  handlers: OverlayHandlers;
  /** What counts as an event from the user. Default `event.isTrusted`; tests that cannot make real events replace it. */
  isTrusted?: (event: Event) => boolean;
}

const SVG_NS = "http://www.w3.org/2000/svg";
const ICON_SIZE = 20;
const ICON_GAP = 4;

const CSS = `
:host { all: initial !important; position: fixed !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; overflow: visible !important; z-index: 2147483647 !important; pointer-events: none !important; display: block !important; }
* { box-sizing: border-box; }
.icon { position: fixed; top: 0; left: 0; width: ${ICON_SIZE}px; height: ${ICON_SIZE}px; display: flex; align-items: center; justify-content: center; border-radius: 4px; cursor: pointer; pointer-events: auto; color: #1d4ed8; opacity: .85; }
.icon:hover, .icon.open { opacity: 1; background: rgba(29, 78, 216, .12); }
.icon svg { width: 16px; height: 16px; display: block; }
.menu { position: fixed; min-width: 220px; max-width: 360px; max-height: 280px; overflow-y: auto; pointer-events: auto; background: #ffffff; color: #1f2933; border: 1px solid #c3ccd6; border-radius: 8px; box-shadow: 0 6px 22px rgba(15, 23, 42, .25); padding: 4px; font: 13px/1.35 system-ui, -apple-system, "Segoe UI", sans-serif; text-align: start; }
.item { display: block; padding: 6px 10px; border-radius: 5px; cursor: pointer; }
.item.active { background: #dbeafe; }
.title { display: block; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.user { display: block; color: #52606d; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.note { padding: 8px 10px; }
.site { display: block; padding: 6px 10px 4px; color: #52606d; overflow-wrap: anywhere; border-bottom: 1px solid #e4e9ee; margin-bottom: 2px; }
.note .title { white-space: normal; }
.note .body { display: block; color: #52606d; }
@media (prefers-color-scheme: dark) {
  .icon { color: #93b4ff; }
  .icon:hover, .icon.open { background: rgba(147, 180, 255, .18); }
  .menu { background: #1e252d; color: #e4e9ee; border-color: #3b4652; box-shadow: 0 6px 22px rgba(0, 0, 0, .6); }
  .item.active { background: #26405f; }
  .user, .note .body, .site { color: #aab4be; }
  .site { border-bottom-color: #3b4652; }
}
`;

/** A random custom-element name: no fixed selector tells a page that the extension is installed. */
function randomTag(win: Window & typeof globalThis): string {
  const bytes = new Uint8Array(6);
  win.crypto.getRandomValues(bytes);
  return "x-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class Overlay {
  readonly #doc: Document;
  readonly #win: Window & typeof globalThis;
  readonly #strings: Strings;
  readonly #handlers: OverlayHandlers;
  readonly #trusted: (event: Event) => boolean;
  #host: HTMLElement | null = null;
  #root: ShadowRoot | null = null;
  #layer: HostLayer | null = null;
  readonly #icons = new Map<Element, HTMLElement>();
  #menu: HTMLElement | null = null;
  #menuField: Element | null = null;
  #items: HTMLElement[] = [];
  #active = -1;
  #placing = false;
  #listening = false;
  #destroyed = false;

  constructor(doc: Document, options: OverlayOptions) {
    const win = doc.defaultView;
    if (!win) throw new Error("document without a window");
    this.#doc = doc;
    this.#win = win as Window & typeof globalThis;
    this.#strings = options.strings;
    this.#handlers = options.handlers;
    this.#trusted = options.isTrusted ?? ((e) => e.isTrusted);
  }

  #ensureUi(): { host: HTMLElement; root: ShadowRoot; layer: HostLayer } {
    if (!this.#host || !this.#root || !this.#layer) {
      this.#host = this.#doc.createElement(randomTag(this.#win));
      this.#root = this.#host.attachShadow({ mode: "closed" });
      this.#layer = new HostLayer(this.#doc, this.#host, () => this.#onModal());
      this.#applyStyles(this.#root);
    }
    return { host: this.#host, root: this.#root, layer: this.#layer };
  }

  #syncListeners(): void {
    const active = !this.#destroyed && (this.#icons.size > 0 || this.#menu !== null);
    if (active === this.#listening) return;
    this.#listening = active;
    if (active) {
      // Position follows the page: scrolling anywhere (capture) and resizing.
      const o = { capture: true, passive: true } as const;
      this.#win.addEventListener("scroll", this.#schedulePlace, o);
      this.#win.addEventListener("resize", this.#schedulePlace, o);
    } else {
      this.#win.removeEventListener("scroll", this.#schedulePlace, true);
      this.#win.removeEventListener("resize", this.#schedulePlace, true);
    }
  }

  #applyStyles(root: ShadowRoot): void {
    try {
      // A constructed stylesheet is not subject to the page's content security policy.
      const sheet = new this.#win.CSSStyleSheet();
      sheet.replaceSync(CSS);
      root.adoptedStyleSheets = [sheet];
      return;
    } catch {
      // Not supported here: an inline <style> in the shadow root.
    }
    const style = this.#doc.createElement("style");
    style.textContent = CSS;
    root.appendChild(style);
  }

  #ensureAttached(): void {
    // Under <html> or in the page's open modal dialog, and in the top layer; also when the page moved it
    // inside an element of its own (which could make it see-through).
    this.#layer?.attach();
  }

  /**
   * The event is the user's, the overlay is really drawn (not made see-through by the page) and nothing of the
   * page is above it in the top layer (step 6.16); otherwise it is put back (or raised) and the event does nothing.
   */
  #acts(e: Event): boolean {
    if (!this.#trusted(e) || !this.#host || !this.#layer) return false;
    return mayAct(this.#host, this.#layer);
  }

  /** Where the host is and whether it is in the top layer (tests, checks). Null until fields or a menu are shown. */
  get layer(): HostLayer | null {
    return this.#layer;
  }

  /** The element that holds everything (tests and the page see only this, childless). Null until fields or a menu are shown. */
  get host(): HTMLElement | null {
    return this.#host;
  }

  get menuField(): Element | null {
    return this.#menuField;
  }

  get isMenuOpen(): boolean {
    return this.#menu !== null;
  }

  /** One icon per field; icons of fields no longer listed go away. */
  setFields(fields: Iterable<Element>): void {
    if (this.#destroyed) return;
    const wanted = new Set(fields);
    for (const [field, icon] of this.#icons) {
      if (!wanted.has(field)) {
        icon.remove();
        this.#icons.delete(field);
      }
    }
    if (this.#menuField && !wanted.has(this.#menuField)) this.closeMenu();
    if (wanted.size === 0) {
      this.#layer?.detach();
      this.#syncListeners();
      return;
    }
    const { root, layer } = this.#ensureUi();
    for (const field of wanted) if (!this.#icons.has(field)) this.#icons.set(field, this.#makeIcon(field, root));
    layer.anchor([...wanted]);
    this.#ensureAttached();
    this.#filter();
    this.#place();
    this.#syncListeners();
  }

  /** The page's open modal dialog changed (the host has already moved): icons filtered again, and placed. */
  #onModal(): void {
    if (this.#destroyed || this.#icons.size === 0) return;
    this.#filter();
    this.#place();
  }

  /** Whether the icon of `field` is drawn: with a modal dialog open, only for the fields inside it (D112/664). */
  #shows(field: Element): boolean {
    const scope = this.#layer?.scope ?? null; // the open modal dialog, or the page's fullscreen element (step 6.17)
    return scope === null || within(field, scope);
  }

  /** Hides the icons of the fields outside the open modal dialog (inert there); the menu of such a field closes. */
  #filter(): void {
    for (const [field, icon] of this.#icons) icon.style.display = this.#shows(field) ? "" : "none";
    if (this.#menuField && !this.#shows(this.#menuField)) this.#dismiss();
  }

  /** Icons by field, in field order, and whether each is drawn (tests). */
  get iconStates(): { field: Element; shown: boolean }[] {
    return [...this.#icons].map(([field, icon]) => ({ field, shown: icon.style.display !== "none" }));
  }

  #makeIcon(field: Element, root: ShadowRoot): HTMLElement {
    const icon = this.#doc.createElement("div");
    icon.className = "icon";
    icon.setAttribute("role", "button");
    icon.setAttribute("aria-label", this.#strings.icon);
    icon.appendChild(this.#drawIcon());
    // The mouse press must not take the focus away from the field.
    icon.addEventListener("mousedown", (e) => e.preventDefault());
    icon.addEventListener("click", (e) => {
      if (icon.style.display === "none" || !this.#acts(e)) return;
      e.preventDefault();
      e.stopPropagation();
      this.#handlers.onIcon(field);
    });
    root.appendChild(icon);
    return icon;
  }

  /** The icon: a shield with a keyhole, drawn for Aegis (a simple path, no external asset). */
  #drawIcon(): SVGElement {
    const svg = this.#doc.createElementNS(SVG_NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    const shield = this.#doc.createElementNS(SVG_NS, "path");
    shield.setAttribute("d", "M12 2 20 5.2v6c0 5-3.3 8.6-8 10.8-4.7-2.2-8-5.8-8-10.8v-6z");
    shield.setAttribute("fill", "currentColor");
    const lock = this.#doc.createElementNS(SVG_NS, "path");
    lock.setAttribute("d", "M12 7.5a2.7 2.7 0 0 0-1.2 5.1V16h2.4v-3.4A2.7 2.7 0 0 0 12 7.5z");
    lock.setAttribute("fill", "#ffffff");
    svg.append(shield, lock);
    return svg;
  }

  /** Shows (or updates) the menu under `field`. */
  showMenu(field: Element, view: MenuView): void {
    if (this.#destroyed) return;
    const { root } = this.#ensureUi();
    const reopened = this.#menu === null;
    this.#menu?.remove();
    this.#items = [];
    this.#ids = [];
    const menu = this.#doc.createElement("div");
    menu.className = "menu";
    menu.setAttribute("role", view.kind === "items" ? "listbox" : "status");
    menu.setAttribute("aria-label", this.#strings.menu);
    menu.addEventListener("mousedown", (e) => e.preventDefault());
    this.#fill(menu, view);
    this.#menu = menu;
    this.#menuField = field;
    root.appendChild(menu);
    for (const [f, icon] of this.#icons) icon.classList.toggle("open", f === field);
    this.#ensureAttached();
    this.#active = this.#items.length > 0 ? 0 : -1;
    this.#markActive();
    this.#place();
    this.#syncListeners();
    if (reopened) {
      this.#doc.addEventListener("keydown", this.#onKey, true);
      this.#doc.addEventListener("pointerdown", this.#onOutside, true);
    }
  }

  #fill(menu: HTMLElement, view: MenuView): void {
    const s = this.#strings;
    if (view.kind === "items") {
      if (view.host !== undefined) {
        const site = this.#doc.createElement("div");
        site.className = "site";
        site.textContent = s.fillOn(view.host);
        menu.appendChild(site);
      }
      view.items.forEach((item, index) => {
        const row = this.#doc.createElement("div");
        row.className = "item";
        row.setAttribute("role", "option");
        const title = this.#doc.createElement("span");
        title.className = "title";
        title.textContent = item.title;
        const user = this.#doc.createElement("span");
        user.className = "user";
        user.textContent = item.username === "" ? s.noUsername : item.username;
        row.append(title, user);
        row.addEventListener("mouseenter", () => {
          this.#active = index;
          this.#markActive();
        });
        row.addEventListener("click", (e) => {
          if (!this.#acts(e)) return;
          e.preventDefault();
          e.stopPropagation();
          this.#handlers.onChoose(item.id);
        });
        menu.appendChild(row);
        this.#items.push(row);
        this.#ids.push(item.id);
      });
      return;
    }
    const [title, body] = this.#note(view);
    const note = this.#doc.createElement("div");
    note.className = "note";
    if (title !== null) {
      const t = this.#doc.createElement("span");
      t.className = "title";
      t.textContent = title;
      note.appendChild(t);
    }
    const b = this.#doc.createElement("span");
    b.className = title === null ? "title" : "body";
    b.textContent = body;
    note.appendChild(b);
    menu.appendChild(note);
  }

  #note(view: Exclude<MenuView, { kind: "items" }>): [string | null, string] {
    const kind = view.kind;
    const s = this.#strings;
    switch (kind) {
      case "loading":
        return [null, s.loading];
      case "empty":
        return [null, s.noMatch];
      case "no_totp":
        return [null, s.noTotp];
      case "no_code":
        return [null, s.noCode];
      case "locked":
        return [s.lockedTitle, s.lockedBody];
      case "app_unavailable":
        return [s.unavailableTitle, s.unavailableBody];
      case "blocked":
        return [null, s.blocked];
      case "error":
        return [null, s.error];
      case "too_long":
        return [null, s.tooLong(view.limit)];
      case "kept":
        return [null, s.alreadyFilled];
    }
  }

  closeMenu(): void {
    if (!this.#menu) return;
    this.#menu.remove();
    this.#menu = null;
    this.#menuField = null;
    this.#items = [];
    this.#ids = [];
    this.#active = -1;
    for (const icon of this.#icons.values()) icon.classList.remove("open");
    this.#doc.removeEventListener("keydown", this.#onKey, true);
    this.#doc.removeEventListener("pointerdown", this.#onOutside, true);
    if (this.#icons.size === 0) this.#layer?.detach();
    this.#syncListeners();
  }

  #markActive(): void {
    this.#items.forEach((row, i) => {
      row.classList.toggle("active", i === this.#active);
      row.setAttribute("aria-selected", String(i === this.#active));
    });
    this.#items[this.#active]?.scrollIntoView?.({ block: "nearest" });
  }

  /** Keys while the menu is open: arrows, Home/End, Enter, Esc, Tab. Only the user's own keys count. */
  readonly #onKey = (e: KeyboardEvent): void => {
    if (!this.#menu || !this.#trusted(e)) return;
    const n = this.#items.length;
    const take = () => {
      e.preventDefault();
      e.stopImmediatePropagation();
    };
    switch (e.key) {
      case "Escape":
        take();
        this.#dismiss();
        break;
      case "Tab":
        this.#dismiss(); // the focus moves on as the page wants
        break;
      case "ArrowDown":
        if (n > 0) {
          take();
          this.#active = (this.#active + 1) % n;
          this.#markActive();
        }
        break;
      case "ArrowUp":
        if (n > 0) {
          take();
          this.#active = (this.#active - 1 + n) % n;
          this.#markActive();
        }
        break;
      case "Home":
      case "End":
        if (n > 0) {
          take();
          this.#active = e.key === "Home" ? 0 : n - 1;
          this.#markActive();
        }
        break;
      case "Enter":
        if (this.#active >= 0 && this.#active < n && this.#acts(e)) {
          take();
          const id = this.#ids[this.#active];
          if (id !== undefined) this.#handlers.onChoose(id);
        }
        break;
    }
  };

  #ids: string[] = [];

  /** A press anywhere outside the overlay closes the menu. */
  readonly #onOutside = (e: Event): void => {
    if (!this.#trusted(e)) return;
    if (this.#host && e.composedPath().includes(this.#host)) return;
    this.#dismiss();
  };

  #dismiss(): void {
    this.closeMenu();
    this.#handlers.onDismiss();
  }

  readonly #schedulePlace = (): void => {
    if (this.#placing || this.#destroyed || (this.#icons.size === 0 && !this.#menu)) return;
    this.#placing = true;
    const run = () => {
      this.#placing = false;
      this.#place();
    };
    if (typeof this.#win.requestAnimationFrame === "function") this.#win.requestAnimationFrame(run);
    else this.#win.setTimeout(run, 16);
  };

  /** Puts the icons inside the right edge of their fields (or outside narrow boxes) and the menu under its field. */
  #place(): void {
    if (this.#destroyed || (this.#icons.size === 0 && !this.#menu)) return;
    // Read phase: gather all layout metrics before any DOM writes to avoid layout thrashing.
    const vw = this.#win.innerWidth;
    const vh = this.#win.innerHeight;
    const placements: { icon: HTMLElement; rect: DOMRect }[] = [];
    for (const [field, icon] of this.#icons) {
      if (icon.style.display === "none") continue;
      placements.push({ icon, rect: field.getBoundingClientRect() });
    }
    const menu = this.#menu;
    const menuField = this.#menuField;
    const menuFieldRect = menu && menuField ? menuField.getBoundingClientRect() : null;
    const menuWidth = menu ? menu.offsetWidth : 0;
    const menuHeight = menu ? menu.offsetHeight : 0;

    // Write phase: apply all style updates without interleaved layout reads.
    for (const { icon, rect: r } of placements) {
      let x: number;
      let y: number;
      if (r.width > 0 && r.width < 60) {
        // Narrow field (e.g. single-digit OTP box): place icon externally adjacent so it does not cover the digit.
        const leftOutside = r.left - ICON_SIZE - ICON_GAP;
        if (leftOutside >= 0) {
          x = Math.round(leftOutside);
          y = Math.round(r.top + (r.height - ICON_SIZE) / 2);
        } else if (r.top - ICON_SIZE - ICON_GAP >= 0) {
          x = Math.round(Math.max(0, r.left));
          y = Math.round(r.top - ICON_SIZE - ICON_GAP);
        } else {
          x = Math.round(r.right + ICON_GAP);
          y = Math.round(r.top + (r.height - ICON_SIZE) / 2);
        }
      } else {
        x = Math.round(r.right - ICON_SIZE - ICON_GAP);
        y = Math.round(r.top + (r.height - ICON_SIZE) / 2);
      }
      icon.style.transform = `translate3d(${x}px, ${y}px, 0)`;
    }
    if (menu && menuFieldRect) {
      const r = menuFieldRect;
      const minW = Math.max(220, Math.min(360, Math.round(r.width)));
      menu.style.minWidth = `${minW}px`;
      const effectiveW = Math.max(minW, menuWidth);
      const maxLeft = vw > 0 ? Math.max(0, vw - effectiveW - ICON_GAP) : Math.round(r.left);
      const left = Math.max(0, Math.min(Math.round(r.left), maxLeft));
      menu.style.left = `${left}px`;
      const below = Math.round(r.bottom + ICON_GAP);
      const roomBelow = vh - below;
      const above = Math.round(r.top - ICON_GAP - menuHeight);
      menu.style.top = `${menuHeight > roomBelow && above >= 0 ? above : below}px`;
    }
  }

  destroy(): void {
    if (this.#destroyed) return;
    this.closeMenu();
    this.#destroyed = true;
    this.#syncListeners();
    this.#icons.clear();
    this.#layer?.detach();
  }
}
