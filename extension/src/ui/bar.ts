// The bar that proposes to save a new login or to update a changed password (step 6.6).
//
// Same isolation as the icon and the menu (overlay.ts), in a host of its own: a random custom-element
// tag, a CLOSED shadow root, its own stylesheet, and every action only for an `isTrusted` event. Same
// place too (`layer.ts`, steps 6.13 and 6.14): in the top layer, shown again at once if the page closes it, and
// inside the page's open modal dialog if any (also one the overlay found in a shadow root of the page). The
// page cannot find the bar, read its texts, or press its buttons. It holds no password: it shows the
// host, the username and the titles of entries it may update, all of which the background decided.
//
// A new login may offer the groups it can be saved to (step 6.20): a native `<select>` (keyboard and
// screen readers as usual) filled through `textContent`, with the database's default selected; "Save"
// reads the choice when it is clicked.

import type { ProposalGroup, ProposalTarget } from "../bridge.ts";
import { mayAct } from "./guard.ts";
import { HostLayer } from "./layer.ts";
import type { Strings } from "./strings.ts";

export type BarView =
  | { kind: "save"; host: string; username: string | null; groups: readonly ProposalGroup[]; group: string | null }
  | { kind: "update"; host: string; username: string | null; targets: readonly ProposalTarget[] }
  | { kind: "locked"; host: string }
  | { kind: "waiting"; host: string }
  | { kind: "app_unavailable"; host: string }
  | { kind: "error"; host: string }
  /** The save did not go through; the proposal is still held: "try again". */
  | { kind: "failed"; host: string }
  | { kind: "saved"; host: string; updated: boolean };

export interface BarHandlers {
  /** A trusted click on "Save" / "Update" (with the entry chosen, when there were several; the group chosen for a new login). */
  onAccept(entry: string | null, group?: string | null): void;
  onUnlock(): void;
  /** "Not now" or Esc: the proposal is dropped. */
  onDismiss(): void;
  /** "Never for this site": the proposals for the site stop (step 8.2). */
  onNever(): void;
  /** The bar closed by itself or by "Close": nothing more to tell the background. */
  onClosed(): void;
}

export interface BarOptions {
  strings: Strings;
  handlers: BarHandlers;
  isTrusted?: (event: Event) => boolean;
}

const CSS = `
:host { all: initial !important; position: fixed !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; overflow: visible !important; z-index: 2147483647 !important; pointer-events: none !important; display: block !important; }
* { box-sizing: border-box; }
.bar { position: fixed; top: 12px; right: 12px; width: 340px; max-width: calc(100vw - 24px); pointer-events: auto; background: #ffffff; color: #1f2933; border: 1px solid #c3ccd6; border-radius: 10px; box-shadow: 0 8px 28px rgba(15, 23, 42, .28); padding: 12px 14px; font: 13px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif; text-align: start; }
.title { display: block; font-weight: 600; font-size: 14px; margin-bottom: 2px; }
.body { display: block; color: #52606d; overflow-wrap: anywhere; }
.actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.actions.column { flex-direction: column; }
.group { display: flex; align-items: center; gap: 8px; margin-top: 8px; }
.group span { flex: none; color: #52606d; }
select { font: inherit; flex: 1 1 auto; min-width: 0; padding: 4px 6px; border-radius: 6px; border: 1px solid #c3ccd6; background: #ffffff; color: inherit; }
select:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }
button { font: inherit; cursor: pointer; padding: 6px 12px; border-radius: 6px; border: 1px solid #c3ccd6; background: #f3f5f8; color: inherit; text-align: start; overflow-wrap: anywhere; }
button.primary { background: #1d4ed8; border-color: #1d4ed8; color: #ffffff; }
button:hover { filter: brightness(.96); }
button:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }
@media (prefers-color-scheme: dark) {
  .bar { background: #1e252d; color: #e4e9ee; border-color: #3b4652; box-shadow: 0 8px 28px rgba(0, 0, 0, .6); }
  .body, .group span { color: #aab4be; }
  select { background: #2a333d; border-color: #3b4652; }
  select:focus-visible { outline-color: #93b4ff; }
  button { background: #2a333d; border-color: #3b4652; }
  button.primary { background: #3b6df0; border-color: #3b6df0; }
  button:focus-visible { outline-color: #93b4ff; }
}
`;

function randomTag(win: Window & typeof globalThis): string {
  const bytes = new Uint8Array(6);
  win.crypto.getRandomValues(bytes);
  return "x-" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export class ProposalBar {
  readonly #doc: Document;
  readonly #win: Window & typeof globalThis;
  readonly #strings: Strings["bar"];
  readonly #handlers: BarHandlers;
  readonly #trusted: (event: Event) => boolean;
  #host: HTMLElement | null = null;
  #root: ShadowRoot | null = null;
  #layer: HostLayer | null = null;
  #bar: HTMLElement | null = null;
  #view: BarView | null = null;
  #timer: number | null = null;

  constructor(doc: Document, options: BarOptions) {
    const win = doc.defaultView;
    if (!win) throw new Error("document without a window");
    this.#doc = doc;
    this.#win = win as Window & typeof globalThis;
    this.#strings = options.strings.bar;
    this.#handlers = options.handlers;
    this.#trusted = options.isTrusted ?? ((e) => e.isTrusted);
  }

  get isOpen(): boolean {
    return this.#bar !== null;
  }

  /** What the bar shows now (tests). */
  get view(): BarView | null {
    return this.#view;
  }

  /** Shows (or replaces) the proposal. The host element exists only while the bar is open. */
  show(view: BarView, autoCloseMs?: number): void {
    this.#clearTimer();
    const reopened = this.#bar === null;
    if (!this.#host || !this.#root) {
      this.#host = this.#doc.createElement(randomTag(this.#win));
      this.#root = this.#host.attachShadow({ mode: "closed" });
      this.#layer = new HostLayer(this.#doc, this.#host);
      this.#applyStyles(this.#root);
    }
    this.#bar?.remove();
    const bar = this.#doc.createElement("div");
    bar.className = "bar";
    bar.setAttribute("role", "alertdialog");
    bar.setAttribute("aria-label", this.#strings.label);
    this.#draw(bar, view);
    this.#root.appendChild(bar);
    this.#bar = bar;
    this.#view = view;
    this.#layer?.attach();
    if (reopened) this.#doc.addEventListener("keydown", this.#onKey, true);
    if (autoCloseMs !== undefined) this.#timer = this.#win.setTimeout(() => this.#close(), autoCloseMs);
  }

  /** Closes the bar without telling anyone (the background already knows, or it was never told). */
  close(): void {
    this.#clearTimer();
    this.#bar?.remove();
    this.#bar = null;
    this.#view = null;
    this.#layer?.detach();
    this.#doc.removeEventListener("keydown", this.#onKey, true);
  }

  destroy(): void {
    this.close();
    this.#host = null;
    this.#root = null;
    this.#layer = null;
  }

  /** The host element, once the bar has been shown (tests only look at it from the outside). */
  get host(): HTMLElement | null {
    return this.#host;
  }

  #close(): void {
    this.close();
    this.#handlers.onClosed();
  }

  #clearTimer(): void {
    if (this.#timer !== null) this.#win.clearTimeout(this.#timer);
    this.#timer = null;
  }

  #applyStyles(root: ShadowRoot): void {
    try {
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

  readonly #onKey = (e: KeyboardEvent): void => {
    if (e.key !== "Escape" || !this.#bar || !this.#trusted(e)) return;
    const view = this.#view;
    if (view?.kind === "saved") return this.#close();
    // Esc is also the page's key: it is not swallowed.
    this.#dismiss();
  };

  #never(): void {
    this.close();
    this.#handlers.onNever();
  }

  #dismiss(): void {
    this.close();
    this.#handlers.onDismiss();
  }

  #text(parent: HTMLElement, className: string, text: string): void {
    const span = this.#doc.createElement("span");
    span.className = className;
    span.textContent = text;
    parent.appendChild(span);
  }

  /**
   * A button of the bar. Its action runs only for the user's click while the bar is really drawn
   * (`guard.ts`, step 6.8): a page that makes the bar see-through, or covers it in the top layer (step 6.16),
   * cannot have "Save" clicked unseen.
   */
  #button(actions: HTMLElement, label: string, primary: boolean, act: () => void): void {
    const b = this.#doc.createElement("button");
    b.type = "button";
    if (primary) b.className = "primary";
    b.textContent = label;
    b.addEventListener("click", (e) => {
      if (!this.#trusted(e)) return;
      const host = this.#host;
      const layer = this.#layer;
      // Moved by the page into an element of its own, closed by it, or the page above it in the top layer (step
      // 6.16, D112/665: like the overlay): put back or raised, and the click does nothing.
      if (!host || !layer || !mayAct(host, layer)) return;
      e.preventDefault();
      e.stopPropagation();
      act();
    });
    actions.appendChild(b);
  }

  /** The list of groups of a new login, with `chosen` selected (step 6.20). Texts only through `textContent`. */
  #groups(bar: HTMLElement, groups: readonly ProposalGroup[], chosen: string | null): HTMLSelectElement {
    const row = this.#doc.createElement("label");
    row.className = "group";
    const caption = this.#doc.createElement("span");
    caption.textContent = this.#strings.group;
    row.appendChild(caption);
    const select = this.#doc.createElement("select");
    groups.forEach((g, at) => {
      const option = this.#doc.createElement("option");
      option.value = String(at);
      option.textContent = g.path;
      if (g.group === chosen) option.selected = true;
      select.appendChild(option);
    });
    row.appendChild(select);
    bar.appendChild(row);
    return select;
  }

  #draw(bar: HTMLElement, view: BarView): void {
    const s = this.#strings;
    const actions = this.#doc.createElement("div");
    actions.className = "actions";
    const notNow = () => this.#button(actions, s.notNow, false, () => this.#dismiss());
    const never = () => this.#button(actions, s.never, false, () => this.#never());
    const closeButton = () => this.#button(actions, s.close, false, () => this.#close());
    switch (view.kind) {
      case "save":
        this.#text(bar, "title", s.saveTitle);
        this.#text(bar, "body", s.saveBody(view.username, view.host));
        {
          const select = view.groups.length > 1 ? this.#groups(bar, view.groups, view.group) : null;
          this.#button(actions, s.save, true, () => this.#handlers.onAccept(null, select ? (view.groups[select.selectedIndex]?.group ?? null) : null));
        }
        notNow();
        never();
        break;
      case "update":
        this.#text(bar, "title", view.targets.length > 1 ? s.chooseTitle(view.host) : s.updateTitle);
        if (view.targets.length === 1) {
          // A target without a username (or one stripped for another site, D108/612) says only the host.
          this.#text(bar, "body", s.updateBody(view.username ?? (view.targets[0]?.username || null), view.host));
          this.#button(actions, s.update, true, () => this.#handlers.onAccept(view.targets[0]?.entry ?? null));
        } else {
          actions.classList.add("column");
          for (const t of view.targets) this.#button(actions, s.updateEntry(t.title, t.username), false, () => this.#handlers.onAccept(t.entry));
        }
        notNow();
        never();
        break;
      case "locked":
        this.#text(bar, "title", s.lockedTitle);
        this.#text(bar, "body", s.lockedBody);
        this.#button(actions, s.unlock, true, () => this.#handlers.onUnlock());
        notNow();
        break;
      case "waiting":
        this.#text(bar, "title", s.lockedTitle);
        this.#text(bar, "body", s.waiting);
        notNow();
        break;
      case "app_unavailable":
        this.#text(bar, "title", s.unavailableTitle);
        this.#text(bar, "body", s.unavailableBody(view.host));
        closeButton();
        break;
      case "error":
        this.#text(bar, "title", s.label);
        this.#text(bar, "body", s.errorBody(view.host));
        closeButton();
        break;
      case "failed":
        this.#text(bar, "title", s.label);
        this.#text(bar, "body", s.failed);
        this.#button(actions, s.retry, true, () => this.#handlers.onAccept(null));
        notNow();
        break;
      case "saved":
        this.#text(bar, "title", s.label);
        this.#text(bar, "body", view.updated ? s.updated : s.saved);
        break;
    }
    if (actions.childNodes.length > 0) bar.appendChild(actions);
  }
}
