// Where the host of the overlay (and of the save bar) lives, and how it stays on top (step 6.13, D111/630-631).
//
// - Top layer (631): the host is a `popover="manual"` shown with `showPopover()`. In the top layer the page's
//   elements with any `z-index` cannot be drawn above it (no more decoys with `pointer-events: none`, S2), and
//   in Chrome and Edge `opacity`/`filter`/`mask`/`transform` on `<html>` no longer reach it (measured, 6.9;
//   Firefox still applies a `filter` on `<html>`, measured in 6.13). The user agent's popover styles (margin,
//   inset, border, padding, background) are already overridden by the host's own `all: initial !important`.
//   The page's own popovers opened later go above ours: on every `toggle` to "open" of an element that is not
//   ours (capture: `toggle` does not bubble) the host is shown again, which puts it back on top.
// - Modal dialogs (630): a host outside an open modal `<dialog>` is inert, even in the top layer (measured,
//   6.9). While the page has one open, the host goes INSIDE the most recent one, and back under `<html>` when
//   it closes; the openings and closings are watched with a MutationObserver on the `open` attribute.
//
// None of this replaces `guard.ts`: the page can still move the host into an element of its own (which takes
// it out of the top layer), hide the popover, or cancel its `beforetoggle`; then the host is drawn as before
// 6.13 and the guard decides, as before. Where the Popover API or `:modal` is missing, the same.

import { isOpenModal } from "./guard.ts";

/** Every host this content script made: their own `toggle` events must not make the others jump (a loop). */
const ours = new WeakSet<EventTarget>();

interface PopoverHost extends HTMLElement {
  showPopover(): void;
  hidePopover(): void;
}

export class HostLayer {
  readonly #doc: Document;
  readonly #host: HTMLElement;
  readonly #popover: boolean;
  /** The page's open modal dialogs, oldest first (the last one is on top). */
  #modals: HTMLDialogElement[] = [];
  #observer: MutationObserver | null = null;

  constructor(doc: Document, host: HTMLElement) {
    this.#doc = doc;
    this.#host = host;
    ours.add(host);
    this.#popover = typeof (host as Partial<PopoverHost>).showPopover === "function" && typeof (host as Partial<PopoverHost>).hidePopover === "function";
    if (this.#popover) host.setAttribute("popover", "manual");
  }

  /** The page's open modal dialog the host belongs in now (the most recent one), or null. */
  get modal(): HTMLDialogElement | null {
    for (let i = this.#modals.length - 1; i >= 0; i--) {
      const d = this.#modals[i];
      if (d && isOpenModal(d)) return d;
    }
    return null;
  }

  /** Whether the host is in the top layer now (tests, checks). */
  get onTop(): boolean {
    if (!this.#popover) return false;
    try {
      return this.#host.matches(":popover-open");
    } catch {
      return false;
    }
  }

  /** Puts the host where it belongs (the open modal dialog or `<html>`) and on top; starts watching the page. */
  attach(): void {
    if (!this.#observer) this.#start();
    this.#settle();
  }

  /** Takes the host out of the page and stops watching. */
  detach(): void {
    this.#observer?.disconnect();
    this.#observer = null;
    this.#modals = [];
    this.#doc.removeEventListener("toggle", this.#onToggle, true);
    this.#hide();
    this.#host.remove();
  }

  #start(): void {
    const win = this.#doc.defaultView;
    // The dialogs already open when the overlay appears, in tree order (their real order is not known).
    for (const d of this.#doc.querySelectorAll("dialog")) if (isOpenModal(d)) this.#modals.push(d);
    if (win && typeof win.MutationObserver === "function") {
      this.#observer = new win.MutationObserver((records) => this.#onMutations(records));
      // `childList` too: a dialog (with the host inside) removed from the page while open.
      this.#observer.observe(this.#doc, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
    }
    this.#doc.addEventListener("toggle", this.#onToggle, true);
  }

  #onMutations(records: MutationRecord[]): void {
    for (const r of records) {
      if (r.type !== "attributes") continue;
      const d = r.target as Element;
      if (d.localName !== "dialog") continue;
      this.#modals = this.#modals.filter((x) => x !== d);
      if (isOpenModal(d)) this.#modals.push(d);
    }
    this.#modals = this.#modals.filter((d) => isOpenModal(d));
    // A dialog opened or closed, or the host left the page (the open dialog it was in was removed). A host the
    // page moved into an element of its own is left to the guard, as before 6.13 (no tug of war with the page).
    let dialogs = false;
    for (const r of records) if (r.type === "attributes" && (r.target as Element).localName === "dialog") dialogs = true;
    if (dialogs || !this.#host.isConnected) this.#settle();
  }

  /** Moves the host under the parent it belongs to (which takes it out of the top layer) and shows it again. */
  #settle(): void {
    const parent = this.modal ?? this.#doc.documentElement;
    if (this.#host.parentNode !== parent) {
      this.#hide();
      parent.appendChild(this.#host);
    }
    this.#show(false);
  }

  /** `raise`: hide and show again even if open, to put the host above what the page just opened. */
  #show(raise: boolean): void {
    if (!this.#popover || !this.#host.isConnected) return;
    const host = this.#host as PopoverHost;
    try {
      if (this.onTop) {
        if (!raise) return;
        host.hidePopover();
      }
      host.showPopover();
    } catch {
      // The page cancelled `beforetoggle`, or removed the attribute: the host is drawn as before 6.13.
    }
  }

  #hide(): void {
    if (!this.onTop) return;
    try {
      (this.#host as PopoverHost).hidePopover();
    } catch {
      // Nothing to do: it is not shown.
    }
  }

  readonly #onToggle = (e: Event): void => {
    if (ours.has(e.target as EventTarget)) return;
    if ((e as Event & { newState?: string }).newState === "closed") return;
    if (!this.#host.isConnected) return;
    this.#show(true);
  };
}
