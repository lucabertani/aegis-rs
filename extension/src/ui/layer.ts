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
// Step 6.14 (D112):
// - 663: the page's `<dialog>` may live in one of its shadow roots (web components), where the document's
//   MutationObserver and `toggle` listener do not reach. The overlay hands its fields over (`anchor`); their
//   flat-tree ancestors are searched for an open modal dialog, and every open shadow root on the way is watched
//   like the document (`open` attribute, `toggle` of the page's popovers). Shared by every host of the document
//   (`PageModals`), so the save bar follows the same dialog (665).
// - 666: a `toggle` "closed" of our own host that we did not ask for (the page called `hidePopover()`, took the
//   attribute away, a light dismiss) shows it again at once; the guard refuses to act while it is not open.
//   A page that keeps closing it gets at most RESHOW_MAX re-shows a second, then none until the next action.
//
// Step 6.15 (D112/662):
// - The Fullscreen API puts the page's element in the top layer without a `toggle`: on every `fullscreenchange`
//   that enters fullscreen the host is shown again, like after a `toggle`, so the page's fullscreen element no
//   longer hides it. Measured in Chrome, Edge and Firefox: the host is then drawn above it, but, outside the
//   fullscreen element, it is INERT (like outside a modal dialog): no click reaches it, before or after this step,
//   so a decoy made fullscreen cannot lead a click to the overlay (question 701 for the icons drawn there). With
//   `<html>` itself fullscreen the host is inside it and works as before. Only the unprefixed event is needed (the
//   three browsers fire it for `requestFullscreen()`). Chrome and Edge still have `webkitRequestFullscreen()`,
//   which fires only `webkitfullscreenchange`: both events are listened to, and an element is raised over once.
// - Ping-pong: a page that shows its popover again at every `toggle` of ours (or asks fullscreen again) would
//   alternate with us without end (measured before 6.15: tens of thousands of rounds a second). The raises are
//   bounded like the re-shows of 666: at most RESHOW_MAX in RESHOW_WINDOW_MS, then none until the next action.
//   The page then stays above the host (question 700, closed by step 6.16 below).
//
// Step 6.16 (D113/700):
// - A raise denied by the limit leaves the host open but below the page's element: the host is `covered`, until
//   the next show that succeeds (a raise, a move, a show after the page closed it). `guard.ts` (`mayAct`) refuses
//   clicks and keys while covered, and the refused event raises the host once (`raiseForUser`): outside the limit
//   (the user's trusted events bound it), but recorded in it, so that the page's answer to that raise, within the
//   same second, is denied and leaves the host covered again (no new round of ping-pong for each click). A page
//   that keeps answering keeps the overlay refused on that page; one that stopped leaves the host on top, and the
//   next click acts. The state is not cleared when the page closes its element by itself (not followed): the first
//   click after that is refused too (question 720).
//
// Step 6.17 (D113/701, D113/671):
// - Fullscreen, like a modal dialog: the host goes INSIDE the page's fullscreen element (measured in 6.15: outside it
//   the host is drawn but inert), `PageModals` listens to `fullscreenchange` and `webkitfullscreenchange` both ways
//   (entering: moved in and on top; leaving: back under `<html>` or the open dialog), and only the icons of the fields
//   inside that element are drawn (`scope`). An element that cannot hold the host (`<video>`, `<img>`, `<canvas>`,
//   an `<iframe>`, an `<svg>`, a shadow host without a default slot: `canHold` in guard.ts) gets no overlay at all:
//   the host is closed (`blocked`) and comes back when the page leaves fullscreen (question 741). The fullscreen
//   element of a shadow root is found through the open ones; a closed root is read with the extension API
//   (`shadowRootOf` in guard.ts) and, like an open one without a default slot, makes its host a non container: no
//   overlay while it is in fullscreen (step 6.19, D116/742). The guard accepts the fullscreen element as parent only while it is the page's one.
// - Fullscreen and an open modal dialog together: the dialog wins (it makes everything outside it inert, fullscreen
//   element included) unless the fullscreen element is inside the dialog (a video player in a dialog): then it is
//   the fullscreen element (question 740).
// - A fill asked by the popup without a field with the focus takes the group inside that scope (controller.ts).
//
// None of this replaces `guard.ts`: the page can still move the host into an element of its own (which takes
// it out of the top layer), hide the popover, or cancel its `beforetoggle`; then the host is drawn as before
// 6.13 and the guard decides, as before. Where the Popover API or `:modal` is missing, the same.

import { canHold, flatParent, fullscreenTarget, isOpenModal } from "./guard.ts";

/** Every host this content script made: their own `toggle` events must not make the others jump (a loop). */
const ours = new WeakSet<EventTarget>();

/** Re-shows after a `toggle` "closed" nobody here asked for: at most this many in RESHOW_WINDOW_MS. */
const RESHOW_MAX = 10;
const RESHOW_WINDOW_MS = 1000;

interface PopoverHost extends HTMLElement {
  showPopover(): void;
  hidePopover(): void;
}

/**
 * Whether `node` is `ancestor` or inside it, in the flat tree (through shadow roots) and through same-origin
 * frames (a field in an iframe that is inside the dialog is inside it).
 */
export function within(node: Node, ancestor: Element): boolean {
  let n: Node | null = node;
  while (n) {
    if (n === ancestor) return true;
    const parent: Element | null = flatParent(n);
    if (parent) {
      n = parent;
      continue;
    }
    try {
      n = n.ownerDocument?.defaultView?.frameElement ?? null;
    } catch {
      n = null;
    }
  }
  return false;
}

type What = "modals" | "dom" | "raise" | "fullscreen";

/** `webkitfullscreenchange`: Chrome and Edge fire only this one for `webkitRequestFullscreen()` (step 6.15). */
const FULLSCREEN_EVENTS = ["fullscreenchange", "webkitfullscreenchange"] as const;
type Listener = (what: What) => void;

/**
 * The page's open modal dialogs of one document, for every host of that document (overlay and bar): the ones of
 * the document itself (MutationObserver on `open`) and the ones in the shadow roots on the way to the fields the
 * overlay was given. Also tells when the page opens a popover of its own (`toggle` to "open").
 */
class PageModals {
  static readonly #all = new WeakMap<Document, PageModals>();

  static of(doc: Document): PageModals {
    let m = PageModals.#all.get(doc);
    if (!m) {
      m = new PageModals(doc);
      PageModals.#all.set(doc, m);
    }
    return m;
  }

  readonly #doc: Document;
  readonly #listeners = new Set<Listener>();
  readonly #anchors = new Map<object, readonly Element[]>();
  /** Open modal dialogs, oldest first (the last one is on top). */
  #modals: HTMLDialogElement[] = [];
  #observer: MutationObserver | null = null;
  #watched = new WeakSet<Node>();
  #roots: ShadowRoot[] = [];
  #running = false;
  /** The page's fullscreen element last seen (steps 6.15 and 6.17). */
  #fullscreen: Element | null = null;

  private constructor(doc: Document) {
    this.#doc = doc;
  }

  /** The most recent open modal dialog, or null. */
  get top(): HTMLDialogElement | null {
    for (let i = this.#modals.length - 1; i >= 0; i--) {
      const d = this.#modals[i];
      if (d && isOpenModal(d)) return d;
    }
    return null;
  }

  /** The page's fullscreen element now (also through open shadow roots), or null (step 6.17). */
  get fullscreen(): Element | null {
    return fullscreenTarget(this.#doc);
  }

  subscribe(fn: Listener): void {
    this.#listeners.add(fn);
    if (!this.#running) this.#start();
  }

  unsubscribe(fn: Listener): void {
    this.#listeners.delete(fn);
    if (this.#listeners.size === 0) this.#stop();
  }

  /** The fields of `owner` (step 6.14, 663): where to look for a modal dialog in the page's shadow roots. */
  anchor(owner: object, fields: readonly Element[]): void {
    if (fields.length === 0) this.#anchors.delete(owner);
    else this.#anchors.set(owner, fields);
    if (!this.#running) return;
    const before = this.top;
    this.#scanAnchors();
    if (this.top !== before) this.#notify("modals");
  }

  #start(): void {
    this.#running = true;
    const win = this.#doc.defaultView;
    // The dialogs already open, in tree order (their real order is not known).
    for (const d of this.#doc.querySelectorAll("dialog")) if (isOpenModal(d)) this.#modals.push(d);
    if (win && typeof win.MutationObserver === "function") this.#observer = new win.MutationObserver((records) => this.#onMutations(records));
    this.#watch(this.#doc);
    this.#scanAnchors();
  }

  #stop(): void {
    this.#running = false;
    this.#observer?.disconnect();
    this.#observer = null;
    this.#doc.removeEventListener("toggle", this.#onToggle, true);
    for (const type of FULLSCREEN_EVENTS) this.#doc.removeEventListener(type, this.#onFullscreen, true);
    this.#fullscreen = null;
    for (const r of this.#roots) r.removeEventListener("toggle", this.#onToggle, true);
    this.#roots = [];
    this.#watched = new WeakSet();
    this.#modals = [];
  }

  /** The document or one of its shadow roots: `open` of its dialogs, removals, and the page's popovers. */
  #watch(root: Document | ShadowRoot): void {
    if (this.#watched.has(root)) return;
    this.#watched.add(root);
    // `childList` too: a dialog (with the host inside) removed from the page while open.
    this.#observer?.observe(root, { subtree: true, childList: true, attributes: true, attributeFilter: ["open"] });
    root.addEventListener("toggle", this.#onToggle, true);
    if (root !== this.#doc) this.#roots.push(root as ShadowRoot);
    // The page's element going fullscreen enters the top layer above us (step 6.15). The event is `composed`: an
    // element in a shadow root reaches the document too.
    else for (const type of FULLSCREEN_EVENTS) root.addEventListener(type, this.#onFullscreen, true);
  }

  /** The flat-tree ancestors of the fields, in this document: their shadow roots are watched, an open modal dialog is taken. */
  #scanAnchors(): void {
    for (const fields of this.#anchors.values()) {
      for (const field of fields) {
        if (field.ownerDocument !== this.#doc || !field.isConnected) continue;
        for (let el: Element | null = field; el; el = flatParent(el)) {
          const root = el.getRootNode();
          if (root !== this.#doc && root.nodeType === 11) this.#watch(root as ShadowRoot);
          if (isOpenModal(el) && !this.#modals.includes(el)) this.#modals.push(el);
        }
      }
    }
  }

  #onMutations(records: MutationRecord[]): void {
    let dialogs = false;
    for (const r of records) {
      if (r.type !== "attributes") continue;
      const d = r.target as Element;
      if (d.localName !== "dialog") continue;
      dialogs = true;
      this.#modals = this.#modals.filter((x) => x !== d);
      if (isOpenModal(d)) this.#modals.push(d as HTMLDialogElement);
    }
    this.#modals = this.#modals.filter((d) => isOpenModal(d));
    this.#notify(dialogs ? "modals" : "dom");
  }

  readonly #onToggle = (e: Event): void => {
    if (ours.has(e.target as EventTarget)) return;
    if ((e as Event & { newState?: string }).newState === "closed") return;
    this.#notify("raise");
  };

  /**
   * Entering or leaving fullscreen (step 6.17): the hosts move into the element (or out of it), and on entering
   * they are on top of it (step 6.15). Once per change: Chrome and Edge may fire both events for the same one.
   */
  readonly #onFullscreen = (): void => {
    const el = fullscreenTarget(this.#doc);
    if (el === this.#fullscreen) return;
    this.#fullscreen = el;
    this.#notify("fullscreen");
  };

  #notify(what: What): void {
    for (const fn of [...this.#listeners]) fn(what);
  }
}

export class HostLayer {
  readonly #doc: Document;
  readonly #host: HTMLElement;
  readonly #popover: boolean;
  readonly #modals: PageModals;
  /** Called after the host moved because the page's open modal dialog changed (the overlay filters its icons). */
  readonly #onModal: (() => void) | null;
  #attached = false;
  /** Inside our own showPopover/hidePopover: the `toggle` events they fire (synchronously in tests) are ours. */
  #busy = false;
  #reshows: number[] = [];
  /** Raises above the page's top-layer elements (step 6.15): bounded like the re-shows, against a ping-pong. */
  #raises: number[] = [];
  /** A raise was denied by the limit and no show succeeded since: the page is above the host (step 6.16). */
  #covered = false;
  #popoverObserver: MutationObserver | null = null;

  constructor(doc: Document, host: HTMLElement, onModal?: () => void) {
    this.#doc = doc;
    this.#host = host;
    this.#onModal = onModal ?? null;
    this.#modals = PageModals.of(doc);
    ours.add(host);
    this.#popover = typeof (host as Partial<PopoverHost>).showPopover === "function" && typeof (host as Partial<PopoverHost>).hidePopover === "function";
    if (this.#popover) {
      host.setAttribute("popover", "manual");
    }
  }

  /**
   * The element outside which the page is inert now (step 6.17): the page's open modal dialog, or its fullscreen
   * element, or null. With both open: the fullscreen element if it is inside the dialog, else the dialog (the
   * stricter one, question 740). Only the fields inside it get an icon, and a fill without a field with the focus
   * takes its fields first (D113/671).
   */
  get scope(): Element | null {
    const m = this.#modals.top;
    const f = this.#modals.fullscreen;
    if (m && f) return within(f, m) ? f : m;
    return m ?? f;
  }

  /** The page's open modal dialog the host belongs in now (the most recent one), or null. */
  get modal(): HTMLDialogElement | null {
    const m = this.#modals.top;
    return m !== null && this.scope === m ? m : null;
  }

  /** The page's fullscreen element the host belongs in now, or null (no fullscreen, a dialog is the scope, or it cannot hold the host). */
  get fullscreen(): Element | null {
    const f = this.scope;
    return f !== null && f === this.#modals.fullscreen && f !== this.#modals.top && canHold(f) ? f : null;
  }

  /**
   * Fullscreen is the scope and its element cannot hold the host (a `<video>`): the host is closed (nothing of ours is
   * drawn there, step 6.17, question 741) until the page leaves fullscreen.
   */
  get blocked(): boolean {
    const f = this.scope;
    return f !== null && f === this.#modals.fullscreen && f !== this.#modals.top && !canHold(f);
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

  /**
   * Whether the page is above the host in the top layer, as far as we know (step 6.16, D113/700): a raise was
   * denied by the limit and no show succeeded since. The guard refuses clicks and keys then.
   */
  get covered(): boolean {
    return this.#covered;
  }

  /**
   * A click or key of the user refused because the host is covered (step 6.16): show it again on top, once. Not
   * bounded by the limit (the user's trusted events are), but recorded in it: the page's answer within the same
   * second is denied, and the host is covered again.
   */
  raiseForUser(): void {
    if (!this.#attached || !this.#host.isConnected) return;
    HostLayer.#record(this.#raises);
    this.#show(true);
  }

  /** The fields the host draws on (step 6.14, 663): a modal dialog among their ancestors takes the host. */
  anchor(fields: readonly Element[]): void {
    this.#modals.anchor(this, fields);
  }

  /** Puts the host where it belongs (the open modal dialog or `<html>`) and on top; starts watching the page. */
  attach(): void {
    if (!this.#attached) {
      this.#attached = true;
      this.#modals.subscribe(this.#onPage);
      if (this.#popover) {
        // On the host itself: a `toggle` does not leave a shadow root, and the host may be in one (663).
        this.#host.addEventListener("toggle", this.#onOwnToggle);
        // The attribute taken away or changed: Firefox closes the popover without a `toggle` (measured, 6.14).
        const win = this.#doc.defaultView;
        if (win && typeof win.MutationObserver === "function") {
          this.#popoverObserver = new win.MutationObserver(this.#onOwnToggle);
          this.#popoverObserver.observe(this.#host, { attributes: true, attributeFilter: ["popover"] });
        }
      }
    }
    this.#reshows = []; // an action of the user or of the overlay: the re-shows start again
    this.#raises = [];
    this.#settle();
  }

  /** Takes the host out of the page and stops watching. */
  detach(): void {
    if (this.#attached) {
      this.#attached = false;
      this.#modals.unsubscribe(this.#onPage);
      if (this.#popover) {
        this.#host.removeEventListener("toggle", this.#onOwnToggle);
        this.#popoverObserver?.disconnect();
        this.#popoverObserver = null;
      }
    }
    this.#modals.anchor(this, []);
    this.#hide();
    this.#host.remove();
    this.#covered = false;
  }

  readonly #onPage = (what: What): void => {
    if (!this.#attached) return;
    if (what === "fullscreen") {
      // Moved into (or out of) the fullscreen element; if it did not move it is shown again on top, like a raise.
      // Entering is bounded like a raise (a page asking fullscreen again at every `toggle` of ours: a ping-pong).
      if (this.#modals.fullscreen !== null && !HostLayer.#allow(this.#raises)) {
        this.#covered = true;
        return;
      }
      const moved = this.#settle();
      if (!moved && this.#modals.fullscreen !== null) this.#show(true);
      this.#onModal?.();
      return;
    }
    if (what === "raise") {
      if (!this.#host.isConnected) return;
      if (HostLayer.#allow(this.#raises)) this.#show(true);
      else this.#covered = true; // the page's element stays above the host (step 6.16)
      return;
    }
    // A dialog opened or closed, or the host left the page (the open dialog it was in was removed). A host the
    // page moved into an element of its own is left to the guard, as before 6.13 (no tug of war with the page).
    if (what === "modals") {
      this.#settle();
      this.#onModal?.();
    } else if (!this.#host.isConnected) this.#settle();
  };

  /** Moves the host under the parent it belongs to (which takes it out of the top layer) and shows it again. */
  #settle(): boolean {
    const parent = this.modal ?? this.fullscreen ?? this.#doc.documentElement;
    const moved = this.#host.parentNode !== parent;
    if (moved) {
      this.#hide();
      parent.appendChild(this.#host);
    }
    this.#show(false);
    return moved;
  }

  /** `raise`: hide and show again even if open, to put the host above what the page just opened. */
  #show(raise: boolean): void {
    if (!this.#popover || !this.#host.isConnected) return;
    if (this.blocked) {
      this.#hide();
      this.#covered = false;
      return;
    }
    const host = this.#host as PopoverHost;
    this.#busy = true;
    try {
      // Taken away or changed by the page (an `auto` popover would close at the next click elsewhere).
      if (host.getAttribute("popover") !== "manual") host.setAttribute("popover", "manual");
      if (this.onTop) {
        if (!raise) return;
        host.hidePopover();
      }
      // Shown now, so on top of the top layer: not covered. Cleared before the call, so that a page answering our
      // `toggle` at once (synchronously in the tests' stub) leaves it covered again.
      this.#covered = false;
      host.showPopover();
    } catch {
      // The page cancelled `beforetoggle`: the host is drawn as before 6.13, and the guard refuses to act (666).
    } finally {
      this.#busy = false;
    }
  }

  #hide(): void {
    if (!this.onTop) return;
    this.#busy = true;
    try {
      (this.#host as PopoverHost).hidePopover();
    } catch {
      // Nothing to do: it is not shown.
    } finally {
      this.#busy = false;
    }
  }

  /**
   * A `toggle` of our own host, or a change of its `popover` attribute (666): if it is closed now (or no longer a
   * manual popover) while it should be shown, the page did it: show it again at once. The state is read when the event arrives (browsers queue and merge `toggle` events), so our own
   * hide-and-show (raise, move) is not mistaken for the page's.
   */
  readonly #onOwnToggle = (): void => {
    if (this.#busy || !this.#attached || !this.#host.isConnected) return;
    if (this.onTop && this.#host.getAttribute("popover") === "manual") return;
    if (!HostLayer.#allow(this.#reshows)) return;
    this.#show(false);
  };

  /** Records one more re-show in `times` unless RESHOW_MAX happened in the last RESHOW_WINDOW_MS (then false). */
  static #allow(times: number[]): boolean {
    const now = HostLayer.#prune(times);
    if (times.length >= RESHOW_MAX) return false;
    times.push(now);
    return true;
  }

  /** Records one more re-show in `times` whatever the limit (a raise asked by the user's event, step 6.16). */
  static #record(times: number[]): void {
    times.push(HostLayer.#prune(times));
  }

  /** Drops the times older than RESHOW_WINDOW_MS; returns now. */
  static #prune(times: number[]): number {
    const now = Date.now();
    let i = 0;
    while (i < times.length && now - (times[i] ?? 0) >= RESHOW_WINDOW_MS) i++;
    times.splice(0, i);
    return now;
  }
}
