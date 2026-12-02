// jsdom has neither the Popover API nor `showModal()` nor a top layer (step 6.13). This stub gives a page
// window the parts the overlay uses, close to what Chrome, Edge and Firefox do (measured in
// browser-check/firefox-lab.mjs and top-layer.mjs): `showPopover()` / `hidePopover()` with their checks,
// `:popover-open`, `showModal()` / `show()` / `close()` with the `open` attribute, `:modal`, and the top layer
// as an ordered list (the last element is drawn above the others). A node that leaves the document leaves the
// top layer. Taking the `popover` attribute away or changing it closes the popover. `toggle` events are fired synchronously (the browsers queue them: the order is the same).
// `requestFullscreen()` / `document.exitFullscreen()` with `document.fullscreenElement` and a synchronous
// `fullscreenchange` (step 6.15; no user gesture needed here).
// What it cannot show (inertness, painting, hit-testing) is checked in the real browsers.

import type { JSDOM } from "jsdom";

type Win = JSDOM["window"];

export interface TopLayer {
  /** What is in the top layer, bottom first; nodes that left the document are dropped when read. */
  readonly order: Element[];
  /** `showPopover()` calls that succeeded, per element. */
  shows(el: Element): number;
  /** When set, the next `showPopover()` on an element for which it returns true is cancelled (a page's `beforetoggle`). */
  cancel: ((el: Element) => boolean) | null;
}

export function installTopLayer(win: Win): TopLayer {
  const layer: Element[] = [];
  const popoverOpen = new WeakSet<Element>();
  const modal = new WeakSet<Element>();
  const showCount = new WeakMap<Element, number>();
  const prune = () => {
    for (let i = layer.length - 1; i >= 0; i--) {
      const el = layer[i]!;
      if (!el.isConnected) {
        layer.splice(i, 1);
        popoverOpen.delete(el);
        modal.delete(el);
      }
    }
  };
  const remove = (el: Element) => {
    const i = layer.indexOf(el);
    if (i >= 0) layer.splice(i, 1);
  };
  const toggle = (el: Element, newState: "open" | "closed") => {
    const e = new win.Event("toggle", { bubbles: false, cancelable: false });
    Object.defineProperty(e, "newState", { value: newState });
    Object.defineProperty(e, "oldState", { value: newState === "open" ? "closed" : "open" });
    el.dispatchEvent(e);
  };
  const state: TopLayer = {
    get order() {
      prune();
      return [...layer];
    },
    shows: (el) => showCount.get(el) ?? 0,
    cancel: null,
  };

  const proto = win.HTMLElement.prototype as unknown as Record<string, unknown>;
  proto.showPopover = function (this: HTMLElement) {
    prune();
    if (!this.hasAttribute("popover")) throw new win.DOMException("not a popover", "NotSupportedError");
    if (!this.isConnected) throw new win.DOMException("not connected", "InvalidStateError");
    if (popoverOpen.has(this)) throw new win.DOMException("already open", "InvalidStateError");
    if (state.cancel?.(this)) return; // beforetoggle cancelled: nothing happens
    popoverOpen.add(this);
    layer.push(this);
    showCount.set(this, (showCount.get(this) ?? 0) + 1);
    toggle(this, "open");
  };
  proto.hidePopover = function (this: HTMLElement) {
    prune();
    if (!this.hasAttribute("popover")) throw new win.DOMException("not a popover", "NotSupportedError");
    if (!popoverOpen.has(this)) return;
    popoverOpen.delete(this);
    remove(this);
    toggle(this, "closed");
  };
  // Taking the attribute away, or changing its state (manual/auto), closes an open popover and fires "closed".
  const eproto = win.Element.prototype as unknown as Record<string, unknown>;
  const setAttribute = win.Element.prototype.setAttribute;
  const removeAttribute = win.Element.prototype.removeAttribute;
  const closeIfChanged = (el: Element, before: string | null) => {
    if (!popoverOpen.has(el) || el.getAttribute("popover") === before) return;
    popoverOpen.delete(el);
    remove(el);
    toggle(el, "closed");
  };
  eproto.setAttribute = function (this: Element, name: string, value: string) {
    const before = this.getAttribute("popover");
    setAttribute.call(this, name, value);
    if (name.toLowerCase() === "popover") closeIfChanged(this, before);
  };
  eproto.removeAttribute = function (this: Element, name: string) {
    const before = this.getAttribute("popover");
    removeAttribute.call(this, name);
    if (name.toLowerCase() === "popover") closeIfChanged(this, before);
  };
  const dproto = win.HTMLDialogElement.prototype as unknown as Record<string, unknown>;
  dproto.showModal = function (this: HTMLDialogElement) {
    prune();
    if (this.hasAttribute("open")) throw new win.DOMException("already open", "InvalidStateError");
    this.setAttribute("open", "");
    modal.add(this);
    layer.push(this);
  };
  dproto.show = function (this: HTMLDialogElement) {
    this.setAttribute("open", "");
  };
  dproto.close = function (this: HTMLDialogElement) {
    modal.delete(this);
    remove(this);
    this.removeAttribute("open");
  };
  const matches = win.Element.prototype.matches;
  (win.Element.prototype as unknown as Record<string, unknown>).matches = function (this: Element, selector: string): boolean {
    prune();
    if (selector === ":popover-open") return popoverOpen.has(this) && this.isConnected;
    if (selector === ":modal") return modal.has(this) && this.isConnected && this.hasAttribute("open");
    return matches.call(this, selector);
  };
  // Fullscreen (step 6.15): the element enters the top layer on top, and `fullscreenchange` is fired at it (bubbles, composed).
  const doc = win.document;
  let fullscreen: Element | null = null;
  Object.defineProperty(doc, "fullscreenElement", { configurable: true, get: () => (fullscreen?.isConnected ? fullscreen : null) });
  const fsChange = (el: Element) => {
    const target = el.isConnected ? el : doc;
    target.dispatchEvent(new win.Event("fullscreenchange", { bubbles: true, composed: true }));
  };
  Object.defineProperty(doc, "webkitFullscreenElement", { configurable: true, get: () => (fullscreen?.isConnected ? fullscreen : null) });
  const enter = (el: Element, type: string) => {
    prune();
    if (fullscreen) remove(fullscreen);
    fullscreen = el;
    layer.push(el);
    el.dispatchEvent(new win.Event(type, { bubbles: true, composed: true }));
  };
  eproto.requestFullscreen = function (this: Element) {
    enter(this, "fullscreenchange");
    return Promise.resolve();
  };
  // Chrome and Edge: the prefixed call fires only `webkitfullscreenchange`.
  eproto.webkitRequestFullscreen = function (this: Element) {
    enter(this, "webkitfullscreenchange");
  };
  (doc as unknown as Record<string, unknown>).exitFullscreen = () => {
    const el = fullscreen;
    if (!el) return Promise.resolve();
    fullscreen = null;
    remove(el);
    fsChange(el);
    return Promise.resolve();
  };
  return state;
}
