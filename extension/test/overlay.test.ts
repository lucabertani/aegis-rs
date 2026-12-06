// Tests for EXT-D03 (lazy Overlay initialization and dynamic scroll/resize listeners)
// and EXT-D13 (read/write separation, viewport clamping, narrow OTP box placement, 0x0 rect preservation).

import assert from "node:assert/strict";
import { test } from "node:test";

import { JSDOM } from "jsdom";

import { Overlay } from "../src/ui/overlay.ts";
import { stringsFor } from "../src/ui/strings.ts";
import { Browser, until } from "./ui-harness.ts";

function makeOverlay(html = "<!doctype html><body><input id='u'><input id='p' type='password'></body>") {
  const dom = new JSDOM(html, { url: "https://example.test/" });
  const win = dom.window;
  const doc = win.document;
  const added: string[] = [];
  const removed: string[] = [];
  let rafCalls = 0;
  const origAdd = win.addEventListener.bind(win);
  const origRemove = win.removeEventListener.bind(win);
  win.addEventListener = ((type: string, listener: EventListenerOrEventListenerObject, options?: boolean | AddEventListenerOptions) => {
    if (type === "scroll" || type === "resize") added.push(type);
    return origAdd(type, listener, options);
  }) as typeof win.addEventListener;
  win.removeEventListener = ((type: string, listener: EventListenerOrEventListenerObject, options?: boolean | EventListenerOptions) => {
    if (type === "scroll" || type === "resize") removed.push(type);
    return origRemove(type, listener, options);
  }) as typeof win.removeEventListener;
  win.requestAnimationFrame = ((cb: FrameRequestCallback) => {
    rafCalls++;
    return win.setTimeout(() => cb(0), 0);
  }) as typeof win.requestAnimationFrame;

  const roots: ShadowRoot[] = [];
  const origShadow = win.Element.prototype.attachShadow;
  win.Element.prototype.attachShadow = function (this: Element, init: ShadowRootInit) {
    const r = origShadow.call(this, init);
    roots.push(r);
    return r;
  };

  const overlay = new Overlay(doc, {
    strings: stringsFor("en"),
    isTrusted: () => true,
    handlers: { onIcon: () => {}, onChoose: () => {}, onDismiss: () => {} },
  });
  return { win, doc, overlay, added, removed, roots, getRafCalls: () => rafCalls };
}

test("EXT-D03: Overlay lazily creates host/shadow/layer and registers scroll/resize listeners only when non-empty", () => {
  const { win, doc, overlay, added, removed, roots, getRafCalls } = makeOverlay();
  const getHost = () => overlay.host;
  // Before any fields: zero DOM/shadow/listener work.
  assert.equal(getHost(), null);
  assert.equal(overlay.layer, null);
  assert.equal(roots.length, 0);
  assert.deepEqual(added, []);
  overlay.setFields([]);
  assert.equal(getHost(), null);
  assert.equal(roots.length, 0);
  assert.deepEqual(added, []);
  win.dispatchEvent(new win.Event("scroll"));
  assert.equal(getRafCalls(), 0, "no rAF scheduled when empty");

  // First non-empty setFields initializes UI and attaches scroll/resize.
  const u = doc.getElementById("u")!;
  overlay.setFields([u]);
  const host = getHost();
  assert.ok(host !== null && host.isConnected);
  assert.ok(overlay.layer !== null);
  assert.equal(roots.length, 1);
  assert.deepEqual(added, ["scroll", "resize"]);
  assert.deepEqual(removed, []);

  // Clearing fields detaches host and removes scroll/resize listeners.
  overlay.setFields([]);
  assert.equal(host.isConnected, false);
  assert.deepEqual(removed, ["scroll", "resize"]);
  const rafBefore = getRafCalls();
  win.dispatchEvent(new win.Event("scroll"));
  assert.equal(getRafCalls(), rafBefore, "no rAF after fields are cleared");

  // Re-adding fields re-attaches listeners without recreating a second shadow root.
  overlay.setFields([u]);
  assert.equal(roots.length, 1);
  assert.deepEqual(added, ["scroll", "resize", "scroll", "resize"]);
  overlay.destroy();
  assert.deepEqual(removed, ["scroll", "resize", "scroll", "resize"]);
});

test("EXT-D03: showMenu lazily initializes UI on an empty Overlay and cleans up listeners on closeMenu", () => {
  const { doc, overlay, added, removed, roots } = makeOverlay();
  const getHost = () => overlay.host;
  const u = doc.getElementById("u")!;
  assert.equal(getHost(), null);
  overlay.showMenu(u, { kind: "empty" });
  const host = getHost();
  assert.ok(host !== null && host.isConnected);
  assert.equal(roots.length, 1);
  assert.deepEqual(added, ["scroll", "resize"]);
  overlay.closeMenu();
  assert.equal(host.isConnected, false);
  assert.deepEqual(removed, ["scroll", "resize"]);
  overlay.destroy();
});

test("EXT-D13: #place separates all layout reads from style writes (no layout thrashing)", () => {
  const { doc, overlay, roots } = makeOverlay();
  const u = doc.getElementById("u")!;
  const p = doc.getElementById("p")!;
  const ops: string[] = [];
  const makeRect = (left: number, top: number, width: number, height: number): DOMRect =>
    ({ left, top, right: left + width, bottom: top + height, width, height, x: left, y: top, toJSON: () => ({}) }) as DOMRect;

  u.getBoundingClientRect = () => {
    ops.push("read:u");
    return makeRect(20, 40, 200, 32);
  };
  p.getBoundingClientRect = () => {
    ops.push("read:p");
    return makeRect(20, 90, 200, 32);
  };

  overlay.setFields([u, p]);
  const icons = [...roots[0]!.querySelectorAll<HTMLElement>(".icon")];
  assert.equal(icons.length, 2);
  // Spy on transform writes for a second placement pass.
  ops.length = 0;
  for (const [i, icon] of icons.entries()) {
    const origDesc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(icon.style), "transform")!;
    Object.defineProperty(icon.style, "transform", {
      configurable: true,
      get() {
        return origDesc.get?.call(this) ?? "";
      },
      set(v: string) {
        ops.push(`write:icon${i}`);
        origDesc.set?.call(this, v);
      },
    });
  }
  overlay.setFields([u, p]);
  const lastRead = Math.max(ops.lastIndexOf("read:u"), ops.lastIndexOf("read:p"));
  const firstWrite = Math.min(ops.indexOf("write:icon0"), ops.indexOf("write:icon1"));
  assert.ok(lastRead >= 0 && firstWrite > lastRead, `reads must precede writes, got: ${ops.join(", ")}`);
  overlay.destroy();
});

test("EXT-D13: narrow boxes (<60px, e.g. single-digit OTP) place icon externally; 0x0 rects stay visible", () => {
  const { doc, overlay, roots } = makeOverlay();
  const otp = doc.getElementById("u")!;
  const zero = doc.getElementById("p")!;
  const makeRect = (left: number, top: number, width: number, height: number): DOMRect =>
    ({ left, top, right: left + width, bottom: top + height, width, height, x: left, y: top, toJSON: () => ({}) }) as DOMRect;

  // 36px wide OTP box at x=100, y=50, h=40 -> icon should sit to its left at x = 100 - 20 - 4 = 76.
  otp.getBoundingClientRect = () => makeRect(100, 50, 36, 40);
  // 0x0 rect (jsdom default / CSS transition) -> icon must NOT be hidden.
  zero.getBoundingClientRect = () => makeRect(0, 0, 0, 0);

  overlay.setFields([otp, zero]);
  const [otpIcon, zeroIcon] = [...roots[0]!.querySelectorAll<HTMLElement>(".icon")];
  assert.equal(otpIcon!.style.transform, "translate3d(76px, 60px, 0px)", "placed externally to the left of narrow box");
  assert.notEqual(zeroIcon!.style.display, "none", "0x0 rect is not blindly hidden");

  // Narrow box flush against left edge (left=4, top=50) -> placed above at x=4, y=26.
  otp.getBoundingClientRect = () => makeRect(4, 50, 36, 40);
  overlay.setFields([otp]);
  assert.equal(otpIcon!.style.transform, "translate3d(4px, 26px, 0px)", "falls back above when no room on the left");

  // Normal 200px wide input at x=100, y=50, h=40 -> inside right edge at x = 300 - 20 - 4 = 276.
  otp.getBoundingClientRect = () => makeRect(100, 50, 200, 40);
  overlay.setFields([otp]);
  assert.equal(otpIcon!.style.transform, "translate3d(276px, 60px, 0px)", "normal width places inside right edge");
  overlay.destroy();
});

test("EXT-D13: menu left coordinate is clamped within window.innerWidth", () => {
  const { win, doc, overlay, roots } = makeOverlay();
  Object.defineProperty(win, "innerWidth", { value: 1000, configurable: true });
  Object.defineProperty(win, "innerHeight", { value: 800, configurable: true });
  const u = doc.getElementById("u")!;
  u.getBoundingClientRect = () =>
    ({ left: 900, top: 100, right: 980, bottom: 132, width: 80, height: 32, x: 900, y: 100, toJSON: () => ({}) }) as DOMRect;

  overlay.showMenu(u, { kind: "empty" });
  const menu = roots[0]!.querySelector<HTMLElement>(".menu")!;
  // minWidth is 220px, viewport is 1000px, gap 4px -> left clamped to 1000 - 220 - 4 = 776px.
  assert.equal(menu.style.minWidth, "220px");
  assert.equal(menu.style.left, "776px");
  overlay.destroy();
});

test("EXT-D15.6: disconnecting a field while aegis.logins is in flight does not open an orphaned menu", async () => {
  const b = new Browser();
  let release!: () => void;
  const gate = new Promise<void>((r) => (release = r));
  const origHandle = b.gateway.handle.bind(b.gateway);
  b.gateway.handle = async (m, s) => {
    await gate;
    return origHandle(m, s);
  };
  const p = await b.open("classic-form.html");
  const u = p.field("#u");
  p.click(p.iconOf(u));
  // Field leaves the DOM before the background replies.
  u.remove();
  release();
  await until(() => p.replies.length >= 1, "reply arrived");
  assert.equal(p.menu, null, "no orphaned menu opened on disconnected field");
});
