// Step 6.15 (D112/662): the page puts an element of its own above our host in the top layer, with the Fullscreen
// API (no `toggle`) or by showing its popover again at every `toggle` of ours (ping-pong). jsdom has no top
// layer: test/top-layer-stub.ts stands in for it (its `toggle` and `fullscreenchange` are synchronous); the real
// browsers are in browser-check/checks-615.mjs.

import assert from "node:assert/strict";
import { test } from "node:test";

import { Browser, sleep, until, type Page } from "./ui-harness.ts";
import { installTopLayer, type TopLayer } from "./top-layer-stub.ts";

async function open(page = "classic-form.html"): Promise<{ p: Page; tl: TopLayer }> {
  let tl: TopLayer | null = null;
  const p = await new Browser().open(page, { beforeStart: (win) => (tl = installTopLayer(win)) });
  return { p, tl: tl! };
}

type PopoverEl = HTMLElement & { showPopover(): void; hidePopover(): void };
const top = (tl: TopLayer) => tl.order[tl.order.length - 1] ?? null;
const fullscreen = (el: Element) => (el as unknown as { requestFullscreen(): Promise<void> }).requestFullscreen();
const exitFullscreen = (p: Page) => (p.doc as unknown as { exitFullscreen(): Promise<void> }).exitFullscreen();
const opened = (e: Event) => (e as Event & { newState?: string }).newState === "open";

/** A popover of the page, shown. */
function pagePopover(p: Page): PopoverEl {
  const d = p.doc.createElement("div") as unknown as PopoverEl;
  d.setAttribute("popover", "manual");
  p.doc.body.appendChild(d);
  d.showPopover();
  return d;
}

test("662: the page's element going fullscreen: the host is shown again above it", async () => {
  const { p, tl } = await open();
  const fs = p.doc.createElement("div");
  p.doc.body.appendChild(fs);
  const before = tl.shows(p.host);
  await fullscreen(fs);
  assert.equal(top(tl), p.host, "back on top of the fullscreen element");
  assert.equal(tl.shows(p.host), before + 1);
  assert.equal(p.host.matches(":popover-open"), true);
  // Since 6.17 (question 701) the host is inside the element, and the page's fields outside it have no icon.
  assert.equal(p.host.parentNode, fs);
  assert.deepEqual(p.controller.overlay.iconStates.map((s) => s.shown), [false, false]);
  p.click(p.iconOf(p.field("#u")));
  await sleep(30);
  assert.equal(p.menu, null, "the hidden icon does nothing");
  await exitFullscreen(p);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open after leaving fullscreen");
});

test("662: <html> going fullscreen, and an element inside a shadow root: the host is shown again", async () => {
  const { p, tl } = await open();
  await fullscreen(p.doc.documentElement);
  assert.equal(top(tl), p.host);
  await exitFullscreen(p);
  const comp = p.doc.createElement("div");
  const inner = p.doc.createElement("div");
  comp.attachShadow({ mode: "open" }).appendChild(inner);
  p.doc.body.appendChild(comp);
  await fullscreen(inner);
  assert.equal(top(tl), p.host, "the composed event reaches the document");
});

test("662: webkitRequestFullscreen() (only webkitfullscreenchange) raises the host; both events for one element raise it once", async () => {
  const { p, tl } = await open();
  const fs = p.doc.createElement("div");
  p.doc.body.appendChild(fs);
  (fs as unknown as { webkitRequestFullscreen(): void }).webkitRequestFullscreen();
  assert.equal(top(tl), p.host, "raised on the prefixed event");
  const n = tl.shows(p.host);
  fs.dispatchEvent(new p.doc.defaultView!.Event("fullscreenchange", { bubbles: true, composed: true }));
  assert.equal(tl.shows(p.host), n, "the unprefixed event for the same element does not raise again");
});

test("662, 701: leaving fullscreen: the host goes back under <html> and is on top", async () => {
  const { p, tl } = await open();
  const fs = p.doc.createElement("div");
  p.doc.body.appendChild(fs);
  await fullscreen(fs);
  assert.equal(p.host.parentNode, fs, "inside the fullscreen element meanwhile (step 6.17)");
  await exitFullscreen(p);
  assert.equal(p.host.parentNode, p.doc.documentElement);
  assert.equal(top(tl), p.host);
});

test("662: without icons (host detached) a fullscreenchange does not bring the host back", async () => {
  const { p, tl } = await open();
  p.controller.overlay.setFields([]);
  assert.equal(p.host.isConnected, false);
  const fs = p.doc.createElement("div");
  p.doc.body.appendChild(fs);
  await fullscreen(fs);
  assert.ok(!tl.order.some((e) => /^x-[0-9a-f]{12}$/.test(e.localName)), JSON.stringify(tl.order.map((e) => e.localName)));
});

test("662: popover ping-pong (the page shows its popover again at every toggle of ours): bounded, the page ends above", async () => {
  const { p, tl } = await open();
  const pp = pagePopover(p);
  assert.equal(top(tl), p.host, "raised once above the page's popover");
  let rounds = 0;
  p.host.addEventListener("toggle", (e) => {
    if (!opened(e) || rounds > 1000) return;
    rounds++;
    pp.hidePopover();
    pp.showPopover();
  });
  pp.hidePopover();
  pp.showPopover(); // starts the loop (synchronous in the stub)
  assert.ok(rounds >= 1 && rounds <= 10, `rounds ${rounds}`);
  assert.equal(top(tl), pp, "the page's popover stays above (the host is covered: step 6.16)");
  // An action of the overlay (the next sync of the fields, a click) lets the host be raised again.
  rounds = 0;
  p.controller.overlay.setFields([p.field("#u"), p.field("#p")]);
  pp.hidePopover();
  pp.showPopover();
  assert.ok(rounds >= 1 && rounds <= 10, `rounds after the action ${rounds}`);
});

test("662: fullscreen ping-pong (another element at every toggle of ours): bounded", async () => {
  const { p, tl } = await open();
  const a = p.doc.createElement("div");
  const b = p.doc.createElement("div");
  p.doc.body.append(a, b);
  let rounds = 0;
  p.host.addEventListener("toggle", (e) => {
    if (!opened(e) || rounds > 1000) return;
    rounds++;
    void fullscreen(p.doc.fullscreenElement === a ? b : a);
  });
  await fullscreen(a);
  assert.ok(rounds >= 1 && rounds <= 10, `rounds ${rounds}`);
  assert.notEqual(top(tl), p.host);
});

test("662: raises spread over time are not limited (ten a second)", async () => {
  const { p, tl } = await open();
  const pp = pagePopover(p);
  for (let i = 0; i < 9; i++) {
    pp.hidePopover();
    pp.showPopover();
  }
  assert.equal(top(tl), p.host, "10 raises in a second: still on top");
  await sleep(1050);
  for (let i = 0; i < 2; i++) {
    pp.hidePopover();
    pp.showPopover();
  }
  assert.equal(top(tl), p.host, "a second later the window has moved on");
});
