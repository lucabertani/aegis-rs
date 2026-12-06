// Step 6.16 (D113/700): when the limit of layer.ts denies a raise (the page stays above our host in the top layer,
// after a ping-pong), the guard refuses clicks and keys on the overlay and on the save bar until the host is back
// on top; the refused click (or key) raises the host once. jsdom has no top layer: test/top-layer-stub.ts stands in
// for it (its `toggle` events are synchronous); the real browsers are in browser-check/checks-615.mjs (scenario b).

import assert from "node:assert/strict";
import { test } from "node:test";

import { mayAct, type GuardedLayer } from "../src/ui/guard.ts";
import { Browser, sleep, until, type Page } from "./ui-harness.ts";
import { installTopLayer, type TopLayer } from "./top-layer-stub.ts";

async function open(page = "classic-form.html", b = new Browser()): Promise<{ b: Browser; p: Page; tl: TopLayer }> {
  let tl: TopLayer | null = null;
  const p = await b.open(page, { beforeStart: (win) => (tl = installTopLayer(win)) });
  return { b, p, tl: tl! };
}

type PopoverEl = HTMLElement & { showPopover(): void; hidePopover(): void };
const top = (tl: TopLayer) => tl.order[tl.order.length - 1] ?? null;
const opened = (e: Event) => (e as Event & { newState?: string }).newState === "open";
const logins = (p: Page) => p.sent.filter((m) => m.kind === "aegis.logins").length;

/**
 * The page's decoy popover, shown again at every `toggle` "open" of `host` while `on` (ping-pong), started at
 * once: when this returns the limit has been reached and the decoy is above the host.
 */
function pingPong(p: Page, host: HTMLElement): { pp: PopoverEl; rounds: () => number; stop(): void } {
  const pp = p.doc.createElement("div") as unknown as PopoverEl;
  pp.setAttribute("popover", "manual");
  p.doc.body.appendChild(pp);
  let on = true;
  let rounds = 0;
  host.addEventListener("toggle", (e) => {
    if (!on || !opened(e) || rounds > 1000) return;
    rounds++;
    pp.hidePopover();
    pp.showPopover();
  });
  pp.showPopover();
  return { pp, rounds: () => rounds, stop: () => (on = false) };
}

test("700: after the ping-pong the host is covered; the click is refused and raises the host; the next one acts", async () => {
  const { p, tl } = await open();
  assert.equal(p.controller.overlay.layer!.covered, false);
  const pp = pingPong(p, p.host);
  assert.ok(pp.rounds() >= 1 && pp.rounds() <= 10, `rounds ${pp.rounds()}`);
  assert.equal(top(tl), pp.pp, "the page's popover above");
  assert.equal(p.host.matches(":popover-open"), true, "the host is still open: drawnForUser alone would let it act");
  assert.equal(p.controller.overlay.layer!.covered, true);
  pp.stop(); // the page does not answer any more
  const shows = tl.shows(p.host);
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null, "refused: no menu");
  assert.equal(logins(p), 0, "nothing asked of the background");
  assert.equal(tl.shows(p.host), shows + 1, "raised once");
  assert.equal(top(tl), p.host, "back on top");
  assert.equal(p.controller.overlay.layer!.covered, false);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "the next click opens the menu");
});

test("700: a page that keeps answering: every click refused, one raise and one answer of the page each, bounded", async () => {
  const { p, tl } = await open();
  const pp = pingPong(p, p.host);
  for (let i = 0; i < 3; i++) {
    const rounds = pp.rounds();
    const shows = tl.shows(p.host);
    p.click(p.iconOf(p.field("#u")));
    assert.equal(tl.shows(p.host), shows + 1, "one raise for the refused click");
    assert.equal(pp.rounds(), rounds + 1, "the page answered once, then the limit denied our raise");
    assert.equal(top(tl), pp.pp);
    assert.equal(p.controller.overlay.layer!.covered, true);
  }
  // A second later the window has moved on: one refused click gives at most another RESHOW_MAX rounds.
  await sleep(1050);
  const rounds = pp.rounds();
  p.click(p.iconOf(p.field("#u")));
  assert.ok(pp.rounds() - rounds >= 1 && pp.rounds() - rounds <= 11, `rounds after the window ${pp.rounds() - rounds}`);
  assert.equal(p.controller.overlay.layer!.covered, true);
  await sleep(50);
  assert.equal(p.menu, null);
  assert.equal(logins(p), 0);
});

test("700: Enter in the open menu is refused while covered, raises the host, and fills once back on top", async () => {
  const { p, tl } = await open();
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  const pp = pingPong(p, p.host);
  assert.equal(p.controller.overlay.layer!.covered, true);
  pp.stop();
  p.key(p.field("#u"), "Enter");
  await sleep(50);
  assert.equal(p.field("#p").value, "", "refused: nothing filled");
  assert.equal(top(tl), p.host, "raised by the refused key");
  assert.notEqual(p.menu, null, "the menu stays open");
  p.key(p.field("#u"), "Enter");
  await until(() => p.field("#p").value !== "", "the next Enter fills");
});

test("700: an untrusted click while covered neither acts nor raises", async () => {
  const { p, tl } = await open();
  const pp = pingPong(p, p.host);
  pp.stop();
  const shows = tl.shows(p.host);
  p.trusted = false;
  p.click(p.iconOf(p.field("#u")));
  assert.equal(tl.shows(p.host), shows);
  assert.equal(p.controller.overlay.layer!.covered, true);
  p.trusted = true;
});

test("700: a raise allowed again later (the window moved on) ends the covered state without a refused click", async () => {
  const { p, tl } = await open();
  const pp = pingPong(p, p.host);
  pp.stop();
  assert.equal(p.controller.overlay.layer!.covered, true);
  await sleep(1050);
  pp.pp.hidePopover();
  pp.pp.showPopover(); // the page opens its popover again: within the limit, the host goes above it
  assert.equal(top(tl), p.host);
  assert.equal(p.controller.overlay.layer!.covered, false);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "the first click acts");
});

test("700: the host leaving the page (no fields) forgets the covered state", async () => {
  const { p } = await open();
  const pp = pingPong(p, p.host);
  pp.stop();
  assert.equal(p.controller.overlay.layer!.covered, true);
  p.controller.overlay.setFields([]);
  assert.equal(p.controller.overlay.layer!.covered, false);
});

test("700/665: the save bar: Save refused while covered, the bar raised, the next click saves", async () => {
  const b = new Browser();
  const { p: a } = await open("classic-form.html", b);
  a.type("#u", "carol@new.test");
  a.type("#p", "pw-carol");
  a.submit("#login");
  await until(() => a.replies.length >= a.sent.length && a.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const { p: next, tl } = await open("welcome.html", b);
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  const barHost = next.barRoot!.host as HTMLElement;
  const pp = pingPong(next, barHost);
  assert.equal(top(tl), pp.pp, "the page's popover above the bar");
  next.click(next.barButton(/^Save$/));
  await sleep(50);
  assert.equal(b.state.stored.length, 0, "Save refused while covered");
  assert.equal(top(tl), pp.pp, "the page answered the raise: covered again");
  next.click(next.barButton(/^Save$/));
  await sleep(50);
  assert.equal(b.state.stored.length, 0, "refused again");
  pp.stop();
  next.click(next.barButton(/^Save$/)); // refused, raises the bar
  await sleep(50);
  assert.equal(b.state.stored.length, 0);
  assert.equal(top(tl), barHost);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
});

test("700: mayAct: covered → raise once, refused; not drawn → attach, refused; else acts", async () => {
  const { p } = await open();
  const calls: string[] = [];
  const layer = (covered: boolean): GuardedLayer => ({
    modal: null,
    covered,
    attach: () => calls.push("attach"),
    raiseForUser: () => calls.push("raise"),
  });
  assert.equal(mayAct(p.host, layer(false)), true);
  assert.deepEqual(calls, []);
  assert.equal(mayAct(p.host, layer(true)), false);
  assert.deepEqual(calls, ["raise"]);
  calls.length = 0;
  p.doc.body.appendChild(p.host); // moved by the page: not drawn as expected, whatever `covered` says
  assert.equal(mayAct(p.host, layer(true)), false);
  assert.deepEqual(calls, ["attach"]);
});
