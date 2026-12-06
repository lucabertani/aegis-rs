// Step 6.17 (D113/671, 701): a fill asked by the popup without a field with the focus takes the group inside the open
// modal dialog (same search as the icons); and while the page has an element in fullscreen the host goes inside it
// (a modal dialog, like step 6.13) and only the icons of the fields there are drawn; an element that cannot hold
// the host (a <video>) gets no overlay. jsdom has no top layer: test/top-layer-stub.ts stands in for it (fullscreen
// included); the real browsers are in browser-check/checks-617.mjs.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { JSDOM } from "jsdom";

import { canHold, drawnForUser, fullscreenTarget } from "../src/ui/guard.ts";
import { Browser, sleep, until, type Page } from "./ui-harness.ts";
import { installTopLayer, type TopLayer } from "./top-layer-stub.ts";

type Win = JSDOM["window"];

async function open(page = "classic-form.html", before?: (win: Win) => void): Promise<{ p: Page; tl: TopLayer }> {
  let tl: TopLayer | null = null;
  const p = await new Browser().open(page, {
    beforeStart: (win) => {
      tl = installTopLayer(win);
      before?.(win);
    },
  });
  return { p, tl: tl! };
}

const top = (tl: TopLayer) => tl.order[tl.order.length - 1] ?? null;
const shown = (p: Page) => p.controller.overlay.iconStates.map((s) => s.shown);
const ids = (p: Page) => p.controller.overlay.iconStates.filter((s) => s.shown).map((s) => (s.field as HTMLInputElement).id);
const fullscreen = (el: Element) => (el as unknown as { requestFullscreen(): Promise<void> }).requestFullscreen();
const exitFullscreen = (p: Page) => (p.doc as unknown as { exitFullscreen(): Promise<void> }).exitFullscreen();
const ENTRY = "11111111-1111-4111-8111-111111111111";

/** A second login (`#u2`, `#p2`) in a container `#second` after the page's own (`#u`, `#p`), and a closed modal dialog `#dlg` with a third. */
function twoForms(win: Win): void {
  const doc = win.document;
  const second = doc.createElement("div");
  second.id = "second";
  const form = doc.querySelector("#login")!.cloneNode(true) as HTMLFormElement;
  form.id = "login2";
  form.querySelector("#u")!.id = "u2";
  form.querySelector("#p")!.id = "p2";
  second.appendChild(form);
  doc.body.appendChild(second);
}

/** The page's login with the dialog's (`#u2`, `#p2`, in `#dlg`) after it: the first group of the page is the inert one. */
function pageAndDialog(win: Win): void {
  twoForms(win);
  const doc = win.document;
  const dialog = doc.createElement("dialog");
  dialog.id = "dlg";
  dialog.appendChild(doc.querySelector("#login2")!);
  doc.body.appendChild(dialog);
}

const filled = (p: Page, sel: string) => p.field(sel).value !== "";

// --- 671: the fill of the popup prefers the fields inside the open modal dialog ---

test("671: a fill without a field with the focus, a modal dialog open: the dialog's group, not the first of the page", async () => {
  const { p } = await open("classic-form.html", pageAndDialog);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  const reply = await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY });
  assert.deepEqual(reply, { state: "ok" });
  assert.equal(filled(p, "#u2") && filled(p, "#p2"), true, "the dialog's fields are filled");
  assert.equal(filled(p, "#u") || filled(p, "#p"), false, "the inert ones of the page are not");
});

test("671: the same without a modal dialog (or after it closed): the first group of the page", async () => {
  const { p } = await open("classic-form.html", pageAndDialog);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  dialog.showModal();
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  dialog.close();
  await until(() => p.host.parentNode === p.doc.documentElement, "back");
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "ok" });
  assert.equal(filled(p, "#u") && filled(p, "#p"), true);
  assert.equal(filled(p, "#u2") || filled(p, "#p2"), false);
});

test("671: a modal dialog in an open shadow root: its group is taken (composed ancestors)", async () => {
  const { p } = await open("classic-form.html", (win) => {
    twoForms(win); // the page's second login stays in the page, after the first...
    const doc = win.document;
    const el = doc.createElement("div");
    el.id = "comp";
    const dialog = doc.createElement("dialog");
    dialog.id = "sdlg";
    el.attachShadow({ mode: "open" }).appendChild(dialog);
    dialog.appendChild(doc.querySelector("#login2")!); // ... and the second one goes into the shadow dialog
    doc.body.appendChild(el);
  });
  const dialog = p.doc.querySelector("#comp")!.shadowRoot!.querySelector("dialog")!;
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "ok" });
  const inner = (sel: string) => dialog.querySelector(sel) as HTMLInputElement;
  assert.equal(inner("#u2").value !== "" && inner("#p2").value !== "", true);
  assert.equal(filled(p, "#u") || filled(p, "#p"), false);
});

test("671: a modal dialog without any login: nothing is filled (the page's fields are inert)", async () => {
  const { p } = await open();
  const dialog = p.doc.createElement("dialog");
  p.doc.body.appendChild(dialog);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "no_fields" });
  assert.equal(filled(p, "#u") || filled(p, "#p"), false);
  assert.equal(p.sent.filter((m) => m.kind === "aegis.credentials").length, 0, "the background is not even asked");
});

test("671: the field with the focus still decides, whatever the dialog", async () => {
  const { p } = await open("classic-form.html", pageAndDialog);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  dialog.showModal();
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  p.field("#u2").focus();
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "ok" });
  assert.equal(filled(p, "#u2") && filled(p, "#p2"), true);
});

// --- 701: fullscreen ---

test("701: the page's element in fullscreen: the host goes inside it and only its icons are drawn; leaving puts it back", async () => {
  const { p, tl } = await open("classic-form.html", twoForms);
  const second = p.doc.querySelector("#second")!;
  assert.deepEqual(shown(p), [true, true, true, true]);
  await fullscreen(second);
  assert.equal(p.host.parentNode, second, "inside the fullscreen element");
  assert.equal(top(tl), p.host, "and on top of it");
  assert.equal(p.controller.overlay.layer!.fullscreen, second);
  assert.deepEqual(ids(p), ["u2", "p2"]);
  assert.equal(drawnForUser(p.host, null, second), true);
  // Its icon works, the one of a field outside does nothing.
  p.click(p.controller.overlay.iconStates.length ? p.iconOf(p.field("#u")) : p.host);
  await sleep(30);
  assert.equal(p.menu, null, "the hidden icon of a field outside does nothing");
  p.click(p.iconOf(p.field("#u2")));
  await until(() => p.items.length === 2, "menu on the field inside");
  await exitFullscreen(p);
  assert.equal(p.host.parentNode, p.doc.documentElement, "back under <html>");
  assert.equal(top(tl), p.host);
  assert.deepEqual(shown(p), [true, true, true, true]);
  assert.equal(p.controller.overlay.layer!.fullscreen, null);
});

test("701: the prefixed webkitRequestFullscreen() moves the host too", async () => {
  const { p } = await open("classic-form.html", twoForms);
  const second = p.doc.querySelector("#second")!;
  (second as unknown as { webkitRequestFullscreen(): void }).webkitRequestFullscreen();
  assert.equal(p.host.parentNode, second);
  assert.deepEqual(ids(p), ["u2", "p2"]);
});

test("701: <html> in fullscreen: nothing changes (the host is inside it)", async () => {
  const { p, tl } = await open();
  await fullscreen(p.doc.documentElement);
  assert.equal(p.host.parentNode, p.doc.documentElement);
  assert.equal(top(tl), p.host);
  assert.deepEqual(shown(p), [true, true]);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("701: an element that cannot hold the host (<video>): no overlay at all until the page leaves fullscreen", async () => {
  const { p, tl } = await open();
  const video = p.doc.createElement("video");
  p.doc.body.appendChild(video);
  await fullscreen(video);
  assert.equal(p.controller.overlay.layer!.blocked, true);
  assert.equal(p.host.matches(":popover-open"), false, "our host is closed");
  assert.deepEqual(shown(p), [false, false], "no icon");
  assert.ok(!tl.order.includes(p.host));
  assert.equal(top(tl), video);
  p.click(p.iconOf(p.field("#u")));
  await sleep(30);
  assert.equal(p.menu, null);
  // The page showing a popover meanwhile does not bring the host back.
  await exitFullscreen(p);
  assert.equal(p.controller.overlay.layer!.blocked, false);
  assert.equal(p.host.matches(":popover-open"), true, "back");
  assert.equal(top(tl), p.host);
  assert.deepEqual(shown(p), [true, true]);
  assert.equal(p.host.parentNode, p.doc.documentElement);
});

test("701: canHold: replaced and void elements, svg, and a shadow host without a default slot cannot", async () => {
  const { p } = await open();
  const d = p.doc;
  for (const tag of ["video", "audio", "img", "canvas", "iframe", "input", "embed", "object"]) assert.equal(canHold(d.createElement(tag)), false, tag);
  for (const tag of ["div", "section", "form", "main", "dialog", "body", "html", "button"]) assert.equal(canHold(d.createElement(tag)), true, tag);
  assert.equal(canHold(d.createElementNS("http://www.w3.org/2000/svg", "svg")), false);
  const noSlot = d.createElement("div");
  noSlot.attachShadow({ mode: "open" });
  assert.equal(canHold(noSlot), false);
  const slotted = d.createElement("div");
  slotted.attachShadow({ mode: "open" }).appendChild(d.createElement("slot"));
  assert.equal(canHold(slotted), true);
});

test("742: canHold: a closed shadow root never holds the host, even with a default slot (read through the extension API)", async () => {
  const { p } = await open();
  const d = p.doc;
  const closed = d.createElement("div");
  const root = closed.attachShadow({ mode: "closed" });
  root.appendChild(d.createElement("slot"));
  assert.equal(closed.shadowRoot, null, "the page-world way sees nothing");
  assert.equal(canHold(closed), true, "without the extension API (jsdom) a closed root is not seen");
  const win = d.defaultView as unknown as { chrome?: unknown };
  win.chrome = { dom: { openOrClosedShadowRoot: (e: Element) => (e === closed ? root : null) } };
  const g = globalThis as { chrome?: unknown };
  const before = g.chrome;
  g.chrome = win.chrome;
  try {
    assert.equal(canHold(closed), false, "Chrome and Edge: chrome.dom.openOrClosedShadowRoot");
    assert.equal(canHold(d.createElement("div")), true, "no root: holds");
  } finally {
    g.chrome = before;
  }
  Object.defineProperty(closed, "openOrClosedShadowRoot", { configurable: true, get: () => root });
  assert.equal(canHold(closed), false, "Firefox: element.openOrClosedShadowRoot");
  const opened = d.createElement("div");
  opened.attachShadow({ mode: "open" }).appendChild(d.createElement("slot"));
  Object.defineProperty(opened, "openOrClosedShadowRoot", { configurable: true, get: () => opened.shadowRoot });
  assert.equal(canHold(opened), true, "an open root with a default slot still holds");
  const named = d.createElement("div");
  named.attachShadow({ mode: "open" }).appendChild(Object.assign(d.createElement("slot"), { name: "x" }));
  assert.equal(canHold(named), false, "an open root with a named slot only does not");
});

test("701: fullscreenTarget looks through open shadow roots to the real element", async () => {
  const { p } = await open();
  const d = p.doc;
  const comp = d.createElement("div");
  const inner = d.createElement("div");
  const root = comp.attachShadow({ mode: "open" });
  root.appendChild(inner);
  d.body.appendChild(comp);
  const fake = { fullscreenElement: comp } as unknown as Document;
  Object.defineProperty(root, "fullscreenElement", { configurable: true, get: () => inner });
  assert.equal(fullscreenTarget(fake), inner);
  assert.equal(fullscreenTarget({ webkitFullscreenElement: comp } as unknown as Document), inner, "the prefixed property too");
  assert.equal(fullscreenTarget({ fullscreenElement: null } as unknown as Document), null);
  const gone = d.createElement("div");
  assert.equal(fullscreenTarget({ fullscreenElement: gone } as unknown as Document), null, "not in the document");
});

test("701: the guard accepts the fullscreen element as parent only while it is the page's fullscreen element", async () => {
  const { p } = await open("classic-form.html", twoForms);
  const second = p.doc.querySelector("#second")!;
  const other = p.doc.createElement("div");
  p.doc.body.appendChild(other);
  await fullscreen(second);
  assert.equal(drawnForUser(p.host, null, second), true);
  assert.equal(drawnForUser(p.host, null, null), false, "not told: refused");
  // The page moves the host into an element of its own and claims it as the fullscreen element: no.
  other.appendChild(p.host);
  assert.equal(drawnForUser(p.host, null, other), false);
  assert.equal(drawnForUser(p.host, null, second), false, "not the parent");
  // The page leaves fullscreen but the host is still inside the old element: refused (and the click puts it back).
  second.appendChild(p.host);
  await exitFullscreen(p);
  assert.equal(p.host.parentNode, p.doc.documentElement);
  second.appendChild(p.host);
  assert.equal(drawnForUser(p.host, null, second), false, "no longer fullscreen");
});

test("701: a fullscreen element removed from the page while fullscreen: the host comes back under <html>", async () => {
  const { p } = await open("classic-form.html", twoForms);
  const second = p.doc.querySelector("#second")!;
  await fullscreen(second);
  assert.equal(p.host.parentNode, second);
  second.remove();
  await until(() => p.host.parentNode === p.doc.documentElement, "back under <html>");
  assert.equal(p.host.matches(":popover-open"), true);
});

test("701: fullscreen and a modal dialog open together: the dialog wins (question 740); one inside the other: the inner", async () => {
  const { p, tl } = await open("classic-form.html", (win) => {
    twoForms(win);
    const doc = win.document;
    const dialog = doc.createElement("dialog");
    dialog.id = "dlg";
    const inside = doc.createElement("div");
    inside.id = "inside";
    inside.appendChild(doc.querySelector("#login2")!);
    dialog.appendChild(inside);
    doc.body.appendChild(dialog);
  });
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  const inside = p.doc.querySelector("#inside")!;
  const second = p.doc.querySelector("#second")!;
  // The dialog is open, the fullscreen element is elsewhere (an unrelated one): the dialog, as before.
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside the dialog");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  await fullscreen(second);
  assert.equal(p.host.parentNode, dialog);
  assert.equal(p.controller.overlay.layer!.scope, dialog);
  assert.deepEqual(ids(p), ["u2", "p2"]);
  assert.equal(top(tl), p.host);
  await exitFullscreen(p);
  // A part of the dialog in fullscreen: the host goes into it, only its icons stay.
  await fullscreen(inside);
  assert.equal(p.host.parentNode, inside);
  assert.equal(p.controller.overlay.layer!.scope, inside);
  assert.equal(p.controller.overlay.layer!.modal, null);
  assert.deepEqual(ids(p), ["u2", "p2"]);
  assert.equal(drawnForUser(p.host, p.controller.overlay.layer!.modal, p.controller.overlay.layer!.fullscreen), true);
  await exitFullscreen(p);
  assert.equal(p.host.parentNode, dialog, "back in the dialog");
  // The dialog itself in fullscreen: the dialog.
  await fullscreen(dialog);
  assert.equal(p.host.parentNode, dialog);
  // A dialog opened inside a fullscreen element: the dialog.
  await exitFullscreen(p);
  dialog.close();
  await until(() => p.host.parentNode === p.doc.documentElement, "closed");
  await fullscreen(p.doc.documentElement);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "dialog opened over fullscreen");
});

test("701: a video in fullscreen inside a modal dialog: no overlay (the dialog's fields are outside the video)", async () => {
  const { p } = await open("classic-form.html", pageAndDialog);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  const video = p.doc.createElement("video");
  dialog.appendChild(video);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  await fullscreen(video);
  assert.equal(p.controller.overlay.layer!.blocked, true);
  assert.deepEqual(shown(p), [false, false, false, false]);
  await exitFullscreen(p);
  assert.equal(p.controller.overlay.layer!.blocked, false);
  assert.deepEqual(ids(p), ["u2", "p2"]);
});

test("701: a fill from the popup during fullscreen takes the group inside the fullscreen element", async () => {
  const { p } = await open("classic-form.html", twoForms);
  await fullscreen(p.doc.querySelector("#second")!);
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "ok" });
  assert.equal(filled(p, "#u2") && filled(p, "#p2"), true);
  assert.equal(filled(p, "#u") || filled(p, "#p"), false);
});

test("EXT-D15.6: an inert focused field outside an open modal dialog is ignored by popup fill", async () => {
  const { p } = await open("classic-form.html", pageAndDialog);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  p.field("#u").focus();
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  // Even if jsdom leaves activeElement on the inert #u outside the dialog, fill must target #u2/#p2 inside the dialog.
  assert.equal(p.doc.activeElement, p.field("#u"));
  assert.deepEqual(await p.controller.onCommand({ kind: "aegis.fill", entry: ENTRY }), { state: "ok" });
  assert.equal(filled(p, "#u2") && filled(p, "#p2"), true, "dialog fields filled");
  assert.equal(filled(p, "#u") || filled(p, "#p"), false, "inert focused field outside dialog not filled");
});
