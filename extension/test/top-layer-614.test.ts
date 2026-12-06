// Step 6.14 (D112/663, 664, 666): the guard acts only while the host is in the top layer, and the host is shown
// again at once when the page closes it; a modal `<dialog>` in one of the page's shadow roots (found through the
// fields' flat-tree ancestors) takes the host; with a modal dialog open only the icons of the fields inside it
// are drawn. jsdom has no top layer: test/top-layer-stub.ts stands in for it; the real browsers are in browser-check/.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { JSDOM } from "jsdom";

import { ProposalBar } from "../src/ui/bar.ts";
import { drawnForUser, flatParent } from "../src/ui/guard.ts";
import { within } from "../src/ui/layer.ts";
import { stringsFor } from "../src/ui/strings.ts";
import { Browser, sleep, until, type Page } from "./ui-harness.ts";
import { installTopLayer, type TopLayer } from "./top-layer-stub.ts";

type Win = JSDOM["window"];

async function open(page = "classic-form.html", b = new Browser(), before?: (win: Win) => void): Promise<{ b: Browser; p: Page; tl: TopLayer }> {
  let tl: TopLayer | null = null;
  const p = await b.open(page, {
    beforeStart: (win) => {
      tl = installTopLayer(win);
      before?.(win);
    },
  });
  return { b, p, tl: tl! };
}

const top = (tl: TopLayer) => tl.order[tl.order.length - 1] ?? null;
const isOurs = (el: Element) => /^x-[0-9a-f]{12}$/.test(el.localName);
const logins = (p: Page) => p.sent.filter((m) => m.kind === "aegis.logins");
const shown = (p: Page) => p.controller.overlay.iconStates.map((s) => s.shown);

/**
 * A web component of the page (created before the content script starts, so the test's spy on `attachShadow`
 * does not see it): an open shadow root with a `<dialog>`. `slotted`: the login form stays in the light DOM and is
 * slotted into the dialog; otherwise it is moved inside the shadow root.
 */
function component(win: Win, { slotted = false } = {}): void {
  const doc = win.document;
  const el = doc.createElement("div");
  el.id = "comp";
  const root = el.attachShadow({ mode: "open" });
  const dialog = doc.createElement("dialog");
  dialog.id = "sdlg";
  root.appendChild(dialog);
  const form = doc.querySelector("#login")!;
  if (slotted) {
    dialog.appendChild(doc.createElement("slot"));
    el.appendChild(form);
  } else dialog.appendChild(form);
  doc.body.appendChild(el);
}
const shadowDialog = (p: Page) => p.doc.querySelector("#comp")!.shadowRoot!.querySelector("dialog")!;
const shadowField = (p: Page, sel: string) => p.doc.querySelector("#comp")!.shadowRoot!.querySelector(sel) as HTMLInputElement;

/** The icon of `field` (icons are in field order, as iconStates). */
function iconFor(p: Page, field: Element): Element {
  const i = p.controller.overlay.iconStates.findIndex((s) => s.field === field);
  const icon = p.icons[i];
  if (!icon) throw new Error("no icon for that field");
  return icon;
}

// --- 666: the guard needs the top layer; the host comes back at once ---

test("666: the guard refuses a host that is not in the top layer (where the Popover API exists)", async () => {
  const { p, tl } = await open();
  assert.equal(drawnForUser(p.host), true);
  tl.cancel = isOurs;
  (p.host as unknown as { hidePopover(): void }).hidePopover();
  assert.equal(p.host.matches(":popover-open"), false, "re-show cancelled by the page");
  assert.equal(p.host.parentNode, p.doc.documentElement, "still under <html>, opaque");
  assert.equal(drawnForUser(p.host), false);
});

test("666: the page hides our popover and cancels the re-show: a click (under a decoy) does nothing, and the host is shown again", async () => {
  const { p, tl } = await open();
  tl.cancel = isOurs;
  (p.host as unknown as { hidePopover(): void }).hidePopover();
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.deepEqual(logins(p), [], "nothing asked of the background");
  tl.cancel = null;
  p.click(p.iconOf(p.field("#u")));
  await sleep(30);
  assert.equal(p.menu, null, "the click that found it closed is ignored");
  assert.equal(top(tl), p.host, "... but put it back on top");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("666: a toggle 'closed' of our host that we did not ask for shows it again at once; our own moves do not count", async () => {
  const { p, tl } = await open();
  const before = tl.shows(p.host);
  (p.host as unknown as { hidePopover(): void }).hidePopover();
  assert.equal(top(tl), p.host);
  assert.equal(tl.shows(p.host), before + 1, "one re-show");
  // Our own move into a modal dialog (hide, move, show) is one show, not two.
  const dialog = p.doc.createElement("dialog");
  p.doc.body.appendChild(dialog);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside the dialog");
  assert.equal(tl.shows(p.host), before + 2);
});

test("666: the page takes the popover attribute away or makes it 'auto': put back to 'manual' and shown", async () => {
  const { p, tl } = await open();
  p.host.removeAttribute("popover"); // closes it (toggle "closed"): put back at once
  assert.equal(p.host.getAttribute("popover"), "manual");
  assert.equal(top(tl), p.host);
  p.host.setAttribute("popover", "auto");
  assert.equal(p.host.getAttribute("popover"), "manual", "an auto popover would close on a click elsewhere");
  assert.equal(top(tl), p.host);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("666: a page that keeps closing our popover gets a bounded number of re-shows, and no click acts", async () => {
  const { p, tl } = await open();
  let hides = 0;
  p.host.addEventListener("toggle", (e) => {
    if ((e as Event & { newState?: string }).newState === "open" && hides < 1000) {
      hides++;
      (p.host as unknown as { hidePopover(): void }).hidePopover();
    }
  });
  const before = tl.shows(p.host);
  (p.host as unknown as { hidePopover(): void }).hidePopover();
  const reshows = tl.shows(p.host) - before;
  assert.ok(reshows >= 1 && reshows <= 10, `re-shows: ${reshows}`);
  assert.equal(p.host.matches(":popover-open"), false);
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.deepEqual(logins(p), []);
});

test("666: the bar is shown again at once too, and its buttons do nothing while it is out of the top layer", async () => {
  const b = new Browser();
  const { p: a } = await open("classic-form.html", b);
  a.type("#u", "carol@new.test");
  a.type("#p", "pw-carol");
  a.submit("#login");
  await until(() => a.replies.length >= a.sent.length && a.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const { p: next, tl } = await open("welcome.html", b);
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  const barHost = next.barRoot!.host as HTMLElement & { hidePopover(): void };
  barHost.hidePopover();
  assert.equal(barHost.matches(":popover-open"), true, "shown again");
  tl.cancel = isOurs;
  barHost.hidePopover();
  next.click(next.barButton(/^Save$/));
  await sleep(50);
  assert.equal(b.state.stored.length, 0, "Save ignored out of the top layer");
  tl.cancel = null;
  next.click(next.barButton(/^Save$/)); // shows it again, ignored
  await sleep(30);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
});

// --- 663: a modal dialog in a shadow root of the page ---

test("663: flatParent and within cross shadow roots and slots", async () => {
  const { p } = await open("classic-form.html", new Browser(), (win) => component(win, { slotted: true }));
  const u = p.field("#u");
  const dlg = shadowDialog(p);
  assert.equal(within(u, dlg), true, "slotted into the dialog");
  const comp = p.doc.querySelector("#comp")!;
  assert.equal(flatParent(dlg), comp, "the top of a shadow root goes to its host");
  assert.equal(within(dlg, p.doc.body), true);
});

test("663: a login in a modal dialog inside a shadow root: the host goes inside it, on top, and the menu fills", async () => {
  const { p, tl } = await open("classic-form.html", new Browser(), (win) => component(win));
  const dialog = shadowDialog(p);
  const u = shadowField(p, "#u");
  dialog.showModal();
  await until(() => p.controller.overlay.host?.parentNode === dialog, "host inside the shadow dialog");
  assert.equal(top(tl), p.host);
  assert.equal(p.controller.overlay.layer!.modal, dialog);
  assert.equal(drawnForUser(p.host, dialog), true);
  p.click(iconFor(p, u));
  await until(() => p.items.length === 2, "menu open");
  p.click(p.items[1]!);
  await until(() => shadowField(p, "#p").value !== "", "filled");
  dialog.close();
  await until(() => p.host.parentNode === p.doc.documentElement, "back under <html>");
  assert.equal(top(tl), p.host);
});

test("663: the shadow dialog is already open when the overlay starts: the host starts inside it", async () => {
  const { p, tl } = await open("classic-form.html", new Browser(), (win) => {
    component(win);
    win.document.querySelector("#comp")!.shadowRoot!.querySelector("dialog")!.showModal();
  });
  await until(() => p.controller.overlay.host?.parentNode === shadowDialog(p), "inside");
  assert.equal(top(tl), p.host);
});

test("663: a light-DOM login slotted into a shadow dialog: the host goes inside the dialog", async () => {
  const { p } = await open("classic-form.html", new Browser(), (win) => component(win, { slotted: true }));
  shadowDialog(p).showModal();
  await until(() => p.controller.overlay.host?.parentNode === shadowDialog(p), "inside");
  assert.deepEqual(shown(p), [true, true]);
});

test("663: the guard walks through the shadow root: a see-through component around the dialog blocks the click", async () => {
  const { p } = await open("classic-form.html", new Browser(), (win) => component(win));
  const dialog = shadowDialog(p);
  dialog.showModal();
  await until(() => p.controller.overlay.host?.parentNode === dialog, "inside");
  const comp = p.doc.querySelector("#comp") as HTMLElement;
  comp.style.opacity = "0";
  assert.equal(drawnForUser(p.host, dialog), false, "the shadow host is an ancestor");
  p.click(iconFor(p, shadowField(p, "#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  comp.style.opacity = "";
  await until(() => p.icons.length >= 2, "icons back once opaque");
  p.click(iconFor(p, shadowField(p, "#u")));
  await until(() => p.items.length === 2, "menu open once opaque");
});

test("663/665: the save bar goes into the shadow dialog the overlay found", async () => {
  const { p, tl } = await open("classic-form.html", new Browser(), (win) => {
    component(win);
    win.document.querySelector("#comp")!.shadowRoot!.querySelector("dialog")!.showModal();
  });
  await until(() => p.host.parentNode === shadowDialog(p), "overlay inside");
  let accepted = 0;
  const bar = new ProposalBar(p.doc, {
    strings: stringsFor("en"),
    isTrusted: () => true,
    handlers: { onAccept: () => void accepted++, onUnlock: () => {}, onDismiss: () => {}, onNever: () => {}, onClosed: () => {} },
  });
  bar.show({ kind: "save", host: "example.test", username: "carol", groups: [], group: null });
  assert.equal(bar.host!.parentNode, shadowDialog(p));
  assert.equal(top(tl), bar.host);
  const save = [...p.roots[p.roots.length - 1]!.querySelectorAll("button")].find((x) => x.textContent === "Save")!;
  p.click(save);
  assert.equal(accepted, 1);
  shadowDialog(p).close();
  await until(() => bar.host!.parentNode === p.doc.documentElement, "the bar back under <html>");
  bar.destroy();
});

// --- 664: only the icons of the fields inside the open modal dialog ---

/** Two logins: one in the page, one in a modal dialog (`#u2`, `#p2`). */
function twoForms(win: Win): void {
  const doc = win.document;
  const dialog = doc.createElement("dialog");
  dialog.id = "dlg";
  const form = doc.querySelector("#login")!.cloneNode(true) as HTMLFormElement;
  form.id = "login2";
  form.querySelector("#u")!.id = "u2";
  form.querySelector("#p")!.id = "p2";
  dialog.appendChild(form);
  doc.body.appendChild(dialog);
}

test("664: with a modal dialog open only the icons of its fields are drawn; all come back when it closes", async () => {
  const { p } = await open("classic-form.html", new Browser(), twoForms);
  const dialog = p.doc.querySelector("#dlg") as HTMLDialogElement;
  assert.deepEqual(shown(p), [true, true], "the dialog's fields are not shown yet: only the page's");
  dialog.showModal();
  await until(() => p.controller.overlay.iconStates.length === 4, "the dialog's fields detected");
  await until(() => p.controller.overlay.host?.parentNode === dialog, "inside");
  const states = p.controller.overlay.iconStates;
  for (const s of states) assert.equal(s.shown, within(s.field, dialog), (s.field as HTMLInputElement).id);
  assert.deepEqual(
    states.filter((s) => s.shown).map((s) => (s.field as HTMLInputElement).id),
    ["u2", "p2"],
  );
  // A hidden icon does nothing even if an event reaches it.
  p.click(iconFor(p, p.field("#u")));
  await sleep(30);
  assert.equal(p.menu, null);
  p.click(iconFor(p, p.field("#u2")));
  await until(() => p.items.length === 2, "menu on the dialog's field");
  dialog.close();
  await until(() => p.host.parentNode === p.doc.documentElement, "back");
  await until(() => p.controller.overlay.iconStates.every((s) => s.shown), "every icon drawn again");
});

test("664: the menu of a field outside a modal dialog that opens closes (and the background is told)", async () => {
  const { p } = await open();
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  const dialog = p.doc.createElement("dialog");
  p.doc.body.appendChild(dialog);
  dialog.showModal();
  await until(() => p.menu === null, "menu closed");
  await until(() => p.sent.some((m) => m.kind === "aegis.close"), "aegis.close");
  assert.deepEqual(shown(p), [false, false]);
});

test("664: a modal dialog in a shadow root: only its fields keep their icons", async () => {
  const { p } = await open("classic-form.html", new Browser(), (win) => {
    twoForms(win); // a second login, in a light dialog that stays closed
    const doc = win.document;
    doc.body.appendChild(doc.querySelector("#login2")!); // ... moved out of it, into the page
    component(win); // the first login goes into the shadow dialog
  });
  await until(() => p.controller.overlay.iconStates.length >= 2, "fields");
  const dialog = shadowDialog(p);
  dialog.showModal();
  await until(() => p.controller.overlay.host?.parentNode === dialog, "inside");
  await until(() => p.controller.overlay.iconStates.length === 4, "4 fields");
  const states = p.controller.overlay.iconStates;
  assert.deepEqual(
    states.filter((s) => s.shown).map((s) => (s.field as HTMLInputElement).id),
    ["u", "p"],
  );
});
