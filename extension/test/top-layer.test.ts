// Step 6.13 (D111/630-631): the host of the overlay and of the bar in the top layer (`popover="manual"`), put
// back on top when the page opens a popover of its own, and moved INSIDE the page's open modal `<dialog>`
// (and back under <html> when it closes). The guard accepts that dialog as the host's parent, and only it.
// jsdom has no top layer: test/top-layer-stub.ts stands in for it; the real browsers are in browser-check/.

import assert from "node:assert/strict";
import { test } from "node:test";

import { drawnForUser, isOpenModal } from "../src/ui/guard.ts";
import { Browser, sleep, until, type Page } from "./ui-harness.ts";
import { installTopLayer, type TopLayer } from "./top-layer-stub.ts";

async function open(page = "classic-form.html", b = new Browser()): Promise<{ b: Browser; p: Page; tl: TopLayer }> {
  let tl: TopLayer | null = null;
  const p = await b.open(page, { beforeStart: (win) => (tl = installTopLayer(win)) });
  return { b, p, tl: tl! };
}

const top = (tl: TopLayer) => tl.order[tl.order.length - 1] ?? null;

/** Puts the page's login form inside a new `<dialog>` and returns the dialog (not open yet). */
function loginInDialog(p: Page): HTMLDialogElement {
  const dialog = p.doc.createElement("dialog");
  dialog.id = "dlg";
  dialog.appendChild(p.doc.querySelector("#login")!);
  p.doc.body.appendChild(dialog);
  return dialog;
}

test("the host is a manual popover, shown in the top layer once there are icons; out of it when they go", async () => {
  const { p, tl } = await open();
  assert.equal(p.host.getAttribute("popover"), "manual");
  assert.deepEqual(
    [...p.host.attributes].map((a) => a.name),
    ["popover"],
    "nothing else on the element the page can see",
  );
  assert.equal(p.host.parentNode, p.doc.documentElement);
  assert.equal(p.controller.overlay.layer!.onTop, true);
  assert.equal(top(tl), p.host);
  p.doc.querySelector("#login")!.remove();
  await until(() => !p.host.isConnected, "host removed with the last icon");
  assert.equal(tl.order.includes(p.host), false);
});

test("without the Popover API the host stays as before 6.13: no attribute, under <html>, the menu works", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  assert.equal(p.host.hasAttribute("popover"), false);
  assert.equal(p.host.parentNode, p.doc.documentElement);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("a popover the page opens after ours: ours is shown again above it; a closing one changes nothing", async () => {
  const { p, tl } = await open();
  const pop = p.doc.createElement("div");
  pop.setAttribute("popover", "auto");
  p.doc.body.appendChild(pop);
  const before = tl.shows(p.host);
  (pop as unknown as { showPopover(): void }).showPopover();
  assert.equal(top(tl), p.host, "back on top");
  assert.equal(tl.shows(p.host), before + 1);
  (pop as unknown as { hidePopover(): void }).hidePopover();
  assert.equal(tl.shows(p.host), before + 1, "no re-show for a closing popover");
  // Still usable.
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("the overlay and the bar do not keep raising each other (their own toggles are ignored)", async () => {
  const { b, p: a } = await open();
  a.type("#u", "carol@new.test");
  a.type("#p", "pw-carol");
  a.submit("#login");
  await until(() => a.replies.length >= a.sent.length && a.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const { p: next, tl } = await open("welcome.html", b);
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  const barHost = next.barRoot!.host;
  assert.equal(barHost.getAttribute("popover"), "manual");
  assert.equal(tl.order.includes(barHost), true, "the bar is in the top layer");
  assert.equal(tl.shows(barHost), 1, "shown once, no loop");
});

test("a modal dialog with the login: the host goes inside it, on top, and the menu fills", async () => {
  const { p, tl } = await open();
  const dialog = loginInDialog(p);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "host inside the dialog");
  assert.equal(top(tl), p.host, "above the dialog");
  assert.equal(drawnForUser(p.host, p.controller.overlay.layer!.modal), true);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  p.click(p.items[1]!);
  await until(() => p.field("#p").value !== "", "filled");
  assert.notEqual(p.field("#u").value, "");
  // Closed: back under <html>, still on top.
  dialog.close();
  await until(() => p.host.parentNode === p.doc.documentElement, "back under <html>");
  assert.equal(top(tl), p.host);
});

test("a modal dialog open before the overlay appears: the host starts inside it", async () => {
  const b = new Browser();
  let tl: TopLayer | null = null;
  const p = await b.open("classic-form.html", {
    beforeStart: (win) => {
      tl = installTopLayer(win);
      const doc = win.document;
      const d = doc.createElement("dialog");
      d.appendChild(doc.querySelector("#login")!);
      doc.body.appendChild(d);
      d.showModal();
    },
  });
  await until(() => p.host.parentElement?.localName === "dialog", "inside the open dialog");
  assert.equal(top(tl!), p.host);
});

test("any open modal dialog takes the host, even when the field is not inside it (then its icons are hidden, 664)", async () => {
  const { p } = await open();
  const dialog = p.doc.createElement("dialog");
  p.doc.body.appendChild(dialog);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "host inside the dialog");
  assert.deepEqual(
    p.controller.overlay.iconStates.map((s) => s.shown),
    [false, false],
  );
  dialog.close();
  await until(() => p.controller.overlay.iconStates.every((s) => s.shown), "icons back once it closes");
});

test("a dialog opened with show() (not modal) leaves the host under <html>", async () => {
  const { p } = await open();
  const dialog = loginInDialog(p);
  dialog.show();
  await sleep(30);
  assert.equal(isOpenModal(dialog), false);
  assert.equal(p.host.parentNode, p.doc.documentElement);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("two modal dialogs: the host follows the most recent, then goes back to the first when it closes", async () => {
  const { p, tl } = await open();
  const first = loginInDialog(p);
  first.showModal();
  await until(() => p.host.parentNode === first, "in the first");
  const second = p.doc.createElement("dialog");
  p.doc.body.appendChild(second);
  second.showModal();
  await until(() => p.host.parentNode === second, "in the second");
  assert.equal(top(tl), p.host);
  second.close();
  await until(() => p.host.parentNode === first, "back in the first");
  assert.equal(top(tl), p.host);
});

test("the open dialog removed from the page with the host inside: the host comes back under <html>", async () => {
  const { p, tl } = await open();
  const dialog = p.doc.createElement("dialog");
  p.doc.body.appendChild(dialog);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  dialog.remove();
  await until(() => p.host.parentNode === p.doc.documentElement, "back under <html>");
  assert.equal(top(tl), p.host);
});

test("the guard: the open modal dialog is a valid parent only when it is the one the overlay chose", async () => {
  const { p } = await open();
  const dialog = loginInDialog(p);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  assert.equal(drawnForUser(p.host, dialog), true);
  assert.equal(drawnForUser(p.host), false, "without naming it, only <html> counts");
  const other = p.doc.createElement("dialog");
  p.doc.body.appendChild(other);
  assert.equal(drawnForUser(p.host, other), false, "a dialog that is not the parent");
  // A closed dialog is not a valid parent any more.
  const closed = p.doc.createElement("dialog");
  p.doc.body.appendChild(closed);
  closed.appendChild(p.host);
  assert.equal(drawnForUser(p.host, closed), false);
});

test("the page moves the host into another open modal dialog: ignored, then put back in the chosen one", async () => {
  const { p } = await open();
  const older = p.doc.createElement("dialog");
  p.doc.body.appendChild(older);
  older.showModal();
  const newer = loginInDialog(p);
  newer.showModal();
  await until(() => p.host.parentNode === newer, "in the most recent");
  older.appendChild(p.host); // the page's move
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null, "the click did nothing");
  assert.deepEqual(p.sent.filter((m) => m.kind === "aegis.logins"), []);
  assert.equal(p.host.parentNode, newer, "put back");
});

test("the page moves the host into a see-through element inside the open dialog: ignored, put back", async () => {
  const { p } = await open();
  const dialog = loginInDialog(p);
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  const trap = p.doc.createElement("div");
  trap.style.opacity = "0";
  dialog.appendChild(trap);
  trap.appendChild(p.host);
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.equal(p.host.parentNode, dialog, "put back in the dialog");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open once back");
});

test("a see-through modal dialog (the page's own style): the host inside it does not act", async () => {
  const { p } = await open();
  const dialog = loginInDialog(p);
  dialog.style.opacity = "0.05";
  dialog.showModal();
  await until(() => p.host.parentNode === dialog, "inside");
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.deepEqual(p.sent.filter((m) => m.kind === "aegis.logins"), []);
  dialog.style.opacity = "";
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open once opaque");
});

test("the page cancels our popover (beforetoggle): the host stays under <html> out of the top layer, and the overlay does not act (666)", async () => {
  const b = new Browser();
  let tl: TopLayer | null = null;
  const p = await b.open("classic-form.html", {
    beforeStart: (win) => {
      tl = installTopLayer(win);
      tl.cancel = (el) => /^x-[0-9a-f]{12}$/.test(el.localName);
    },
  });
  assert.equal(p.host.parentNode, p.doc.documentElement);
  assert.equal(tl!.order.includes(p.host), false);
  p.doc.documentElement.style.opacity = "0.1";
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null, "the guard still decides");
  p.doc.documentElement.style.opacity = "";
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null, "not in the top layer: still ignored (666)");
  assert.deepEqual(p.sent.filter((m) => m.kind === "aegis.logins"), []);
  // The page stops cancelling: the next click shows the host again (and is ignored), the one after acts.
  tl!.cancel = null;
  p.click(p.iconOf(p.field("#u")));
  await sleep(30);
  assert.equal(p.menu, null);
  assert.equal(top(tl!), p.host, "shown again by the ignored click");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("the page hides our popover: it is shown again at once (666)", async () => {
  const { p, tl } = await open();
  const before = tl.shows(p.host);
  (p.host as unknown as { hidePopover(): void }).hidePopover();
  assert.equal(top(tl), p.host, "shown again on its own toggle");
  assert.equal(tl.shows(p.host), before + 1);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  assert.equal(top(tl), p.host, "back in the top layer");
});

test("the bar inside the page's open modal dialog: on top, and Save works", async () => {
  const b = new Browser();
  const { p: a } = await open("classic-form.html", b);
  a.type("#u", "carol@new.test");
  a.type("#p", "pw-carol");
  a.submit("#login");
  await until(() => a.replies.length >= a.sent.length && a.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const { p: next, tl } = await open("welcome.html", b);
  const dialog = next.doc.createElement("dialog");
  next.doc.body.appendChild(dialog);
  dialog.showModal();
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  const barHost = next.barRoot!.host;
  assert.equal(barHost.parentNode, dialog);
  assert.equal(top(tl), barHost);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
});
