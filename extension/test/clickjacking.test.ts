// Step 6.8: the page cannot make the icon, the menu or the bar see-through and have the user click them
// unseen (DOM-based extension clickjacking), and cannot hide them by moving their host into its own
// elements. Also the sender check of `aegis.ping` (only the extension's own pages).

import assert from "node:assert/strict";
import { test } from "node:test";

import { fromExtensionPage } from "../src/popup-service.ts";
import { drawnForUser } from "../src/ui/guard.ts";
import { Browser, TWO, sleep, until } from "./ui-harness.ts";

test("the guard: a host under <html> with nothing see-through is drawn", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  assert.equal(drawnForUser(p.host), true);
});

for (const [what, apply] of [
  ["opacity on <html>", (html: HTMLElement) => (html.style.opacity = "0")],
  ["a small opacity on <html>", (html: HTMLElement) => (html.style.opacity = "0.01")],
  ["filter: opacity() on <html>", (html: HTMLElement) => (html.style.filter = "opacity(0)")],
  ["filter: opacity() in % on <html>", (html: HTMLElement) => (html.style.filter = "grayscale(1) opacity(10%)")],
  ["a mask on <html>", (html: HTMLElement) => html.style.setProperty("mask-image", "linear-gradient(transparent, transparent)")],
] as const) {
  test(`the guard: ${what} makes the overlay not drawn`, async () => {
    const b = new Browser();
    const p = await b.open("classic-form.html");
    apply(p.doc.documentElement);
    assert.equal(drawnForUser(p.host), false);
  });
}

test("the guard: a filter that keeps the overlay visible (grayscale, invert, Dark Reader, mild blur) does not count", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  for (const ok of [
    "grayscale(1) invert(0.9) opacity(1)",
    "invert(100%) hue-rotate(180deg) brightness(95%) contrast(90%)",
    "blur(2px)",
    "blur(5px)",
    "url(#dark-reader-filter)",
  ]) {
    p.doc.documentElement.style.filter = ok;
    assert.equal(drawnForUser(p.host), true, ok);
  }
});

test("EXT-D15.7: obscuring filters (brightness(0), contrast(0), blur(>5px)) make the overlay not drawn", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  for (const bad of ["brightness(0)", "brightness(0%)", "brightness(0.01)", "contrast(0)", "contrast(0%)", "blur(6px)", "blur(12px)", "blur(1rem)"]) {
    p.doc.documentElement.style.filter = bad;
    assert.equal(drawnForUser(p.host), false, bad);
  }
});

test("an invisible icon does nothing when clicked: no menu, no request, nothing filled", async () => {
  const b = new Browser();
  b.state.logins = [TWO[0]!];
  const p = await b.open("classic-form.html");
  p.doc.documentElement.style.opacity = "0";
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.deepEqual(p.sent.filter((m) => m.kind === "aegis.logins" || m.kind === "aegis.credentials"), []);
  assert.equal(p.field("#u").value, "");
  assert.equal(p.field("#p").value, "");

  // Visible again: the same click works (one login fills at once).
  p.doc.documentElement.style.opacity = "";
  await until(() => p.icons.length === 2, "icons visible again");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.field("#p").value !== "", "filled");
});

test("a menu made see-through after it opened: neither a click nor Enter chooses a login", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  p.doc.documentElement.style.filter = "opacity(0)";
  p.click(p.items[0]!);
  p.key(p.field("#u"), "Enter");
  await sleep(50);
  assert.deepEqual(p.sent.filter((m) => m.kind === "aegis.credentials"), []);
  assert.equal(p.field("#p").value, "");

  p.doc.documentElement.style.filter = "";
  p.click(p.items[1]!);
  await until(() => p.field("#p").value !== "", "filled once visible");
});

test("a host moved by the page into a see-through element of its own is ignored, then put back under <html>", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  const trap = p.doc.createElement("div");
  trap.style.opacity = "0";
  p.doc.body.appendChild(trap);
  trap.appendChild(p.host);
  assert.equal(drawnForUser(p.host), false);
  p.click(p.iconOf(p.field("#u")));
  await sleep(50);
  assert.equal(p.menu, null);
  assert.equal(p.host.parentElement, p.doc.documentElement, "back where it belongs");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
});

test("the bar's Save does nothing while the page makes the bar see-through", async () => {
  const b = new Browser();
  const a = await b.open("classic-form.html");
  a.type("#u", "carol@new.test");
  a.type("#p", "pw-carol");
  a.submit("#login");
  await until(() => a.replies.length >= a.sent.length && a.sent.some((m) => m.kind === "aegis.capture"), "capture answered");
  const next = await b.open("welcome.html");
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  next.doc.documentElement.style.opacity = "0.2";
  next.click(next.barButton(/^Save$/));
  await sleep(50);
  assert.equal(b.state.stored.length, 0, "nothing saved");
  next.doc.documentElement.style.opacity = "";
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved once visible");
});

test("aegis.ping and the popup's requests are served only to the extension's own pages", () => {
  const id = "ext";
  const origin = "chrome-extension://ext/";
  assert.equal(fromExtensionPage({ id, url: "chrome-extension://ext/popup.html" }, id, origin), true);
  // A content script always has a tab, whatever URL it claims.
  assert.equal(fromExtensionPage({ id, url: "chrome-extension://ext/popup.html", tab: { id: 3 } }, id, origin), false);
  assert.equal(fromExtensionPage({ id, url: "https://example.test/", tab: { id: 3 } }, id, origin), false);
  assert.equal(fromExtensionPage({ id: "other", url: "chrome-extension://other/popup.html" }, id, origin), false);
  assert.equal(fromExtensionPage({ id, url: "chrome-extension://extra/popup.html" }, id, origin), false);
  assert.equal(fromExtensionPage({ id }, id, origin), false);
});
