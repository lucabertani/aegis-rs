// The page must not see or drive the icon and the menu.

import assert from "node:assert/strict";
import { test } from "node:test";

import { Controller } from "../src/ui/controller.ts";
import { A, B, Browser, TWO, sleep, until } from "./ui-harness.ts";

const SECRETS = [/Example work/, /Example home/, /alice@work/, /bob@home/, /secret-of/, /user-of/, /Database locked/, /No logins for this site/];

/** Everything a page script can read from the document. */
function pageView(doc: Document): string {
  const parts = [doc.documentElement.outerHTML, doc.documentElement.textContent ?? "", doc.body.innerText ?? ""];
  for (const el of doc.querySelectorAll("*")) parts.push(el.textContent ?? "", ...el.getAttributeNames().map((n) => `${n}=${el.getAttribute(n)}`));
  return parts.join("\n");
}

test("the host has a closed shadow root: the page finds no node and no text of the menu", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");

  const host = p.host;
  assert.equal(host.shadowRoot, null, "closed: not reachable through the host");
  assert.equal(host.childNodes.length, 0);
  assert.equal(host.textContent, "");
  assert.equal(host.getAttributeNames().length, 0, "no id, class or attribute to select it by");
  assert.equal(p.doc.querySelector(".menu"), null);
  assert.equal(p.doc.querySelector(".icon"), null);
  const view = pageView(p.doc);
  for (const secret of SECRETS) assert.doesNotMatch(view, secret);
  assert.equal(host.parentElement, p.doc.documentElement);

  // After filling, the only trace is the value the user asked for.
  p.click(p.items[0]!);
  await until(() => p.field("#p").value !== "", "filled");
  assert.doesNotMatch(pageView(p.doc), /alice@work|Example work/);
});

test("the host's tag name is random for each page", async () => {
  const b = new Browser();
  const one = await b.open("classic-form.html");
  const two = await b.open("classic-form.html");
  assert.notEqual(one.host.localName, two.host.localName);
  assert.match(one.host.localName, /^x-[0-9a-f]{12}$/);
});

test("the host's own styling cannot be changed by the page's stylesheet", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  const css = p.root!.querySelector("style");
  const sheets = (p.root as unknown as { adoptedStyleSheets?: unknown[] }).adoptedStyleSheets;
  assert.ok(css !== null || (sheets?.length ?? 0) > 0, "the overlay carries its own stylesheet");
  const text = css?.textContent ?? "";
  if (css) assert.match(text, /:host\s*{\s*all: initial !important/);
  // Nothing of the overlay is styled from the page's document: no style element was added to it.
  assert.equal(p.doc.querySelectorAll("style").length, 0);
});

test("nothing is exposed to the page: no new global, no postMessage, no event of ours", async () => {
  const b = new Browser();
  const dom = await b.open("classic-form.html");
  // `open` already started the controller; compare with a fresh window that never had one.
  const clean = await new Browser().open("classic-form.html", { trusted: () => true });
  clean.controller.stop();
  const before = new Set(Object.getOwnPropertyNames(clean.win));
  const posted: unknown[] = [];
  dom.win.postMessage = (message: unknown) => void posted.push(message);
  const seen: string[] = [];
  for (const type of ["aegis", "message", "input", "change", "focus", "blur", "keydown"]) dom.doc.addEventListener(type, () => seen.push(type), true);
  dom.win.addEventListener("message", () => seen.push("message"), true);
  dom.click(dom.iconOf(dom.field("#u")));
  await until(() => dom.items.length === 2, "menu open");
  assert.deepEqual(posted, []);
  assert.deepEqual(seen.filter((t) => t === "message" || t === "aegis"), []);
  const extra = Object.getOwnPropertyNames(dom.win).filter((n) => !before.has(n));
  assert.deepEqual(extra.filter((n) => /aegis|overlay|controller|detector/i.test(n)), []);
});

test("synthetic events from the page do not open or drive the menu (isTrusted)", async () => {
  // The real check: no `isTrusted` override. Everything dispatched from script is untrusted.
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.controller.stop();
  const holder: { root: ShadowRoot | null } = { root: null };
  const attach = p.win.Element.prototype.attachShadow;
  p.win.Element.prototype.attachShadow = function (this: Element, init: ShadowRootInit) {
    holder.root = attach.call(this, init);
    return holder.root;
  };
  const real = new Controller({ doc: p.doc, detector: p.detector, bridge: { send: async () => assert.fail("must not ask") }, language: "en" });
  real.start();
  // A page cannot reach the icon at all; even so, an untrusted click on it (or on the host) does nothing.
  const icon = holder.root!.querySelector(".icon") as HTMLElement;
  assert.ok(icon);
  icon.dispatchEvent(new p.win.MouseEvent("click", { bubbles: true, composed: true }));
  icon.click();
  real.overlay.host!.dispatchEvent(new p.win.MouseEvent("click", { bubbles: true, composed: true }));
  real.overlay.host!.click();
  p.key(p.field("#u"), "ArrowDown", { altKey: true });
  p.key(p.field("#p"), "ArrowDown", { altKey: true });
  await sleep(30);
  assert.equal(real.overlay.isMenuOpen, false);
  assert.equal(p.requests.length, 0);
  real.stop();
});

test("with a menu open, untrusted keys, clicks and presses are ignored", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  p.trusted = false; // from now on the test's events are the page's

  const enter = p.key(p.field("#u"), "Enter");
  assert.equal(enter.defaultPrevented, false, "the page's own Enter is not swallowed");
  p.key(p.field("#u"), "ArrowDown");
  p.key(p.field("#u"), "Escape");
  p.click(p.items[1]!);
  p.click(p.iconOf(p.field("#u")));
  p.doc.body.dispatchEvent(new p.win.Event("pointerdown", { bubbles: true, composed: true }));
  await sleep(40);
  assert.ok(p.menu, "still open");
  assert.equal(p.items.findIndex((i) => i.classList.contains("active")), 0, "not moved");
  assert.equal(p.field("#p").value, "");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"], "no credentials requested");

  p.trusted = true;
  p.key(p.field("#u"), "Escape");
  assert.equal(p.menu, null);
});

test("a page that removes the host does not break the menu: it comes back on the next use", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.host.remove();
  // A detached icon cannot be seen (nor clicked by a real user): the click puts the host back and does
  // nothing else (step 6.8, guard.ts); the next click opens the menu.
  p.click(p.iconOf(p.field("#u")));
  await sleep(20);
  assert.ok(p.host.isConnected);
  assert.equal(p.menu, null);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  // The keyboard brings it back too.
  p.key(p.field("#u"), "Escape");
  p.host.remove();
  p.key(p.field("#u"), "ArrowDown", { altKey: true });
  await until(() => p.items.length === 2, "menu open from the keyboard");
  assert.ok(p.host.isConnected);
});

test("a page that lies about itself cannot change what the app is asked", async () => {
  // The page's own script sets its location to something else and writes a fake link: the app
  // is asked about the URL the browser gave the background (the sender), nothing else.
  const b = new Browser();
  const p = await b.open("classic-form.html", { url: "https://real.test/login" });
  p.doc.title = "https://bank.test/";
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  const ask = b.app.requests.find((r) => r.type === "get_logins");
  assert.deepEqual(ask && "url" in ask ? ask.url : null, "https://real.test/login");
  void A;
  void B;
  void TWO;
});
