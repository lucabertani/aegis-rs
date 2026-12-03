// Step 8.2 (D102/533): "Never for this site". The bar's button, the list kept by the background (IndexedDB, not
// storage.local), the proposals that stop, and the popup that lists the sites and takes one off.

import assert from "node:assert/strict";
import { test } from "node:test";

import { MAX_NEVER, NEVER_RECORD, isSite, keyStoreNever } from "../src/never.ts";
import { DB_NAME, STORE, indexedDbStore } from "../src/pairing-store.ts";
import { parsePopupRequest } from "../src/popup-protocol.ts";
import { FakeIdb } from "./fake-idb.ts";
import { Browser, EXTENSION_ID, POPUP_URL, sleep, until, type Page } from "./ui-harness.ts";

const captures = (p: Page) => p.sent.filter((m) => m.kind === "aegis.capture");

async function submit(b: Browser, user: string, password: string, url?: string): Promise<Page> {
  const p = await b.open("classic-form.html", url ? { url } : {});
  p.type("#u", user);
  p.type("#p", password);
  p.submit("#login");
  await until(() => p.replies.length >= p.sent.length && captures(p).length >= 1, "capture answered");
  return p;
}

async function barAfterLogin(b: Browser, user = "carol@new.test", url?: string): Promise<Page> {
  await submit(b, user, "pw-never", url);
  const next = await b.open("welcome.html", url ? { url } : {});
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  return next;
}

test("a page that loads while the list of sites is still being read still gets the bar (the proposal is registered before anything is awaited)", async () => {
  const b = new Browser({ paired: true });
  const has = b.never.has.bind(b.never);
  b.never.has = async (site: string) => {
    await sleep(120);
    return has(site);
  };
  const p = await b.open("classic-form.html");
  p.type("#u", "erin@new.test");
  p.type("#p", "pw-early-load");
  p.submit("#login");
  await until(() => captures(p).length >= 1, "capture sent");
  await sleep(20);
  const next = await b.open("welcome.html");
  b.tabLoaded(); // reported by the browser within milliseconds of the submission, before the capture is answered
  await until(() => next.bar !== null, "the bar", 3000);
});

test("the list: only valid hosts, sorted, no duplicates, a bounded size", async () => {
  const idb = new FakeIdb();
  const never = keyStoreNever(indexedDbStore(idb.asFactory(), NEVER_RECORD));
  assert.deepEqual(await never.list(), []);
  assert.equal(await never.add("b.test"), true);
  assert.equal(await never.add("a.test:8443"), true);
  assert.equal(await never.add("b.test"), true);
  assert.equal(await never.add("https://evil.test/path"), false);
  assert.equal(await never.add("User@a.test"), false);
  assert.equal(await never.add("A.TEST"), false, "not the form URL.host gives");
  assert.equal(await never.add(""), false);
  assert.deepEqual(await never.list(), ["a.test:8443", "b.test"]);
  assert.equal(await never.has("b.test"), true);
  assert.equal(await never.has("c.test"), false);
  // Kept in the extension's IndexedDB (a new background reads it), as host names only.
  assert.deepEqual(idb.peek(DB_NAME, STORE, NEVER_RECORD), ["a.test:8443", "b.test"]);
  assert.deepEqual(await keyStoreNever(indexedDbStore(idb.asFactory(), NEVER_RECORD)).list(), ["a.test:8443", "b.test"]);
  await never.remove("b.test");
  await never.remove("absent.test");
  assert.deepEqual(await never.list(), ["a.test:8443"]);
  assert.ok(isSite("xn--e1afmkfd.test") && !isSite("a b.test") && !isSite(5));
});

test("the list is bounded: when full, a new site is refused and the bar asks again", async () => {
  const never = keyStoreNever(indexedDbStore(new FakeIdb().asFactory(), NEVER_RECORD));
  for (let i = 0; i < MAX_NEVER; i++) assert.equal(await never.add(`s${i}.test`), true);
  assert.equal(await never.add("one-more.test"), false);
  assert.equal(await never.add("s0.test"), true, "a site already there is still fine");
  assert.equal((await never.list()).length, MAX_NEVER);
});

test("a storage that fails reads as an empty list: the bar asks as usual", async () => {
  const idb = new FakeIdb();
  const never = keyStoreNever(indexedDbStore(idb.asFactory(), NEVER_RECORD));
  await never.add("a.test");
  idb.failReads = true;
  assert.deepEqual(await never.list(), []);
  assert.equal(await never.has("a.test"), false);
});

test("\"Never for this site\": the proposal and its password are dropped, and the site is put on the list", async () => {
  const b = new Browser();
  const next = await barAfterLogin(b);
  assert.match(next.barText, /Save this login in Aegis\?/);
  next.click(next.barButton(/^Never for this site$/));
  await until(() => next.bar === null, "closed");
  await until(() => b.gateway.proposals.held === 0, "password dropped");
  assert.deepEqual(await b.never.list(), ["example.test"]);
  assert.deepEqual(b.state.stored, [], "nothing saved");
  b.tabLoaded();
  await sleep(30);
  assert.equal((await b.open("welcome.html")).bar, null, "a later page load brings nothing back");
});

test("after \"Never\": a new submission on the site is not held, the app is not asked, no bar", async () => {
  const b = new Browser();
  await b.never.add("example.test");
  const p = await submit(b, "carol@new.test", "pw-silent");
  assert.equal(b.gateway.proposals.held, 0);
  assert.deepEqual(b.app.requests, [], "not even get_logins");
  assert.deepEqual(p.replies.at(-1), { state: "ok", pending: false });
  const next = await b.open("welcome.html");
  b.tabLoaded();
  await sleep(40);
  assert.equal(next.bar, null);
});

test("\"Never\" is for one site: another host (and another port) still gets the bar", async () => {
  const b = new Browser();
  await b.never.add("example.test");
  const other = await barAfterLogin(b, "carol@new.test", "https://other.test/classic-form.html");
  assert.match(other.barText, /carol@new\.test on other\.test/);
  other.click(other.barButton(/^Not now$/));
  await until(() => other.bar === null, "closed");
  const port = await barAfterLogin(b, "dave@new.test", "https://example.test:8443/classic-form.html");
  assert.match(port.barText, /dave@new\.test on example\.test/);
  port.click(port.barButton(/^Never for this site$/));
  await until(() => port.bar === null, "closed");
  assert.deepEqual(await b.never.list(), ["example.test", "example.test:8443"]);
});

test("the update bar has the button too, and it also stops further updates", async () => {
  const b = new Browser();
  let p = await b.open("classic-form.html");
  p.type("#u", "alice@work.test");
  p.type("#p", "another-password");
  p.submit("#login");
  await until(() => p.replies.length >= p.sent.length && captures(p).length >= 1, "capture answered");
  const next = await b.open("welcome.html");
  b.tabLoaded();
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password/);
  next.click(next.barButton(/^Never for this site$/));
  await until(() => next.bar === null, "closed");
  assert.deepEqual(await b.never.list(), ["example.test"]);
  p = await submit(b, "alice@work.test", "yet-another");
  assert.equal(b.gateway.proposals.held, 0);
});

test("the popup lists the sites, in every state, and a click on Remove takes the site off", async () => {
  const b = new Browser({ paired: true });
  await b.never.add("shop.test");
  await b.never.add("example.test:8443");
  await b.open("classic-form.html", { url: "https://example.test/login" });
  const popup = await b.openPopup();
  assert.equal(popup.state, "logins");
  const items = [...popup.doc.querySelectorAll(".never-list li")].map((li) => li.textContent);
  assert.deepEqual(items, ["example.test:8443Remove", "shop.testRemove"]);
  assert.match(popup.text, /Never for this site/);
  popup.button(/^Remove$/).click();
  await until(() => popup.doc.querySelectorAll(".never-list li").length === 1, "one removed");
  assert.deepEqual(await b.never.list(), ["shop.test"]);
  assert.equal(popup.state, "logins", "the rest of the popup is as it was");
  const last = popup.doc.querySelector<HTMLButtonElement>("button.never-remove")!;
  assert.equal(last.getAttribute("aria-label"), "Remove shop.test from the list");
  last.click();
  await until(() => popup.doc.querySelector(".never")?.hasAttribute("hidden") === true, "list hidden when empty");
  assert.deepEqual(await b.never.list(), []);
});

test("the list shows (and can be changed) while the app is off or the database is locked", async () => {
  const b = new Browser({ paired: true });
  await b.never.add("shop.test");
  b.state.off = true;
  const off = await b.openPopup();
  assert.equal(off.state, "app_unavailable");
  assert.match(off.text, /shop\.test/);
  off.button(/^Remove$/).click();
  for (let i = 0; i < 100 && (await b.never.list()).length > 0; i++) await sleep(10);
  assert.deepEqual(await b.never.list(), []);
});

test("in Italian", async () => {
  const b = new Browser({ paired: true });
  await b.never.add("shop.test");
  await b.open("classic-form.html");
  const popup = await b.openPopup({ language: "it" });
  assert.match(popup.text, /Mai per questo sito/);
  assert.equal(popup.button(/^Togli$/).getAttribute("aria-label"), "Togli shop.test dall'elenco");
  const next = await barAfterLogin(new Browser());
  assert.ok(next.barButton(/^Never for this site$/));
});

test("only the popup can remove a site: not a content script, not a page, and nothing malformed", async () => {
  const b = new Browser({ paired: true });
  await b.never.add("shop.test");
  const message = { kind: "aegis.popup.never_remove", site: "shop.test" };
  assert.equal(await b.popup.handle(message, { id: EXTENSION_ID, url: "https://shop.test/", tab: { id: 1 } }), null);
  assert.equal(await b.popup.handle(message, { id: EXTENSION_ID, url: "https://shop.test/" }), null);
  assert.equal(await b.popup.handle(message, { id: "other", url: POPUP_URL }), null);
  assert.equal(parsePopupRequest({ kind: "aegis.popup.never_remove", site: "https://shop.test/" }), null);
  assert.equal(parsePopupRequest({ kind: "aegis.popup.never_remove" }), null);
  assert.deepEqual(await b.never.list(), ["shop.test"]);
  assert.deepEqual(await b.popup.handle(message, { id: EXTENSION_ID, url: POPUP_URL }), { never: [] });
});

test("a content script cannot answer \"never\" for another tab's proposal, and the answer needs a proposal", async () => {
  const b = new Browser();
  await b.open("classic-form.html");
  const reply = await b.gateway.handle({ kind: "aegis.answer", answer: "never", entry: null }, { id: EXTENSION_ID, url: "https://example.test/", frameId: 0, tab: { id: 1 } });
  assert.deepEqual(reply, { state: "gone" });
  assert.deepEqual(await b.never.list(), []);
});
