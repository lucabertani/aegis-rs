// The icon and the menu in jsdom pages, against the real gateway, connection and a fake app.

import assert from "node:assert/strict";
import { test } from "node:test";

import { A, B, Browser, login, sleep, until } from "./ui-harness.ts";

const altDown = { altKey: true };

test("icons sit on the login fields and not on the distractors", async () => {
  const b = new Browser();
  const classic = await b.open("classic-form.html");
  assert.equal(classic.icons.length, 2, "username and password");
  assert.ok(classic.host.isConnected);
  assert.ok(classic.icons.every((i) => i.getAttribute("role") === "button" && i.querySelector("svg")));

  const search = await b.open("distractors-search-newsletter.html");
  assert.equal(search.icons.length, 0);
  assert.equal(search.controller.overlay.host, null, "no host element at all without login fields");

  const mixed = await b.open("distractors-passwords.html");
  const groups = mixed.detector.groups();
  // The login fields, and the new passwords of registration and change forms (the generator, D151).
  const fresh = mixed.detector.forms().reduce((n, f) => n + 1 + (f.confirm ? 1 : 0), 0);
  assert.equal(mixed.icons.length, groups.reduce((n, g) => n + (g.username ? 1 : 0) + (g.password ? 1 : 0), 0) + fresh);
  assert.equal(classic.requests.length, 0, "nothing is asked of the app until the user acts");
});

test("several logins: the menu lists title and username, the choice fills both fields", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  const events: string[] = [];
  for (const type of ["input", "change"]) p.field("#p").addEventListener(type, () => events.push(type));

  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "two items");
  assert.match(p.items[0]!.textContent!, /Example work/);
  assert.match(p.items[0]!.textContent!, /alice@work\.test/);
  assert.match(p.items[1]!.textContent!, /Example home.*bob@home\.test/);
  assert.doesNotMatch(p.menuText, /secret/);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"], "no credentials before a choice");

  p.click(p.items[1]!);
  await until(() => p.field("#p").value !== "", "filled");
  assert.equal(p.field("#u").value, `user-of-${B[0]}`);
  assert.equal(p.field("#p").value, `secret-of-${B[0]}`);
  assert.deepEqual(events, ["input", "change"]);
  assert.equal(p.menu, null, "the menu closes after filling");
  assert.equal(p.doc.activeElement, p.field("#u"), "the click on the icon focused the field, not the overlay");
});

test("D108/610: a single login that matches only by domain opens the menu with the page's host; the choice fills", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  const p = await b.open("classic-form.html", { url: "https://u123.example.test/login" });
  p.click(p.iconOf(p.field("#p")));
  await until(() => p.items.length === 1, "menu with the one login");
  assert.match(p.menuText, /Fill on u123\.example\.test\?/);
  assert.equal(p.field("#p").value, "");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"], "no credentials before the choice");
  p.click(p.items[0]!);
  await until(() => p.field("#p").value !== "", "filled after the choice");
  assert.equal(p.menu, null);

  // The keyboard does the same: Alt+ArrowDown opens the menu, it does not fill.
  const q = await b.open("classic-form.html", { url: "https://u123.example.test/login", tabId: 2 });
  q.key(q.field("#u"), "ArrowDown", { altKey: true });
  await until(() => q.items.length === 1, "menu from the key");
  assert.equal(q.field("#u").value, "");
});

test("D108/610: on an `http` page a single login, even of the same host, opens the menu with the host (and its port)", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "path")];
  const p = await b.open("classic-form.html", { url: "http://example.test:8080/login" });
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 1, "menu");
  assert.match(p.menuText, /Fill on example\.test:8080\?/);
  assert.equal(p.field("#u").value, "");
});

test("D108/610: the host above the menu is in Punycode, as the background read it from the sender's URL", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  const p = await b.open("classic-form.html", { url: "https://login.exаmple.test/" });
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 1, "menu");
  assert.match(p.menuText, /Fill on login\.xn--exmple-4nf\.test\?/);
  assert.doesNotMatch(p.menuText, /exаmple/);
});

test("D108/610: several logins show no host line; the same host on `https` still fills at once (`host` and `path`)", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "One", "a", "domain"), login(B, "Two", "b", "host")];
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu");
  assert.doesNotMatch(p.menuText, /Fill on/);
  for (const match of ["host", "path"] as const) {
    const c = new Browser();
    c.state.logins = [login(A, "Only one", "solo", match)];
    const q = await c.open("classic-form.html");
    q.click(q.iconOf(q.field("#p")));
    await until(() => q.field("#p").value !== "", `filled at once (${match})`);
    assert.equal(q.menu, null);
  }
});

test("D108/610: in Italian the host line reads `Compilare su …?`", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  const p = await b.open("classic-form.html", { url: "https://a.example.test/", language: "it-IT" });
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 1, "menu");
  assert.match(p.menuText, /Compilare su a\.example\.test\?/);
});

test("a single match: the click fills at once, with no menu", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#p")));
  await until(() => p.field("#p").value !== "", "filled");
  assert.equal(p.field("#u").value, `user-of-${A[0]}`);
  assert.equal(p.menu, null);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "get_credentials"]);
});

test("locked database: unlock is requested, the menu says so, and `unlocked` refreshes it", async () => {
  const b = new Browser();
  b.state.locked = true;
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => /Database locked/.test(p.menuText), "locked state");
  assert.match(p.menuText, /Unlock it in the Aegis app/);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "unlock"]);

  b.state.locked = false;
  await b.app.sendSealed(null, { type: "unlocked" });
  await until(() => p.items.length === 2, "menu refreshed after unlocked");
  assert.equal(p.field("#u").value, "", "nothing is filled without a new action");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "unlock", "get_logins"], "the refresh does not ask for unlock again");

  // And the other way: a `locked` event while the menu shows logins.
  b.state.locked = true;
  await b.app.sendSealed(null, { type: "locked" });
  await until(() => /Database locked/.test(p.menuText), "menu locked again");
});

test("a single login after unlocking is shown, not filled on its own", async () => {
  const b = new Browser();
  b.state.locked = true;
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => /Database locked/.test(p.menuText), "locked state");
  b.state.locked = false;
  await b.app.sendSealed(null, { type: "unlocked" });
  await until(() => p.items.length === 1, "one item listed");
  assert.equal(p.field("#p").value, "");
});

test("app not running: its own state, a new attempt on the next action, no polling", async () => {
  const b = new Browser();
  b.state.off = true;
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => /Aegis is not running/.test(p.menuText), "unavailable state");
  assert.match(p.menuText, /Start the Aegis app/);
  assert.equal(b.state.connects, 1);
  await sleep(150);
  assert.equal(b.state.connects, 1, "nothing retries by itself");

  b.state.off = false;
  p.click(p.iconOf(p.field("#u"))); // closes the menu (toggle)
  assert.equal(p.menu, null);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "found the app on the next action");
  assert.equal(b.state.connects, 2);
});

test("no matching login: a message", async () => {
  const b = new Browser();
  b.state.logins = [];
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => /No logins for this site/.test(p.menuText), "empty state");
  assert.equal(p.items.length, 0);
});

test("a failure of the app is an error state", async () => {
  const b = new Browser();
  b.state.respond = () => ({ type: "error", code: "internal" });
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => /Could not reach Aegis/.test(p.menuText), "error state");
});

test("texts follow the browser language: Italian and English", async () => {
  const b = new Browser();
  b.state.logins = [];
  const it = await b.open("classic-form.html", { language: "it-IT" });
  it.click(it.iconOf(it.field("#u")));
  await until(() => /Nessun accesso per questo sito/.test(it.menuText), "Italian text");
  assert.equal(it.icons[0]!.getAttribute("aria-label"), "Compila con Aegis");
  const en = await b.open("classic-form.html", { language: "en-GB" });
  assert.equal(en.icons[0]!.getAttribute("aria-label"), "Fill with Aegis");
  const other = await b.open("classic-form.html", { language: "de" });
  assert.equal(other.icons[0]!.getAttribute("aria-label"), "Fill with Aegis", "anything else is English");
});

test("keyboard: Alt+ArrowDown opens, arrows move, Enter chooses", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.field("#u").focus();
  const opener = p.key(p.field("#u"), "ArrowDown", altDown);
  assert.equal(opener.defaultPrevented, true);
  await until(() => p.items.length === 2, "menu open");
  const active = () => p.items.findIndex((i) => i.classList.contains("active"));
  assert.equal(active(), 0);
  assert.equal(p.key(p.field("#u"), "ArrowDown").defaultPrevented, true);
  assert.equal(active(), 1);
  p.key(p.field("#u"), "ArrowDown");
  assert.equal(active(), 0, "wraps around");
  p.key(p.field("#u"), "ArrowUp");
  assert.equal(active(), 1);
  p.key(p.field("#u"), "Home");
  assert.equal(active(), 0);
  p.key(p.field("#u"), "End");
  assert.equal(active(), 1);
  p.key(p.field("#u"), "Enter");
  await until(() => p.field("#p").value !== "", "filled by Enter");
  assert.equal(p.field("#p").value, `secret-of-${B[0]}`);
  assert.equal(p.menu, null);
});

test("keyboard: Esc and Tab close the menu; a plain ArrowDown does not open it", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  const plain = p.key(p.field("#u"), "ArrowDown");
  assert.equal(plain.defaultPrevented, false);
  assert.equal(p.menu, null);
  assert.equal(b.app.requests.length, 0);

  p.key(p.field("#u"), "ArrowDown", altDown);
  await until(() => p.items.length === 2, "menu open");
  const esc = p.key(p.field("#u"), "Escape");
  assert.equal(esc.defaultPrevented, true);
  assert.equal(p.menu, null);
  assert.equal(p.field("#u").value, "");

  p.key(p.field("#u"), "ArrowDown", altDown);
  await until(() => p.items.length === 2, "menu open again");
  const tab = p.key(p.field("#u"), "Tab");
  assert.equal(tab.defaultPrevented, false, "Tab keeps its meaning for the page");
  assert.equal(p.menu, null);
});

test("a press outside closes the menu; a press on the overlay does not", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  p.host.dispatchEvent(new p.win.Event("pointerdown", { bubbles: true, composed: true }));
  assert.ok(p.menu, "a press that goes through the host is the overlay's own");
  p.doc.body.dispatchEvent(new p.win.Event("pointerdown", { bubbles: true, composed: true }));
  assert.equal(p.menu, null);
});

test("two-step login: the first step fills only the username and the choice is kept for the second", async () => {
  const b = new Browser();
  const first = await b.open("two-step-first.html");
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length === 2, "menu on the first step");
  first.click(first.items[0]!);
  await until(() => first.field("#id").value !== "", "username filled");
  assert.equal(first.field("#id").value, `user-of-${A[0]}`);
  const credentials = first.replies.find((r) => (r as { username?: string }).username !== undefined) as Record<string, unknown>;
  assert.equal("password" in credentials, false, "the first step never receives the password");

  // The second step, in the same tab: no menu, the remembered entry fills the password.
  const second = await b.open("two-step-second.html");
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled");
  assert.equal(second.field("#pw").value, `secret-of-${A[0]}`);
  assert.equal(second.menu, null);
  const asked = b.app.requests.filter((r) => r.type === "get_credentials");
  assert.equal(asked.length, 2);
  assert.equal(second.replies.find((r) => (r as { username?: string }).username !== undefined), undefined, "the second step gets no username");

  // The choice is used once: asking again shows the menu.
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.items.length === 2, "menu the next time");
});

test("two-step login: another tab, or no remembered choice, asks with the menu", async () => {
  const b = new Browser();
  const first = await b.open("two-step-first.html", { tabId: 1 });
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length === 2, "menu");
  first.click(first.items[0]!);
  await until(() => first.field("#id").value !== "", "username filled");

  const other = await b.open("two-step-second.html", { tabId: 2 });
  other.click(other.iconOf(other.field("#pw")));
  await until(() => other.items.length === 2, "menu in the other tab");
  other.click(other.items[1]!);
  await until(() => other.field("#pw").value !== "", "password filled");
  assert.equal(other.field("#pw").value, `secret-of-${B[0]}`);

  // A remembered choice expires.
  const again = await b.open("two-step-first.html", { tabId: 3 });
  again.click(again.iconOf(again.field("#id")));
  await until(() => again.items.length === 2, "menu");
  again.click(again.items[0]!);
  await until(() => again.field("#id").value !== "", "username filled");
  b.advance(11 * 60 * 1000);
  const late = await b.open("two-step-second.html", { tabId: 3 });
  late.click(late.iconOf(late.field("#pw")));
  await until(() => late.items.length === 2, "menu after the choice expired");
});

test("a field that goes away takes its icon and menu with it", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu open");
  p.field("#login").remove();
  await until(() => p.icons.length === 0, "icons gone");
  assert.equal(p.menu, null);
});

/** The first step of a two-step login on `firstUrl` picks `A` (the username goes in), in tab 1. */
async function firstStepOn(b: Browser, firstUrl: string): Promise<void> {
  const first = await b.open("two-step-first.html", { url: firstUrl, tabId: 1 });
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length >= 1, "menu on the first step");
  first.click(first.items[0]!);
  await until(() => first.field("#id").value !== "", "username filled");
}

test("D110/621: the second step on the same host (and port) fills at once, even when the login matches only by domain", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  await firstStepOn(b, "https://u1.example.test/login");
  const second = await b.open("two-step-second.html", { url: "https://u1.example.test/password", tabId: 1 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled at once");
  assert.equal(second.menu, null);
});

test("D110/621: the second step on another host (subdomain or port) opens the menu with the host, nothing is filled", async () => {
  for (const other of ["https://u2.example.test/password", "https://u1.example.test:8443/password"]) {
    const b = new Browser();
    b.state.logins = [login(A, "Only one", "solo", "domain")];
    await firstStepOn(b, "https://u1.example.test/login");
    const second = await b.open("two-step-second.html", { url: other, tabId: 1 });
    second.click(second.iconOf(second.field("#pw")));
    await until(() => second.items.length === 1, "menu on the other host");
    assert.match(second.menuText, new RegExp(`Fill on ${new URL(other).host.replace(/\./g, "\.")}\?`));
    assert.equal(second.field("#pw").value, "");
    assert.equal(b.app.requests.filter((r) => r.type === "get_credentials").length, 1, "only the first step asked for credentials");
    second.click(second.items[0]!);
    await until(() => second.field("#pw").value !== "", "filled after the choice");
  }
});

test("D110/621: with several logins, another host does not preselect the remembered one: the plain menu", async () => {
  const b = new Browser();
  await firstStepOn(b, "https://example.test/login");
  const second = await b.open("two-step-second.html", { url: "https://other.example.test/password", tabId: 1 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.items.length === 2, "menu");
  assert.equal(second.field("#pw").value, "");
});

test("D110/621: the code page on another host asks with the host menu", async () => {
  const b = new Browser();
  b.state.logins = [{ ...login(A, "Only one", "solo", "domain"), totp: true }];
  await firstStepOn(b, "https://u1.example.test/login");
  // Another host: the remembered choice is not used for the code either; the menu carries the host.
  const code = await b.open("two-step-second.html", { url: "https://u2.example.test/code", tabId: 1 });
  code.click(code.iconOf(code.field("#pw")));
  await until(() => code.items.length === 1, "menu on another host");
  assert.match(code.menuText, /Fill on u2\.example\.test\?/);
});

test("D111/640: the second step on https and the same host fills at once (first step on https)", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  await firstStepOn(b, "https://u1.example.test:8443/login");
  const second = await b.open("two-step-second.html", { url: "https://u1.example.test:8443/password", tabId: 1 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled at once");
  assert.equal(second.menu, null);
});

test("D111/640: both steps on http, same host: the menu with the host, the password does not leave", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  await firstStepOn(b, "http://u1.example.test/login");
  const second = await b.open("two-step-second.html", { url: "http://u1.example.test/password", tabId: 1 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.items.length === 1, "menu on http");
  assert.match(second.menuText, /Fill on u1\.example\.test\?/);
  assert.equal(second.field("#pw").value, "");
  assert.equal(b.app.requests.filter((r) => r.type === "get_credentials").length, 1, "only the first step asked for credentials");
});

test("D111/640: downgrade https to http on the same host: the menu with the host", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo", "domain")];
  await firstStepOn(b, "https://u1.example.test/login");
  const second = await b.open("two-step-second.html", { url: "http://u1.example.test/password", tabId: 1 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.items.length === 1, "menu after the downgrade");
  assert.match(second.menuText, /Fill on u1\.example\.test\?/);
  assert.equal(second.field("#pw").value, "");
});

test("D111/640: the code page on http, same host: the menu with the host", async () => {
  const b = new Browser();
  b.state.logins = [{ ...login(A, "Only one", "solo", "domain"), totp: true }];
  await firstStepOn(b, "http://u1.example.test/login");
  const code = await b.open("two-step-second.html", { url: "http://u1.example.test/code", tabId: 1 });
  code.click(code.iconOf(code.field("#pw")));
  await until(() => code.items.length === 1, "menu on http");
  assert.match(code.menuText, /Fill on u1\.example\.test\?/);
});
