// The popup (step 6.5): every state, unlock, the logins of the active tab, filling from the popup,
// the keyboard command and the first-step choice in `storage.session` (D99/505).

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { MAX_REMEMBERED, sessionRemembered } from "../src/remembered.ts";
import { OPEN_MENU_COMMAND, onCommand } from "../src/commands.ts";
import { A, B, Browser, EXTENSION_ID, POPUP_ORIGIN, POPUP_URL, login, loginTotp, sleep, until } from "./ui-harness.ts";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");

/** An in-memory stand-in for `chrome.storage.session`. */
function fakeSession() {
  const data = new Map<string, unknown>();
  return {
    data,
    async get(key: string) {
      return data.has(key) ? { [key]: structuredClone(data.get(key)) } : {};
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) data.set(k, structuredClone(v));
    },
  };
}

const paired = () => new Browser({ paired: true });

test("connected and unlocked: the logins of the active tab's site, titles and usernames only", async () => {
  const b = paired();
  await b.open("classic-form.html", { url: "https://example.test/login?next=1" });
  const popup = await b.openPopup();
  assert.equal(popup.state, "logins");
  assert.match(popup.text, /Logins for example\.test/);
  assert.equal(popup.logins.length, 2);
  assert.match(popup.logins[0]!.textContent!, /Example work.*alice@work\.test/);
  assert.match(popup.logins[1]!.textContent!, /Example home.*bob@home\.test/);
  assert.doesNotMatch(popup.text, /secret|password/i);
  // The URL asked of the app is the tab's, read by the background.
  assert.deepEqual(b.app.requests, [{ id: 1, type: "get_logins", url: "https://example.test/login?next=1" }]);
});

test("the URL comes from the background: a URL in the popup's message is ignored", async () => {
  const b = paired();
  await b.open("classic-form.html", { url: "https://example.test/real" });
  const evil = { kind: "aegis.popup.snapshot", url: "https://bank.test/", tab: 9, href: "https://bank.test/" };
  const reply = await b.popup.handle(evil, { id: EXTENSION_ID, url: POPUP_URL });
  assert.ok(reply && "conn" in reply && reply.conn === "connected");
  assert.deepEqual(b.app.requests.map((r) => (r.type === "get_logins" ? r.url : null)), ["https://example.test/real"]);
});

test("only the extension's own page may ask: not a content script, not a web page, not another extension", async () => {
  const b = paired();
  await b.open("classic-form.html");
  const message = { kind: "aegis.popup.snapshot" };
  assert.equal(await b.popup.handle(message, { id: EXTENSION_ID, url: "https://example.test/", tab: { id: 1 } }), null, "a content script has a tab");
  assert.equal(await b.popup.handle(message, { id: EXTENSION_ID, url: "https://example.test/" }), null, "a web page URL");
  assert.equal(await b.popup.handle(message, { id: "other", url: POPUP_URL }), null, "another extension");
  assert.equal(await b.popup.handle(message, { url: POPUP_URL }), null, "no id");
  assert.equal(await b.popup.handle({ kind: "aegis.popup.fill", entry: "x" }, { id: EXTENSION_ID, url: POPUP_URL }), null, "malformed");
  assert.equal(await b.popup.handle({ kind: "aegis.popup.other" }, { id: EXTENSION_ID, url: POPUP_URL }), null);
  assert.equal(b.app.requests.length, 0);
  assert.equal(b.state.connects, 0, "nothing connected for a refused message");
  assert.ok(POPUP_URL.startsWith(POPUP_ORIGIN));
});

test("a page that is not http(s), or whose URL the browser does not reveal: no logins are asked", async () => {
  const b = paired();
  const page = await b.open("classic-form.html");
  b.tabs.get(1)!.granted = false;
  let popup = await b.openPopup();
  assert.equal(popup.state, "unsupported");
  assert.match(popup.text, /does not fill this kind of page/);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["status"], "only the state of the database");
  b.tabs.get(1)!.granted = true;
  b.tabs.get(1)!.url = "about:blank";
  popup = await b.openPopup();
  assert.equal(popup.state, "unsupported");
  b.tabs.get(1)!.url = "file:///C:/secret.html";
  popup = await b.openPopup();
  assert.equal(popup.state, "unsupported");
  assert.ok(b.app.requests.every((r) => r.type === "status"));
  void page;
});

test("Safari: a page it does not reveal may be a website not allowed yet, and the popup says where to allow it", async () => {
  const b = paired();
  await b.open("classic-form.html");
  b.tabs.get(1)!.granted = false;
  const popup = await b.openPopup({ safari: true });
  assert.equal(popup.state, "unsupported");
  assert.match(popup.text, /cannot see this page.*Safari > Settings > Extensions > Aegis/);
  assert.match((await b.openPopup({ safari: true, language: "it" })).text, /Safari > Impostazioni > Estensioni > Aegis/);
  b.tabs.get(1)!.granted = true;
  assert.equal((await b.openPopup({ safari: true })).state, "logins", "allowed: as in every browser");
});

test("no logins for the site", async () => {
  const b = paired();
  b.state.logins = [];
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "empty");
  assert.match(popup.text, /No logins for this site/);
});

test("app not running: the state says so, and there is no polling, only a button that tries again", async () => {
  const b = paired();
  b.state.off = true;
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "app_unavailable");
  assert.match(popup.text, /Aegis is not running/);
  assert.equal(b.state.connects, 1);
  await sleep(300);
  assert.equal(b.state.connects, 1, "nothing retries on its own while the popup is open (D95/450)");
  b.state.off = false;
  popup.button(/Try again/).click();
  await until(() => popup.state === "logins", "logins after Try again");
  assert.equal(b.state.connects, 2);
  assert.equal(popup.logins.length, 2);
});

test("not associated yet: the popup shows the code to compare, then the logins once the app approves", async () => {
  let approve: (ok: boolean) => void = () => undefined;
  const gate = new Promise<boolean>((resolve) => (approve = resolve));
  const b = new Browser({ approve: () => gate });
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "pairing");
  assert.match(popup.text, /Approve this browser/);
  await until(() => b.app.codeShown !== null, "the app got the association");
  const code = b.app.codeShown;
  assert.match(code ?? "", /^\d{4} \d{4}$/);
  assert.ok(popup.text.includes(code!), "the same code as the app's window");
  assert.equal(popup.buttons.length, 0);
  approve(true);
  await until(() => popup.state === "logins", "logins after the approval");
  assert.equal(popup.closed.count, 0);
});

test("the association refused in the app: its own state and a button to ask again", async () => {
  const b = new Browser({ approve: () => false });
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  await until(() => popup.state === "denied", "denied state");
  assert.match(popup.text, /Browser not approved/);
  assert.ok(popup.button(/Try again/));
});

test("EXT-B01: denying pairing renders denied without triggering an infinite re-pairing loop; Try again retries", async () => {
  let decision = false;
  let approveCalls = 0;
  let resolveGate: ((ok: boolean) => void) | null = null;
  const b = new Browser({
    approve: () => {
      approveCalls++;
      return new Promise<boolean>((resolve) => {
        resolveGate = resolve;
        if (decision) resolve(true);
      });
    },
  });
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "pairing");
  assert.equal(b.state.connects, 1);

  // User clicks Deny in the desktop app.
  await until(() => resolveGate !== null, "app received pairing request");
  assert.equal(approveCalls, 1);
  resolveGate!(false);
  await until(() => popup.state === "denied", "denied state rendered");
  assert.match(popup.text, /Browser not approved/);
  await sleep(150);
  assert.equal(b.state.connects, 1, "no automatic reconnect / infinite re-pairing loop after deny");
  assert.equal(approveCalls, 1, "no second pairing prompt opened after deny");
  assert.equal(popup.state, "denied");

  // Explicit click on Try again clears the error and initiates a new pairing attempt.
  decision = true;
  popup.button(/Try again/).click();
  await until(() => popup.state === "logins", "connected after explicit Try again");
  assert.equal(approveCalls, 2, "exactly one new pairing attempt after explicit Try again");
});

test("EXT-B01: pairing timeout renders error without looping, and popup close clears stored error", async () => {
  const b = new Browser({ approve: () => new Promise(() => undefined), approvalTimeoutMs: 60 });
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "pairing");
  assert.equal(b.state.connects, 1);
  await until(() => popup.state === "error", "error state after pairing timeout");
  await sleep(120);
  assert.equal(b.state.connects, 1, "no automatic reconnect loop after pairing timeout");

  // Closing the popup clears lastPairingError so the next open retries.
  await b.popup.handle({ kind: "aegis.popup.close" }, { id: EXTENSION_ID, url: POPUP_URL });
  const reopened = await b.openPopup();
  assert.equal(reopened.state, "pairing");
  assert.equal(b.state.connects, 2);
});

test("a connection error: its own state with a button to try again", async () => {
  const b = paired();
  await b.open("classic-form.html");
  b.state.respond = () => ({ type: "error", code: "internal" });
  const popup = await b.openPopup();
  assert.equal(popup.state, "error");
  assert.match(popup.text, /Could not reach Aegis/);
  assert.ok(popup.button(/Try again/));
});

test("locked database: the button asks the app to unlock, and `unlocked` refreshes the popup", async () => {
  const b = paired();
  b.state.locked = true;
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "locked");
  assert.match(popup.text, /Database locked/);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"], "opening the popup does not ask the app to unlock");

  popup.button(/Unlock in the app/).click();
  await until(() => b.app.requests.some((r) => r.type === "unlock"), "unlock request");
  await until(() => /Waiting for you to unlock/.test(popup.text), "waiting message");

  b.state.locked = false;
  await b.app.sendSealed(null, { type: "unlocked" });
  await until(() => popup.state === "logins", "logins after unlocked");
  assert.equal(popup.logins.length, 2);

  // And back: a `locked` event.
  b.state.locked = true;
  await b.app.sendSealed(null, { type: "locked" });
  await until(() => popup.state === "locked", "locked again");
});

test("a login chosen in the popup fills the active tab through its content script; the popup never sees the secret", async () => {
  const b = paired();
  const page = await b.open("classic-form.html");
  const popup = await b.openPopup();
  popup.logins[1]!.click();
  await until(() => page.field("#p").value !== "", "filled");
  assert.equal(page.field("#u").value, `user-of-${B[0]}`);
  assert.equal(page.field("#p").value, `secret-of-${B[0]}`);
  assert.equal(popup.closed.count, 1, "the popup closes after filling");
  assert.doesNotMatch(popup.text, new RegExp(`secret-of-${B[0]}`));
  // The same path as the menu: `aegis.credentials` through the gateway, with the frame's URL.
  assert.deepEqual(page.sent.map((m) => m.kind), ["aegis.credentials"]);
  const asked = b.app.requests.filter((r) => r.type === "get_credentials");
  assert.deepEqual(asked, [{ id: 2, type: "get_credentials", url: "https://example.test/classic-form.html", entry: B }]);
});

test("filling from the popup the first step of a two-step login keeps the choice for the second", async () => {
  const b = paired();
  const first = await b.open("two-step-first.html");
  const popup = await b.openPopup();
  popup.logins[0]!.click();
  await until(() => first.field("#id").value !== "", "username filled");
  const second = await b.open("two-step-second.html");
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled without a menu");
  assert.equal(second.field("#pw").value, `secret-of-${A[0]}`);
});

test("the popup's choice replaces what the fields hold: the whole group, or from the field with the focus on (D150)", async () => {
  const b = paired();
  const page = await b.open("classic-form.html");
  page.field("#u").value = "typed by hand";
  page.field("#p").value = "typed too";
  const popup = await b.openPopup();
  popup.logins[0]!.click();
  await until(() => popup.closed.count === 1, "popup closed");
  assert.equal(page.field("#u").value, `user-of-${A[0]}`, "no field has the focus: the whole group");
  assert.equal(page.field("#p").value, `secret-of-${A[0]}`);

  // Another login over the first one, with the focus on the password: only the password changes.
  page.field("#p").focus();
  const again = await b.openPopup();
  again.logins[1]!.click();
  await until(() => page.field("#p").value === `secret-of-${B[0]}`, "password replaced");
  assert.equal(page.field("#u").value, `user-of-${A[0]}`, "the field before it is left as it is");
  assert.equal(again.closed.count, 1);
});

test("the menu of a field replaces that field and the ones after it, never the ones before (D150)", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  // From the username: a second choice replaces the first one, username and password.
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu");
  p.click(p.items[0]!);
  await until(() => p.menu === null && p.field("#p").value === `secret-of-${A[0]}`, "first fill");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu again");
  p.click(p.items[1]!);
  await until(() => p.menu === null && p.field("#p").value === `secret-of-${B[0]}`, "second fill");
  assert.equal(p.field("#u").value, `user-of-${B[0]}`);

  // From the password: only the password; a username written by hand stays.
  p.field("#u").value = "typed by hand";
  p.click(p.iconOf(p.field("#p")));
  await until(() => p.items.length === 2, "menu of the password");
  p.click(p.items[0]!);
  await until(() => p.menu === null && p.field("#p").value === `secret-of-${A[0]}`, "password replaced");
  assert.equal(p.field("#u").value, "typed by hand");

  // From the password with an empty username: the username is written too (nothing is replaced there).
  const q = await b.open("classic-form.html", { tabId: 2 });
  q.click(q.iconOf(q.field("#p")));
  await until(() => q.items.length === 2, "menu of an empty form");
  q.click(q.items[1]!);
  await until(() => q.menu === null && q.field("#p").value === `secret-of-${B[0]}`, "filled");
  assert.equal(q.field("#u").value, `user-of-${B[0]}`);
});

test("a page without login fields, or a page the popup may not serve: a message, nothing filled", async () => {
  const b = paired();
  await b.open("distractors-search-newsletter.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "logins");
  popup.logins[0]!.click();
  await until(() => /No login fields/.test(popup.text), "message");
  assert.equal(popup.closed.count, 0);
  assert.equal(b.app.requests.filter((r) => r.type === "get_credentials").length, 0);

  b.tabs.get(1)!.url = "about:blank";
  const reply = await b.popup.handle({ kind: "aegis.popup.fill", entry: A }, { id: EXTENSION_ID, url: POPUP_URL });
  assert.deepEqual(reply, { state: "blocked" });
  b.tabs.get(1)!.page = null;
  b.tabs.get(1)!.url = "https://example.test/";
  assert.deepEqual(await b.popup.handle({ kind: "aegis.popup.fill", entry: A }, { id: EXTENSION_ID, url: POPUP_URL }), { state: "error" }, "no content script there");
});

test("the database locks between the list and the choice: the popup says so", async () => {
  const b = paired();
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  b.state.locked = true;
  popup.logins[0]!.click();
  await until(() => popup.state === "locked", "locked state after the choice");
});

test("keyboard: the first button has the focus, arrows move between logins, Enter fills", async () => {
  const b = paired();
  const page = await b.open("classic-form.html");
  const popup = await b.openPopup();
  const [first, second] = popup.logins;
  assert.equal(popup.doc.activeElement, first);
  popup.key("ArrowDown");
  assert.equal(popup.doc.activeElement, second);
  popup.key("ArrowDown");
  assert.equal(popup.doc.activeElement, first, "wraps around");
  popup.key("ArrowUp");
  assert.equal(popup.doc.activeElement, second);
  assert.ok(popup.logins.every((x) => x.tagName === "BUTTON" && x.type === "button"), "real buttons: Enter and Space work natively");
  void page;
});

test("a login with a TOTP has the 2FA label, from the flag of get_logins only (D104/548)", async () => {
  const b = paired();
  b.state.logins = [loginTotp(A, "Example work", "alice@work.test"), login(B, "Example home", "bob@home.test")];
  b.state.totps.set(A, { code: "424242", expires_in: 20 });
  await b.open("classic-form.html");
  const popup = await b.openPopup();
  assert.equal(popup.state, "logins");
  const [work, home] = popup.logins;
  const badge = work!.querySelector<HTMLElement>(".login-2fa");
  assert.equal(badge?.textContent, "2FA");
  assert.equal(badge?.title, "Has a verification code (TOTP)");
  assert.equal(home!.querySelector(".login-2fa"), null, "no label without a TOTP");
  assert.match(work!.textContent!, /Example work.*2FA.*alice@work\.test/);
  // Only the list was asked: no code, no secret reaches the popup.
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"]);
  assert.doesNotMatch(popup.text, /424242/);
  const it = await b.openPopup({ language: "it" });
  assert.equal(it.logins[0]!.querySelector<HTMLElement>(".login-2fa")?.title, "Ha un codice di verifica (TOTP)");
});

test("texts follow the browser's language", async () => {
  const b = paired();
  b.state.locked = true;
  await b.open("classic-form.html");
  const it = await b.openPopup({ language: "it-IT" });
  assert.match(it.text, /Database bloccato/);
  assert.ok(it.button(/Sblocca nell'app/));
  assert.equal(it.doc.documentElement.lang, "it");
  const en = await b.openPopup({ language: "fr" });
  assert.match(en.text, /Database locked/);
  assert.equal(en.doc.documentElement.lang, "en");
});

test("the popup page is static, with its own style for light and dark and no inline script", () => {
  const html = readFileSync(join(root, "src/popup/popup.html"), "utf8");
  const css = readFileSync(join(root, "src/popup/popup.css"), "utf8");
  assert.match(html, /<script src="popup\.js"/);
  assert.doesNotMatch(html.replace(/<script src="popup\.js"[^>]*><\/script>/, ""), /<script/i, "no inline script, no other script");
  assert.doesNotMatch(html, /https?:\/\//, "nothing is loaded from outside");
  assert.match(css, /prefers-color-scheme: dark/);
  assert.match(css, /:focus-visible/);
  assert.doesNotMatch(css, /url\(|@import/, "no assets");
});

test("manifest: popup, activeTab and the command, with the permissions kept to the minimum", () => {
  const base = JSON.parse(readFileSync(join(root, "manifest/base.json"), "utf8")) as Record<string, any>;
  assert.equal(base.action.default_popup, "popup.html");
  assert.ok(existsSync(join(root, "src/popup/popup.html")));
  assert.deepEqual([...base.permissions].sort(), ["activeTab", "nativeMessaging", "storage"], "no `tabs`, no host permissions");
  assert.equal(base.host_permissions, undefined);
  assert.ok(base.commands[OPEN_MENU_COMMAND].description);
  assert.equal(base.commands[OPEN_MENU_COMMAND].suggested_key, undefined, "no default key until question 521 is answered");
});

test("the keyboard command asks every frame of the tab to open the menu; other commands do nothing", async () => {
  const sent: { tabId: number; command: unknown }[] = [];
  const deps = {
    activeTabId: async () => 7,
    tellFrames: async (tabId: number, command: unknown) => void sent.push({ tabId, command }),
  };
  await onCommand(OPEN_MENU_COMMAND, { id: 3 }, deps as never);
  await onCommand(OPEN_MENU_COMMAND, undefined, deps as never);
  await onCommand("another", { id: 3 }, deps as never);
  assert.deepEqual(sent, [
    { tabId: 3, command: { kind: "aegis.open-menu" } },
    { tabId: 7, command: { kind: "aegis.open-menu" } },
  ]);
  await onCommand(OPEN_MENU_COMMAND, { id: 1 }, { activeTabId: async () => 1, tellFrames: async () => Promise.reject(new Error("no receiver")) } as never);
});

test("the command opens the menu of the field with the focus; a frame without such a field does not answer", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  assert.equal(p.controller.onCommand({ kind: "aegis.open-menu" }), null, "no field with the focus");
  p.field("#p").focus();
  const reply = p.controller.onCommand({ kind: "aegis.open-menu" });
  assert.deepEqual(await reply, { state: "ok" });
  await until(() => p.items.length === 2, "menu opened");
  assert.equal(p.controller.onCommand({ kind: "aegis.open-menu", extra: 1 }) !== null, true);
  assert.equal(p.controller.onCommand({ kind: "aegis.something" }), null);
  assert.equal(p.controller.onCommand("aegis.open-menu"), null);
});

test("storage.session: the first-step choice survives a new background, holds only ids, and expires", async () => {
  const area = fakeSession();
  const one = new Browser({ remembered: sessionRemembered(area) });
  const first = await one.open("two-step-first.html", { tabId: 5 });
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length === 2, "menu");
  first.click(first.items[0]!);
  await until(() => first.field("#id").value !== "", "username filled");

  // Nothing but the entry id, the expiry, the tab id and the host is stored (D110/621): no username, no password, no URL.
  const stored = JSON.stringify([...area.data]);
  assert.match(stored, new RegExp(A));
  assert.doesNotMatch(stored, /user-of|secret|https:|\/two-step|alice|bob/);
  assert.deepEqual(Object.keys((area.data.get("remembered") as Record<string, object>)["5"]!).sort(), ["entry", "host", "until"]);
  assert.equal((area.data.get("remembered") as Record<string, { host: string }>)["5"]!.host, "example.test");

  // The background is gone and a new one starts: same storage, nothing in memory.
  const two = new Browser({ remembered: sessionRemembered(area) });
  const second = await two.open("two-step-second.html", { tabId: 5 });
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled by the remembered choice");
  assert.equal(second.field("#pw").value, `secret-of-${A[0]}`);
  assert.equal(second.menu, null);
  assert.deepEqual((area.data.get("remembered") as object), {}, "used once, then gone");

  // A choice expires after ten minutes, even across backgrounds.
  const three = new Browser({ remembered: sessionRemembered(area) });
  const again = await three.open("two-step-first.html", { tabId: 6 });
  again.click(again.iconOf(again.field("#id")));
  await until(() => again.items.length === 2, "menu");
  again.click(again.items[1]!);
  await until(() => again.field("#id").value !== "", "username filled");
  const four = new Browser({ remembered: sessionRemembered(area) });
  four.advance(10 * 60 * 1000 + 1);
  const late = await four.open("two-step-second.html", { tabId: 6 });
  late.click(late.iconOf(late.field("#pw")));
  await until(() => late.items.length === 2, "menu after the choice expired");
});

test("storage.session: other tabs are separate, a closed tab is forgotten, the table is bounded", async () => {
  const area = fakeSession();
  const store = sessionRemembered(area);
  await store.set(1, A, 5_000, 1_000);
  await store.set(2, B, 6_000, 1_000);
  assert.equal(await store.get(1, 1_000), A);
  assert.equal(await store.get(2, 1_000), B);
  assert.equal(await store.get(3, 1_000), null);
  assert.equal(await store.get(1, 5_001), null, "expired");
  await store.delete(1);
  assert.equal(await store.get(1, 1_000), null);
  assert.equal(await store.get(2, 1_000), B);
  // Writes that overlap do not lose each other.
  await Promise.all(Array.from({ length: 10 }, (_, i) => store.set(100 + i, A, 9_000 + i, 1_000)));
  for (let i = 0; i < 10; i++) assert.equal(await store.get(100 + i, 1_000), A);
  // Bounded: the soonest to expire go first.
  for (let i = 0; i < MAX_REMEMBERED + 5; i++) await store.set(200 + i, A, 20_000 + i, 1_000);
  const table = area.data.get("remembered") as Record<string, unknown>;
  assert.equal(Object.keys(table).length, MAX_REMEMBERED);
  assert.equal(await store.get(200 + MAX_REMEMBERED + 4, 1_000), A, "the newest stays");
  assert.equal(await store.get(200, 1_000), null, "the oldest went");

  // Garbage in the storage is ignored, never trusted.
  area.data.set("remembered", { "1": { entry: 5, until: "x" }, abc: { entry: A, until: 9_999_999 }, "2": { entry: B, until: 9_999_999 } });
  assert.equal(await store.get(1, 1_000), null);
  assert.equal(await store.get(2, 1_000), B);
});

test("closing a tab forgets its remembered choice", async () => {
  const area = fakeSession();
  const b = new Browser({ remembered: sessionRemembered(area) });
  const first = await b.open("two-step-first.html", { tabId: 8 });
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length === 2, "menu");
  first.click(first.items[0]!);
  await until(() => first.field("#id").value !== "", "filled");
  assert.ok("8" in (area.data.get("remembered") as object));
  b.gateway.forgetTab(8);
  await until(() => !("8" in (area.data.get("remembered") as object)), "forgotten");
  void login;
});
