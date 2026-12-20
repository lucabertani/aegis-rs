// Step 6.6: the proposal to save a new login or to update a changed password, in jsdom pages, against the
// real capture, bar, gateway, proposals and connection, and the fake app at the far end.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { Sender } from "../src/gateway.ts";
import { sessionOnce } from "../src/once.ts";
import { sessionRemembered, type SessionArea } from "../src/remembered.ts";
import { A, B, Browser, EXTENSION_ID, login, sleep, until, type Page } from "./ui-harness.ts";

const URL_A = "https://example.test/classic-form.html";

const captures = (p: Page) => p.sent.filter((m) => m.kind === "aegis.capture");
const steps = (p: Page) => p.sent.filter((m) => m.kind === "aegis.capture-step");

/** Waits until the background answered the capture of `p` (the proposal is held, or dropped). */
async function answered(p: Page, count = 1): Promise<void> {
  await until(() => p.replies.length >= p.sent.length && captures(p).length >= count, "capture answered");
}

/** The page after the submission: a new page in the same tab, then the browser's `complete`. */
async function navigate(b: Browser, name = "welcome.html", url?: string): Promise<Page> {
  const next = await b.open(name, url ? { url } : {});
  b.tabLoaded();
  return next;
}

async function submitLogin(b: Browser, user: string, password: string): Promise<Page> {
  const p = await b.open("classic-form.html");
  p.type("#u", user);
  p.type("#p", password);
  p.submit("#login");
  await answered(p);
  return p;
}

test("a new username on a login form: the bar proposes to save, after the navigation", async () => {
  const b = new Browser();
  const a = await submitLogin(b, "carol@new.test", "pw-carol");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "get_groups"], "the site's logins and the groups (step 6.20), no password asked for a new username");
  assert.equal(b.gateway.proposals.held, 1);
  assert.equal(a.bar, null, "the login page still has its password field: nothing is drawn there");

  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Save this login in Aegis\?/);
  assert.match(next.barText, /carol@new\.test on example\.test/);
  assert.doesNotMatch(next.barText, /pw-carol/);

  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-carol" });
  await until(() => /Saved in Aegis/.test(next.barText), "saved message");
  assert.equal(b.gateway.proposals.held, 0, "the password is gone from the background");
  await until(() => next.bar === null, "the bar closes by itself");
});

test("Safari: the pushes get lost and the page asks by itself, so the bar is drawn all the same", async () => {
  const b = new Browser();
  b.losesPushes = true;
  await submitLogin(b, "carol@new.test", "pw-carol");
  const deaf = await navigate(b);
  await until(() => b.pushes.length > 0, "the push that gets lost");
  await sleep(30);
  assert.equal(deaf.bar, null, "without asking there is no bar: the defect seen in Safari");
  assert.equal(b.pushes.length, 1, "the lost push looks delivered: nobody tries again");

  deaf.proposals.askWhenLoaded();
  await until(() => deaf.bar !== null, "the bar");
  assert.match(deaf.barText, /carol@new\.test on example\.test/);
  deaf.click(deaf.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-carol" });
});

test("Safari: a page that is still loading asks at `pageshow`, not before, and no more once stopped", async () => {
  const b = new Browser();
  b.losesPushes = true;
  await submitLogin(b, "carol@new.test", "pw-carol");
  const next = await b.open("welcome.html");
  const asked = () => next.sent.filter((m) => m.kind === "aegis.pending").length;
  const view = next.doc.defaultView!;
  Object.defineProperty(next.doc, "readyState", { configurable: true, value: "interactive" });
  next.proposals.askWhenLoaded();
  next.proposals.askWhenLoaded();
  await sleep(20);
  assert.equal(asked(), 0, "the page is still loading");
  view.dispatchEvent(new view.Event("pageshow"));
  await until(() => next.bar !== null, "the bar");
  assert.equal(asked(), 1, "asked once, however many times it was set up");
  next.proposals.stop();
  view.dispatchEvent(new view.Event("pageshow"));
  await sleep(20);
  assert.equal(asked(), 1);
});

test("Safari: a page that asks draws nothing without a proposal, or when the login page comes back", async () => {
  const b = new Browser();
  b.losesPushes = true;
  const quiet = await b.open("welcome.html");
  quiet.proposals.askWhenLoaded();
  await sleep(30);
  assert.equal(quiet.bar, null);
  await submitLogin(b, "carol@new.test", "wrong");
  const again = await b.open("classic-form.html");
  again.proposals.askWhenLoaded();
  await sleep(30);
  assert.equal(again.bar, null, "the password field is back: the credentials were not accepted");
});

test("a known username with another password: the bar proposes to update that entry", async () => {
  const b = new Browser();
  await submitLogin(b, "alice@work.test", "a-new-one");
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "check_password"], "the app compares the password (D102/531)");
  assert.deepEqual(b.app.requests[1], { id: 2, type: "check_password", url: URL_A, entry: A, password: "a-new-one" });
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password in Aegis\?/);
  assert.match(next.barText, /alice@work\.test on example\.test/);

  next.click(next.barButton(/^Update password$/));
  await until(() => b.state.stored.length === 1, "updated");
  assert.deepEqual(b.state.stored[0], { type: "update_password", url: URL_A, entry: A, password: "a-new-one" });
  await until(() => /Password updated in Aegis/.test(next.barText), "updated message");
});

test("a known username with the saved password: nothing is proposed", async () => {
  const b = new Browser();
  const a = await submitLogin(b, "Alice@Work.test", `secret-of-${A[0]}`);
  assert.equal(b.gateway.proposals.held, 0);
  assert.deepEqual(a.replies.at(-1), { state: "ok", pending: false });
  const next = await navigate(b);
  await sleep(30);
  assert.equal(next.bar, null);
  assert.deepEqual(b.state.stored, []);
  // The app compared; the saved password was never asked for.
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "check_password"]);
});

test("the saved password never comes to the extension: check_password only, never get_credentials (D102/531)", async () => {
  const b = new Browser();
  // Every response the app sends is recorded: none may carry the saved password.
  const answers: string[] = [];
  const respond = b.state.respond;
  b.state.respond = (r) => {
    const out = respond(r);
    answers.push(JSON.stringify(out));
    return out;
  };
  for (const [user, password] of [["alice@work.test", "changed-1"], ["alice@work.test", `secret-of-${A[0]}`], ["bob@home.test", "changed-2"]] as const) {
    await submitLogin(b, user, password);
  }
  assert.equal(b.app.requests.some((r) => r.type === "get_credentials"), false);
  assert.equal(b.app.requests.filter((r) => r.type === "check_password").length, 3);
  assert.doesNotMatch(answers.join(" "), /secret-of-/);
});

test("an app without check_password (unknown_type): the update is proposed, with no fallback to get_credentials", async () => {
  const b = new Browser();
  const respond = b.state.respond;
  b.state.respond = (r) => (r.type === "check_password" ? { type: "error", code: "unknown_type" } : respond(r));
  await submitLogin(b, "alice@work.test", `secret-of-${A[0]}`);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins", "check_password"]);
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password in Aegis\?/);
});

test("database locked while the password is checked: the bar says locked, and `unlocked` checks again", async () => {
  const b = new Browser();
  const respond = b.state.respond;
  let lockedCheck = true;
  b.state.respond = (r) => (r.type === "check_password" && lockedCheck ? { type: "error", code: "locked" } : respond(r));
  await submitLogin(b, "alice@work.test", `secret-of-${A[0]}`);
  assert.equal(b.gateway.proposals.held, 1, "kept until the app can answer");
  lockedCheck = false;
  await b.gateway.proposals.onAppEvent({ type: "unlocked" });
  assert.equal(b.gateway.proposals.held, 0, "the same password: nothing to propose");
  assert.equal(b.app.requests.filter((r) => r.type === "check_password").length, 2);
});

test("fields Aegis filled and the user left alone are not offered back; once edited they are", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.items.length === 2, "menu");
  p.click(p.items[0]!);
  await until(() => p.field("#p").value !== "", "filled");

  p.submit("#login");
  p.key(p.field("#p"), "Enter");
  await sleep(30);
  assert.equal(captures(p).length, 0, "nothing was sent: the form goes back unchanged");
  assert.equal(b.gateway.proposals.held, 0);

  p.type("#p", "typed over it");
  p.submit("#login");
  await answered(p);
  assert.equal(captures(p).length, 1);
  assert.equal((captures(p)[0] as { password: string }).password, "typed over it");
});

test("registration with a confirmation: saved with the username; a confirmation that differs proposes nothing", async () => {
  const b = new Browser();
  const p = await b.open("register.html");
  assert.equal(p.icons.length, 2, "a registration form is not a login: only the generator's icons, on the new password and its confirmation (D151)");
  assert.equal(p.detector.forms().length, 1);

  p.type("#name", "newuser");
  p.type("#mail", "new@user.test");
  p.type("#pw", "choice-1");
  p.type("#pw2", "choice-2");
  p.submit("#register");
  await sleep(30);
  assert.equal(captures(p).length, 0, "the page will refuse a mismatch");

  p.type("#pw2", "choice-1");
  p.submit("#register");
  await answered(p);
  assert.deepEqual(captures(p)[0], { kind: "aegis.capture", form: "register", username: "newuser", password: "choice-1" });
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /newuser on example\.test/);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: "https://example.test/register.html", username: "newuser", password: "choice-1" });
});

test("change password, three fields: one login is updated, several are offered, none proposes nothing", async () => {
  // One login on the site.
  const one = new Browser();
  one.state.logins = [login(A, "Example work", "alice@work.test")];
  let p = await one.open("change-password.html");
  assert.equal(p.icons.length, 2, "the generator's, on the new password and its repetition (D151)");
  p.type("#old", "whatever-old");
  p.type("#new", "brand-new");
  p.type("#again", "brand-new");
  p.submit("#change");
  await answered(p);
  assert.deepEqual(captures(p)[0], { kind: "aegis.capture", form: "change", username: null, password: "brand-new" }, "the old password is never read");
  let next = await navigate(one);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password in Aegis\?/);
  next.click(next.barButton(/^Update password$/));
  await until(() => one.state.stored.length === 1, "updated");
  assert.deepEqual(one.state.stored[0], { type: "update_password", url: "https://example.test/change-password.html", entry: A, password: "brand-new" });

  // Two logins: the user says which one.
  const two = new Browser();
  p = await two.open("change-password.html");
  p.type("#old", "o");
  p.type("#new", "brand-new");
  p.type("#again", "brand-new");
  p.submit("#change");
  await answered(p);
  next = await navigate(two);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Which login on example\.test did you change\?/);
  assert.equal(next.barButtons.length, 4, "two logins, Not now and Never for this site");
  next.click(next.barButton(/Example home \(bob@home\.test\)/));
  await until(() => two.state.stored.length === 1, "updated");
  assert.deepEqual(two.state.stored[0], { type: "update_password", url: "https://example.test/change-password.html", entry: B, password: "brand-new" });

  // No login at all: there is nothing to update.
  const none = new Browser();
  none.state.logins = [];
  p = await none.open("change-password.html");
  p.type("#new", "brand-new");
  p.type("#again", "brand-new");
  p.submit("#change");
  await answered(p);
  assert.deepEqual(p.replies.at(-1), { state: "ok", pending: false });
  assert.equal(none.gateway.proposals.held, 0);
});

test("a reset page with one new-password field and no username is a change too", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Example work", "alice@work.test")];
  const p = await b.open("reset-password.html");
  assert.equal(p.detector.forms()[0]?.kind, "change");
  p.type("#np", "after-reset");
  p.submit("#reset");
  await answered(p);
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  next.click(next.barButton(/^Update password$/));
  await until(() => b.state.stored.length === 1, "updated");
});

test("a single-page login without a form: the bar appears when the fields go away, not when they stay", async () => {
  const b = new Browser();
  const p = await b.open("spa-login.html");
  assert.equal(p.detector.groups().length, 1);
  p.type("#u", "spa@user.test");
  p.type("#p", "spa-pass");
  p.click(p.field("#show"));
  await sleep(20);
  assert.equal(captures(p).length, 0, "the show-password button is not a submission");

  p.click(p.field("#go"));
  await until(() => p.bar !== null, "the bar, with no navigation at all");
  assert.match(p.barText, /spa@user\.test on example\.test/);
  assert.equal(p.doc.querySelector("#err"), null);
  p.click(p.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");

  // A login that fails keeps its fields: nothing is shown.
  const bad = new Browser();
  const q = await bad.open("spa-login.html");
  (q.win as unknown as { loginFails: boolean }).loginFails = true;
  q.type("#u", "spa@user.test");
  q.type("#p", "wrong");
  q.click(q.field("#go"));
  await answered(q);
  await sleep(500);
  assert.equal(q.bar, null);
  bad.advance(3 * 60 * 1000);
  assert.deepEqual(await bad.gateway.handle({ kind: "aegis.pending" }, sender(1)), { state: "none" }, "it expired");
  assert.equal(bad.gateway.proposals.held, 0);
});

test("a login page that comes back after the submission (wrong password) draws nothing", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-wrong");
  const again = await navigate(b, "classic-form.html");
  await sleep(40);
  assert.equal(again.bar, null);
  assert.equal(b.gateway.proposals.held, 1, "still held until the next attempt or the expiry");
  again.type("#u", "carol@new.test");
  again.type("#p", "pw-right");
  again.submit("#login");
  await answered(again);
  assert.equal(b.gateway.proposals.held, 1, "the new attempt replaced the old one");
});

test("two-step login on two pages: the username of the first step goes with the password of the second", async () => {
  const b = new Browser();
  const one = await b.open("two-step-first.html");
  one.type("#id", "carol@new.test");
  one.submit("form");
  await until(() => steps(one).length === 1, "step captured");
  assert.deepEqual(steps(one)[0], { kind: "aegis.capture-step", username: "carol@new.test" });
  assert.equal(captures(one).length, 0);
  assert.equal(b.gateway.proposals.held, 0, "a username alone proposes nothing");
  assert.deepEqual(b.app.requests, [], "and asks nothing of the app");

  const two = await b.open("two-step-second.html");
  two.type("#pw", "second-step-pw");
  two.submit("form");
  await answered(two);
  assert.deepEqual(captures(two)[0], { kind: "aegis.capture", form: "login", username: null, password: "second-step-pw" });
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /carol@new\.test on example\.test/);
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.equal((b.state.stored[0] as { username: string }).username, "carol@new.test");
  assert.equal((b.state.stored[0] as { url: string }).url, "https://example.test/two-step-second.html");
});

test("two-step login in one page (SPA): both steps, no navigation", async () => {
  const b = new Browser();
  const p = await b.open("two-step-spa.html");
  p.type("#id", "carol@new.test");
  p.click(p.field("#next"));
  await until(() => steps(p).length === 1, "step captured");
  await until(() => p.detector.groups()[0]?.step === "second", "second view detected");
  p.type("#pw", "spa-two-step");
  p.submit("#v2");
  await answered(p);
  assert.equal(p.bar, null, "the password field is still there");
  p.doc.getElementById("app")!.innerHTML = "<h1>Signed in</h1>";
  await until(() => p.bar !== null, "the bar");
  assert.match(p.barText, /carol@new\.test on example\.test/);
});

test("second step after the first was filled by Aegis: the entry's username is used", async () => {
  const b = new Browser();
  const sender1 = sender(1);
  await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "username", remember: true }, sender1);
  const p = await b.open("two-step-second.html");
  p.type("#pw", "a-changed-one");
  p.submit("form");
  await answered(p);
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password/);
  next.click(next.barButton(/^Update password$/));
  await until(() => b.state.stored.length === 1, "updated");
  assert.equal((b.state.stored[0] as { entry: string }).entry, A);
});

test("every kind of submission is caught, once: Enter, a click on the button, the submit event", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  p.type("#u", "carol@new.test");
  p.type("#p", "pw-enter");
  p.key(p.field("#p"), "Enter");
  await answered(p);
  assert.equal(captures(p).length, 1);

  // The click and the `submit` it causes are one submission.
  const q = await b.open("classic-form.html");
  q.type("#u", "dave@new.test");
  q.type("#p", "pw-click");
  q.doc.getElementById("login")!.addEventListener("submit", (e) => e.preventDefault());
  q.click(q.doc.querySelector("button[type=submit]")!);
  q.submit("#login");
  await answered(q);
  await sleep(30);
  assert.equal(captures(q).length, 1);

  // Not the user: nothing.
  const r = await b.open("classic-form.html");
  r.type("#u", "erin@new.test");
  r.type("#p", "pw-script");
  r.doc.getElementById("login")!.addEventListener("submit", (e) => e.preventDefault());
  r.trusted = false;
  r.submit("#login");
  r.click(r.doc.querySelector("button[type=submit]")!);
  r.key(r.field("#p"), "Enter");
  await sleep(30);
  assert.equal(captures(r).length, 0, "a script's events do not count");
});

test("no value is read while the user types, only at the submission", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html");
  const field = p.field("#p");
  const proto = Object.getOwnPropertyDescriptor(p.win.HTMLInputElement.prototype, "value")!;
  let reads = 0;
  Object.defineProperty(field, "value", {
    configurable: true,
    get(this: HTMLInputElement) {
      reads++;
      return proto.get!.call(this) as string;
    },
    set(this: HTMLInputElement, v: string) {
      proto.set!.call(this, v);
    },
  });
  for (const text of ["p", "pa", "pas", "pass", "passw", "password"]) {
    p.type("#p", text);
    p.key(field, "a");
  }
  p.type("#u", "carol@new.test");
  await sleep(50); // the detector rescans, the page is idle
  assert.equal(reads, 0, "typing reads nothing");
  p.submit("#login");
  await answered(p);
  assert.equal(reads, 1, "one read, for the submission");
});

test("database locked: the bar says so, Unlock asks the app, `unlocked` brings the proposal, then it saves", async () => {
  const b = new Browser();
  b.state.locked = true;
  await submitLogin(b, "carol@new.test", "pw-locked");
  assert.equal(b.gateway.proposals.held, 1, "kept until the user unlocks, or two minutes");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Aegis is locked/);
  assert.deepEqual(b.app.requests.map((r) => r.type), ["get_logins"], "no unlock request until the user asks");

  next.click(next.barButton(/^Unlock$/));
  await until(() => b.app.requests.some((r) => r.type === "unlock"), "unlock requested");
  await until(() => /Waiting for you to unlock/.test(next.barText), "waiting");

  b.state.locked = false;
  await b.app.sendSealed(null, { type: "unlocked" });
  await until(() => /Save this login/.test(next.barText), "the proposal came back");
  assert.deepEqual(b.state.stored, [], "nothing is saved without the user's click");
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
});

test("database locked after the proposal was drawn: the answer is `locked`, the credentials are kept", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-1");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  b.state.locked = true;
  next.click(next.barButton(/^Save$/));
  await until(() => /Aegis is locked/.test(next.barText), "locked view");
  assert.equal(b.gateway.proposals.held, 1);
  assert.deepEqual(b.state.stored, []);
});

test("app not running: the proposal is dropped with a message, and nothing polls", async () => {
  const b = new Browser();
  b.state.off = true;
  await submitLogin(b, "carol@new.test", "pw-off");
  assert.equal(b.gateway.proposals.held, 0, "no password is kept for an app that is not there");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Aegis is not running/);
  assert.match(next.barText, /was not saved/);
  const connects = b.state.connects;
  await sleep(150);
  assert.equal(b.state.connects, connects, "no polling");
  assert.equal(next.barButtons.length, 1);
  next.click(next.barButton(/^Close$/));
  await until(() => next.bar === null, "closed");
  assert.equal(b.state.connects, connects);
});

/** An in-memory stand-in for `chrome.storage.session`, shared by the backgrounds of one browser session. */
function sessionArea(): SessionArea & { data: Record<string, unknown> } {
  const data: Record<string, unknown> = {};
  return {
    data,
    get: async (key) => (key in data ? { [key]: data[key] } : {}),
    set: async (items) => void Object.assign(data, items),
  };
}

async function offLogin(b: Browser, password: string): Promise<Page> {
  b.state.off = true;
  await submitLogin(b, "carol@new.test", password);
  const next = await navigate(b);
  await sleep(40);
  return next;
}

test("app not running: the message once per browser session, then the proposals go without a word (D102/536)", async () => {
  const area = sessionArea();
  const b = new Browser({ unavailableOnce: sessionOnce(area, "unavailableShown") });
  const first = await offLogin(b, "pw-1");
  await until(() => first.bar !== null, "the first bar");
  assert.match(first.barText, /Aegis is not running/);
  assert.deepEqual(area.data, { unavailableShown: true }, "only a flag is kept: no site, no username");

  const second = await offLogin(b, "pw-2");
  assert.equal(second.bar, null, "the same session: no second message");
  assert.equal(b.gateway.proposals.held, 0);

  // A new background (the service worker was stopped) in the same browser session: still silent.
  const again = new Browser({ unavailableOnce: sessionOnce(area, "unavailableShown") });
  const third = await offLogin(again, "pw-3");
  assert.equal(third.bar, null);

  // A new browser session (storage.session is empty again): the message comes back once.
  const next = new Browser({ unavailableOnce: sessionOnce(sessionArea(), "unavailableShown") });
  const fourth = await offLogin(next, "pw-4");
  await until(() => fourth.bar !== null, "the bar of the new session");
  assert.match(fourth.barText, /Aegis is not running/);
});

test("the once-per-session flag: one winner among claims at the same time; a failing storage still shows", async () => {
  const area = sessionArea();
  const once = sessionOnce(area, "k");
  assert.deepEqual(await Promise.all([once.claim(), once.claim(), once.claim()]), [true, false, false]);
  assert.equal(await sessionOnce(area, "k").claim(), false);
  const broken = sessionOnce({ get: async () => Promise.reject(new Error("no storage")), set: async () => undefined }, "k");
  assert.equal(await broken.claim(), true);
});

test("app gone between the proposal and the click: the message, no password kept", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-gone");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  b.state.off = true;
  next.click(next.barButton(/^Save$/));
  await until(() => /Aegis is not running/.test(next.barText), "unavailable");
  assert.equal(b.gateway.proposals.held, 0);
});

test("after the message was used up, a click on a bar already drawn still says the app is gone", async () => {
  const area = sessionArea();
  area.data.unavailableShown = true;
  const b = new Browser({ unavailableOnce: sessionOnce(area, "unavailableShown") });
  await submitLogin(b, "carol@new.test", "pw-gone");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  b.state.off = true;
  next.click(next.barButton(/^Save$/));
  await until(() => /Aegis is not running/.test(next.barText), "unavailable: the user asked");
});

test("a save that fails keeps the proposal for another try", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-retry");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  const respond = b.state.respond;
  b.state.respond = (request) => (request.type === "save_login" ? { type: "error", code: "internal" } : respond(request));
  next.click(next.barButton(/^Save$/));
  await until(() => /Could not save/.test(next.barText), "failed view");
  assert.equal(b.gateway.proposals.held, 1);
  b.state.respond = respond;
  next.click(next.barButton(/^Try again$/));
  await until(() => b.state.stored.length === 1, "saved on the second try");
});

test("\"Not now\" and Esc drop the proposal and its password", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-no");
  let next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  next.click(next.barButton(/^Not now$/));
  await until(() => next.bar === null, "closed");
  assert.equal(b.gateway.proposals.held, 0);
  b.tabLoaded();
  await sleep(30);
  assert.equal((await navigate(b)).bar, null, "a later page load brings nothing back");
  assert.deepEqual(b.state.stored, []);

  await submitLogin(b, "carol@new.test", "pw-esc");
  next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  next.key(next.doc, "Escape");
  await until(() => next.bar === null, "closed by Esc");
  assert.equal(b.gateway.proposals.held, 0);
});

test("the proposal waits at most two minutes, and a navigation brings it only soon after the submission", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-slow");
  b.advance(60_000); // a minute later the user moves on to something else
  const late = await navigate(b);
  await sleep(40);
  assert.equal(late.bar, null, "too long after the submission to be about it");
  assert.equal(b.gateway.proposals.held, 1);
  b.advance(61_000);
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.pending" }, sender(1)), { state: "none" });
  assert.equal(b.gateway.proposals.held, 0, "expired: the password is gone");
});

test("a closed tab takes its proposal with it", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-tab");
  assert.equal(b.gateway.proposals.held, 1);
  b.gateway.forgetTab(1);
  assert.equal(b.gateway.proposals.held, 0);
});

test("the bar belongs to the extension: the page cannot find it, read it, or press its buttons", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-hidden");
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");

  const host = next.proposals.bar.host!;
  assert.equal(host.shadowRoot, null, "closed root");
  assert.equal(host.childNodes.length, 0);
  assert.equal(host.getAttributeNames().length, 0);
  assert.match(host.localName, /^x-[0-9a-f]{12}$/);
  assert.equal(next.controller.overlay.host, null, "no overlay host on a page without login fields");
  assert.equal(next.doc.querySelector(".bar"), null);
  const view = [next.doc.documentElement.outerHTML, next.doc.documentElement.textContent ?? "", ...[...next.doc.querySelectorAll("*")].flatMap((e) => [e.textContent ?? "", ...e.getAttributeNames().map((n) => e.getAttribute(n) ?? "")])].join("\n");
  for (const secret of [/Save this login/, /carol@new\.test/, /pw-hidden/, /Not now/]) assert.doesNotMatch(view, secret);

  // A script's click or key does nothing.
  next.trusted = false;
  next.click(next.barButton(/^Save$/));
  next.key(next.doc, "Escape");
  next.click(next.barButton(/^Not now$/));
  await sleep(40);
  assert.deepEqual(b.state.stored, []);
  assert.ok(next.bar !== null);
  assert.equal(b.gateway.proposals.held, 1);

  // Nothing the content script sent or got carries the password or a URL.
  next.trusted = true;
  const wire = JSON.stringify([...next.sent, ...next.replies]);
  assert.doesNotMatch(wire, /pw-hidden|secret-of/);
  assert.doesNotMatch(wire, /https?:/);
});

test("the URL is the sender's main frame, never a field of the message", async () => {
  const b = new Browser();
  const top = sender(7, "https://example.test/signin");
  const reply = await b.gateway.handle(
    { kind: "aegis.capture", form: "login", username: "carol@new.test", password: "pw-sender", url: "https://evil.test/steal", host: "evil.test" },
    top,
  );
  assert.deepEqual(reply, { state: "ok", pending: true });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.answer", answer: "accept", entry: null, url: "https://evil.test/" }, top), { state: "saved" });
  assert.equal((b.state.stored[0] as { url: string }).url, "https://example.test/signin");
  assert.ok(b.app.requests.every((r) => !("url" in r) || r.url === "https://example.test/signin"));

  // Not served: another extension, a sub-frame, a page that is not http(s).
  const m = { kind: "aegis.capture", form: "login", username: "x", password: "y" };
  assert.equal(await b.gateway.handle(m, { ...top, id: "someone-else" }), null);
  assert.deepEqual(await b.gateway.handle(m, { ...top, frameId: 3 }), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(m, { ...top, url: "about:blank" }), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle(m, { ...top, url: "file:///etc/passwd" }), { state: "blocked" });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.pending" }, { ...top, frameId: 1 }), { state: "blocked" });
  assert.equal(b.gateway.proposals.held, 0);

  // A message that does not parse is not served; neither is an empty password.
  for (const bad of [
    { kind: "aegis.capture", form: "login", username: "x", password: "" },
    { kind: "aegis.capture", form: "other", username: "x", password: "y" },
    { kind: "aegis.capture", form: "login", username: 5, password: "y" },
    { kind: "aegis.capture", form: "login", username: null, password: "y".repeat(20_000) },
    { kind: "aegis.capture-step", username: "" },
    { kind: "aegis.answer", answer: "maybe", entry: null },
    { kind: "aegis.answer", answer: "accept", entry: "not-a-uuid" },
  ]) {
    assert.equal(await b.gateway.handle(bad, top), null, JSON.stringify(bad).slice(0, 60));
  }
});

test("another tab cannot see or answer a proposal", async () => {
  const b = new Browser();
  const one = sender(1, "https://example.test/signin");
  await b.gateway.handle({ kind: "aegis.capture", form: "login", username: "carol@new.test", password: "pw-tab1" }, one);
  const two = sender(2, "https://example.test/signin");
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.pending" }, two), { state: "none" });
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.answer", answer: "accept", entry: null }, two), { state: "gone" });
  assert.deepEqual(b.state.stored, []);
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.answer", answer: "accept", entry: null }, one), { state: "saved" });
});

test("the credentials save for the site they were typed on, even if the bar is drawn by another page", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw-redirect");
  const next = await navigate(b, "welcome.html", "https://accounts.other.test/home");
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /A login for example\.test\./, "it says which site");
  assert.doesNotMatch(next.barText, /carol/, "D108/612: no username on a page of another host");
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: URL_A, username: "carol@new.test", password: "pw-redirect" }, "the username is still saved");
});

test("D108/613: save_login carries scheme, host, port and path only: no query, fragment or credentials of the URL", async () => {
  const b = new Browser();
  const p = await b.open("classic-form.html", { url: "https://dora:pw@example.test:8443/sign-in?token=one-time#access_token=t0k" });
  p.type("#u", "carol@new.test");
  p.type("#p", "pw-carol");
  p.submit("#login");
  await answered(p);
  const next = await navigate(b, "welcome.html", "https://example.test:8443/home");
  await until(() => next.bar !== null, "the bar");
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 1, "saved");
  assert.deepEqual(b.state.stored[0], { type: "save_login", url: "https://example.test:8443/sign-in", username: "carol@new.test", password: "pw-carol" });
  // The site's logins and the comparison still use the page's own URL, as the browser gave it.
  assert.equal((b.app.requests[0] as { url: string }).url, "https://dora:pw@example.test:8443/sign-in?token=one-time#access_token=t0k");
});

test("D108/612: on a page of another host the update bar has no username and no titles; a choice among several is not drawn", async () => {
  // One entry to update: drawn, without the username or the title, and it updates that entry.
  const b = new Browser();
  b.state.logins = [login(A, "Example work", "alice@work.test")];
  await submitLogin(b, "alice@work.test", "a-new-one");
  const next = await navigate(b, "welcome.html", "https://accounts.other.test/home");
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /Update the password in Aegis\?/);
  assert.match(next.barText, /The password for example\.test changed\./);
  assert.doesNotMatch(next.barText, /alice|Example work/);
  const pending = next.replies.find((r) => (r as { view?: unknown }).view !== undefined);
  assert.doesNotMatch(JSON.stringify(pending), /alice|Example work/, "not even in the reply to the other site's content script");
  next.click(next.barButton(/^Update password$/));
  await until(() => b.state.stored.length === 1, "updated");
  assert.deepEqual(b.state.stored[0], { type: "update_password", url: URL_A, entry: A, password: "a-new-one" });

  // Several entries (a change-password page): no bar on the other host; the proposal is still held.
  const two = new Browser();
  const p = await two.open("change-password.html");
  p.type("#new", "brand-new");
  p.type("#again", "brand-new");
  p.submit("#change");
  await answered(p);
  const other = await navigate(two, "welcome.html", "https://accounts.other.test/home");
  await until(() => other.replies.some((r) => (r as { state?: string }).state === "none"), "asked, nothing to draw");
  assert.equal(other.bar, null);
  assert.equal(two.gateway.proposals.held, 1);
  // Back on the login's host (same port too): the choice is drawn with its titles.
  const back = await navigate(two, "welcome.html", "https://example.test/done");
  await until(() => back.bar !== null, "the bar on the login's host");
  assert.match(back.barText, /Example home \(bob@home\.test\)/);
});

test("D108/612: the same host on another port is another site for the bar", async () => {
  const b = new Browser();
  await submitLogin(b, "carol@new.test", "pw");
  const next = await navigate(b, "welcome.html", "https://example.test:8443/home");
  await until(() => next.bar !== null, "the bar");
  assert.doesNotMatch(next.barText, /carol/);
});

test("D108/612: the username of a first step is not used by a second step on another host of the same tab", async () => {
  const b = new Browser();
  const one = await b.open("two-step-first.html", { url: "https://a.example.test/login" });
  one.type("#id", "carol@new.test");
  one.submit("form");
  await until(() => steps(one).length === 1, "step captured");

  const two = await b.open("two-step-second.html", { url: "https://b.example.test/password" });
  two.type("#pw", "second-step-pw");
  two.submit("form");
  await answered(two);
  assert.deepEqual(two.replies.at(-1), { state: "ok", pending: false }, "no username known for b: nothing to propose");
  assert.equal(b.gateway.proposals.held, 0, "and no password held");

  // The same host still works: first step again on a, second step on a.
  const again = await b.open("two-step-first.html", { url: "https://a.example.test/login" });
  again.type("#id", "carol@new.test");
  again.submit("form");
  await until(() => steps(again).length === 1, "step captured again");
  const same = await b.open("two-step-second.html", { url: "https://a.example.test/password" });
  same.type("#pw", "second-step-pw");
  same.submit("form");
  await answered(same);
  assert.deepEqual(same.replies.at(-1), { state: "ok", pending: true });
  const next = await navigate(b, "welcome.html", "https://a.example.test/home");
  await until(() => next.bar !== null, "the bar");
  assert.match(next.barText, /carol@new\.test on a\.example\.test/);
});

test("the password is never written to storage.session: only the first-step entry id is", async () => {
  const written: string[] = [];
  const data: Record<string, unknown> = {};
  const area: SessionArea = {
    get: async (key) => (key in data ? { [key]: data[key] } : {}),
    set: async (items) => {
      written.push(JSON.stringify(items));
      Object.assign(data, items);
    },
  };
  const b = new Browser({ remembered: sessionRemembered(area) });
  await b.gateway.handle({ kind: "aegis.credentials", entry: A, part: "username", remember: true }, sender(1));
  const p = await b.open("two-step-second.html");
  p.type("#pw", "pw-never-stored");
  p.submit("form");
  await answered(p);
  const next = await navigate(b);
  await until(() => next.bar !== null, "the bar");
  next.click(next.barButton(/^Update password$/));
  await until(() => b.state.stored.length === 1, "updated");
  assert.ok(written.length > 0, "the first-step choice is still kept there");
  const all = written.join("\n");
  assert.doesNotMatch(all, /pw-never-stored|alice@work/);
  assert.ok(all.includes(A));
});

function sender(tabId: number, url = URL_A): Sender {
  return { id: EXTENSION_ID, url, frameId: 0, tab: { id: tabId } };
}

test("EXT-D15.5: deeply nested SVG inside button (>5 levels) and CSS class names like close/reset/show/eye still trigger capture", async () => {
  const b = new Browser();
  const p = await b.open("spa-login.html");
  const btn = p.doc.getElementById("go")!;
  btn.className = "btn-close-modal reset-style show-loader eye-icon";
  // Nest 7 levels deep inside the button (exceeding the old 5-level cap).
  const path = p.doc.createElementNS("http://www.w3.org/2000/svg", "path");
  let cur: Element = path;
  for (let i = 0; i < 6; i++) {
    const wrap = p.doc.createElement("span");
    wrap.appendChild(cur);
    cur = wrap;
  }
  btn.appendChild(cur);
  p.type("#u", "nested@user.test");
  p.type("#p", "nested-pass");
  p.click(path);
  await answered(p);
  assert.equal(captures(p).length, 1);
  assert.deepEqual(captures(p)[0], { kind: "aegis.capture", form: "login", username: "nested@user.test", password: "nested-pass" });
});

test("EXT-D15.8: Try again after a failed update shows Updated (not Saved), and #lastEntry resets on new proposals", async () => {
  const b = new Browser();
  await submitLogin(b, "alice@work.test", "updated-pw-1");
  const next = await navigate(b);
  await until(() => next.bar !== null, "update bar");
  const origRespond = b.state.respond;
  let failOnce = true;
  b.state.respond = (req) => {
    if (req.type === "update_password" && failOnce) {
      failOnce = false;
      return { type: "error", code: "internal" };
    }
    return origRespond(req);
  };
  next.click(next.barButton(/^Update password$/));
  await until(() => /Could not save/.test(next.barText), "failed view");
  next.click(next.barButton(/^Try again$/));
  await until(() => /Password updated in Aegis/.test(next.barText), "shows Updated after Try again");
  assert.doesNotMatch(next.barText, /Saved in Aegis/);

  // New proposal in the same ProposalController (SPA flow): #lastEntry must be reset so a new save does not reuse entry A.
  await b.gateway.handle({ kind: "aegis.capture", form: "login", username: "brandnew@user.test", password: "new-pw-2" }, sender(1));
  next.proposals.onPush({ kind: "aegis.show-proposal" });
  await until(() => /Save this login in Aegis/.test(next.barText), "new save proposal");
  next.click(next.barButton(/^Save$/));
  await until(() => b.state.stored.length === 2, "saved new login");
  assert.equal(b.state.stored[1]!.type, "save_login");
  const answer = next.sent.filter((m) => m.kind === "aegis.answer" && m.answer === "accept").at(-1) as { entry: string | null };
  assert.equal(answer.entry, null, "#lastEntry was reset for the new proposal");
});

test("an icon-only button that shows the password is not a submission; a click in a field inside a clickable box neither", async () => {
  const b = new Browser();
  const p = await b.open("spa-login.html");
  const eye = p.doc.createElement("button");
  eye.type = "button";
  eye.className = "password-toggle";
  eye.appendChild(p.doc.createElementNS("http://www.w3.org/2000/svg", "svg"));
  p.doc.getElementById("box")!.appendChild(eye);
  p.type("#u", "half@user.test");
  p.type("#p", "half-typ");
  p.click(eye);
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(captures(p).length, 0, "the eye shows the password, nothing is sent");
  // the whole box made clickable by the page: a click in the password field is typing, not a submission
  p.doc.getElementById("box")!.setAttribute("role", "button");
  p.click(p.field("#p"));
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(captures(p).length, 0, "a click in the field is not a submission");
});
