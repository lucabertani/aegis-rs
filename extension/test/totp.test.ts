// The code of a second factor (step 6.7): detection of the field, the icon and the menu, filling with the
// path of `fill.ts`, the choice remembered from the login page, the popup, sub-frames and codes about to expire.

import assert from "node:assert/strict";
import { test } from "node:test";

import type { OtpGroup } from "../src/detect/classify.ts";
import { fillOtp } from "../src/ui/fill.ts";
import { A, B, Browser, loginTotp, login, sleep, until, type Page } from "./ui-harness.ts";

const CODE = "123456";

/** An app that knows two logins of the site, both with a TOTP unless said otherwise. */
function browser(options: { paired?: boolean } = {}): Browser {
  const b = new Browser(options);
  b.state.logins = [loginTotp(A, "Example work", "alice@work.test"), loginTotp(B, "Example home", "bob@home.test")];
  b.state.totps.set(A, { code: CODE, expires_in: 20 });
  b.state.totps.set(B, { code: "654321", expires_in: 20 });
  return b;
}

/** An app with one login that has a TOTP and one that has not. */
function mixed(): Browser {
  const b = browser();
  b.state.logins = [loginTotp(A, "Example work", "alice@work.test"), login(B, "Example home", "bob@home.test")];
  b.state.totps.delete(B);
  return b;
}

const kinds = (p: Page) => p.sent.map((m) => m.kind);

test("detection: one-time-code, a generic name with a length, and a code in boxes are code fields, not login fields", async () => {
  const b = browser();
  for (const [page, count] of [["otp-single.html", 1], ["otp-code6.html", 1], ["otp-boxes.html", 6], ["otp-password-type.html", 1]] as const) {
    const p = await b.open(page);
    assert.equal(p.detector.otpGroups().length, 1, page);
    assert.equal(p.detector.otpGroups()[0]!.fields.length, count, page);
    assert.deepEqual(p.detector.groups(), [], `${page} is not a login group (neither a username nor a password)`);
    assert.equal(p.icons.length, 1, `${page}: one icon, on the field (or the first box)`);
    assert.equal(p.detector.otpFor(p.doc.querySelectorAll("input")[count - 1]!), p.detector.otpGroups()[0], "any box leads to its group");
  }
});

test("detection: SMS, phone, card, postcode, promo and bare names are left alone; a login form is not a code field", async () => {
  const b = browser();
  const sms = await b.open("otp-sms.html");
  assert.deepEqual(sms.detector.otpGroups(), []);
  assert.equal(sms.icons.length, 0);
  for (const page of ["classic-form.html", "two-step-first.html", "two-step-second.html", "register.html", "change-password.html"]) {
    const p = await b.open(page);
    assert.deepEqual(p.detector.otpGroups(), [], page);
  }
  // The code field of a page next to a login does not take the username's place.
  const first = await b.open("two-step-first.html");
  assert.equal(first.detector.groups()[0]?.step, "first");
});

test("one login with a TOTP: the icon fills the field at once, and the code is asked for only then", async () => {
  const b = mixed();
  const p = await b.open("otp-single.html");
  assert.deepEqual(b.state.totpAsked, [], "nothing is asked when the page loads");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "code filled");
  assert.equal(p.field("#c").value, CODE);
  assert.deepEqual(kinds(p), ["aegis.logins", "aegis.totp", "aegis.close"]);
  assert.deepEqual(b.state.totpAsked, [A], "only the entry with a TOTP, and only after the click");
  assert.equal(p.menu, null);
  // The code went through one reply and nowhere else: not in the list of logins, not in the credentials.
  assert.doesNotMatch(JSON.stringify(p.replies[0]), new RegExp(CODE));
  assert.equal(b.app.requests.some((r) => r.type === "get_credentials"), false, "no password was asked for");
});

test("D108/610: one login with a TOTP that matches only by domain: the menu opens with the page's host, nothing asked first", async () => {
  const b = mixed();
  b.state.logins = [{ ...loginTotp(A, "Example work", "alice@work.test"), match: "domain" }, login(B, "Example home", "bob@home.test")];
  const p = await b.open("otp-single.html", { url: "https://other.example.test/otp" });
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.items.length === 1, "menu with the one login");
  assert.match(p.menuText, /Fill on other\.example\.test\?/);
  assert.deepEqual(b.state.totpAsked, [], "no code before the choice");
  p.click(p.items[0]!);
  await until(() => p.field("#c").value !== "", "code filled after the choice");
  assert.equal(p.field("#c").value, CODE);
});

test("a generic name with maxlength 6: filled, and not taken for the first step of a login", async () => {
  const b = mixed();
  const p = await b.open("otp-code6.html");
  assert.deepEqual(p.detector.groups(), [], "'Continue' and a lone field do not make it a username");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "code filled");
  assert.equal(p.field("#c").value, CODE);
});

test("several logins with a TOTP: the menu lists only them, and a choice fills the code", async () => {
  const b = browser();
  b.state.logins = [...b.state.logins, login("33333333-3333-4333-8333-333333333333", "No code", "carol")];
  const p = await b.open("otp-single.html");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.items.length === 2, "menu with the two logins that have a TOTP");
  assert.doesNotMatch(p.menuText, /carol/);
  p.click(p.items[1]!);
  await until(() => p.field("#c").value !== "", "code filled");
  assert.equal(p.field("#c").value, "654321");
  assert.equal(p.menu, null);
  assert.deepEqual(b.state.totpAsked, [B]);
});

test("no login of the site has a TOTP: the menu says so, and no code is asked for", async () => {
  const b = new Browser(); // the two logins of the harness, without a TOTP
  const p = await b.open("otp-single.html");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /verification code/);
  assert.deepEqual(b.state.totpAsked, []);
  const empty = new Browser();
  empty.state.logins = [];
  const q = await empty.open("otp-single.html");
  q.click(q.iconOf(q.field("#c")));
  await until(() => q.menu !== null, "menu");
  assert.match(q.menuText, /No logins for this site/);
});

test("a code in six boxes: one digit per box, in order, one key pair per box, the focus back where it was", async () => {
  const b = mixed();
  const p = await b.open("otp-boxes.html");
  const boxes = [...p.doc.querySelectorAll<HTMLInputElement>(".d")];
  const seen: string[] = [];
  boxes.forEach((box, n) => {
    for (const type of ["keydown", "input", "keyup", "change"]) box.addEventListener(type, () => seen.push(`${n}:${type}`));
  });
  boxes[2]!.focus();
  p.click(p.iconOf(boxes[0]!));
  await until(() => boxes[5]!.value !== "", "code filled");
  assert.equal(boxes.map((x) => x.value).join(""), CODE);
  assert.deepEqual(
    seen,
    boxes.flatMap((_, n) => ["keydown", "input", "keyup", "change"].map((t) => `${n}:${t}`)),
    "each box got exactly its own sequence, in order",
  );
  assert.equal(p.doc.activeElement, boxes[0], "the icon click moved the focus to the first box: that is where it stays");
  // The code is a string of digits whatever the boxes are.
  assert.equal(p.menu, null);
});

test("the focus returns to the field the user was in, as for the login fields (D100/513)", async () => {
  const b = mixed();
  const p = await b.open("otp-code6.html");
  const other = p.doc.createElement("input");
  other.type = "checkbox";
  p.doc.body.append(other);
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "code filled");
  assert.equal(p.doc.activeElement, p.field("#c"));
});

test("a field that already holds another value is left alone, and the menu says so", async () => {
  const b = mixed();
  const p = await b.open("otp-code6.html");
  p.field("#c").value = "999999";
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /already filled/i);
  assert.equal(p.field("#c").value, "999999");
  // The same code again is not "another value".
  const same = await b.open("otp-code6.html");
  same.field("#c").value = CODE;
  same.click(same.iconOf(same.field("#c")));
  await until(() => same.menu === null && b.state.totpAsked.length === 2, "second fill done");
  assert.equal(same.field("#c").value, CODE);
});

test("a code longer than the field: nothing is written, and the menu says how many characters fit", async () => {
  const b = mixed();
  b.state.totps.set(A, { code: "12345678", expires_in: 20 });
  const p = await b.open("otp-code6.html");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /only 6 characters/);
  assert.equal(p.field("#c").value, "");
});

test("boxes and code of different lengths: not written either", () => {
  const dom = new Browser();
  return dom.open("otp-boxes.html").then((p) => {
    const group = p.detector.otpGroups()[0] as OtpGroup;
    assert.deepEqual(fillOtp(group, "12345678"), { outcome: "too_long", limit: 6 });
    assert.deepEqual(fillOtp(group, "1234"), { outcome: "mismatch" });
    assert.deepEqual(
      group.fields.map((f) => f.value),
      ["", "", "", "", "", ""],
    );
    assert.deepEqual(fillOtp(group, "123456"), { outcome: "filled" });
    // A box with another digit leaves the whole row as it is.
    group.fields[3]!.value = "9";
    assert.deepEqual(fillOtp(group, "654321").outcome, "kept");
    assert.equal(group.fields[0]!.value, "1");
    group.fields[3]!.readOnly = true;
    assert.equal(fillOtp(group, "123456").outcome, "readonly");
  });
});

test("the login page remembers an entry that has a TOTP: the code page fills with it, without a menu, once", async () => {
  const b = browser();
  // One page with both fields, filled with entry A through the menu.
  const login1 = await b.open("classic-form.html");
  login1.click(login1.iconOf(login1.field("#u")));
  await until(() => login1.items.length === 2, "menu");
  login1.click(login1.items[1]!); // B
  await until(() => login1.field("#p").value !== "", "login filled");
  const code = await b.open("otp-single.html");
  code.click(code.iconOf(code.field("#c")));
  await until(() => code.field("#c").value !== "", "code filled without a menu");
  assert.equal(code.field("#c").value, "654321", "the code of B, the entry just used");
  assert.equal(code.menu, null);
  // Used once: the next code page asks.
  const again = await b.open("otp-single.html");
  again.click(again.iconOf(again.field("#c")));
  await until(() => again.items.length === 2, "menu the next time");
});

test("two-step login: the choice made on the first step survives the password step and serves the code page", async () => {
  const b = browser();
  const first = await b.open("two-step-first.html");
  first.click(first.iconOf(first.field("#id")));
  await until(() => first.items.length === 2, "menu");
  first.click(first.items[1]!); // B
  await until(() => first.field("#id").value !== "", "username filled");
  const second = await b.open("two-step-second.html");
  second.click(second.iconOf(second.field("#pw")));
  await until(() => second.field("#pw").value !== "", "password filled without a menu");
  const code = await b.open("otp-boxes.html");
  code.click(code.iconOf(code.doc.querySelector(".d")!));
  await until(() => [...code.doc.querySelectorAll<HTMLInputElement>(".d")].every((x) => x.value !== ""), "boxes filled without a menu");
  assert.equal([...code.doc.querySelectorAll<HTMLInputElement>(".d")].map((x) => x.value).join(""), "654321");
});

test("a login without a TOTP is not remembered for the code page", async () => {
  const b = mixed();
  b.state.logins = [login(B, "Example home", "bob@home.test"), loginTotp(A, "Example work", "alice@work.test")];
  const login1 = await b.open("classic-form.html");
  login1.click(login1.iconOf(login1.field("#u")));
  await until(() => login1.items.length === 2, "menu");
  login1.click(login1.items[0]!); // B, no TOTP
  await until(() => login1.field("#p").value !== "", "login filled");
  const code = await b.open("otp-single.html");
  code.click(code.iconOf(code.field("#c")));
  // One login has a TOTP: that is a single match, so it fills; what matters is that B was not used.
  await until(() => code.field("#c").value !== "", "code filled");
  assert.deepEqual(b.state.totpAsked, [A]);
});

test("a remembered entry that has no TOTP is passed over for the ones that have", async () => {
  const b = browser();
  b.state.totps.delete(B); // B is still flagged `totp` in the list, but the app has no code for it
  const code = await b.open("otp-single.html");
  code.click(code.iconOf(code.field("#c")));
  await until(() => code.items.length === 2, "menu");
  code.click(code.items[1]!);
  await until(() => code.menu !== null && /no verification code/i.test(code.menuText), "the app says the entry has no TOTP");
  assert.equal(code.field("#c").value, "");
});

test("sub-frame: the icon is there, the menu says it does not fill in this frame, no code is asked for", async () => {
  const b = mixed();
  const p = await b.open("otp-single.html", { frameId: 3 });
  assert.equal(p.icons.length, 1);
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /does not fill in this frame/);
  assert.deepEqual(b.state.totpAsked, []);
  assert.equal(p.field("#c").value, "");
});

test("the keyboard: Alt+ArrowDown on a code box opens the menu of the row", async () => {
  const b = browser();
  const p = await b.open("otp-boxes.html");
  const box = p.doc.querySelectorAll<HTMLInputElement>(".d")[3]!;
  box.focus();
  p.key(box, "ArrowDown", { altKey: true });
  await until(() => p.items.length === 2, "menu");
  p.click(p.items[0]!);
  await until(() => p.doc.querySelectorAll<HTMLInputElement>(".d")[5]!.value !== "", "boxes filled");
  assert.equal([...p.doc.querySelectorAll<HTMLInputElement>(".d")].map((x) => x.value).join(""), CODE);
});

test("a locked database or a stopped app: the menu of the code field says so, as for the login fields", async () => {
  const b = browser();
  b.state.locked = true;
  const p = await b.open("otp-single.html");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /locked/i);
  const off = browser();
  off.state.off = true;
  const q = await off.open("otp-single.html");
  q.click(q.iconOf(q.field("#c")));
  await until(() => q.menu !== null, "menu");
  assert.match(q.menuText, /not running/i);
});

test("a code about to expire is not written: the next one is, once the clock has turned over", async () => {
  const b = mixed();
  let asked = 0;
  const respond = b.state.respond;
  b.state.respond = (request) => {
    if (request.type !== "get_totp") return respond(request);
    return asked++ === 0 ? { type: "totp", code: "111111", expires_in: 1 } : { type: "totp", code: "222222", expires_in: 29 };
  };
  const p = await b.open("otp-single.html", { codeSlackMs: 20 });
  const writes: string[] = [];
  p.field("#c").addEventListener("input", () => writes.push(p.field("#c").value));
  p.click(p.iconOf(p.field("#c")));
  await sleep(300);
  assert.equal(p.field("#c").value, "", "still waiting: the old code is not written");
  await until(() => p.field("#c").value !== "", "next code written", 3000);
  assert.deepEqual(writes, ["222222"]);
  assert.equal(asked, 2);
  assert.equal(p.menu, null);
});

test("a code that is still short-lived after the wait is written anyway: one retry, no loop", async () => {
  const b = mixed();
  let asked = 0;
  const respond = b.state.respond;
  b.state.respond = (request) => (request.type === "get_totp" ? (asked++, { type: "totp", code: `00000${asked}`, expires_in: 0 }) : respond(request));
  const p = await b.open("otp-single.html", { codeSlackMs: 10 });
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "filled", 3000);
  assert.equal(asked, 2);
  assert.equal(p.field("#c").value, "000002");
});

test("minCodeSeconds 0: the code is written as it comes, however little time it has", async () => {
  const b = mixed();
  b.state.totps.set(A, { code: CODE, expires_in: 1 });
  const p = await b.open("otp-single.html", { minCodeSeconds: 0 });
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "filled");
  assert.equal(p.field("#c").value, CODE);
  assert.deepEqual(b.state.totpAsked, [A]);
});

test("the gateway: the code goes out once with its time left, the URL is the frame's, other frames and strangers get nothing", async () => {
  const b = mixed();
  const p = await b.open("otp-single.html");
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.field("#c").value !== "", "filled");
  const reply = p.replies[1] as Record<string, unknown>;
  assert.deepEqual(Object.keys(reply).sort(), ["code", "expiresIn", "state"]);
  const asked = b.app.requests.filter((r) => r.type === "get_totp");
  assert.equal(asked.length, 1);
  assert.deepEqual({ ...asked[0], id: 0 }, { id: 0, type: "get_totp", url: "https://example.test/otp-single.html", entry: A });
  const sender = { id: "aegis-test-extension", url: "https://example.test/", frameId: 0, tab: { id: 1 } };
  const message = { kind: "aegis.totp", entry: B };
  assert.deepEqual(await b.gateway.handle(message, sender), { state: "no_totp" }, "the app has no code for B");
  assert.deepEqual(await b.gateway.handle(message, { ...sender, frameId: 2 }), { state: "blocked" });
  assert.equal(await b.gateway.handle(message, { ...sender, id: "other" }), null);
  assert.equal(await b.gateway.handle({ kind: "aegis.totp", entry: "not-an-id" }, sender), null);
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.totp", entry: A, url: "https://evil.test/" }, sender), {
    state: "ok",
    code: CODE,
    expiresIn: 20,
  });
  assert.equal((b.app.requests.filter((r) => r.type === "get_totp").pop() as { url: string }).url, "https://example.test/", "the sender's URL, not the message's");
  b.state.locked = true;
  assert.deepEqual(await b.gateway.handle({ kind: "aegis.totp", entry: A }, sender), { state: "locked" });
});

test("popup: a login with a TOTP chosen on a page with a code field fills it; one without says so", async () => {
  const b = new Browser({ paired: true });
  b.state.totps.set(A, { code: CODE, expires_in: 20 });
  b.state.logins = [loginTotp(A, "Example work", "alice@work.test"), login(B, "Example home", "bob@home.test")];
  const page = await b.open("otp-single.html");
  const popup = await b.openPopup();
  assert.equal(popup.logins.length, 2);
  popup.logins[1]!.click(); // B: no TOTP
  await until(() => /no verification code/i.test(popup.text), "the popup says the login has no TOTP");
  assert.equal(page.field("#c").value, "");
  assert.equal(popup.closed.count, 0);
  popup.logins[0]!.click();
  await until(() => page.field("#c").value !== "", "code filled");
  assert.equal(page.field("#c").value, CODE);
  assert.equal(popup.closed.count, 1, "the popup closes after filling");
  assert.doesNotMatch(popup.text, new RegExp(CODE));
  assert.deepEqual(page.sent.map((m) => m.kind), ["aegis.totp", "aegis.totp"]);
});

test("popup: the field with the focus decides; with none, the login fields come first, then the code", async () => {
  const b = browser({ paired: true });
  // A page with both a login form and a code field: the focus says which.
  const page = await b.open("classic-form.html");
  const code = page.doc.createElement("input");
  code.name = "otp";
  code.setAttribute("autocomplete", "one-time-code");
  page.doc.body.append(code);
  await until(() => page.detector.otpGroups().length === 1, "code field detected");
  const popup = await b.openPopup();
  code.focus();
  popup.logins[0]!.click();
  await until(() => code.value !== "", "code filled");
  assert.equal(page.field("#p").value, "", "the login fields were left alone");
  const second = await b.open("classic-form.html");
  const code2 = second.doc.createElement("input");
  code2.name = "otp";
  code2.setAttribute("autocomplete", "one-time-code");
  second.doc.body.append(code2);
  await until(() => second.detector.otpGroups().length === 1, "code field detected");
  const popup2 = await b.openPopup();
  popup2.logins[0]!.click();
  await until(() => second.field("#p").value !== "", "login filled");
  assert.equal(code2.value, "");
});

test("popup: a page with only a code field and no login fields is not 'no fields'", async () => {
  const b = browser({ paired: true });
  const page = await b.open("otp-boxes.html");
  const popup = await b.openPopup();
  popup.logins[0]!.click();
  await until(() => [...page.doc.querySelectorAll<HTMLInputElement>(".d")].every((x) => x.value !== ""), "boxes filled");
  assert.doesNotMatch(popup.text, /No login fields/);
});

test("texts of the code menu follow the browser's language", async () => {
  const b = new Browser();
  const p = await b.open("otp-single.html", { language: "it" });
  p.click(p.iconOf(p.field("#c")));
  await until(() => p.menu !== null, "menu");
  assert.match(p.menuText, /codice di verifica/);
});
