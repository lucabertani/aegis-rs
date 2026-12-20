// Filling in pages that keep a model of their own (React-, Vue-, Angular-like and plain pages).
// The pages in `pages/framework-*.html` imitate how each family reads its fields; no real framework
// is loaded.

import assert from "node:assert/strict";
import { test } from "node:test";

import { fillGroup, fillOtp } from "../src/ui/fill.ts";
import { A, Browser, login, sleep, until, type Page } from "./ui-harness.ts";

const USER = `user-of-${A[0]}`;
const PASS = `secret-of-${A[0]}`;

/** A browser whose app knows one login, so a click on the icon fills at once. */
async function fillThrough(page: string): Promise<Page> {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open(page);
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.field("#p").value !== "" && p.field("#u").value !== "", "filled");
  await sleep(5);
  return p;
}

const button = (p: Page) => p.field("#go") as unknown as HTMLButtonElement;
const model = (p: Page) => (p.win as unknown as { model: any }).model;

test("React-like controlled inputs: the state gets both values and the button enables", async () => {
  const p = await fillThrough("framework-react.html");
  assert.equal(model(p).u, USER);
  assert.equal(model(p).p, PASS);
  assert.equal(p.field("#u").value, USER, "the render did not undo the fill");
  assert.equal(p.field("#p").value, PASS);
  assert.equal(button(p).disabled, false);
});

test("React-like page: a plain `value = x` plus events is dropped by the value tracker (why the native setter is needed)", async () => {
  const b = new Browser();
  const p = await b.open("framework-react.html");
  const u = p.field("#u");
  u.value = "typed-by-script";
  u.dispatchEvent(new p.win.Event("input", { bubbles: true }));
  u.dispatchEvent(new p.win.Event("change", { bubbles: true }));
  await sleep(5);
  assert.equal(model(p).u, "", "the page never learnt of the value");
  assert.equal(button(p).disabled, true);

  // The same value through the prototype's setter is seen.
  const set = Object.getOwnPropertyDescriptor(p.win.HTMLInputElement.prototype, "value")!.set!;
  set.call(u, "typed-natively");
  u.dispatchEvent(new p.win.Event("input", { bubbles: true }));
  await sleep(5);
  assert.equal(model(p).u, "typed-natively");
});

test("Vue-like v-model: `input` for the email, `change` for the lazy password", async () => {
  const p = await fillThrough("framework-vue.html");
  assert.equal(model(p).u, USER);
  assert.equal(model(p).p, PASS);
  assert.equal(button(p).disabled, false);
});

test("Vue-like page: a field in the middle of a composition is not updated (we never open one)", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("framework-vue.html");
  const u = p.field("#u");
  u.dispatchEvent(new p.win.Event("compositionstart"));
  assert.equal((u as unknown as { composing?: boolean }).composing, true);
  u.dispatchEvent(new p.win.Event("compositionend"));
  p.click(p.iconOf(u));
  await until(() => model(p).p !== "", "filled");
  assert.equal(model(p).u, USER, "no stuck composition flag: the value reaches the model");
});

test("Angular-like controls: values, dirty and touched, valid form, enabled button", async () => {
  const p = await fillThrough("framework-angular.html");
  const { u, p: pw } = model(p).controls;
  assert.equal(u.value, USER, "updateOn blur: committed by the blur");
  assert.equal(pw.value, PASS);
  for (const c of [u, pw]) {
    assert.equal(c.dirty, true);
    assert.equal(c.pristine, false);
    assert.equal(c.touched, true);
    assert.equal(c.valid, true);
  }
  assert.equal(model(p).valid, true);
  assert.equal(button(p).disabled, false);
  assert.equal((p.doc.getElementById("hint") as HTMLElement).hidden, true);
});

test("plain page with validation on keyup: key events enable the button", async () => {
  const p = await fillThrough("framework-vanilla.html");
  assert.equal(button(p).disabled, false);
  assert.equal(model(p).keydowns, 2, "one key pair per field, not one per character");
  assert.equal(model(p).keyups, 2);
  assert.equal(model(p).blurs, 2);
});

test("the sequence of events on one field, in order, without the secret in any event object", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("classic-form.html");
  const seen: string[] = [];
  const events: Event[] = [];
  for (const type of ["focus", "keydown", "input", "keyup", "change", "blur"]) {
    p.field("#p").addEventListener(type, (e) => {
      seen.push(type);
      events.push(e);
    });
  }
  p.click(p.iconOf(p.field("#p")));
  await until(() => p.field("#p").value !== "", "filled");
  // The icon click focuses the field; filling the username (first) moves focus away and back, then the
  // password gets its own sequence, and focus returns to where it was.
  assert.deepEqual(seen, ["focus", "blur", "focus", "keydown", "input", "keyup", "change", "blur", "focus"]);
  const input = events[4] as InputEvent;
  assert.equal(input.inputType, "insertReplacementText");
  assert.equal(input.data, null);
  assert.equal(input.bubbles, true);
  assert.equal(input.cancelable, false);
  for (const e of events) assert.doesNotMatch(JSON.stringify(Object.entries(e as unknown as Record<string, unknown>)), /secret/);
});

test("focus ends where the user had it", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("classic-form.html");
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.field("#p").value !== "", "filled");
  assert.equal(p.doc.activeElement, p.field("#u"));

  const q = await b.open("classic-form.html");
  q.field("#p").focus();
  q.click(q.iconOf(q.field("#u")));
  await until(() => q.field("#p").value !== "", "filled");
  assert.equal(q.doc.activeElement, q.field("#u"), "the icon click moved focus to its field; that is where it stays");
});

async function plain(): Promise<Page> {
  return new Browser().open("classic-form.html");
}

function group(p: Page) {
  const [g] = p.detector.groups();
  assert.ok(g);
  return g;
}

test("a field the user already filled with something else is kept; the other one is filled", async () => {
  const p = await plain();
  p.field("#u").value = "typed by hand";
  const result = fillGroup(group(p), { username: "alice", password: "pw-123456" });
  assert.deepEqual(result, { username: "kept", password: "filled" });
  assert.equal(p.field("#u").value, "typed by hand");
  assert.equal(p.field("#p").value, "pw-123456");
});

test("a field holding the same value, or only spaces, is written", async () => {
  const p = await plain();
  p.field("#u").value = "alice";
  p.field("#p").value = "   ";
  assert.deepEqual(fillGroup(group(p), { username: "alice", password: "pw-123456" }), { username: "filled", password: "filled" });
  assert.equal(p.field("#p").value, "pw-123456");
});

test("from the username: both fields are replaced (D150)", async () => {
  const p = await plain();
  p.field("#u").value = "typed by hand";
  p.field("#p").value = "an old one";
  assert.deepEqual(fillGroup(group(p), { username: "alice", password: "pw" }, { from: "username" }), { username: "filled", password: "filled" });
  assert.equal(p.field("#u").value, "alice");
  assert.equal(p.field("#p").value, "pw");
});

test("from the password: the password is replaced, a different username before it is kept (D150)", async () => {
  const p = await plain();
  p.field("#u").value = "typed by hand";
  p.field("#p").value = "an old one";
  assert.deepEqual(fillGroup(group(p), { username: "alice", password: "pw" }, { from: "password" }), { username: "kept", password: "filled" });
  assert.equal(p.field("#u").value, "typed by hand");
  assert.equal(p.field("#p").value, "pw");
  // An empty username is still written: nothing is replaced there.
  const q = await plain();
  assert.deepEqual(fillGroup(group(q), { username: "alice", password: "pw" }, { from: "password" }), { username: "filled", password: "filled" });
});

test("overwrite: always replaces the boxes of a code", async () => {
  const p = await new Browser().open("otp-code6.html");
  const [code] = p.detector.otpGroups();
  assert.ok(code);
  code.fields[0]!.value = "999999";
  assert.equal(fillOtp(code, "123456", { overwrite: "always" }).outcome, "filled");
  assert.equal(code.fields[0]!.value, "123456");
});

test("readonly and disabled fields are never touched, and fire nothing", async () => {
  const p = await plain();
  const fired: string[] = [];
  for (const type of ["focus", "keydown", "input", "keyup", "change", "blur"]) {
    p.field("#u").addEventListener(type, () => fired.push(type));
    p.field("#p").addEventListener(type, () => fired.push(type));
  }
  p.field("#u").readOnly = true;
  p.field("#p").disabled = true;
  assert.deepEqual(fillGroup(group(p), { username: "alice", password: "pw" }), { username: "readonly", password: "readonly" });
  assert.equal(p.field("#u").value, "");
  assert.equal(p.field("#p").value, "");
  assert.deepEqual(fired, []);
});

test("a value longer than maxlength: nothing is written to either field", async () => {
  const p = await plain();
  p.field("#p").maxLength = 8;
  const result = fillGroup(group(p), { username: "alice", password: "123456789" });
  assert.deepEqual(result, { username: "none", password: "too_long", limit: 8 });
  assert.equal(p.field("#u").value, "", "no half-filled form");
  assert.equal(p.field("#p").value, "");
  // A value that fits exactly is written.
  assert.equal(fillGroup(group(p), { username: "alice", password: "12345678" }).password, "filled");
});

test("too long for the field: the menu says so and stays open", async () => {
  const b = new Browser();
  b.state.logins = [login(A, "Only one", "solo")];
  const p = await b.open("classic-form.html");
  p.field("#p").maxLength = 5;
  p.click(p.iconOf(p.field("#u")));
  await until(() => p.menu !== null && /accepts only 5 characters/.test(p.menuText), "message");
  assert.equal(p.field("#u").value, "");
  assert.equal(p.field("#p").value, "");
  assert.doesNotMatch(p.menuText, /secret/);
});

test("a field that left the page is skipped", async () => {
  const p = await plain();
  const g = group(p);
  p.field("#u").remove();
  assert.deepEqual(fillGroup(g, { username: "alice", password: "pw" }), { username: "none", password: "filled" });
});

test("EXT-D15.9: inputs inside a disabled <fieldset> are treated as disabled and never touched", async () => {
  const p = await plain();
  const fieldset = p.doc.createElement("fieldset");
  fieldset.disabled = true;
  const u = p.field("#u");
  const pw = p.field("#p");
  u.parentElement!.insertBefore(fieldset, u);
  fieldset.append(u, pw);
  assert.equal(u.disabled, false, "own .disabled property is still false");
  assert.equal(u.matches(":disabled"), true, ":disabled catches fieldset[disabled]");
  assert.deepEqual(fillGroup({ username: u, password: pw, form: u.form, step: "single" }, { username: "alice", password: "pw" }), {
    username: "readonly",
    password: "readonly",
  });
  assert.equal(u.value, "");
  assert.equal(pw.value, "");
});

test("EXT-D15.9: focus restoration walks through open Shadow DOM", async () => {
  const p = await plain();
  const host = p.doc.createElement("div");
  const shadow = host.attachShadow({ mode: "open" });
  const u = p.doc.createElement("input");
  u.type = "text";
  const pw = p.doc.createElement("input");
  pw.type = "password";
  shadow.append(u, pw);
  p.doc.body.appendChild(host);
  u.focus();
  assert.equal(shadow.activeElement, u);
  assert.deepEqual(fillGroup({ username: u, password: pw, form: null, step: "single" }, { username: "alice", password: "pw" }), {
    username: "filled",
    password: "filled",
  });
  assert.equal(shadow.activeElement, u, "focus restored to the input inside the shadow root");
});
