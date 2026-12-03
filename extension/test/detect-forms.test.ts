// Registration and change-password forms are reported on their own (D98/494, step 6.6).

import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import type { PasswordForm } from "../src/detect/classify.ts";
import { FieldDetector } from "../src/detect/detector.ts";

const pages = join(dirname(fileURLToPath(import.meta.url)), "pages");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

async function detect(name: string): Promise<{ d: FieldDetector; doc: Document }> {
  const dom = await JSDOM.fromFile(join(pages, name), { url: `https://example.test/${name}`, runScripts: "dangerously" });
  await sleep(10);
  const d = new FieldDetector(dom.window.document, { debounceMs: 15, maxWaitMs: 80 });
  d.start();
  return { d, doc: dom.window.document };
}

const shape = (f: PasswordForm) => ({
  kind: f.kind,
  user: f.username?.getAttribute("name") ?? null,
  current: f.current?.getAttribute("name") ?? null,
  fresh: f.fresh.getAttribute("name"),
  confirm: f.confirm?.getAttribute("name") ?? null,
});

test("the mixed page: still no login group, and four forms of their own kind", async () => {
  const { d } = await detect("distractors-passwords.html");
  assert.equal(d.groups().length, 0);
  assert.deepEqual(d.forms().map(shape), [
    { kind: "change", user: "username", current: "old", fresh: "new", confirm: "confirm" },
    { kind: "register", user: "username", current: null, fresh: "password", confirm: "password_confirmation" },
    { kind: "register", user: "email", current: null, fresh: "pw", confirm: null },
    { kind: "register", user: "user", current: null, fresh: "a", confirm: "b" },
  ]);
  d.stop();
});

test("registration (the username wins over the email), change without a username, reset, and a plain login", async () => {
  const reg = await detect("register.html");
  assert.deepEqual(reg.d.forms().map(shape), [{ kind: "register", user: "username", current: null, fresh: "password", confirm: "password_confirmation" }]);
  assert.equal(reg.d.groups().length, 0);
  reg.d.stop();

  const change = await detect("change-password.html");
  assert.deepEqual(change.d.forms().map(shape), [{ kind: "change", user: null, current: "current_password", fresh: "new_password", confirm: "confirm_password" }]);
  change.d.stop();

  const reset = await detect("reset-password.html");
  assert.deepEqual(reset.d.forms().map(shape), [{ kind: "change", user: null, current: null, fresh: "password", confirm: null }]);
  reset.d.stop();

  const login = await detect("classic-form.html");
  assert.equal(login.d.forms().length, 0);
  assert.equal(login.d.groups().length, 1);
  login.d.stop();
});

test("a form added later is found and reported through onChange", async () => {
  const { d, doc } = await detect("classic-form.html");
  let calls = 0;
  d.onChange(() => calls++);
  const form = doc.createElement("form");
  form.innerHTML =
    '<input type="text" name="nick" autocomplete="username"><input type="password" name="a" autocomplete="new-password"><input type="password" name="b" autocomplete="new-password">';
  doc.body.appendChild(form);
  for (let i = 0; i < 600 && calls < 1; i++) await sleep(5);
  assert.ok(calls >= 1);
  assert.equal(d.forms().length, 1);
  assert.equal(d.groups().length, 1, "the login form is still there");
  d.stop();
});
