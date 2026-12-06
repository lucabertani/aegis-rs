// Field detection against the local test pages in test/pages/, in a jsdom document.

import assert from "node:assert/strict";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { JSDOM } from "jsdom";

import { FieldDetector } from "../src/detect/detector.ts";
import type { LoginGroup } from "../src/detect/classify.ts";

const pages = join(dirname(fileURLToPath(import.meta.url)), "pages");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
/** Waits for a change the detector reports after its debounce; a fixed sleep is too short when the machine is busy. */
async function until(check: () => boolean, what: string, timeoutMs = 3000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!check()) {
    if (Date.now() > end) throw new Error(`timed out waiting for: ${what}`);
    await sleep(5);
  }
}
const FAST = { debounceMs: 15, maxWaitMs: 80 };

async function open(name: string): Promise<{ dom: JSDOM; doc: Document; win: JSDOM["window"] }> {
  const dom = await JSDOM.fromFile(join(pages, name), { url: `https://example.test/${name}`, runScripts: "dangerously" });
  await sleep(10); // let inline scripts and the load event run
  return { dom, doc: dom.window.document, win: dom.window };
}

function detect(doc: Document, extra: ConstructorParameters<typeof FieldDetector>[1] = {}): FieldDetector {
  const d = new FieldDetector(doc, { ...FAST, ...extra });
  d.start();
  return d;
}

const names = (g: LoginGroup) => ({
  step: g.step,
  user: g.username?.getAttribute("name") ?? g.username?.id ?? null,
  pass: g.password?.getAttribute("name") ?? g.password?.id ?? null,
});

test("classic form: username and password, one group", async () => {
  const { doc } = await open("classic-form.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 1);
  const g = d.groups()[0]!;
  assert.deepEqual(names(g), { step: "single", user: "username", pass: "password" });
  assert.equal(d.infoFor(g.username!)?.role, "username");
  assert.equal(d.infoFor(g.password!)?.role, "password");
  assert.equal(d.infoFor(doc.querySelector("[name=remember]")!), null);
  d.stop();
});

test("fields without a form element; the search box is not the username", async () => {
  const { doc } = await open("no-form.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 1);
  assert.deepEqual(names(d.groups()[0]!), { step: "single", user: "login_id", pass: "pass" });
  assert.equal(d.infoFor(doc.getElementById("q")!), null);
  d.stop();
});

test("two-step login, two separate pages", async () => {
  const one = await open("two-step-first.html");
  const d1 = detect(one.doc);
  assert.equal(d1.groups().length, 1);
  assert.deepEqual(names(d1.groups()[0]!), { step: "first", user: "identifier", pass: null });
  d1.stop();

  const two = await open("two-step-second.html");
  const d2 = detect(two.doc);
  assert.equal(d2.groups().length, 1);
  assert.deepEqual(names(d2.groups()[0]!), { step: "second", user: null, pass: "Passwd" });
  d2.stop();
});

test("two-step login in one page: the views change under the detector", async () => {
  const { doc, win } = await open("two-step-spa.html");
  const d = detect(doc);
  const seen: string[] = [];
  d.onChange((gs) => seen.push(gs.map((g) => g.step).join("+")));
  assert.deepEqual(d.groups().map((g) => g.step), ["first"]);
  (doc.getElementById("next") as HTMLElement).click();
  await until(() => d.groups().map((g) => g.step).join() === "second", "the second step");
  assert.deepEqual(d.groups().map((g) => g.step), ["second"]);
  assert.deepEqual(seen, ["second"]);
  (win as unknown as { viewOne(): void }).viewOne();
  await until(() => d.groups().map((g) => g.step).join() === "first", "the first step again");
  assert.deepEqual(d.groups().map((g) => g.step), ["first"]);
  d.stop();
});

test("form inserted after load, and a modal revealed by a class", async () => {
  const { doc, win } = await open("dynamic.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 0);
  let calls = 0;
  d.onChange(() => calls++);
  (win as unknown as { showLogin(): void }).showLogin();
  await until(() => d.groups().length === 1, "the form inserted");
  assert.deepEqual(d.groups().map(names), [{ step: "single", user: "email", pass: "password" }]);
  (win as unknown as { revealModal(): void }).revealModal();
  await until(() => d.groups().length === 2, "the modal revealed");
  assert.equal(d.groups().length, 2);
  assert.equal(calls, 2);
  doc.getElementById("late")!.remove();
  await until(() => d.groups().length === 1, "the late form removed");
  assert.deepEqual(d.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d.stop();
});

test("continuous mutations are coalesced: few scans, and the last state is seen", async () => {
  const { doc } = await open("dynamic.html");
  const d = detect(doc);
  let scans = 0;
  const real = d.scanNow.bind(d);
  d.scanNow = () => (scans++, real());
  const root = doc.getElementById("root")!;
  for (let i = 0; i < 200; i++) root.appendChild(doc.createElement("div"));
  root.innerHTML = '<input name="username"><input type="password" name="password">';
  await until(() => d.groups().length === 1, "the last state");
  assert.ok(scans <= 2, `expected at most 2 scans, got ${scans}`);
  assert.equal(d.groups().length, 1);
  d.stop();
});

test("pages without inputs ignore attribute noise", async () => {
  const { doc } = await open("dynamic.html");
  doc.getElementById("modal")!.remove();
  const d = detect(doc);
  let scans = 0;
  const real = d.scanNow.bind(d);
  d.scanNow = () => (scans++, real());
  for (let i = 0; i < 50; i++) doc.body.className = "c" + i;
  await sleep(60);
  assert.equal(scans, 0);
  d.stop();
});

test("same-origin iframe: read from the parent, or by the frame's own detector", async () => {
  const { doc } = await open("iframe-same-origin.html");
  const frameDoc = (doc.getElementById("frame") as HTMLIFrameElement).contentDocument!;
  // Default (content script): the parent does not look inside; each frame runs its own.
  const parent = detect(doc);
  assert.equal(parent.groups().length, 0);
  parent.stop();
  const own = detect(frameDoc);
  assert.deepEqual(own.groups().map(names), [{ step: "single", user: "user", pass: "pass" }]);
  own.stop();
  // Optional: the parent descends into reachable frames.
  const deep = detect(doc, { descendFrames: true });
  assert.deepEqual(deep.groups().map(names), [{ step: "single", user: "user", pass: "pass" }]);
  deep.stop();
});

test("cross-origin iframe: unreachable, no error, nothing read", async () => {
  const { doc } = await open("iframe-same-origin.html");
  const frame = doc.getElementById("frame") as HTMLIFrameElement;
  Object.defineProperty(frame, "contentDocument", {
    get() {
      throw new DOMException("Blocked a frame with another origin", "SecurityError");
    },
  });
  const d = detect(doc, { descendFrames: true });
  assert.equal(d.groups().length, 0);
  d.stop();
});

test("open shadow roots: whole form inside one root, and one input per component", async () => {
  const { doc } = await open("shadow-dom.html");
  const d = detect(doc);
  const gs = d.groups();
  assert.equal(gs.length, 2, JSON.stringify(gs.map(names)));
  const inBox = gs.find((g) => g.username?.id === "a")!;
  assert.equal(inBox.password?.id, "b");
  const split = gs.find((g) => g !== inBox)!;
  assert.equal(split.step, "single");
  assert.equal(split.username?.type, "text");
  assert.equal(split.password?.type, "password");
  // Closed roots are not reachable.
  assert.equal(gs.some((g) => g.username?.getRootNode() !== doc && (g.username?.getRootNode() as ShadowRoot).mode === "closed"), false);
  d.stop();
});

test("a shadow root attached later is picked up", async () => {
  const { doc } = await open("dynamic.html");
  doc.getElementById("modal")!.remove();
  const d = detect(doc);
  const host = doc.createElement("div");
  doc.body.appendChild(host);
  host.attachShadow({ mode: "open" }).innerHTML = '<input name="username"><input type="password" name="password">';
  await until(() => d.groups().length === 1, "the shadow root's form");
  d.stop();
});

test("search and newsletter fields are not login fields", async () => {
  const { doc } = await open("distractors-search-newsletter.html");
  const d = detect(doc);
  assert.deepEqual(d.groups().map(names), []);
  d.stop();
});

test("change password (three fields) and registration (confirmation, new-password) are not logins", async () => {
  const { doc } = await open("distractors-passwords.html");
  const d = detect(doc);
  assert.deepEqual(d.groups().map(names), []);
  d.stop();
});

test("hidden, invisible, disabled and one-time-code fields are not login fields", async () => {
  const { doc } = await open("distractors-hidden-otp.html");
  const d = detect(doc);
  assert.deepEqual(d.groups().map(names), []);
  d.stop();
});

test("one real login among search, coupon and newsletter fields", async () => {
  const { doc } = await open("mixed.html");
  const d = detect(doc);
  assert.deepEqual(d.groups().map(names), [{ step: "single", user: "email", pass: "pass" }]);
  d.stop();
});

test("a password shown as text keeps its role", async () => {
  const { doc } = await open("classic-form.html");
  const d = detect(doc);
  const p = doc.getElementById("p") as HTMLInputElement;
  p.type = "text"; // the "show password" button
  await sleep(60);
  assert.equal(d.infoFor(p)?.role, "password");
  d.stop();
});

test("the detector does not touch the page: no globals, no events, no attributes", async () => {
  const { doc, win } = await open("classic-form.html");
  const before = doc.documentElement.outerHTML;
  const globals = Object.keys(win).length;
  const events: string[] = [];
  for (const t of ["input", "change", "focus", "click", "keydown"]) doc.addEventListener(t, () => events.push(t), true);
  const d = detect(doc);
  d.stop();
  assert.equal(doc.documentElement.outerHTML, before);
  assert.equal(Object.keys(win).length, globals);
  assert.deepEqual(events, []);
});

test("stop() disconnects: later changes are ignored", async () => {
  const { doc } = await open("dynamic.html");
  const d = detect(doc);
  d.stop();
  doc.getElementById("modal")!.classList.remove("closed");
  await sleep(60);
  assert.equal(d.groups().length, 0);
});

test("AD FS sign-in: a surname in the username's placeholder does not hide the username", async () => {
  const { doc } = await open("adfs-login.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 1);
  assert.deepEqual(names(d.groups()[0]!), { step: "single", user: "UserName", pass: "Password" });
  d.stop();
});
