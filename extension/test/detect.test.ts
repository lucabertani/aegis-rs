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

test("RelaxBanking sign-in: \"Codice utente o nickname\" is the username, not a code field", async () => {
  const { doc } = await open("relaxbanking-login.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 1);
  const g = d.groups()[0]!;
  assert.equal(g.step, "single");
  assert.equal(g.username?.id, "codUser");
  assert.equal(g.password?.id, "password");
  d.stop();
});

test("Reply OWL sign-in: name=username is the username although its id is \"nome\"", async () => {
  const { doc } = await open("owl-reply-login.html");
  const d = detect(doc);
  assert.equal(d.groups().length, 1);
  const g = d.groups()[0]!;
  assert.equal(g.step, "single");
  assert.equal(g.username?.id, "nome");
  assert.equal(g.password?.id, "pass");
  d.stop();
});

test("\"codice\" naming an identifier does not hide a username; a real code field stays a code field", () => {
  const cases: [string, string | null][] = [
    // Label with "codice" + an identifier noun, no autocomplete: still the username.
    [`<label for="u">Codice cliente</label><input id="u" type="text">`, "u"],
    [`<input name="codiceTitolare" type="text" placeholder="Codice del titolare">`, "codiceTitolare"],
    [`<input name="codiceutente" type="text">`, "codiceutente"],
    [`<input name="userCode" type="text" placeholder="User code">`, "userCode"],
    // The page says username, the label only says "codice": the page wins.
    [`<label for="u">Codice personale</label><input id="u" type="text" autocomplete="username">`, "u"],
    // A one-time code in the name or id stays a code, whatever the label says.
    [`<label for="o">Codice utente</label><input id="o" name="otp" type="text" autocomplete="username">`, null],
    [`<label for="o">Codice di verifica</label><input id="o" type="text">`, null],
  ];
  for (const [field, user] of cases) {
    const { doc } = fromHtml(`<!doctype html><form>${field}<input type="password" name="pw"><button>Accedi</button></form>`);
    const d = detect(doc);
    const g = d.groups()[0]!;
    assert.equal(g.username ? g.username.getAttribute("id") ?? g.username.getAttribute("name") : null, user, field);
    d.stop();
  }
});

function fromHtml(html: string, url = "https://example.test/page"): { dom: JSDOM; doc: Document; win: JSDOM["window"] } {
  const dom = new JSDOM(html, { url });
  return { dom, doc: dom.window.document, win: dom.window };
}

test("EXT-D01: watchedAncestors ignores unrelated class/style and childList noise while still detecting CSS modals", async () => {
  // 1. Page with a visible search input + non-fillable inputs: attribute noise on body/progress causes 0 rescans.
  const noisy = fromHtml(`<!doctype html><html><body>
    <input type="search" name="q">
    <input type="checkbox" name="c"><input type="hidden" name="h">
    <div id="progress" style="width: 10%"></div>
    <div id="feed"></div>
  </body></html>`);
  const dNoisy = detect(noisy.doc);
  let scans = 0;
  const realNoisy = dNoisy.scanNow.bind(dNoisy);
  dNoisy.scanNow = () => (scans++, realNoisy());
  const progress = noisy.doc.getElementById("progress")!;
  for (let i = 0; i < 30; i++) {
    noisy.doc.body.className = "tick-" + i;
    progress.setAttribute("style", `width: ${i}%`);
  }
  // Unrelated iframe insertion when descendFrames=false is also ignored.
  const frame = noisy.doc.createElement("iframe");
  noisy.doc.getElementById("feed")!.appendChild(frame);
  frame.remove();
  await sleep(60);
  assert.equal(scans, 0, "unrelated attribute/iframe mutations should not trigger scans");
  dNoisy.stop();

  // 2. Page with an active login form: unrelated childList additions/removals cause 0 rescans.
  const active = fromHtml(`<!doctype html><html><body>
    <form><input name="username"><input type="password" name="password"><button>Sign in</button></form>
    <div id="toasts"></div>
  </body></html>`);
  const dActive = detect(active.doc);
  assert.equal(dActive.groups().length, 1);
  let activeScans = 0;
  const realActive = dActive.scanNow.bind(dActive);
  dActive.scanNow = () => (activeScans++, realActive());
  const toast = active.doc.createElement("div");
  toast.textContent = "Saved";
  active.doc.getElementById("toasts")!.appendChild(toast);
  toast.remove();
  active.doc.body.className = "theme-dark";
  await sleep(60);
  assert.equal(activeScans, 0, "unrelated DOM mutations with active login should not force rescan");
  dActive.stop();

  // 3. Global selector `body.login-open .modal` reveals a hidden password modal via body class change.
  const modalPage = fromHtml(`<!doctype html><html><head>
    <style>body:not(.login-open) .modal { display: none; }</style>
  </head><body>
    <div class="modal"><input name="email" type="email"><input name="password" type="password"></div>
  </body></html>`);
  const dModal = detect(modalPage.doc);
  assert.equal(dModal.groups().length, 0);
  modalPage.doc.body.classList.add("login-open");
  await until(() => dModal.groups().length === 1, "global body selector modal revealed");
  assert.deepEqual(dModal.groups().map(names), [{ step: "single", user: "email", pass: "password" }]);
  dModal.stop();

  // 4. Repeated non-shadow custom elements (e.g. Web Components, defined as on YouTube) do not rescan on every insertion.
  // (A tag not defined yet keeps being looked at: it may attach a shadow root with a form once defined.)
  const wc = fromHtml(`<!doctype html><html><body><div id="list"></div></body></html>`);
  wc.win.customElements.define("yt-icon", class extends wc.win.HTMLElement {});
  const dWc = detect(wc.doc);
  let wcScans = 0;
  const realWc = dWc.scanNow.bind(dWc);
  dWc.scanNow = () => (wcScans++, realWc());
  const list = wc.doc.getElementById("list")!;
  list.appendChild(wc.doc.createElement("yt-icon"));
  await sleep(50);
  assert.equal(wcScans, 1, "first unseen custom element scans once");
  for (let i = 0; i < 20; i++) list.appendChild(wc.doc.createElement("yt-icon"));
  await sleep(60);
  assert.equal(wcScans, 1, "subsequent insertions of same light custom element do not rescan");
  dWc.stop();
});

test("EXT-D02: load capture listener is only registered for descendFrames and filters to iframe/frame", async () => {
  // descendFrames=false (default): even iframe load events do not trigger scans.
  const p1 = fromHtml(`<!doctype html><html><body><img id="pic"><iframe id="fr"></iframe></body></html>`);
  const d1 = detect(p1.doc);
  let scans1 = 0;
  const real1 = d1.scanNow.bind(d1);
  d1.scanNow = () => (scans1++, real1());
  p1.doc.getElementById("pic")!.dispatchEvent(new p1.win.Event("load"));
  p1.doc.getElementById("fr")!.dispatchEvent(new p1.win.Event("load"));
  await sleep(60);
  assert.equal(scans1, 0);
  d1.stop();

  // descendFrames=true: img load is ignored, iframe load schedules a scan.
  const p2 = fromHtml(`<!doctype html><html><body><img id="pic"><iframe id="fr"></iframe></body></html>`);
  const d2 = detect(p2.doc, { descendFrames: true });
  let scans2 = 0;
  const real2 = d2.scanNow.bind(d2);
  d2.scanNow = () => (scans2++, real2());
  p2.doc.getElementById("pic")!.dispatchEvent(new p2.win.Event("load"));
  await sleep(50);
  assert.equal(scans2, 0, "img load must not trigger scan");
  p2.doc.getElementById("fr")!.dispatchEvent(new p2.win.Event("load"));
  await until(() => scans2 === 1, "iframe load triggers scan");
  assert.equal(scans2, 1);
  d2.stop();
});

test("EXT-D04: email address, nome utente, paired login buttons, and segmented matching", async () => {
  // 1. Email address label & camelCase emailAddress are accepted, while postal address & standalone nome are blocked.
  const p1 = fromHtml(`<!doctype html><html><body>
    <form id="f1">
      <label for="e1">Email address</label>
      <input id="e1" type="email" name="email">
      <input type="password" name="pw1">
    </form>
    <form id="f2">
      <input type="text" name="emailAddress" placeholder="Email Address">
      <input type="password" name="pw2">
    </form>
    <form id="f3">
      <label for="u3">Nome utente</label>
      <input id="u3" type="text" name="email">
      <input type="password" name="pw3">
    </form>
    <form id="f4">
      <label for="addr">Street address</label>
      <input id="addr" type="text" name="address">
      <label for="fn">Nome</label>
      <input id="fn" type="text" name="nome">
      <input type="password" name="pw4">
    </form>
  </body></html>`);
  const d1 = detect(p1.doc);
  assert.deepEqual(d1.groups().map(names), [
    { step: "single", user: "email", pass: "pw1" },
    { step: "single", user: "emailAddress", pass: "pw2" },
    { step: "single", user: "email", pass: "pw3" },
    { step: "second", user: null, pass: "pw4" },
  ]);
  d1.stop();

  // 2. Login form with secondary Register/Sign up button or signup class keeps its username when paired with a password.
  const p2 = fromHtml(`<!doctype html><html><body>
    <div class="signup-modal">
      <form>
        <input type="email" name="email" placeholder="Email address">
        <input type="password" name="password">
        <button type="submit">Sign in</button>
        <button type="button">Register</button>
      </form>
    </div>
  </body></html>`);
  const d2 = detect(p2.doc);
  assert.deepEqual(d2.groups().map(names), [{ step: "single", user: "email", pass: "password" }]);
  d2.stop();

  // 3. Cross-attribute concatenation must not fuse unrelated tokens (e.g. class="field-first" + placeholder="name-input" -> "firstname").
  const p3 = fromHtml(`<!doctype html><html><body>
    <form>
      <input type="text" name="email" class="field-first" placeholder="name-input">
      <input type="password" name="pass">
    </form>
  </body></html>`);
  const d3 = detect(p3.doc);
  assert.deepEqual(d3.groups().map(names), [{ step: "single", user: "email", pass: "pass" }]);
  d3.stop();
});

test("EXT-D05: skips non-input tags, ignores non-fillable types for maxInputs, and switches fast-path <-> shadow walk", async () => {
  // 1. Huge SVG + >300 hidden/checkbox inputs before the login form must not truncate the form.
  const svgPaths = "<path d='M0 0'/>".repeat(500);
  const nonFillable = '<input type="hidden" name="h"><input type="checkbox" name="c">'.repeat(200);
  const p1 = fromHtml(`<!doctype html><html><body>
    <svg>${svgPaths}</svg>
    ${nonFillable}
    <form><input name="username"><input type="password" name="password"></form>
  </body></html>`);
  const d1 = detect(p1.doc, { maxElements: 600, maxInputs: 300 });
  assert.deepEqual(d1.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d1.stop();

  // 2. Shadow-free page enables fast-path, then detects a shadow root attached asynchronously when focused.
  const p2 = fromHtml(`<!doctype html><html><body><div id="host"></div></body></html>`);
  const d2 = detect(p2.doc);
  assert.equal(d2.groups().length, 0);
  // Second scan uses fast-path and works for light DOM too.
  const host = p2.doc.getElementById("host")!;
  const shadow = host.attachShadow({ mode: "open" });
  shadow.innerHTML = '<form><input id="su" name="username"><input id="sp" type="password" name="password"></form>';
  // Focus event bubbles out of shadow root with composedPath()[0] pointing to the shadow input.
  shadow.getElementById("su")!.dispatchEvent(new p2.win.FocusEvent("focusin", { bubbles: true, composed: true }));
  await until(() => d2.groups().length === 1, "shadow form detected via composedPath onFocus");
  assert.deepEqual(d2.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d2.stop();
});

test("EXT-D09: type=password OTP detection uses OTP_STRONG without NOT_OTP, keeping static PINs as passwords", async () => {
  const p = fromHtml(`<!doctype html><html><body>
    <form id="f-totp">
      <input type="password" name="totp" maxlength="6" inputmode="numeric">
    </form>
    <form id="f-pin">
      <input type="password" name="pin" maxlength="6" inputmode="numeric">
    </form>
    <form id="f-access">
      <input type="password" name="access_code" maxlength="6">
    </form>
  </body></html>`);
  const d = detect(p.doc);
  assert.equal(d.otpGroups().length, 1);
  assert.equal(d.otpGroups()[0]!.fields[0]!.getAttribute("name"), "totp");
  assert.deepEqual(d.groups().map(names), [
    { step: "second", user: null, pass: "pin" },
    { step: "second", user: null, pass: "access_code" },
  ]);
  d.stop();
});

test("EXT-D11: slow scan back-off is not overridden by maxWaitMs and is capped at 3000ms", async () => {
  const p = fromHtml(`<!doctype html><html><body><div id="root"></div></body></html>`);
  let ticks: number[] = [];
  let lastTick = 1000;
  Object.defineProperty(p.win, "performance", {
    value: {
      now: () => {
        if (ticks.length > 0) lastTick = ticks.shift()!;
        return lastTick;
      },
    },
    configurable: true,
  });

  const delays: number[] = [];
  const origSetTimeout = globalThis.setTimeout;
  const flush = () => new Promise<void>((r) => origSetTimeout(r, 10));
  globalThis.setTimeout = ((fn: (...args: unknown[]) => void, ms?: number, ...args: unknown[]) => {
    delays.push(Number(ms ?? 0));
    const t = origSetTimeout(fn, 60000, ...args);
    t.unref?.();
    return t;
  }) as typeof setTimeout;
  const active: FieldDetector[] = [];
  try {
    // Scan takes 300ms (1000 -> 1300), schedule at 1300 -> spacing = 1200ms > maxWaitMs (100ms) -> wait must be 1200ms.
    ticks = [1000, 1300, 1300];
    const d1 = new FieldDetector(p.doc, { debounceMs: 50, maxWaitMs: 100 });
    active.push(d1);
    d1.start();
    const input1 = p.doc.createElement("input");
    input1.name = "username";
    p.doc.getElementById("root")!.appendChild(input1);
    await flush();
    assert.equal(delays.length, 1);
    assert.equal(delays[0], 1200, "4x spacing must not be clamped by maxWaitMs");
    d1.stop();

    // Scan takes 5000ms (2000 -> 7000), schedule at 7000 -> 4x spacing (20000ms) must be capped at 3000ms.
    delays.length = 0;
    ticks = [2000, 7000, 7000];
    const d2 = new FieldDetector(p.doc, { debounceMs: 50, maxWaitMs: 100 });
    active.push(d2);
    d2.start();
    const input2 = p.doc.createElement("input");
    input2.name = "email";
    p.doc.getElementById("root")!.appendChild(input2);
    await flush();
    assert.equal(delays.length, 1);
    assert.equal(delays[0], 3000, "spacing must be capped at 3000ms");
    d2.stop();
  } finally {
    for (const d of active) d.stop();
    globalThis.setTimeout = origSetTimeout;
  }
});

test("EXT-D15.1: multi-box OTP without maxlength=1 requires explicit OTP signal (no false positives)", async () => {
  // 1. First box maxlength=6 (paste-friendly), remaining boxes maxlength=1, with autocomplete=one-time-code.
  const pasteBoxes = fromHtml(`<!doctype html><html><body>
    <form>
      <input type="text" maxlength="6" autocomplete="one-time-code">
      <input type="text" maxlength="1"><input type="text" maxlength="1">
      <input type="text" maxlength="1"><input type="text" maxlength="1"><input type="text" maxlength="1">
    </form>
  </body></html>`);
  const d1 = detect(pasteBoxes.doc);
  assert.equal(d1.otpGroups().length, 1);
  assert.equal(d1.otpGroups()[0]!.fields.length, 6);
  d1.stop();

  // 2. Six type=number inputs (no maxlength) inside an authenticator verification form.
  const numberBoxes = fromHtml(`<!doctype html><html><body>
    <form>
      <h1>Two-factor authenticator verification</h1>
      <input type="number"><input type="number"><input type="number">
      <input type="number"><input type="number"><input type="number">
    </form>
  </body></html>`);
  const d2 = detect(numberBoxes.doc);
  assert.equal(d2.otpGroups().length, 1);
  assert.equal(d2.otpGroups()[0]!.fields.length, 6);
  d2.stop();

  // 3. Six type=number inputs in a normal form without any OTP signal must NOT false-positive.
  const normalNumbers = fromHtml(`<!doctype html><html><body>
    <form>
      <h1>Order quantities</h1>
      <input type="number"><input type="number"><input type="number">
      <input type="number"><input type="number"><input type="number">
    </form>
  </body></html>`);
  const d3 = detect(normalNumbers.doc);
  assert.equal(d3.otpGroups().length, 0);
  d3.stop();

  // 4. Confirm D15.2 is NOT implemented: lone confirm-password stays a PasswordForm (D98/493).
  const confirmOnly = fromHtml(`<!doctype html><html><body>
    <form><label for="cp">Confirm password</label><input id="cp" type="password" name="confirm_password"></form>
  </body></html>`);
  const d4 = detect(confirmOnly.doc);
  assert.equal(d4.groups().length, 0);
  assert.equal(d4.forms().length, 1);
  d4.stop();
});

test("EXT-D15.3: 0x0 and clip honeypot passwords are ignored without breaking jsdom or single-axis transitions", async () => {
  // 1. 0x0 and clip: rect(0,0,0,0) and clip-path: inset(50%) honeypot passwords do not turn login into registration.
  const p1 = fromHtml(`<!doctype html><html><body>
    <form>
      <input type="password" name="hp1" style="width: 0; height: 0">
      <input type="password" name="hp2" style="position: absolute; clip: rect(0, 0, 0, 0)">
      <input type="password" name="hp3" style="clip-path: inset(50%)">
      <input type="text" name="username">
      <input type="password" name="password">
    </form>
  </body></html>`);
  const d1 = detect(p1.doc);
  assert.deepEqual(d1.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  assert.equal(d1.forms().length, 0);
  d1.stop();

  // 2. Single-axis height: 0 with non-zero width (CSS slide transition) is not misclassified as 0x0 honeypot.
  const p2 = fromHtml(`<!doctype html><html><body>
    <form>
      <input type="text" name="username" style="width: 200px; height: 0">
      <input type="password" name="password" style="width: 200px; height: 0">
    </form>
  </body></html>`);
  const d2 = detect(p2.doc);
  assert.deepEqual(d2.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d2.stop();

  // 3. Active layout (documentElement rect > 0): element with 0x0 bounding rect is hidden.
  const p3 = fromHtml(`<!doctype html><html><body>
    <form>
      <input id="hp" type="password" name="hp">
      <input id="u" type="text" name="username">
      <input id="p" type="password" name="password">
    </form>
  </body></html>`);
  const rect = (width: number, height: number) => ({ width, height, top: 0, left: 0, right: width, bottom: height, x: 0, y: 0, toJSON: () => ({}) } as DOMRect);
  p3.doc.documentElement.getBoundingClientRect = () => rect(1024, 768);
  p3.doc.getElementById("hp")!.getBoundingClientRect = () => rect(0, 0);
  p3.doc.getElementById("u")!.getBoundingClientRect = () => rect(200, 30);
  p3.doc.getElementById("p")!.getBoundingClientRect = () => rect(200, 30);
  const d3 = detect(p3.doc);
  assert.deepEqual(d3.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d3.stop();
});

test("EXT-D15.4: onFocus skips already-scanned unrelated inputs and stop() clears tracked maps", async () => {
  const p = fromHtml(`<!doctype html><html><body>
    <input id="q" type="search" name="q">
    <input id="cb" type="checkbox" name="remember">
    <form><input id="u" name="username"><input id="pw" type="password" name="password"></form>
    <form><input id="otp" name="totp" autocomplete="one-time-code" maxlength="6"></form>
  </body></html>`);
  const d = detect(p.doc);
  assert.equal(d.groups().length, 1);
  assert.equal(d.otpGroups().length, 1);
  assert.ok(d.infoFor(p.doc.getElementById("u")!) !== null);
  assert.ok(d.otpFor(p.doc.getElementById("otp")!) !== null);

  let scans = 0;
  const real = d.scanNow.bind(d);
  d.scanNow = () => (scans++, real());
  p.doc.getElementById("q")!.dispatchEvent(new p.win.FocusEvent("focusin", { bubbles: true, composed: true }));
  p.doc.getElementById("cb")!.dispatchEvent(new p.win.FocusEvent("focusin", { bubbles: true, composed: true }));
  await sleep(60);
  assert.equal(scans, 0, "focusing already-scanned search/checkbox inputs must not rescan");

  d.stop();
  assert.equal(d.infoFor(p.doc.getElementById("u")!), null);
  assert.equal(d.otpFor(p.doc.getElementById("otp")!), null);
  assert.equal(d.groups().length, 0);
  assert.equal(d.otpGroups().length, 0);
});

test("OTP detection: totpPin (Google) and explicit OTP + pin names are detected while static PINs and SMS/email OTPs stay excluded", async () => {
  const p = fromHtml(`<!doctype html><html><body>
    <form id="google-totp">
      <input type="tel" name="totpPin" id="totpPin" autocomplete="off" aria-label="Inserisci il codice">
      <button type="submit">Avanti</button>
    </form>
    <form id="pw-totp-pin">
      <input type="password" name="totpPin" autocomplete="off">
    </form>
    <form id="otp-pin">
      <input type="text" name="otp_pin" inputmode="numeric">
    </form>
    <form id="otc-pin">
      <input type="tel" name="pin" autocomplete="one-time-code">
    </form>
    <form id="static-pin-text">
      <input type="text" name="pin" maxlength="6" inputmode="numeric">
    </form>
    <form id="static-pin-pw">
      <input type="password" name="pin" maxlength="6" inputmode="numeric">
    </form>
    <form id="sms-otp">
      <input type="tel" name="sms_otp" autocomplete="one-time-code" maxlength="6">
    </form>
    <form id="sms-pin">
      <input type="tel" name="sms_pin" autocomplete="one-time-code" maxlength="6">
    </form>
    <form id="email-totp">
      <input type="text" name="email_totp" maxlength="6">
    </form>
  </body></html>`);
  const d = detect(p.doc);
  assert.deepEqual(
    d.otpGroups().map((g) => g.fields[0]!.form?.id),
    ["google-totp", "pw-totp-pin", "otp-pin", "otc-pin"],
  );
  // Static password PIN still stays a password login field, not an OTP.
  assert.deepEqual(d.groups().map(names), [{ step: "second", user: null, pass: "pin" }]);
  d.stop();
});

test("hidden fields revealed by a class on <body>, <html> or a sibling are found without a focus", async () => {
  const p = fromHtml(`<!doctype html><html><head><style>
    .step, .mfa, .menu { display: none; }
    body.open .step { display: block; }
    html.mfa-on .mfa { display: block; }
    .toggle.open + .menu { display: block; }
  </style></head><body>
    <div class="step"><form id="first"><input type="email" name="email" autocomplete="username"><button>Next</button></form></div>
    <div class="mfa"><form id="code"><input name="otp" autocomplete="one-time-code" inputmode="numeric" maxlength="6"></form></div>
    <header><span class="toggle">Sign in</span><div class="menu"><form id="menu"><input name="username"><input type="password" name="password"></form></div></header>
  </body></html>`);
  const d = detect(p.doc);
  assert.equal(d.groups().length, 0);
  assert.equal(d.otpGroups().length, 0);
  p.doc.body.classList.add("open");
  await until(() => d.groups().some((g) => g.username?.form?.id === "first"), "the first step shown by a class on <body>");
  p.doc.documentElement.classList.add("mfa-on");
  await until(() => d.otpGroups().length === 1, "the code field shown by a class on <html>");
  p.doc.querySelector(".toggle")!.classList.add("open");
  await until(() => d.groups().some((g) => g.password?.form?.id === "menu"), "the menu shown by a class on a sibling");
  d.stop();
});

test("a login in a disabled fieldset is found once the page enables it", async () => {
  const p = fromHtml(`<!doctype html><html><body>
    <form id="login"><fieldset id="fs" disabled><input name="username"><input type="password" name="password"></fieldset></form>
  </body></html>`);
  const d = detect(p.doc);
  assert.equal(d.groups().length, 0);
  p.doc.getElementById("fs")!.removeAttribute("disabled");
  await until(() => d.groups().length === 1, "the login after the fieldset is enabled");
  assert.deepEqual(d.groups().map(names), [{ step: "single", user: "username", pass: "password" }]);
  d.stop();
});

test("a password field that also names a code stays a password; a row of mixed lengths is not a code row", () => {
  const p = fromHtml(`<!doctype html><html><body>
    <form id="vpn"><input name="user"><label for="pw">Password + OTP</label><input type="password" id="pw" name="secret"></form>
    <form id="mfa"><input name="login"><input type="password" name="mfa_password"></form>
    <form id="verification">
      <input name="a" maxlength="2" inputmode="numeric"><input name="b" maxlength="2" inputmode="numeric">
      <input name="c" maxlength="4" inputmode="numeric"><input name="d" maxlength="3" inputmode="numeric">
      <input name="e" maxlength="3" inputmode="numeric"><input name="f" maxlength="4" inputmode="numeric">
      <p>Enter your verification code</p>
    </form>
    <form id="paste"><p>Verification code</p>
      <input name="c1" maxlength="6" inputmode="numeric" autocomplete="one-time-code"><input name="c2" maxlength="1" inputmode="numeric">
      <input name="c3" maxlength="1" inputmode="numeric"><input name="c4" maxlength="1" inputmode="numeric">
      <input name="c5" maxlength="1" inputmode="numeric"><input name="c6" maxlength="1" inputmode="numeric">
    </form>
  </body></html>`);
  const d = detect(p.doc);
  const logins = d.groups().map((g) => g.password?.form?.id);
  assert.ok(logins.includes("vpn"), "Password + OTP stays a login password");
  assert.ok(logins.includes("mfa"), "mfa_password stays a login password");
  const rows = d.otpGroups().map((g) => [g.fields[0]!.form?.id, g.fields.length]);
  assert.ok(!rows.some(([id, n]) => id === "verification" && (n as number) > 1), `no code row in the verification form: ${JSON.stringify(rows)}`);
  assert.deepEqual(rows.filter(([id]) => id === "paste"), [["paste", 6]]);
  d.stop();
});

test("a form in the shadow root of a custom element defined later is found when the page changes around it", async () => {
  const p = fromHtml(`<!doctype html><html><body>
    <input name="q" placeholder="Search"><x-login id="host"></x-login>
  </body></html>`);
  const d = detect(p.doc);
  assert.equal(d.groups().length, 0);
  const W = p.win as unknown as typeof globalThis;
  W.customElements.define("x-login", class extends W.HTMLElement {
    constructor() {
      super();
      this.attachShadow({ mode: "open" }).innerHTML = '<form><input name="username"><input type="password" name="password"></form>';
    }
  });
  p.doc.getElementById("host")!.classList.add("ready");
  await until(() => d.groups().length === 1, "the login in the late shadow root");
  d.stop();
});
