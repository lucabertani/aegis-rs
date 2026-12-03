// Step 7.7: the REAL app and a REAL Chrome / Edge, end to end (no canned background, no fake app, no virtual authenticator).
//
//   npm run build && node browser-check/e2e-app.mjs [chrome|edge ...]     (default: every installed one)
//   AEGIS_E2E_NO_BUILD=1 ...      do not run cargo first (target/release must be up to date)
//   AEGIS_E2E_NO_WEB=1 ...        skip point 8 (https://webauthn.io, needs the network)
//   AEGIS_E2E_POINTS=1,2,8 ...    only those points (6, which starts the app, always runs)
//   AEGIS_CHECK_HEADFUL=1 ...     show the browser window
//
// What it does, per browser:
//   - a temporary folder with a COPY of testdata/small-argon2id.kdbx, the key custody (so the app starts already
//     unlocked: custody_seed, with a login for the local test page added to the copy), a browser already approved
//     (browser_client seed) and start_minimized = true (no window ever opens on the desktop);
//   - Chrome / Edge headless with a throw-away profile and USERNAME = e2e<pid>: the native messaging host the browser
//     starts (the aegis.exe the registration of the user points at; nothing in the registry is read or written here)
//     inherits it and looks for the pipe aegis-nm-e2e<pid>, which is the one the app under test serves
//     (--browser-pipe). The real pipe of the user's Aegis is never touched;
//   - the extension loaded with Extensions.loadUnpacked (Chrome >= 137 ignores --load-extension), its pairing key
//     written into the extension's IndexedDB from the service worker (the same record the extension writes after the
//     approval in the app), so that no approval window is needed.
// Nothing here touches %APPDATA%\Aegis, a real database, the registry or a real profile.

import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, appendFileSync, mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { extensionRoot, findBrowser, launch, serve, sleep } from "./lib.mjs";
import { ensureExtension, EXT_ID, Page } from "./page.mjs";

const repo = resolve(extensionRoot, "..");
const target = join(repo, "target", "release");
const APP = join(target, "aegis.exe");
const SEED = join(target, "examples", "custody_seed.exe");
const CLIENT = join(target, "examples", "browser_client.exe");
const DB = join(repo, "testdata", "small-argon2id.kdbx");
const DB_PASSWORD = "spike-test-pw-1"; // public, see testdata/README.md
const LOGIN_USER = "e2e-user";
const LOGIN_PASSWORD = "E2e-Login-Pass-42";

const log = (...a) => console.log(...a);

// ---- results --------------------------------------------------------------------------------------------------

const table = []; // {browser, point, name, ok, detail}
let browserName = "";
function point(n, name, ok, detail = "") {
  table.push({ browser: browserName, point: n, name, ok: Boolean(ok), detail: String(detail) });
  log("  " + (ok ? "ok  " : "FAIL") + " [" + n + "] " + name + (detail && !ok ? " :: " + detail : ""));
}
// AEGIS_E2E_POINTS=1,2,8 runs only those points (6, the start of the app, always runs).
const POINTS = process.env.AEGIS_E2E_POINTS?.split(",");
async function guarded(n, name, fn) {
  if (POINTS && String(n) !== "6" && !POINTS.includes(String(n))) return;
  try {
    await fn();
  } catch (e) {
    point(n, name + " (exception)", false, e.stack?.split("\n").slice(0, 3).join(" | ") ?? e);
  }
}

// ---- the app under test ---------------------------------------------------------------------------------------

class App {
  constructor(dir, pipeName) {
    this.dir = dir;
    this.pipeName = pipeName;
    this.child = null;
  }
  start() {
    this.child = spawn(APP, ["--data-dir", this.dir, "--browser-pipe", this.pipeName], { stdio: "ignore", windowsHide: true });
    this.child.on("exit", () => (this.child = null));
  }
  get running() {
    return this.child !== null && this.child.exitCode === null;
  }
  async stop() {
    if (this.child?.pid) spawnSync("taskkill", ["/PID", String(this.child.pid), "/T", "/F"], { stdio: "ignore" });
    for (let i = 0; i < 30 && this.running; i++) await sleep(100);
    this.child = null;
  }
}

function run(exe, args) {
  const r = spawnSync(exe, args, { encoding: "utf8" });
  if (r.status !== 0) throw new Error(exe + " " + args.join(" ") + " failed: " + (r.stdout + r.stderr).trim());
  return r.stdout;
}

/** A folder with a copy of the database, its key custody, an approved browser and a start in the tray. */
function prepare(port) {
  const root = mkdtempSync(join(tmpdir(), "aegis-e2e-"));
  const db = join(root, "db.kdbx");
  const data = join(root, "data");
  const pairingFile = join(root, "pairing.txt");
  copyFileSync(DB, db);
  run(SEED, [data, db, DB_PASSWORD, "--add-login", "http://localhost:" + port + "/", LOGIN_USER, LOGIN_PASSWORD]);
  run(CLIENT, ["seed", data, pairingFile]);
  appendFileSync(join(data, "settings.conf"), "start_minimized = true\n");
  const [id, key] = readFileSync(pairingFile, "utf8").trim().split(" ");
  return { root, db, data, pairing: { id, key } };
}

// ---- browser helpers ------------------------------------------------------------------------------------------

async function until(fn, ms = 4000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > end) return v;
    await sleep(80);
  }
}

async function overlayWhere(p, pred, ms = 4000) {
  let last = [];
  await until(async () => (last = await p.overlay()).some(pred), ms);
  return last.find(pred) ?? null;
}

/** Writes the pairing the way pairing-store.ts does (IndexedDB "aegis", store "secrets", record "pairing"), from the service worker. */
async function seedPairing(b, pairing) {
  const { targetInfos } = await b.cdp.send("Target.getTargets");
  const sw = targetInfos.find((t) => t.type === "service_worker" && t.url === "chrome-extension://" + EXT_ID + "/background.js");
  if (!sw) throw new Error("no service worker");
  const { sessionId } = await b.cdp.send("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
  const expression = [
    "new Promise((resolve, reject) => {",
    "const r = indexedDB.open('aegis', 1);",
    "r.onupgradeneeded = () => { if (!r.result.objectStoreNames.contains('secrets')) r.result.createObjectStore('secrets'); };",
    "r.onerror = () => reject(r.error);",
    "r.onsuccess = () => { const tx = r.result.transaction('secrets', 'readwrite');",
    "tx.objectStore('secrets').put({ id: " + JSON.stringify(pairing.id) + ", key: " + JSON.stringify(pairing.key) + " }, 'pairing');",
    "tx.oncomplete = () => { r.result.close(); resolve(true); }; tx.onerror = () => reject(tx.error); };",
    "})",
  ].join("\n");
  const r = await b.cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
  await b.cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
  if (r.exceptionDetails || r.result.value !== true) throw new Error("could not write the pairing: " + JSON.stringify(r));
}

async function typeInto(p, selector, text) {
  await p.page("document.querySelector(" + JSON.stringify(selector) + ").focus()");
  await p.send("Input.insertText", { text });
}

const centre = (p, selector) =>
  p.page("(() => { const r = document.querySelector(" + JSON.stringify(selector) + ").getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()");

/** Opens the menu of the first icon of the login form and returns its host (menu text and items). */
async function openMenu(p, wantItems = true) {
  const ov = await overlayWhere(p, (h) => h.icons.length > 0);
  if (!ov) return null;
  await p.mouse(ov.icons[0].x, ov.icons[0].y);
  return overlayWhere(p, (h) => h.menu !== null && (!wantItems || h.items.length > 0), 6000);
}

/** Fills the classic login form from Aegis. Returns what the form holds, or why nothing was filled. */
async function fillFromAegis(b, origin, { user = LOGIN_USER } = {}) {
  const p = await Page.open(b.cdp, origin + "/classic-form.html");
  try {
    const menu = await openMenu(p);
    if (!menu || menu.items.length === 0) return { ok: false, why: "no login offered: " + (menu?.menu?.text ?? "no menu") };
    const item = menu.items.find((i) => i.text.includes(user)) ?? menu.items[0];
    await p.mouse(item.x, item.y);
    const values = await until(async () => {
      const v = await p.page("({ u: document.getElementById('u').value, p: document.getElementById('p').value })");
      return v.p !== "" ? v : null;
    }, 4000);
    if (!values) return { ok: false, why: "the form stayed empty after the click on " + item.text };
    return { ok: values.u === user && values.p === LOGIN_PASSWORD, values: { u: values.u, pLength: values.p.length }, items: menu.items.map((i) => i.text) };
  } finally {
    await p.close();
  }
}

// ---- passkeys -------------------------------------------------------------------------------------------------

const HELPERS = [
  "const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));",
  "const derToRaw = (der) => {",
  "  const d = new Uint8Array(der); let i = 2;",
  "  const read = () => { i++; const n = d[i++]; let s = d.slice(i, i + n); i += n; while (s.length > 32 && s[0] === 0) s = s.slice(1); const o = new Uint8Array(32); o.set(s, 32 - s.length); return o; };",
  "  const r = read(); const s = read(); return new Uint8Array([...r, ...s]);",
  "};",
].join("\n");

/** navigator.credentials.create on the local test page (the helpers createOptions and describe are the page's). */
function createPasskey(p, options = "createOptions()") {
  return p.page(
    [
      "(async () => {",
      HELPERS,
      "try {",
      "  const c = await navigator.credentials.create(" + options + ");",
      "  const ad = new Uint8Array(c.response.getAuthenticatorData());",
      "  return { ok: true, ours: describe(c).ours, up: !!(ad[32] & 1), uv: !!(ad[32] & 4), at: !!(ad[32] & 64), id: c.id, publicKey: b64(c.response.getPublicKey()), alg: c.response.getPublicKeyAlgorithm() };",
      "} catch (e) { return { ok: false, name: e && e.name, message: String(e && e.message) }; }",
      "})()",
    ].join("\n"),
  );
}

/** navigator.credentials.get on the local test page, the signature checked against the public key of the creation. */
function usePasskey(p, publicKey) {
  return p.page(
    [
      "(async () => {",
      HELPERS,
      "try {",
      "  const challenge = crypto.getRandomValues(new Uint8Array(32));",
      "  const c = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname, userVerification: 'required' } });",
      "  const ad = new Uint8Array(c.response.authenticatorData);",
      "  const client = JSON.parse(new TextDecoder().decode(c.response.clientDataJSON));",
      "  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', c.response.clientDataJSON));",
      "  const signed = new Uint8Array([...ad, ...hash]);",
      "  const spki = Uint8Array.from(atob(" + JSON.stringify(publicKey) + "), (ch) => ch.charCodeAt(0));",
      "  const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);",
      "  const valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(c.response.signature), signed);",
      "  const want = b64(challenge).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');",
      "  return { ok: true, ours: describe(c).ours, uv: !!(ad[32] & 4), up: !!(ad[32] & 1), valid, type: client.type, origin: client.origin, challengeMatches: client.challenge === want, id: c.id };",
      "} catch (e) { return { ok: false, name: e && e.name, message: String(e && e.message) }; }",
      "})()",
    ].join("\n"),
  );
}

const passkeyPage = (b, origin) => Page.open(b.cdp, origin + "/check/passkey.html");

// ---- the scenarios --------------------------------------------------------------------------------------------

async function scenario(name) {
  browserName = name;
  if (!findBrowser(name)) {
    log("\n=== " + name + ": not installed, skipped");
    return;
  }
  const srv = await serve();
  const user = "e2e" + process.pid + name[0];
  const pipeName = "aegis-nm-" + user;
  const prep = prepare(srv.port);
  const app = new App(prep.data, pipeName);
  const dir = join(extensionRoot, "dist", name);
  const b = await launch(name, dir, { headless: !process.env.AEGIS_CHECK_HEADFUL, extra: ["--enable-unsafe-extension-debugging"], env: { USERNAME: user } });
  log("\n=== " + name + " " + b.version + " (pipe " + pipeName + ")");
  const origin = srv.origin;
  let created = null;
  try {
    const id = await ensureExtension(b, dir);
    if (id !== EXT_ID) throw new Error("the extension has id " + id);
    await seedPairing(b, prep.pairing);

    // 6. The app is started AFTER the browser: the browser (and its service worker) is up with the app off.
    await guarded(6, "app started after the browser", async () => {
      const p = await Page.open(b.cdp, origin + "/classic-form.html");
      const off = await openMenu(p, false);
      point("6a", "app off: the menu opens and says it cannot reach Aegis", off?.menu && /aegis|app/i.test(off.menu.text), off?.menu?.text ?? "no menu");
      await p.close();
      app.start();
      await sleep(2500);
      point("6b", "the app is running (started with the browser already open, no window)", app.running);
      const r = await fillFromAegis(b, origin);
      point(6, "app started after the browser: the next request is served (fills the login)", r.ok, JSON.stringify(r));
    });

    // 1. Fill.
    await guarded(1, "fill", async () => {
      const r = await fillFromAegis(b, origin);
      point(1, "fill a login on classic-form.html (entry that matches)", r.ok, JSON.stringify(r));
    });

    // 2. Save a new login.
    await guarded(2, "save", async () => {
      const newUser = "saved-" + process.pid + "@e2e.test";
      const p = await Page.open(b.cdp, origin + "/classic-form.html");
      await typeInto(p, "#u", newUser);
      await typeInto(p, "#p", "E2e-New-Pass-1234");
      const btn = await centre(p, "button[type=submit]");
      await p.mouse(btn[0], btn[1]);
      const bar = await overlayWhere(p, (h) => h.bar !== null, 8000);
      const save = bar?.buttons.find((x) => x.primary);
      if (!save) {
        point(2, "save a new login: the bar with Save appears", false, bar ? JSON.stringify(bar.bar) : "no bar");
        await p.close();
        return;
      }
      await p.mouse(save.x, save.y);
      const gone = await until(async () => !(await p.overlay()).some((h) => h.bar), 5000);
      await p.close();
      // The proof that the app has it: the menu of a new page offers it.
      const p2 = await Page.open(b.cdp, origin + "/classic-form.html");
      const menu = await openMenu(p2);
      await p2.close();
      const listed = menu?.items.some((i) => i.text.includes(newUser));
      point(2, "save a new login (bar, Save, and the app offers it afterwards)", gone && listed, JSON.stringify({ bar: bar.bar.text, gone, items: menu?.items.map((i) => i.text), note: menu?.menu?.text }));
    });

    // 3. Create a passkey in Aegis.
    await guarded(3, "passkey create", async () => {
      const p = await passkeyPage(b, origin);
      created = await createPasskey(p);
      await p.close();
      point(3, "passkey created in Aegis (intercepted by the shim, not by the browser's authenticator)", created.ok && created.ours && created.alg === -7 && created.at && created.uv, JSON.stringify(created));
    });

    // 4. Use it.
    await guarded(4, "passkey get", async () => {
      if (!created?.ok) return point(4, "passkey get (needs 3)", false, "no passkey");
      const p = await passkeyPage(b, origin);
      const r = await usePasskey(p, created.publicKey);
      await p.close();
      point(4, "passkey used (get): Aegis signs, user verified on, signature valid", r.ok && r.ours && r.uv && r.up && r.valid && r.type === "webauthn.get" && r.origin === origin && r.challengeMatches && r.id === created.id, JSON.stringify(r));
    });

    // 5. The app restarts; the browser does not.
    await guarded(5, "restart", async () => {
      await app.stop();
      point("5a", "the app is closed", !app.running);
      // With the app off the extension must not lose its pairing or break.
      const p0 = await Page.open(b.cdp, origin + "/classic-form.html");
      const off = await openMenu(p0, false);
      await p0.close();
      point("5b", "app closed: the menu says so", off?.menu && /aegis|app/i.test(off.menu.text), off?.menu?.text ?? "no menu");
      app.start();
      await sleep(2500);
      const f = await fillFromAegis(b, origin);
      point("5c", "after the app restart, same browser, no new approval: fill works", f.ok, JSON.stringify(f));
      const p = await passkeyPage(b, origin);
      const g = await usePasskey(p, created?.publicKey ?? "");
      await p.close();
      point("5d", "after the app restart: the passkey created before it is used (it was saved)", g.ok && g.ours && g.uv && g.valid, JSON.stringify(g));
      const p2 = await passkeyPage(b, origin);
      const c2 = await createPasskey(p2, "createOptions({ user: { id: new Uint8Array([7, 7]), name: 'bob@check.test', displayName: 'Bob' } })");
      await p2.close();
      point("5e", "after the app restart: a passkey is created", c2.ok && c2.ours && c2.uv, JSON.stringify(c2));
      point(5, "app restarted (browser not): fill and passkeys work again, no new approval", f.ok && g.ok && g.valid && c2.ok);
    });

    // 7. The app is in the tray: the database is parked 30 s after the last request.
    await guarded(7, "tray", async () => {
      log("  (waiting 35 s: in the tray the app parks the database 30 s after the last request)");
      await sleep(35000);
      const f = await fillFromAegis(b, origin);
      log("  (waiting 35 s again)");
      await sleep(35000);
      const p = await passkeyPage(b, origin);
      const g = await usePasskey(p, created?.publicKey ?? "");
      await p.close();
      point(7, "app in the tray (database parked): fill and passkey get work", f.ok && g.ok && g.valid && g.uv, JSON.stringify({ fill: f, get: g }));
    });

    // 8. A real site.
    if (!process.env.AEGIS_E2E_NO_WEB) await guarded(8, "webauthn.io", () => webauthnIo(b));
  } finally {
    await b.stop();
    await app.stop();
    await srv.close();
    try {
      rmSync(prep.root, { recursive: true, force: true });
    } catch {}
  }
}

// ---- point 8: https://webauthn.io -----------------------------------------------------------------------------

async function webauthnIo(b) {
  const name = "e2e" + Math.random().toString(16).slice(2, 10);
  const p = await Page.open(b.cdp, "about:blank");
  try {
    await p.goto("https://webauthn.io/", 3000);
    await typeInto(p, "#input-email", name);
    const reg = await centre(p, "#register-button");
    const before = await p.page("document.body.innerText");
    log("  webauthn.io before:", before.replace(/\s+/g, " ").slice(0, 160));
    await p.mouse(reg[0], reg[1]);
    const ok = await until(async () => /success/i.test(await p.page("document.body.innerText")), 15000);
    const text = (await p.page("document.body.innerText.slice(0, 400)")).replace(/\s+/g, " ");
    log("  webauthn.io after create:", text.slice(0, 200));
    point("8a", "webauthn.io: create, the request reached Aegis and the passkey was created (" + name + ")", ok, text);
    const auth = await centre(p, "#login-button");
    await p.mouse(auth[0], auth[1]);
    // the banner under the title changes from "Success! Now try to authenticate..." when the sign-in is accepted
    const banner = async () => (await p.page("document.body.innerText")).split(/\s*Register\s+Authenticate/)[0].replace(/\s+/g, " ");
    const ok2 = await until(async () => {
      const t = await banner();
      return /success|authenticated|logged in/i.test(t) && !/now try to authenticate/i.test(t);
    }, 15000);
    const text2 = (await p.page("document.body.innerText.slice(0, 400)")).replace(/\s+/g, " ");
    log("  webauthn.io after authenticate:", (await banner()).slice(0, 160));
    point("8b", "webauthn.io: Authenticate with the same user works", ok2, text2);
    point(8, "webauthn.io (real site): create and authenticate", ok && ok2);
  } finally {
    await p.close();
  }
}

// ---- main -----------------------------------------------------------------------------------------------------

if (!process.env.AEGIS_E2E_NO_BUILD) {
  for (const args of [
    ["build", "--release", "-p", "aegis"],
    ["build", "--release", "-p", "aegis-app", "--example", "custody_seed", "--example", "browser_client"],
  ]) {
    const r = spawnSync("cargo", args, { cwd: repo, stdio: "inherit" });
    if (r.status !== 0) process.exit(1);
  }
}
for (const f of [APP, SEED, CLIENT, join(extensionRoot, "dist", "chrome", "manifest.json")]) {
  if (!existsSync(f)) {
    console.error("missing " + f + " (cargo build --release, npm run build)");
    process.exit(2);
  }
}
const wanted = process.argv.slice(2).length ? process.argv.slice(2) : ["chrome", "edge"];
for (const name of wanted) {
  try {
    await scenario(name);
  } catch (e) {
    browserName = name;
    point("setup", name + " scenario", false, e.stack ?? e);
  }
}

log("\n=== summary");
for (const name of wanted) {
  const rows = table.filter((r) => r.browser === name && /^\d+$/.test(String(r.point)));
  log(name + ": " + (rows.length ? rows.map((r) => r.point + (r.ok ? " ok" : " FAIL")).join(", ") : "not run"));
}
const failed = table.filter((r) => !r.ok);
log(failed.length ? failed.length + " failed" : "all green");
process.exit(failed.length ? 1 : 0);
