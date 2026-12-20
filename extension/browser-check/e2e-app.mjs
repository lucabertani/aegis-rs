// Step 7.7: the REAL app and a REAL Chrome / Edge, end to end (no canned background, no fake app, no virtual authenticator).
//
//   npm run build && node browser-check/e2e-app.mjs [chrome|edge ...]     (default: every installed one)
//   AEGIS_E2E_NO_BUILD=1 ...      do not run cargo first (target/release must be up to date)
//   AEGIS_E2E_NO_WEB=1 ...        skip point 8 (https://webauthn.io, needs the network)
//   AEGIS_E2E_NO_TIMEOUT=1 ...    skip point 11 (the page's timeout: waits 35 s)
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
// Step 7.8 (D126): every creation and every use of a passkey is confirmed in the app's own window. The app under test is a
// SEPARATE binary built with the cargo feature `e2e-answer` (off by default) in its own target folder, target/e2e-answer:
// it reads the answers (confirm, cancel, select N) from a file the check writes (AEGIS_E2E_ANSWER_FILE), so that the real
// window opens on the screen for about two seconds and is answered as the user would. The normal program, and the
// bridge program the browser starts, are built without that feature (point B checks that the normal one has none of it).
//
// Step 6.20 (D137): the copy also gets the groups "E2E Default" (the group for the entries saved from the browser) and
// "E2E Chosen"; point 13 saves a login and creates a passkey into a group chosen in the bar / in the window ("group N" in
// the answer file) and checks in the FILE which group each entry went to.
//
// On macOS (M3.4 of PLAN-MACOS.md) the same, with these differences:
//   - the bridge has HOME = the temporary folder, where it finds the socket as it finds the user's one under the real
//     home. The browser keeps the real HOME (without its Keychain macOS stops the browser with a dialog), so the
//     manifest of the native host, which is the one the normal build writes (--register-native-host with a root of its
//     own), names a script of two lines that sets HOME and becomes the program. It is put into the throw-away profile;
//   - nothing can be prepared with the app's key, which is in the Keychain and only the app may read: the app is
//     unlocked once ("unlock" in the answer file) and the browser is approved in the app's own dialog, which must show
//     the code the extension shows ("approve <code>"): point 0. After a restart the app starts unlocked by itself.
//   - Firefox too (`firefox`, not among the defaults), with CFFIXED_USER_HOME = the temporary folder: there it looks for
//     the manifests of the user. Its popup cannot be read from here, so the dialog of the app is only asked to name
//     Firefox, and point 13 (the list of groups in the bar) is not run;
//     The item of the Keychain is one of its own (the data folder is in its name), taken away at the end.
//
// D151: point 15 creates an account on register.html with a password from the app's generator and saves it from the bar;
// with D149 the entry must be in the database FILE at once, without a save in the app.
//
// Nothing here touches %APPDATA%\Aegis, ~/Library/Application Support/Aegis, a real database, the registry or a real
// profile.

import { spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { copyFileSync, appendFileSync, mkdtempSync, readFileSync, renameSync, rmSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import { extensionRoot, findBrowser, isMac, killTree, launch, OWN_GROUP, serve, sleep } from "./lib.mjs";
import { findFirefox, FxPage, installExtension, launchFirefox } from "./bidi.mjs";
import { ensureExtension, EXT_ID, Page } from "./page.mjs";

const repo = resolve(extensionRoot, "..");
const target = join(repo, "target", "release");
const EXE = isMac ? "" : ".exe";
const APP = join(target, "aegis" + EXE); // the normal build: never used as the app under test
// the app under test: the same program with the cargo feature `e2e-answer`, in a folder of its own
const E2E_TARGET = join(repo, "target", "e2e-answer");
const APP_E2E = join(E2E_TARGET, "release", "aegis" + EXE);
const COUNT = join(target, "examples", "passkey_count" + EXE);
const ANSWER_MARKER = "AEGIS_E2E_" + "ANSWER_FILE";
const SEED = join(target, "examples", "custody_seed" + EXE);
const CLIENT = join(target, "examples", "browser_client" + EXE);
const DB = join(repo, "testdata", "small-argon2id.kdbx");
const DB_PASSWORD = "spike-test-pw-1"; // public, see testdata/README.md
const LOGIN_USER = "e2e-user";
const LOGIN_PASSWORD = "E2e-Login-Pass-42";
const LOGIN_TOTP = "JBSWY3DPEHPK3PXP"; // the example secret of the authenticator apps

const log = (...a) => console.log(...a);

// ---- results --------------------------------------------------------------------------------------------------

const table = []; // {browser, point, name, ok, detail}
let browserName = "";
/** Whether the Mac's screen is locked now: the app locks with it, and every point after that fails. */
function screenLocked() {
  return isMac && /"IOConsoleLocked" = Yes/.test(spawnSync("ioreg", ["-n", "Root", "-d1"], { encoding: "utf8" }).stdout ?? "");
}

function point(n, name, ok, detail = "") {
  if (!ok && screenLocked()) detail = "THE SCREEN IS LOCKED, and the app with it: run this again with the Mac in use. " + detail;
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
    // the real window of the confirmation shows on the screen; the answers come from the file
    this.child = spawn(APP_E2E, ["--data-dir", this.dir, "--browser-pipe", this.pipeName], {
      stdio: "ignore",
      windowsHide: true,
      ...OWN_GROUP,
      env: { ...process.env, AEGIS_E2E_ANSWER_FILE: join(this.dir, "..", "answer.txt") },
    });
    this.child.on("exit", () => (this.child = null));
  }
  get running() {
    return this.child !== null && this.child.exitCode === null;
  }
  async stop() {
    killTree(this.child);
    for (let i = 0; i < 30 && this.running; i++) await sleep(100);
    this.child = null;
  }
}

function run(exe, args) {
  const r = spawnSync(exe, args, { encoding: "utf8" });
  if (r.status !== 0) throw new Error(exe + " " + args.join(" ") + " failed: " + (r.stdout + r.stderr).trim());
  return r.stdout;
}

/** Writes the answer of the app's window (lines: confirm, cancel, select N, unlock, approve) in one go, runs `fn`, removes it. */
async function answering(prep, text, fn) {
  const file = join(prep.root, "answer.txt");
  const tmp = file + ".tmp";
  writeFileSync(tmp, text);
  renameSync(tmp, file);
  try {
    return await fn();
  } finally {
    rmSync(file, { force: true });
  }
}

/** The passkeys the database FILE holds for localhost, as [{user, id, group}] in database order (what the app really wrote). */
function dbPasskeys(prep) {
  const out = run(COUNT, [prep.db, DB_PASSWORD, "localhost"]);
  return out
    .split(/\r?\n/)
    .filter(Boolean)
    .map((l) => {
      const [user, id, ...group] = l.split(" ");
      return { user, id, group: group.join(" ") };
    });
}

/** The group (name) of the entry with user name `user` in the database FILE (step 6.20), or null. */
function dbLoginGroup(prep, user) {
  const line = run(COUNT, [prep.db, DB_PASSWORD, "--logins"])
    .split(/\r?\n/)
    .find((l) => l.startsWith(user + " "));
  return line === undefined ? null : line.slice(user.length + 1);
}

/** A folder with a copy of the database, its key custody, an approved browser and a start in the tray. */
function prepare(port) {
  // macOS: short, the path of a socket has at most 103 bytes
  const root = mkdtempSync(join(tmpdir(), isMac ? "ae-" : "aegis-e2e-"));
  const db = join(root, "db.kdbx");
  const data = join(root, "data");
  const pairingFile = join(root, "pairing.txt");
  copyFileSync(DB, db);
  run(SEED, [data, db, DB_PASSWORD, "--add-login", "http://localhost:" + port + "/", LOGIN_USER, LOGIN_PASSWORD, "--totp", LOGIN_TOTP, "--browser-groups"]);
  appendFileSync(join(data, "settings.conf"), "start_minimized = true\n");
  if (isMac) return { root, db, data, pairing: null };
  run(CLIENT, ["seed", data, pairingFile]);
  const [id, key] = readFileSync(pairingFile, "utf8").trim().split(" ");
  return { root, db, data, pairing: { id, key } };
}

/** macOS: the manifest of the native host for this browser, as the normal build writes it but for the HOME of the bridge. */
function nativeHostManifest(prep, name) {
  const browsers = join(prep.root, "browsers");
  run(APP, ["--register-native-host", "--data-dir", prep.data, "--native-host-root", browsers]);
  return throughBridge(prep, join(browsers, name === "edge" ? "Microsoft Edge" : "Google/Chrome", "NativeMessagingHosts", "com.aegis.nm.json"));
}

/** Makes the manifest `file` start the program through a script that sets HOME; gives back `file`. */
function throughBridge(prep, file) {
  const manifest = JSON.parse(readFileSync(file, "utf8"));
  if (manifest.path !== APP) throw new Error("the manifest names " + manifest.path);
  const bridge = join(prep.root, "bridge.sh");
  const quoted = (s) => "'" + s.replace(/'/g, "'\\''") + "'";
  writeFileSync(bridge, "#!/bin/sh\nHOME=" + quoted(prep.root) + " exec " + quoted(APP) + ' "$@"\n', { mode: 0o755 });
  writeFileSync(file, JSON.stringify({ ...manifest, path: bridge }));
  return file;
}

/** The six digits of `secret` (base32) at `seconds` (RFC 6238, the defaults every site uses). */
function totpAt(secret, seconds) {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(seconds / 30)));
  const mac = createHmac("sha1", key).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1e6).padStart(6, "0");
}

/** Starts Firefox (macOS) with the manifest of the native host in a home of its own, and loads the extension. */
async function launchFirefoxWithHost(prep) {
  const support = join(prep.root, "Library", "Application Support");
  run(APP, ["--register-native-host", "--data-dir", prep.data, "--native-host-root", support]);
  throughBridge(prep, join(support, "Mozilla", "NativeMessagingHosts", "com.aegis.nm.json"));
  return launchFirefox({ headless: !process.env.AEGIS_CHECK_HEADFUL, env: { CFFIXED_USER_HOME: prep.root } });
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

/** A tab on `url`, over CDP or (Firefox) BiDi: the two have the same methods where this check uses them. */
const openPage = (b, url) => (b.bidi ? FxPage.open(b.bidi, url) : Page.open(b.cdp, url));

async function typeInto(p, selector, text) {
  await p.page("document.querySelector(" + JSON.stringify(selector) + ").focus()");
  if (p instanceof FxPage) {
    for (const c of text) await p.keys(c);
    return;
  }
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
  const p = await openPage(b, origin + "/classic-form.html");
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

/** Opens the popup of the toolbar button. The real one: the background refuses the same page when it is in a tab. */
async function openPopup(b) {
  const targets = async () => (await b.cdp.send("Target.getTargets")).targetInfos;
  const sw = (await targets()).find((t) => t.type === "service_worker" && t.url === "chrome-extension://" + EXT_ID + "/background.js");
  if (!sw) throw new Error("no service worker");
  const { sessionId } = await b.cdp.send("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
  const r = await b.cdp.send("Runtime.evaluate", { expression: "chrome.action.openPopup().then(() => '', (e) => e.message)", awaitPromise: true, returnByValue: true }, sessionId);
  await b.cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
  if (r.result.value !== "") throw new Error("the popup does not open: " + JSON.stringify(r.result));
  const popup = await until(async () => (await targets()).find((t) => t.url === "chrome-extension://" + EXT_ID + "/popup.html"));
  if (!popup) throw new Error("the popup is not there");
  const attached = await b.cdp.send("Target.attachToTarget", { targetId: popup.targetId, flatten: true });
  return new Page(b.cdp, attached.sessionId, popup.targetId);
}

/** What the extension's popup shows: the kind of state, and the code of an association. */
const popupState = (p) =>
  p.page("(() => { const box = document.querySelector('[data-state]'); return { kind: box?.dataset.state ?? '', code: box?.querySelector('.code')?.textContent ?? '', text: box?.innerText ?? '' }; })()");

/** macOS: unlocks the app and associates the browser the way the user does, with the code shown on the two sides. */
async function unlockAndAssociate(b, prep) {
  if (b.bidi) {
    // the menu of a page asks for the association; what it says afterwards tells that it was given
    const p = await openPage(b, prep.origin + "/classic-form.html");
    const before = await openMenu(p, false);
    await answering(prep, "approve Firefox\nunlock " + DB_PASSWORD, () => sleep(6000));
    await p.close();
    const r = await fillFromAegis(b, prep.origin);
    point(0, "approved in the app's dialog, which names Firefox, and unlocked: the login of the site is offered", r.ok, JSON.stringify({ before: before?.menu?.text, r }));
    return;
  }
  const p = await openPopup(b);
  try {
    const now = async (kinds, ms) => {
      let state = null;
      await until(async () => kinds.includes((state = await popupState(p)).kind), ms);
      return state;
    };
    const asked = await now(["pairing"], 8000);
    point("0a", "the popup of the extension shows the code of the association", /^\d{4} \d{4}$/.test(asked.code), JSON.stringify(asked));
    const wrong = asked.code.replace(/\d/g, (d) => String((Number(d) + 1) % 10));
    await answering(prep, "approve " + wrong, () => sleep(2500));
    const still = await popupState(p);
    point("0b", "the app's dialog does not show another code", still.kind === "pairing", JSON.stringify(still));
    const done = await answering(prep, "approve " + asked.code, () => now(["locked", "unsupported", "empty", "logins"], 10000));
    point("0c", "approved in the app's dialog, which shows the same code: the browser is associated", ["locked", "unsupported", "empty", "logins"].includes(done.kind), JSON.stringify(done));
    const open = await answering(prep, "unlock " + DB_PASSWORD, () => now(["unsupported", "empty", "logins"], 15000));
    point(0, "the app is unlocked and the popup says so by itself", ["unsupported", "empty", "logins"].includes(open.kind), JSON.stringify(open));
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
      "} catch (e) { return { ok: false, name: e && e.name, message: String(e && e.message), replies: window.__replies, focus: document.hasFocus(), visible: document.visibilityState }; }",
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
      "  let valid = null;",
      "  if (" + JSON.stringify(publicKey) + " !== '') {",
      "    const spki = Uint8Array.from(atob(" + JSON.stringify(publicKey) + "), (ch) => ch.charCodeAt(0));",
      "    const key = await crypto.subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);",
      "    valid = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, derToRaw(c.response.signature), signed);",
      "  }",
      "  const want = b64(challenge).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');",
      "  return { ok: true, ours: describe(c).ours, uv: !!(ad[32] & 4), up: !!(ad[32] & 1), valid, type: client.type, origin: client.origin, challengeMatches: client.challenge === want, id: c.id, userHandle: c.response.userHandle ? b64(c.response.userHandle).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '') : null };",
      "} catch (e) { return { ok: false, name: e && e.name, message: String(e && e.message), replies: window.__replies, focus: document.hasFocus(), visible: document.visibilityState }; }",
      "})()",
    ].join("\n"),
  );
}

const passkeyPage = (b, origin) => openPage(b, origin + "/check/passkey.html");

// ---- the scenarios --------------------------------------------------------------------------------------------

async function scenario(name) {
  browserName = name;
  const firefox = name === "firefox" && isMac;
  if (!(firefox ? findFirefox() : findBrowser(name))) {
    log("\n=== " + name + ": not installed, skipped");
    return;
  }
  const srv = await serve();
  const user = "e2e" + process.pid + name[0];
  const prep = prepare(srv.port);
  const pipeName = isMac ? join(prep.root, "Library", "Application Support", "Aegis", "nm.sock") : "aegis-nm-" + user;
  const app = new App(prep.data, pipeName);
  const dir = join(extensionRoot, "dist", name);
  prep.origin = srv.origin;
  const b = firefox ? await launchFirefoxWithHost(prep) : await launch(name, dir, { headless: !process.env.AEGIS_CHECK_HEADFUL, extra: ["--enable-unsafe-extension-debugging"], ...(isMac ? { nativeHost: nativeHostManifest(prep, name) } : { env: { USERNAME: user } }) });
  log("\n=== " + name + " " + b.version + " (pipe " + pipeName + ")");
  const origin = srv.origin;
  let created = null;
  try {
    const id = firefox ? await installExtension(b.bidi, dir) : await ensureExtension(b, dir);
    if (id !== (firefox ? "aegis@aegis.local" : EXT_ID)) throw new Error("the extension has id " + id);
    if (prep.pairing) await seedPairing(b, prep.pairing);

    // 6. The app is started AFTER the browser: the browser (and its service worker) is up with the app off.
    await guarded(6, "app started after the browser", async () => {
      const p = await openPage(b, origin + "/classic-form.html");
      const off = await openMenu(p, false);
      point("6a", "app off: the menu opens and says it cannot reach Aegis", off?.menu && /aegis|app/i.test(off.menu.text), off?.menu?.text ?? "no menu");
      await p.close();
      app.start();
      await sleep(2500);
      point("6b", "the app is running (started with the browser already open, no window)", app.running);
      if (isMac) await unlockAndAssociate(b, prep);
      const r = await fillFromAegis(b, origin);
      point(6, "app started after the browser: the next request is served (fills the login)", r.ok, JSON.stringify(r));
    });

    // 1. Fill.
    await guarded(1, "fill", async () => {
      const r = await fillFromAegis(b, origin);
      point(1, "fill a login on classic-form.html (entry that matches)", r.ok, JSON.stringify(r));
    });

    // 14. The one-time code of the entry (D104): asked of the app, written into the field.
    await guarded(14, "totp", async () => {
      const p = await openPage(b, origin + "/otp-code6.html");
      const read = () => p.page("document.getElementById('c').value");
      const ov = await overlayWhere(p, (h) => h.icons.length > 0);
      if (ov) await p.mouse(ov.icons[0].x, ov.icons[0].y);
      // one entry with a code: it is written at once; otherwise it is chosen in the menu
      let value = await until(read, 3000);
      if (!value) {
        const menu = await overlayWhere(p, (h) => h.menu !== null && h.items.length > 0, 2000);
        const item = menu?.items.find((i) => i.text.includes(LOGIN_USER));
        if (item) await p.mouse(item.x, item.y);
        value = await until(read, 4000);
      }
      await p.close();
      const now = Date.now() / 1000;
      point(14, "one-time code: the code of the entry is written into the field", [now - 30, now].some((at) => totpAt(LOGIN_TOTP, at) === value), JSON.stringify({ icon: Boolean(ov), value }));
    });

    // 2. Save a new login.
    await guarded(2, "save", async () => {
      const newUser = "saved-" + process.pid + "@e2e.test";
      const p = await openPage(b, origin + "/classic-form.html");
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
      const p2 = await openPage(b, origin + "/classic-form.html");
      const menu = await openMenu(p2);
      await p2.close();
      const listed = menu?.items.some((i) => i.text.includes(newUser));
      point(2, "save a new login (bar, Save, and the app offers it afterwards)", gone && listed, JSON.stringify({ bar: bar.bar.text, gone, items: menu?.items.map((i) => i.text), note: menu?.menu?.text }));
    });

    // 15. D151: a new account with a password from the app's generator, saved from the bar into the FILE (D149).
    await guarded(15, "generator", async () => {
      const newUser = "generated-" + process.pid + "@e2e.test";
      const p = await openPage(b, origin + "/register.html");
      await typeInto(p, "#name", newUser);
      await typeInto(p, "#mail", newUser);
      const ov = await overlayWhere(p, (h) => h.icons.length >= 2);
      if (!ov) {
        point(15, "generator: the new password and its confirmation have the icon", false, "icons: " + JSON.stringify((await p.overlay())[0]?.icons ?? []));
        await p.close();
        return;
      }
      await p.mouse(ov.icons[0].x, ov.icons[0].y);
      const menu = await overlayWhere(p, (h) => h.items.length === 1, 6000);
      point("15a", "generator: the menu of the new password offers one choice, the generator", /generated by Aegis/.test(menu?.items[0]?.text ?? ""), JSON.stringify(menu?.items ?? menu?.menu));
      if (!menu?.items[0]) return void (await p.close());
      await p.mouse(menu.items[0].x, menu.items[0].y);
      // Only what the check needs leaves the page: lengths, classes, whether the two are the same.
      const read = "(() => { const a = document.getElementById('pw').value, b = document.getElementById('pw2').value; return { same: a === b, length: a.length, classes: [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(a)).length }; })()";
      const filled = await until(async () => {
        const v = await p.page(read);
        return v.length > 0 ? v : null;
      }, 6000);
      point("15b", "generator: a password of 20 characters of every class, the same in both fields", filled?.same && filled.length === 20 && filled.classes === 4, JSON.stringify(filled));
      const btn = await centre(p, "#register button");
      await p.mouse(btn[0], btn[1]);
      const bar = await overlayWhere(p, (h) => h.bar !== null, 8000);
      const save = bar?.buttons.find((x) => x.primary);
      if (!save) {
        point(15, "generator: after the form, the bar with Save appears", false, bar ? JSON.stringify(bar.bar) : "no bar");
        return void (await p.close());
      }
      await p.mouse(save.x, save.y);
      const gone = await until(async () => !(await p.overlay()).some((h) => h.bar), 5000);
      await p.close();
      const inFile = await until(async () => dbLoginGroup(prep, newUser) !== null, 4000);
      point(15, "generator: password generated by the app, sent with the form, saved from the bar into the database FILE (D149, D151)", filled?.same && filled.length === 20 && gone && inFile, JSON.stringify({ filled, bar: bar.bar.text, gone, inFile }));
    });

    // 3. Create a passkey in Aegis.
    await guarded(3, "passkey create", async () => {
      const p = await passkeyPage(b, origin);
      created = await answering(prep, "confirm", () => createPasskey(p));
      await p.close();
      point(3, "passkey created in Aegis (intercepted by the shim, not by the browser's authenticator)", created.ok && created.ours && created.alg === -7 && created.at && created.uv, JSON.stringify(created));
    });

    // 4. Use it.
    await guarded(4, "passkey get", async () => {
      if (!created?.ok) return point(4, "passkey get (needs 3)", false, "no passkey");
      const p = await passkeyPage(b, origin);
      const r = await answering(prep, "confirm", () => usePasskey(p, created.publicKey));
      await p.close();
      point(4, "passkey used (get, one passkey: confirmed in the window): Aegis signs, user verified on, signature valid", r.ok && r.ours && r.uv && r.up && r.valid && r.type === "webauthn.get" && r.origin === origin && r.challengeMatches && r.id === created.id, JSON.stringify(r));
    });

    // 9. The user cancels the creation in the window: NotAllowedError, no fallback, nothing in the database.
    await guarded(9, "cancel create", async () => {
      const before = dbPasskeys(prep).length;
      const p = await passkeyPage(b, origin);
      const r = await answering(prep, "cancel", () =>
        createPasskey(p, "createOptions({ user: { id: new Uint8Array([9, 9]), name: 'cancelled@check.test', displayName: 'Cancelled' } })"),
      );
      const replies = await p.page("window.__replies");
      await p.close();
      const after = dbPasskeys(prep);
      point(9, "cancel the creation in the window: NotAllowedError (not the browser's authenticator), nothing in the database", !r.ok && r.name === "NotAllowedError" && replies.some((x) => /NotAllowedError/.test(x)) && !replies.some((x) => /fallback/.test(x)) && after.length === before && !after.some((x) => x.user === "cancelled@check.test"), JSON.stringify({ r, replies, before, after }));
    });

    // 10. The page aborts while the window is open: the window closes (the next request is not busy), nothing is made.
    await guarded(10, "abort", async () => {
      const p = await passkeyPage(b, origin);
      const options =
        "(() => { const o = createOptions({ user: { id: new Uint8Array([8, 8]), name: 'aborted@check.test', displayName: 'Aborted' } }); const ac = new AbortController(); setTimeout(() => ac.abort(), 2500); o.signal = ac.signal; return o; })()";
      const aborted = await createPasskey(p, options); // nobody answers the window
      await sleep(800);
      const p2 = await passkeyPage(b, origin);
      const next = await answering(prep, "confirm", () =>
        createPasskey(p2, "createOptions({ user: { id: new Uint8Array([8, 9]), name: 'after-abort@check.test', displayName: 'After' } })"),
      );
      await p.close();
      await p2.close();
      const list = dbPasskeys(prep);
      point(10, "the page aborts while the window is open: AbortError, the window closes (next request served, not busy), nothing was made for the aborted one", !aborted.ok && aborted.name === "AbortError" && next.ok && next.ours && list.some((x) => x.user === "after-abort@check.test") && !list.some((x) => x.user === "aborted@check.test"), JSON.stringify({ aborted, next, list }));
    });

    // 5. The app restarts; the browser does not.
    await guarded(5, "restart", async () => {
      await app.stop();
      point("5a", "the app is closed", !app.running);
      // With the app off the extension must not lose its pairing or break.
      const p0 = await openPage(b, origin + "/classic-form.html");
      const off = await openMenu(p0, false);
      await p0.close();
      point("5b", "app closed: the menu says so", off?.menu && /aegis|app/i.test(off.menu.text), off?.menu?.text ?? "no menu");
      app.start();
      await sleep(2500);
      const f = await fillFromAegis(b, origin);
      point("5c", "after the app restart, same browser, no new approval: fill works", f.ok, JSON.stringify(f));
      const p = await passkeyPage(b, origin);
      const g = await answering(prep, "select 0\nconfirm", () => usePasskey(p, created?.publicKey ?? ""));
      await p.close();
      point("5d", "after the app restart: the passkey created before it is used (it was saved)", g.ok && g.ours && g.uv && g.valid, JSON.stringify(g));
      const p2 = await passkeyPage(b, origin);
      const c2 = await answering(prep, "confirm", () => createPasskey(p2, "createOptions({ user: { id: new Uint8Array([7, 7]), name: 'bob@check.test', displayName: 'Bob' } })"));
      await p2.close();
      point("5e", "after the app restart: a passkey is created", c2.ok && c2.ours && c2.uv, JSON.stringify(c2));
      point(5, "app restarted (browser not): fill and passkeys work again, no new approval", f.ok && g.ok && g.valid && c2.ok);
    });

    // 12. Several passkeys of the same site: the window lists the accounts and the one chosen signs.
    await guarded(12, "choose", async () => {
      const list = dbPasskeys(prep);
      const handles = { "alice@check.test": "AQIDBA", "bob@check.test": "Bwc", "after-abort@check.test": "CAk" };
      const out = [];
      for (const at of [list.length - 1, 1]) {
        if (!list[at]) continue;
        const p = await passkeyPage(b, origin);
        const r = await answering(prep, "select " + at + "\nconfirm", () => usePasskey(p, ""));
        await p.close();
        out.push({ at, want: list[at], got: { id: r.id, userHandle: r.userHandle, ok: r.ok, ours: r.ours }, handle: handles[list[at].user] });
      }
      const good = out.length === 2 && out.every((o) => o.got.ok && o.got.ours && o.got.id === o.want.id && o.got.userHandle === o.handle);
      point(12, "several passkeys of the same site: the account chosen in the window signs (credential id and user handle are its own)", list.length >= 3 && good, JSON.stringify({ list, out }));
    });

    // 13. Step 6.20: the group of a new login (bar) and of a new passkey (window).
    if (!firefox) await guarded(13, "groups", async () => {
      const submit = async (newUser) => {
        const p = await openPage(b, origin + "/classic-form.html");
        await typeInto(p, "#u", newUser);
        await typeInto(p, "#p", "E2e-Group-Pass-1234");
        const btn = await centre(p, "button[type=submit]");
        await p.mouse(btn[0], btn[1]);
        const bar = await overlayWhere(p, (h) => h.bar !== null && h.select !== null, 8000);
        return { p, bar };
      };
      const saveWith = async (p, bar) => {
        const save = bar.buttons.find((x) => x.primary);
        await p.mouse(save.x, save.y);
        await until(async () => !(await p.overlay()).some((h) => h.bar), 5000);
        await p.close();
      };
      // a) the list in the bar: the default selected, the user moves to "E2E Chosen" with the keyboard
      const chosenUser = "grouped-" + process.pid + "@e2e.test";
      const a = await submit(chosenUser);
      if (!a.bar) {
        await a.p.close();
        return point(13, "groups: the save bar has a list of groups", false, "no bar with a list");
      }
      const options = a.bar.select.options;
      const from = options.indexOf("E2E Default");
      const to = options.indexOf("E2E Chosen");
      await a.p.send("DOM.focus", { backendNodeId: a.bar.select.backendNodeId });
      if (isMac) {
        // on macOS the arrows open the menu of a closed list, as in every program: its start is typed instead
        for (const c of "E2E C") {
          await a.p.send("Input.dispatchKeyEvent", { type: "keyDown", key: c, text: c });
          await a.p.send("Input.dispatchKeyEvent", { type: "keyUp", key: c });
        }
      } else {
        for (let i = from; i < to; i++) await a.p.key("ArrowDown", { code: "ArrowDown", vk: 40 });
        for (let i = from; i > to; i--) await a.p.key("ArrowUp", { code: "ArrowUp", vk: 38 });
      }
      await saveWith(a.p, a.bar);
      // b) the list left as it is: the database's default
      const defaultUser = "default-" + process.pid + "@e2e.test";
      const d = await submit(defaultUser);
      if (d.bar) await saveWith(d.p, d.bar);
      else await d.p.close();
      // c) a passkey into the group chosen in the window ("group N"), d) one with the default
      const pc = await passkeyPage(b, origin);
      const c = await answering(prep, "group " + to + "\nconfirm", () =>
        createPasskey(pc, "createOptions({ user: { id: new Uint8Array([4, 4]), name: 'grouped@check.test', displayName: 'Grouped' } })"),
      );
      await pc.close();
      const pd = await passkeyPage(b, origin);
      const dd = await answering(prep, "confirm", () =>
        createPasskey(pd, "createOptions({ user: { id: new Uint8Array([4, 5]), name: 'default@check.test', displayName: 'Default' } })"),
      );
      await pd.close();
      // a login is written to the file with the next save: the creation of a passkey saves the database
      const chosenGroup = dbLoginGroup(prep, chosenUser);
      point("13a", "save a login into the group chosen in the bar's list (" + options.length + " groups, from " + from + " to " + to + ")", from >= 0 && to >= 0 && chosenGroup === "E2E Chosen", JSON.stringify({ options, from, to, chosenGroup }));
      const defaultGroup = dbLoginGroup(prep, defaultUser);
      point("13b", "save a login with the list left on the default: the group set in the database settings", defaultGroup === "E2E Default", JSON.stringify({ defaultGroup }));
      const list = dbPasskeys(prep);
      const groupOf = (user) => list.find((x) => x.user === user)?.group ?? null;
      point("13c", "a passkey created into the group chosen in the window (answer: group " + to + ")", c.ok && c.ours && groupOf("grouped@check.test") === "E2E Chosen", JSON.stringify({ c: c.ok, list }));
      point("13d", "a passkey created with the window's default: the database's default group", dd.ok && groupOf("default@check.test") === "E2E Default", JSON.stringify({ d: dd.ok, list }));
      point(13, "groups: login and passkey saved into the chosen group, or else the default", chosenGroup === "E2E Chosen" && defaultGroup === "E2E Default" && groupOf("grouped@check.test") === "E2E Chosen" && groupOf("default@check.test") === "E2E Default");
    });

    // 7. The app is in the tray: the database is parked 30 s after the last request.
    await guarded(7, "tray", async () => {
      log("  (waiting 35 s: in the tray the app parks the database 30 s after the last request)");
      await sleep(35000);
      const f = await fillFromAegis(b, origin);
      log("  (waiting 35 s again)");
      await sleep(35000);
      const p = await passkeyPage(b, origin);
      // the window shows over the browser although the app is in the tray; the first of the list (alice) signs
      const g = await answering(prep, "select 0\nconfirm", () => usePasskey(p, created?.publicKey ?? ""));
      await p.close();
      log("  (waiting 35 s again: the database is parked again after the window)");
      await sleep(35000);
      const p2 = await passkeyPage(b, origin);
      const c = await answering(prep, "confirm", () => createPasskey(p2, "createOptions({ user: { id: new Uint8Array([6, 6]), name: 'tray@check.test', displayName: 'Tray' } })"));
      await p2.close();
      const list = dbPasskeys(prep);
      point("7a", "app in the tray: a passkey is created through the window and saved", c.ok && c.ours && list.some((x) => x.user === "tray@check.test"), JSON.stringify({ c, list }));
      point(7, "app in the tray (database parked): fill, and passkey get and create through the window, work", f.ok && g.ok && g.valid && g.uv && c.ok, JSON.stringify({ fill: f, get: g }));
    });

    // 11. The page's timeout ends the request: the window closes, nothing is made.
    if (!process.env.AEGIS_E2E_NO_TIMEOUT)
      await guarded(11, "timeout", async () => {
        log("  (waiting 35 s: the extension waits at least 30 s for the app)");
        const p = await passkeyPage(b, origin);
        const before = dbPasskeys(prep).length;
        const r = await createPasskey(p, "createOptions({ timeout: 1000, user: { id: new Uint8Array([5, 5]), name: 'timeout@check.test', displayName: 'Timeout' } })"); // nobody answers
        await p.close();
        await sleep(500);
        const p2 = await passkeyPage(b, origin);
        const next = await answering(prep, "confirm", () => createPasskey(p2, "createOptions({ user: { id: new Uint8Array([5, 6]), name: 'after-timeout@check.test', displayName: 'After' } })"));
        await p2.close();
        const list = dbPasskeys(prep);
        point(11, "the page's timeout: NotAllowedError, the window closes (next request served, not busy), nothing made for the one that timed out", !r.ok && r.name === "NotAllowedError" && next.ok && list.length === before + 1 && list.some((x) => x.user === "after-timeout@check.test") && !list.some((x) => x.user === "timeout@check.test"), JSON.stringify({ r, next, before, list }));
      });

    // 8. A real site.
    if (!process.env.AEGIS_E2E_NO_WEB) await guarded(8, "webauthn.io", () => webauthnIo(b, prep));
  } finally {
    await b.stop();
    await app.stop();
    await srv.close();
    if (isMac) spawnSync("security", ["delete-generic-password", "-s", "io.github.lucabertani.aegis", "-a", "key custody: " + prep.data], { stdio: "ignore" });
    // macOS forbids deleting a folder with the name of the user's own, which Firefox makes in its home
    if (firefox) spawnSync("chmod", ["-N", join(prep.root, "Downloads")], { stdio: "ignore" });
    try {
      rmSync(prep.root, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    } catch {}
  }
}

// ---- point 8: https://webauthn.io -----------------------------------------------------------------------------

/** The text of the page; empty while the page is being replaced (the site reloads after a registration). */
async function bodyText(p) {
  try {
    return (await p.page("document.body ? document.body.innerText : ''")) ?? "";
  } catch {
    return "";
  }
}

async function webauthnIo(b, prep) {
  const name = "e2e" + Math.random().toString(16).slice(2, 10);
  const p = await openPage(b, "about:blank");
  try {
    await p.goto("https://webauthn.io/", 3000);
    await typeInto(p, "#input-email", name);
    const reg = await centre(p, "#register-button");
    const before = await bodyText(p);
    log("  webauthn.io before:", before.replace(/\s+/g, " ").slice(0, 160));
    // the answer is written before the click: the window of the app confirms the creation for webauthn.io
    const ok = await answering(prep, "confirm", async () => {
      await p.mouse(reg[0], reg[1]);
      return until(async () => /success/i.test(await bodyText(p)), 15000);
    });
    const text = (await bodyText(p)).slice(0, 400).replace(/\s+/g, " ");
    log("  webauthn.io after create:", text.slice(0, 200));
    point("8a", "webauthn.io: create, the request reached Aegis and the passkey was created (" + name + ")", ok, text);
    const auth = await centre(p, "#login-button");
    // the banner under the title changes from "Success! Now try to authenticate..." when the sign-in is accepted
    const banner = async () => (await bodyText(p)).split(/\s*Register\s+Authenticate/)[0].replace(/\s+/g, " ");
    const ok2 = await answering(prep, "confirm", async () => {
      await p.mouse(auth[0], auth[1]);
      return until(async () => {
        const t = await banner();
        return /success|authenticated|logged in/i.test(t) && !/now try to authenticate/i.test(t);
      }, 15000);
    });
    const text2 = (await bodyText(p)).slice(0, 400).replace(/\s+/g, " ");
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
    ["build", "--release", "-p", "aegis-app", "--example", "custody_seed", "--example", "browser_client", "--example", "passkey_count"],
    // the app under test: the same program with the answering feature, in a folder of its own
    ["build", "--release", "-p", "aegis", "--features", "e2e-answer", "--target-dir", E2E_TARGET],
  ]) {
    const r = spawnSync("cargo", args, { cwd: repo, stdio: "inherit" });
    if (r.status !== 0) process.exit(1);
  }
}
for (const f of [APP, APP_E2E, SEED, CLIENT, COUNT, join(extensionRoot, "dist", "chrome", "manifest.json")]) {
  if (!existsSync(f)) {
    console.error("missing " + f + " (cargo build --release, npm run build)");
    process.exit(2);
  }
}
// B. The normal program has none of the answering code; the one under test has it.
{
  browserName = "build";
  const has = (file) => readFileSync(file).includes(ANSWER_MARKER);
  point("B", "the normal build (target/release/aegis) has no e2e-answer code; the app under test (target/e2e-answer) has", !has(APP) && has(APP_E2E), "normal: " + has(APP) + ", under test: " + has(APP_E2E));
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
