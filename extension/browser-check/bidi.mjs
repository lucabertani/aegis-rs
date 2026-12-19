// Firefox for the real-browser checks (step 6.13): launch with a throw-away profile and drive it over
// WebDriver BiDi (`--remote-debugging-port`), with Node's global WebSocket only. The extension is loaded as a
// temporary add-on with the BiDi command `webExtension.install` (nothing is installed in a real profile).
// Nothing here touches the Windows registry.

import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inflateSync } from "node:zlib";

import { browserVersion, isMac, killTree, OWN_GROUP, sleep } from "./lib.mjs";

const FIREFOX = isMac
  ? ["/Applications/Firefox.app/Contents/MacOS/firefox"]
  : ["C:\\Program Files\\Mozilla Firefox\\firefox.exe", "C:\\Program Files (x86)\\Mozilla Firefox\\firefox.exe"];

export function findFirefox() {
  return FIREFOX.find((p) => existsSync(p)) ?? null;
}

export class Bidi {
  #ws;
  #id = 0;
  #pending = new Map();
  #listeners = [];
  constructor(ws) {
    this.#ws = ws;
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      if (m.id !== undefined && this.#pending.has(m.id)) {
        const p = this.#pending.get(m.id);
        this.#pending.delete(m.id);
        if (m.type === "error") p.reject(new Error(`${m.error}: ${m.message}`));
        else p.resolve(m.result);
      } else if (m.type === "event") for (const l of this.#listeners) l(m);
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => {
      ws.addEventListener("open", res, { once: true });
      ws.addEventListener("error", () => rej(new Error("ws error")), { once: true });
    });
    return new Bidi(ws);
  }
  send(method, params = {}) {
    const id = ++this.#id;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#ws.send(JSON.stringify({ id, method, params }));
    });
  }
  on(fn) {
    this.#listeners.push(fn);
  }
  close() {
    this.#ws.close();
  }
}

const PREFS = {
  "browser.shell.checkDefaultBrowser": false,
  "browser.startup.homepage_override.mstone": "ignore",
  "browser.aboutwelcome.enabled": false,
  "datareporting.policy.dataSubmissionEnabled": false,
  "toolkit.telemetry.reportingpolicy.firstRun": false,
  "app.update.disabledForTesting": true,
  "browser.newtabpage.enabled": false,
  "extensions.autoDisableScopes": 0,
  "extensions.enabledScopes": 5,
  "network.captive-portal-service.enabled": false,
  "network.connectivity-service.enabled": false,
  "browser.safebrowsing.malware.enabled": false,
  "browser.safebrowsing.phishing.enabled": false,
  "dom.disable_open_during_load": false,
  "ui.prefersReducedMotion": 1,
  // The menu follows the OS theme; keep the light one, as the Chrome checks do (headless default).
  "ui.systemUsesDarkTheme": 0,
  // Passkeys (step 7.3): the browser's own authenticator is Firefox's software token for tests, never Windows Hello
  // or a USB key (the checks must not open a dialog of the system).
  "security.webauth.webauthn_enable_softtoken": true,
  "security.webauth.webauthn_enable_usbtoken": false,
};

/** Starts Firefox with a temporary profile and opens a BiDi session. Returns `{bidi, version, stop}`. */
export async function launchFirefox({ headless = true, width = 1000, height = 700, env = {} } = {}) {
  const exe = findFirefox();
  if (!exe) throw new Error("firefox is not installed");
  const profile = await mkdtemp(join(tmpdir(), "aegis-firefox-"));
  await writeFile(join(profile, "user.js"), Object.entries(PREFS).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});`).join("\n") + "\n");
  const args = ["--no-remote", "--new-instance", "--profile", profile, "--remote-debugging-port", "0", `--width=${width}`, `--height=${height}`, ...(headless ? ["--headless"] : []), "about:blank"];
  const child = spawn(exe, args, { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, ...env }, ...OWN_GROUP });
  const url = await new Promise((res, rej) => {
    let buf = "";
    const t = setTimeout(() => rej(new Error("firefox did not open the BiDi port")), 30000);
    child.stderr.on("data", (d) => {
      buf += d.toString();
      const m = buf.match(/WebDriver BiDi listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(t);
        res(m[1]);
      }
    });
  });
  child.stderr.resume();
  const bidi = await Bidi.connect(`${url.replace(/\/$/, "")}/session`);
  await bidi.send("session.new", { capabilities: { alwaysMatch: { acceptInsecureCerts: false } } });
  const stop = async () => {
    try {
      await Promise.race([bidi.send("browser.close"), sleep(3000)]);
    } catch {}
    try {
      bidi.close();
    } catch {}
    killTree(child);
    for (let i = 0; i < 20; i++) {
      try {
        await rm(profile, { recursive: true, force: true });
        break;
      } catch {
        await sleep(300);
      }
    }
  };
  return { bidi, exe, version: browserVersion(exe), profile, stop };
}

/** Converts a BiDi remote value to a plain JS value (enough for what the checks return). */
export function plain(v) {
  if (!v) return undefined;
  switch (v.type) {
    case "undefined":
      return undefined;
    case "null":
      return null;
    case "string":
    case "boolean":
      return v.value;
    case "number":
      return typeof v.value === "string" ? Number(v.value) : v.value;
    case "array":
      return (v.value ?? []).map(plain);
    case "object":
      return Object.fromEntries((v.value ?? []).map(([k, x]) => [typeof k === "string" ? k : plain(k), plain(x)]));
    default:
      return { type: v.type, sharedId: v.sharedId, value: v.value };
  }
}

/** One tab of Firefox driven over BiDi. */
export class FxPage {
  constructor(bidi, context) {
    this.bidi = bidi;
    this.context = context;
  }

  static async open(bidi, url, { width = 1000, height = 700 } = {}) {
    const { context } = await bidi.send("browsingContext.create", { type: "tab" });
    await bidi.send("browsingContext.setViewport", { context, viewport: { width, height } });
    const p = new FxPage(bidi, context);
    if (url) await p.goto(url);
    return p;
  }

  async goto(url, settleMs = 900) {
    await this.bidi.send("browsingContext.navigate", { context: this.context, url, wait: "complete" });
    await sleep(settleMs);
  }

  async close() {
    await this.bidi.send("browsingContext.close", { context: this.context }).catch(() => {});
  }

  /** Evaluates in the page's main world; returns a plain value. */
  async page(expression) {
    const r = await this.bidi.send("script.evaluate", { expression, target: { context: this.context }, awaitPromise: true, resultOwnership: "none" });
    if (r.type === "exception") throw new Error(r.exceptionDetails?.text ?? "exception");
    return plain(r.result);
  }

  /**
   * Calls `fn` (source of a function) in the page's main world with the closed shadow roots of the extension's
   * hosts as arguments: BiDi serialises closed shadow roots when asked (`includeShadowTree: "all"`), which is
   * how the checks read the overlay without opening it to the page.
   */
  async withShadowRoots(fn) {
    const r = await this.bidi.send("script.evaluate", {
      // Also inside the page's open shadow roots (a host in a web component's dialog, 6.14).
      expression: "(() => { const out = []; const walk = (r) => { for (const e of r.querySelectorAll('*')) { if (/^x-[0-9a-f]{12}$/.test(e.localName)) out.push(e); if (e.shadowRoot) walk(e.shadowRoot); } }; walk(document); return out; })()",
      target: { context: this.context },
      awaitPromise: false,
      resultOwnership: "root",
      serializationOptions: { maxDomDepth: 1, includeShadowTree: "all" },
    });
    const hosts = (r.result?.value ?? []).filter((h) => h.value?.shadowRoot?.sharedId);
    const roots = hosts.map((h) => ({ sharedId: h.value.shadowRoot.sharedId }));
    const out = await this.bidi.send("script.callFunction", {
      functionDeclaration: fn,
      target: { context: this.context },
      arguments: roots,
      awaitPromise: true,
      resultOwnership: "none",
    });
    if (out.type === "exception") throw new Error(out.exceptionDetails?.text ?? "exception");
    return { roots: hosts.map((h) => h.value?.shadowRoot?.value?.mode ?? null), value: plain(out.result) };
  }

  async mouse(x, y) {
    await this.bidi.send("input.performActions", {
      context: this.context,
      actions: [
        {
          type: "pointer",
          id: "mouse",
          parameters: { pointerType: "mouse" },
          actions: [
            { type: "pointerMove", x: Math.round(x), y: Math.round(y) },
            { type: "pointerDown", button: 0 },
            { type: "pointerUp", button: 0 },
          ],
        },
      ],
    });
    await this.bidi.send("input.releaseActions", { context: this.context });
  }

  /** `keys`: WebDriver key values ("\uE015" = ArrowDown, "\uE00A" = Alt, "\uE007" = Enter, "\uE00C" = Escape). */
  async keys(...keys) {
    const actions = [];
    for (const k of keys) actions.push({ type: "keyDown", value: k });
    for (const k of [...keys].reverse()) actions.push({ type: "keyUp", value: k });
    await this.bidi.send("input.performActions", { context: this.context, actions: [{ type: "key", id: "kb", actions }] });
    await this.bidi.send("input.releaseActions", { context: this.context });
  }

  /** Same signature as the CDP page's `key` (page.mjs): one key, optionally with Alt. */
  async key(key, { alt = false } = {}) {
    const CODES = { Escape: "", Enter: "", ArrowDown: "", ArrowUp: "", Tab: "" };
    const k = CODES[key] ?? key;
    await (alt ? this.keys("", k) : this.keys(k));
  }

  /**
   * The UI Aegis drew, in the same shape as page.mjs `overlay()`: every `x-` host with a closed shadow root
   * (read through BiDi, which serialises closed shadow roots on request), with its parent, icons, menu rows,
   * menu, site line, bar and buttons, each with its centre in viewport pixels.
   */
  async overlay() {
    const { roots, value } = await this.withShadowRoots(`function (...roots) {
      const c = (e) => { const r = e.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2, w: r.width, h: r.height }; };
      const t = (e) => (e.textContent || "").replace(/\\s+/g, " ").trim();
      return roots.map((root) => {
        const host = root.host;
        const menu = root.querySelector(".menu");
        const bar = root.querySelector(".bar");
        const site = root.querySelector(".site");
        return {
          tag: host.localName,
          parent: host.parentElement ? host.parentElement.localName : null,
          popover: host.getAttribute("popover"),
          icons: [...root.querySelectorAll(".icon")].filter((i) => i.getClientRects().length > 0).map((i) => ({ ...c(i), open: i.classList.contains("open") })),
          items: [...root.querySelectorAll(".item")].map((i) => ({ ...c(i), text: t(i) })),
          menu: menu ? { ...c(menu), text: t(menu) } : null,
          site: site ? t(site) : null,
          bar: bar ? { ...c(bar), text: t(bar) } : null,
          buttons: [...root.querySelectorAll("button")].map((b) => ({ ...c(b), text: t(b), primary: b.classList.contains("primary") })),
        };
      });
    }`);
    return (value ?? []).map((h, i) => ({ ...h, mode: roots[i] }));
  }

  /** The colour [r, g, b] painted at (x, y) (viewport), from a 1x1 screenshot. */
  async pixel(x, y) {
    const { data } = await this.bidi.send("browsingContext.captureScreenshot", { context: this.context, origin: "viewport", clip: { type: "box", x, y, width: 1, height: 1 } });
    return firstPixel(Buffer.from(data, "base64"));
  }
}

/** The first pixel of a PNG (every PNG filter leaves the first pixel of the first row as stored). */
export function firstPixel(png) {
  let pos = 8;
  const idat = [];
  let bpp = 4;
  while (pos < png.length) {
    const len = png.readUInt32BE(pos);
    const type = png.toString("ascii", pos + 4, pos + 8);
    if (type === "IHDR") bpp = png[pos + 17] === 6 ? 4 : 3;
    else if (type === "IDAT") idat.push(png.subarray(pos + 8, pos + 8 + len));
    pos += 12 + len;
  }
  const raw = inflateSync(Buffer.concat(idat));
  return [raw[1], raw[2], raw[3]];
}

/** Installs the unpacked extension in `dir` as a temporary add-on. Returns its id. */
export async function installExtension(bidi, dir) {
  const { extension } = await bidi.send("webExtension.install", { extensionData: { type: "path", path: dir } });
  return extension;
}
