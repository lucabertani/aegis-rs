// Shared helpers for the real-browser checks (step 6.9): a static server for extension/test/pages,
// a Chrome/Edge launcher with a throw-away profile, and a minimal CDP client on Node's global WebSocket.
// No dependency beyond Node itself. Nothing here touches the Windows registry or any real profile.
// Windows and macOS (M3.4 of PLAN-MACOS.md).

import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { copyFile, mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const extensionRoot = resolve(here, "..");
export const pagesDir = join(extensionRoot, "test", "pages");
export const checkPagesDir = join(here, "pages");

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export const isMac = process.platform === "darwin";

const BROWSERS = isMac
  ? {
      chrome: ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"],
      edge: ["/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"],
    }
  : {
      chrome: ["C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"],
      edge: ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"],
    };

export function findBrowser(name) {
  return (BROWSERS[name] ?? []).find((p) => existsSync(p)) ?? null;
}

export function browserVersion(exe) {
  if (isMac) {
    const plist = join(dirname(exe), "..", "Info.plist");
    return spawnSync("plutil", ["-extract", "CFBundleShortVersionString", "raw", plist], { encoding: "utf8" }).stdout.trim();
  }
  const r = spawnSync("powershell", ["-NoProfile", "-Command", `(Get-Item '${exe}').VersionInfo.ProductVersion`], { encoding: "utf8" });
  return r.stdout.trim();
}

/** The options of `spawn` for a program that `killTree` ends: on macOS it leads a process group of its own. */
export const OWN_GROUP = isMac ? { detached: true } : {};

/** Ends a program started with `OWN_GROUP` and everything it started; never anything else. */
export function killTree(child) {
  if (!child?.pid) return;
  if (!isMac) {
    spawnSync("taskkill", ["/PID", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    return;
  }
  try {
    process.kill(-child.pid, "SIGKILL");
  } catch {
    // nothing of the group is left
  }
}

/** Serves the test pages (and, under /check/, the pages of this folder) on 127.0.0.1, random port. */
export async function serve() {
  const server = createServer(async (req, res) => {
    const path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    try {
      const [dir, rel] = path.startsWith("/check/") ? [checkPagesDir, path.slice(7)] : [pagesDir, path === "/" ? "welcome.html" : path.replace(/^\/+/, "")];
      const file = resolve(join(dir, rel));
      if (req.method === "POST") {
        // The forms of the test pages post to made-up paths; whatever arrives is dropped.
        req.resume();
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
        res.end("<!doctype html><title>Posted</title><p>Thanks</p>");
        return;
      }
      if (!file.startsWith(resolve(dir))) throw new Error("outside");
      const body = await readFile(file);
      res.writeHead(200, { "content-type": file.endsWith(".html") ? "text/html; charset=utf-8" : file.endsWith(".js") ? "text/javascript; charset=utf-8" : "application/octet-stream" });
      res.end(body);
    } catch {
      if (!res.headersSent) res.writeHead(404);
      res.end("not found");
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  return { port, origin: `http://localhost:${port}`, close: () => new Promise((r) => server.close(r)) };
}

export class Cdp {
  #ws;
  #id = 0;
  #pending = new Map();
  #listeners = [];
  constructor(ws) {
    this.#ws = ws;
    ws.addEventListener("message", (e) => {
      const m = JSON.parse(e.data);
      if (m.id !== undefined) {
        const p = this.#pending.get(m.id);
        this.#pending.delete(m.id);
        if (p) (m.error ? p.reject(new Error(`${m.error.message} (${m.error.code})`)) : p.resolve(m.result));
      } else for (const l of this.#listeners) l(m);
    });
  }
  static async connect(url) {
    const ws = new WebSocket(url);
    await new Promise((res, rej) => {
      ws.addEventListener("open", res, { once: true });
      ws.addEventListener("error", () => rej(new Error("ws error")), { once: true });
    });
    return new Cdp(ws);
  }
  send(method, params = {}, sessionId) {
    const id = ++this.#id;
    return new Promise((resolve, reject) => {
      this.#pending.set(id, { resolve, reject });
      this.#ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
  on(fn) {
    this.#listeners.push(fn);
  }
  close() {
    this.#ws.close();
  }
}

/**
 * Starts the browser with a temporary profile and the unpacked extension. Returns `{cdp, exe, version, profile, stop}`.
 * On macOS `nativeHost` is the manifest the browser finds: it looks for the user's ones inside the profile it is given.
 * `--load-extension` is switched off by default in branded Chrome/Edge >= 137, hence the feature switch.
 */
export async function launch(name, extensionDir, { headless = true, extra = [], env = {}, nativeHost = null } = {}) {
  const exe = findBrowser(name);
  if (!exe) throw new Error(`${name} is not installed`);
  const profile = await mkdtemp(join(tmpdir(), `aegis-${name}-`));
  if (nativeHost) {
    await mkdir(join(profile, "NativeMessagingHosts"));
    await copyFile(nativeHost, join(profile, "NativeMessagingHosts", "com.aegis.nm.json"));
  }
  const args = [
    `--user-data-dir=${profile}`,
    "--remote-debugging-port=0",
    "--remote-allow-origins=*",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-sync",
    "--disable-background-networking",
    "--password-store=basic",
    // the browser would ask for its own item of the user's Keychain
    ...(isMac ? ["--use-mock-keychain"] : []),
    `--load-extension=${extensionDir}`,
    "--disable-features=DisableLoadExtensionCommandLineSwitch",
    ...extra,
    ...(headless ? ["--headless=new"] : []),
    "about:blank",
  ];
  // `env` is inherited by the native messaging host the browser starts (step 7.7: USERNAME names the pipe).
  const child = spawn(exe, args, { stdio: "ignore", env: { ...process.env, ...env }, ...OWN_GROUP });
  const portFile = join(profile, "DevToolsActivePort");
  let tries = 0;
  while (!existsSync(portFile)) {
    if (++tries > 100) {
      killTree(child);
      throw new Error("browser did not open the debugging port");
    }
    await sleep(100);
  }
  const [port, path] = (await readFile(portFile, "utf8")).trim().split("\n");
  const cdp = await Cdp.connect(`ws://127.0.0.1:${port}${path}`);
  const stop = async () => {
    try {
      cdp.close();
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
  return { cdp, exe, version: browserVersion(exe), profile, stop };
}
