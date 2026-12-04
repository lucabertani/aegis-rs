// One page target driven over CDP: navigation, evaluation in the page and in the extension's isolated
// world, real (trusted) input, and a read of the overlay Aegis draws (closed shadow roots are visible to DevTools).

import { writeFile } from "node:fs/promises";
import { inflateSync } from "node:zlib";

import { sleep } from "./lib.mjs";

export const EXT_ID = "ljjmblabdfpibdlpgpkpekhpckaceede";

/** After `launch`: makes sure our extension is loaded (Chrome ignores --load-extension, so use the DevTools call). */
export async function ensureExtension(b, extensionDir) {
  const has = async () =>
    (await b.cdp.send("Target.getTargets")).targetInfos.find((t) => t.type === "service_worker" && t.url === `chrome-extension://${EXT_ID}/background.js`);
  for (let i = 0; i < 10; i++) {
    if (await has()) return EXT_ID;
    await sleep(200);
  }
  const { id } = await b.cdp.send("Extensions.loadUnpacked", { path: extensionDir });
  for (let i = 0; i < 20 && !(await has()); i++) await sleep(200);
  return id;
}

export class Page {
  constructor(cdp, sessionId, targetId) {
    this.cdp = cdp;
    this.sid = sessionId;
    this.targetId = targetId;
    this.contexts = new Map(); // executionContextId -> description
    this.console = [];
    cdp.on((m) => {
      if (m.sessionId !== sessionId) return;
      if (m.method === "Runtime.executionContextCreated") this.contexts.set(m.params.context.id, m.params.context);
      else if (m.method === "Runtime.executionContextDestroyed") this.contexts.delete(m.params.executionContextId);
      else if (m.method === "Runtime.executionContextsCleared") this.contexts.clear();
      else if (m.method === "Runtime.consoleAPICalled") this.console.push(m.params.args.map((a) => a.value ?? a.description).join(" "));
      else if (m.method === "Runtime.exceptionThrown") this.console.push("EXC " + (m.params.exceptionDetails.exception?.description ?? m.params.exceptionDetails.text));
    });
  }

  static async open(cdp, url = "about:blank", { width = 1000, height = 700 } = {}) {
    const { targetId } = await cdp.send("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
    const p = new Page(cdp, sessionId, targetId);
    await p.send("Page.enable");
    await p.send("Runtime.enable");
    await p.send("DOM.enable");
    await p.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
    if (url !== "about:blank") await p.goto(url);
    return p;
  }

  send(method, params) {
    return this.cdp.send(method, params, this.sid);
  }

  async goto(url, settleMs = 900) {
    const loaded = new Promise((res) => {
      const t = setTimeout(res, 8000);
      this.cdp.on((m) => {
        if (m.sessionId === this.sid && m.method === "Page.loadEventFired") {
          clearTimeout(t);
          res();
        }
      });
    });
    await this.send("Page.navigate", { url });
    await loaded;
    await sleep(settleMs); // the content script runs at document_idle
  }

  async close() {
    await this.cdp.send("Target.closeTarget", { targetId: this.targetId }).catch(() => {});
  }

  /** Evaluates in the page's main world. */
  async page(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }

  isoContext() {
    for (const c of this.contexts.values()) {
      if (c.auxData?.type === "isolated" && c.auxData.frameId === this.targetId && c.origin === `chrome-extension://${EXT_ID}`) return c.id;
    }
    return null;
  }

  /** Evaluates in the extension's isolated world of the main frame (where the content script lives). */
  async iso(expression) {
    const contextId = this.isoContext();
    if (contextId === null) throw new Error("no isolated world of the extension");
    const r = await this.send("Runtime.evaluate", { expression, contextId, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  }

  async mouse(x, y, { click = true } = {}) {
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    if (!click) return;
    await this.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: 1 });
    await this.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: 1 });
  }

  async key(key, { alt = false, code = key, vk = 0 } = {}) {
    const base = { key, code, windowsVirtualKeyCode: vk, nativeVirtualKeyCode: vk, modifiers: alt ? 1 : 0 };
    await this.send("Input.dispatchKeyEvent", { type: "rawKeyDown", ...base });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", ...base });
  }

  /** The colour [r, g, b] actually painted at (x, y), from a 1x1 screenshot (what the user would see there). */
  async pixel(x, y) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png", clip: { x, y, width: 1, height: 1, scale: 1 } });
    const png = Buffer.from(data, "base64");
    let pos = 8;
    const idat = [];
    let width = 0;
    let bpp = 4;
    while (pos < png.length) {
      const len = png.readUInt32BE(pos);
      const type = png.toString("ascii", pos + 4, pos + 8);
      if (type === "IHDR") {
        width = png.readUInt32BE(pos + 8);
        bpp = png[pos + 17] === 6 ? 4 : 3; // colour type 6 = RGBA, 2 = RGB
      } else if (type === "IDAT") idat.push(png.subarray(pos + 8, pos + 8 + len));
      pos += 12 + len;
    }
    const raw = inflateSync(Buffer.concat(idat));
    // First pixel of the first row: every PNG filter (Sub, Up, Average, Paeth) leaves it as stored.
    if (width < 1 || raw.length < 1 + bpp) throw new Error(`unexpected PNG: width ${width}, ${raw.length} bytes`);
    return [raw[1], raw[2], raw[3]];
  }

  async screenshot(file) {
    const { data } = await this.send("Page.captureScreenshot", { format: "png" });
    await writeFile(file, Buffer.from(data, "base64"));
  }

  /**
   * The UI Aegis drew: every element with a random `x-` tag and a (closed) shadow root (a child of <html>, or
   * of the page's open modal <dialog> since 6.13, also in a shadow root of the page since 6.14), read through
 * DevTools. Icons the overlay hides (6.14/664) are not listed. Returns hosts with their parent,
   * icons, menu rows, notes and bar buttons, each with its text and centre in viewport pixels.
   */
  async overlay() {
    const { root } = await this.send("DOM.getDocument", { depth: -1, pierce: true });
    const html = root.children?.find((c) => c.localName === "html");
    const out = [];
    const hosts = [];
    const findHosts = (n, parent) => {
      if (/^x-[0-9a-f]{12}$/.test(n.localName ?? "") && n.shadowRoots?.[0]) hosts.push([n, parent]);
      // Since 6.14 the host can be inside a dialog in one of the page's shadow roots.
      for (const c of [...(n.children ?? []), ...(n.shadowRoots ?? [])]) findHosts(c, n);
    };
    if (html) findHosts(html, null);
    const attr = (n, name) => {
      const a = n.attributes ?? [];
      for (let i = 0; i < a.length; i += 2) if (a[i] === name) return a[i + 1];
      return null;
    };
    const text = (n) => (n.nodeType === 3 ? n.nodeValue : [...(n.children ?? [])].map(text).join(" ")).replace(/\s+/g, " ").trim();
    const walk = (n, f) => {
      f(n);
      for (const c of n.children ?? []) walk(c, f);
    };
    const box = async (n) => {
      try {
        const { model } = await this.send("DOM.getBoxModel", { backendNodeId: n.backendNodeId });
        const q = model.content;
        return { x: (q[0] + q[4]) / 2, y: (q[1] + q[5]) / 2, w: q[2] - q[0], h: q[7] - q[1] };
      } catch {
        return null;
      }
    };
    for (const [host, parent] of hosts) {
      const sr = host.shadowRoots[0];
      const h = { tag: host.localName, parent: parent?.localName ?? null, popover: attr(host, "popover"), mode: sr.shadowRootType, icons: [], items: [], menu: null, site: null, bar: null, buttons: [], select: null };
      const jobs = [];
      walk(sr, (n) => {
        if (n.nodeType !== 1) return;
        const cls = (attr(n, "class") ?? "").split(/\s+/);
        // An icon hidden by the overlay (display: none, 6.14/664) has no box: it is not drawn, so not listed.
        if (cls.includes("icon")) jobs.push(box(n).then((b) => b && h.icons.push({ ...b, open: cls.includes("open") })));
        else if (cls.includes("item")) jobs.push(box(n).then((b) => h.items.push({ ...b, text: text(n) })));
        else if (cls.includes("menu")) jobs.push(box(n).then((b) => (h.menu = { ...b, text: text(n) })));
        else if (cls.includes("site")) h.site = text(n);
        else if (cls.includes("bar")) jobs.push(box(n).then((b) => (h.bar = { ...b, text: text(n) })));
        // the list of groups of the save bar (step 6.20): its options' texts and its node, to focus it
        else if (n.localName === "select") jobs.push(box(n).then((b) => (h.select = { ...b, backendNodeId: n.backendNodeId, options: (n.children ?? []).filter((c) => c.localName === "option").map(text) })));
        else if (n.localName === "button") jobs.push(box(n).then((b) => h.buttons.push({ ...b, text: text(n), primary: cls.includes("primary") })));
      });
      await Promise.all(jobs);
      h.icons.sort((a, b) => a.y - b.y || a.x - b.x);
      h.items.sort((a, b) => a.y - b.y);
      h.buttons.sort((a, b) => a.y - b.y || a.x - b.x);
      out.push(h);
    }
    return out;
  }
}
