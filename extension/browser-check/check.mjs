// Step 6.9: the extension in a real Chrome / Edge, driven over the DevTools Protocol.
//
//   npm run build && node browser-check/check.mjs [chrome|edge ...]     (default: every installed one)
//   AEGIS_CHECK_HEADFUL=1 ...                                           (show the window)
//
// What is real: the browser, the unpacked extension (the same `dist/<browser>` that is shipped), the content
// script, the closed-shadow-root UI, trusted mouse and keyboard events (Input.dispatch*), the background service
// worker and its native-messaging attempt (no host is registered, so the app is "unavailable").
// What is canned: in the "app" scenarios the answers of the background are replaced INSIDE THE CONTENT SCRIPT's
// world (`chrome.runtime.sendMessage`), because the app and the native host are not available (they need the
// Windows registry, which these checks never touch). See docs/browser-check-6.9.md.

import { tmpdir } from "node:os";
import { join } from "node:path";

import { extensionRoot, launch, serve, sleep } from "./lib.mjs";
import { topLayerChecks } from "./checks-613.mjs";
import { checks614 } from "./checks-614.mjs";
import { iconAndNeverChecks } from "./checks-82.mjs";
import { chromePasskeyChecks } from "./checks-passkey.mjs";
import { checks615 } from "./checks-615.mjs";
import { checks617 } from "./checks-617.mjs";
import { ensureExtension, EXT_ID, Page } from "./page.mjs";
import { jsdomCounts } from "./parity.mjs";

const A = "11111111-1111-4111-8111-111111111111";
const B = "22222222-2222-4222-8222-222222222222";
const PW = "Correct-Horse-9";

const results = [];
let current = "";
const check = (name, ok, detail = "") => {
  results.push({ area: current, name, ok: Boolean(ok), detail: String(detail) });
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${detail && !ok ? " :: " + detail : ""}`);
};
const info = (name, detail) => {
  results.push({ area: current, name, ok: true, info: true, detail: String(detail) });
  console.log(`  info ${name}: ${detail}`);
};
async function area(name, fn) {
  current = name;
  console.log(`- ${name}`);
  try {
    await fn();
  } catch (e) {
    check("no exception", false, e.stack?.split("\n").slice(0, 3).join(" | ") ?? e);
  }
}

async function until(fn, ms = 3000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) return v;
    await sleep(60);
  }
}

/** The (single) overlay host of the main document, once `pred` holds. */
async function overlayWhere(p, pred, ms = 3000) {
  let last = [];
  await until(async () => {
    last = await p.overlay();
    return last.some(pred);
  }, ms);
  return last.find(pred) ?? last[0] ?? null;
}
const withMenu = (h) => h.menu !== null;

/** Replaces what the background answers, in the content script's world. */
async function can(p, config = {}) {
  await p.iso(`(() => {
    const cfg = ${JSON.stringify({ logins: [], mode: "ok", ...config })};
    const st = (globalThis.__aegis = { calls: [], cfg, pending: null });
    chrome.runtime.sendMessage = async (m) => {
      st.calls.push(JSON.parse(JSON.stringify(m)));
      switch (m.kind) {
        case "aegis.logins":
          return cfg.mode === "ok" ? { state: "ok", logins: cfg.logins, remembered: null, site: { host: location.host, secure: location.protocol === "https:" } } : { state: cfg.mode };
        case "aegis.credentials":
          return { state: "ok", ...(m.part !== "password" ? { username: "alice@work.test" } : {}), ...(m.part !== "username" ? { password: ${JSON.stringify(PW)} } : {}) };
        case "aegis.totp":
          return { state: "ok", code: "123456", expiresIn: 25 };
        case "aegis.capture":
          st.pending = m;
          return { state: "ok", pending: true };
        case "aegis.pending":
          return st.pending ? { state: "ok", view: { kind: "save", host: location.host, username: st.pending.username } } : { state: "none" };
        case "aegis.answer":
          return { state: m.answer === "accept" ? "saved" : "done" };
        default:
          return { state: "ok" };
      }
    };
    return true;
  })()`);
}
const calls = (p) => p.iso("globalThis.__aegis.calls");
const TWO = [
  { entry: A, title: "Example work", username: "alice@work.test", match: "host", totp: true },
  { entry: B, title: "Example home", username: "bob@home.test", match: "host", totp: true },
];

async function typeInto(p, selector, text) {
  await p.page(`document.querySelector(${JSON.stringify(selector)}).focus()`);
  await p.send("Input.insertText", { text });
}

async function openMenuByIcon(p, index) {
  const ov = await overlayWhere(p, (h) => h.icons.length > index);
  const icon = ov.icons[index];
  await p.mouse(icon.x, icon.y);
  return overlayWhere(p, withMenu);
}

const FRAMEWORKS = {
  "framework-react": "({u: model.u, p: model.p, go: !document.getElementById('go').disabled})",
  "framework-vue": "({u: model.u, p: model.p, go: !document.getElementById('go').disabled})",
  "framework-angular": "({u: model.controls.u.value, p: model.controls.p.value, go: !document.getElementById('go').disabled})",
  "framework-vanilla": "({u: document.getElementById('u').value, p: document.getElementById('p').value, go: !document.getElementById('go').disabled})",
};

async function runBrowser(name, srv) {
  const dir = join(extensionRoot, "dist", name);
  const b = await launch(name, dir, { headless: !process.env.AEGIS_CHECK_HEADFUL, extra: ["--enable-unsafe-extension-debugging"] });
  console.log(`\n=== ${name} ${b.version}`);
  const origin = srv.origin;
  try {
    const id = await ensureExtension(b, dir);
    results.push({ area: "meta", name: "browser", ok: true, detail: `${name} ${b.version}` });

    await area("load", async () => {
      check("extension id is the one fixed by the manifest key (S15)", id === EXT_ID, id);
      const { targetInfos } = await b.cdp.send("Target.getTargets");
      check("service worker running", targetInfos.some((t) => t.type === "service_worker" && t.url === `chrome-extension://${EXT_ID}/background.js`));
      const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
      check("content script runs in an isolated world", p.isoContext() !== null);
      const ov = await p.overlay();
      check("one overlay host, closed shadow root, 2 icons on the login form", ov.length === 1 && ov[0].mode === "closed" && ov[0].icons.length === 2, JSON.stringify(ov.map((h) => [h.mode, h.icons.length])));
      check("the page sees an empty element with only popover=manual (no id/class/children)", await p.page(`(() => { const h = document.documentElement.lastElementChild; return h.attributes.length === 1 && h.getAttribute("popover") === "manual" && h.childElementCount === 0 && h.shadowRoot === null && /^x-[0-9a-f]{12}$/.test(h.localName); })()`));
      check("the host is in the top layer (:popover-open) (6.13/631)", await p.page(`document.documentElement.lastElementChild.matches(":popover-open")`));
      const box = await p.page(`(() => { const r = document.documentElement.lastElementChild.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; })()`);
      check("the UA popover styles are neutralised: the host stays at (0,0), 0x0", JSON.stringify(box) === "[0,0,0,0]", JSON.stringify(box));
      const u = await p.page(`(() => { const r = document.getElementById("u").getBoundingClientRect(); return [r.right, r.top + r.height / 2]; })()`);
      check("icons are where they were before 6.13 (inside the right edge of the field)", Math.abs(ov[0].icons[0].x - (u[0] - 14)) <= 1 && Math.abs(ov[0].icons[0].y - u[1]) <= 1, JSON.stringify({ icon: ov[0].icons[0], field: u }));
      await p.close();
    });

    await area("detection (real background)", async () => {
      // The reference is the same detector on the same pages in jsdom (what `npm test` runs).
      const expected = await jsdomCounts();
      const p = await Page.open(b.cdp);
      for (const [page, n] of Object.entries(expected)) {
        await p.goto(`${origin}/${page}.html`);
        const ov = await p.overlay();
        const got = ov.reduce((s, h) => s + h.icons.length, 0);
        check(`${page}: ${n} icon(s), same as jsdom`, got === n, `got ${got}`);
      }
      // A form added after load, and a modal revealed by a class.
      await p.goto(`${origin}/dynamic.html`);
      await p.page("showLogin()");
      check("dynamic: form added later gets icons", (await overlayWhere(p, (h) => h.icons.length === 2))?.icons.length === 2);
      await p.page("revealModal()");
      check("dynamic: revealed modal gets icons too (4)", (await overlayWhere(p, (h) => h.icons.length === 4))?.icons.length === 4);
      // Fields inside a CLOSED shadow root stay invisible (shadow-dom has one; 4 icons = the open ones only: checked above).
      await p.close();
    });

    await area("sub-frame (D99/500: icon yes, menu says it does not fill there)", async () => {
      const p = await Page.open(b.cdp, `${origin}/iframe-same-origin.html`);
      const { root } = await p.send("DOM.getDocument", { depth: -1, pierce: true });
      const frames = [];
      const walk = (n) => {
        if (n.contentDocument) frames.push(n.contentDocument);
        for (const c of [...(n.children ?? []), ...(n.shadowRoots ?? []), ...(n.contentDocument ? [n.contentDocument] : [])]) walk(c);
      };
      walk(root);
      const hosts = [];
      const find = (n) => {
        if (/^x-[0-9a-f]{12}$/.test(n.localName ?? "") && n.shadowRoots?.length) hosts.push(n);
        for (const c of n.children ?? []) find(c);
      };
      frames.forEach(find);
      check("the iframe's own document got an overlay host", hosts.length === 1, `hosts ${hosts.length}`);
      // The background must refuse the sub-frame (sender.frameId != 0) without contacting the app.
      const sub = [...p.contexts.values()].find((c) => c.auxData?.type === "isolated" && c.origin === `chrome-extension://${EXT_ID}` && c.auxData.frameId !== p.targetId);
      let mainState;
      const ask = async (contextId) =>
        (await p.send("Runtime.evaluate", { expression: `chrome.runtime.sendMessage({kind: "aegis.logins", unlock: false}).then((r) => r.state)`, contextId, awaitPromise: true, returnByValue: true })).result.value;
      check("sub-frame content script: aegis.logins answered 'blocked'", sub && (await ask(sub.id)) === "blocked", sub ? "" : "no isolated world in the iframe");
      check("main frame content script, same message: not 'blocked': the host is not registered, so 'error' (the app_unavailable state needs a registered nm-host)", (mainState = await ask(p.isoContext())) === "error", mainState);
      await p.close();
    });

    await area("real background without the app", async () => {
      const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
      const h = await openMenuByIcon(p, 0);
      check("click on the icon opens a menu", h?.menu, "no menu");
      check("menu shows the generic 'could not reach Aegis' state (no native host registered)", /could not reach aegis/i.test(h?.menu?.text ?? ""), h?.menu?.text);
      console.log("    menu text:", h?.menu?.text);
      await p.key("Escape", { vk: 27 });
      check("Esc closes the menu", !(await overlayWhere(p, (x) => x.menu === null, 1500).then((x) => x?.menu)), "still open");
      // Keyboard: Alt+ArrowDown on the focused field.
      await p.page("document.getElementById('u').focus()");
      await p.key("ArrowDown", { alt: true, vk: 40 });
      check("Alt+ArrowDown opens the menu", (await overlayWhere(p, withMenu))?.menu !== null);
      await p.close();
    });

    await area("menu, filling and frameworks (app answers canned)", async () => {
      for (const [page, probe] of Object.entries(FRAMEWORKS)) {
        const p = await Page.open(b.cdp, `${origin}/${page}.html`);
        await can(p, { logins: TWO });
        const h = await openMenuByIcon(p, 0);
        check(`${page}: menu lists the two logins`, h?.items.length === 2 && /Example work/.test(h.items[0].text) && /Example home/.test(h.items[1].text), JSON.stringify(h?.items.map((i) => i.text)));
        check(`${page}: no password in the menu text`, !h?.menu?.text.includes(PW));
        if (h?.items[0]) await p.mouse(h.items[0].x, h.items[0].y);
        await sleep(400);
        const v = await p.page(probe);
        check(`${page}: page model has the values and the button is enabled`, v.u === "alice@work.test" && v.p === PW && v.go, JSON.stringify({ ...v, p: v.p === PW ? "<pw>" : v.p }));
        check(`${page}: menu closed after choosing`, !(await p.overlay())[0]?.menu);
        await p.close();
      }
      // Keyboard: ArrowDown, Enter on the second login.
      const p = await Page.open(b.cdp, `${origin}/framework-react.html`);
      await can(p, { logins: TWO });
      await p.page("document.getElementById('u').focus()");
      await p.key("ArrowDown", { alt: true, vk: 40 });
      await overlayWhere(p, withMenu);
      await p.key("ArrowDown", { vk: 40 });
      await p.key("Enter", { vk: 13 });
      await sleep(400);
      check("keyboard: Alt+Down, Down, Enter fills the second login", (await p.page("model.u")) === "bob@home.test" || (await calls(p)).some((c) => c.entry === B), JSON.stringify(await calls(p)));
      await p.close();
      // One login on http (D108/610): the menu opens with the host above, no immediate fill.
      const q = await Page.open(b.cdp, `${origin}/classic-form.html`);
      await can(q, { logins: [TWO[0]] });
      const h = await openMenuByIcon(q, 0);
      check("one login on an http page: menu with the host line (610), nothing filled yet", /Fill on/i.test(h?.site ?? "") && (await q.page("document.getElementById('u').value")) === "", `${h?.site}`);
      // Page events cannot drive the menu.
      await q.page("document.querySelector('html').dispatchEvent(new MouseEvent('click', {bubbles: true}))");
      await q.close();
    });

    await area("TOTP (canned)", async () => {
      let p = await Page.open(b.cdp, `${origin}/otp-single.html`);
      await can(p, { logins: TWO });
      let h = await openMenuByIcon(p, 0);
      if (h?.items[0]) await p.mouse(h.items[0].x, h.items[0].y);
      await sleep(500);
      check("otp-single: code written into the field", (await p.page("document.getElementById('c').value")) === "123456");
      await p.close();
      p = await Page.open(b.cdp, `${origin}/otp-boxes.html`);
      await can(p, { logins: TWO });
      h = await openMenuByIcon(p, 0);
      if (h?.items[0]) await p.mouse(h.items[0].x, h.items[0].y);
      await sleep(600);
      const digits = await p.page("Array.from(document.querySelectorAll('.d')).map((d) => d.value).join('')");
      check("otp-boxes: 6 digits spread over the boxes", digits === "123456", digits);
      await p.close();
    });

    await area("save bar (canned background)", async () => {
      const p = await Page.open(b.cdp, `${origin}/spa-login.html`);
      await can(p, { logins: [] });
      await typeInto(p, "#u", "carol@new.test");
      await typeInto(p, "#p", "Brand-New-Pass-77");
      const go = await p.page("(() => { const r = document.getElementById('go').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()");
      await p.mouse(go[0], go[1]);
      const h = await overlayWhere(p, (x) => x.bar !== null, 6000);
      check("bar appears after the single-page login swaps the view", h?.bar, "no bar");
      check("bar names the host and the username, never the password", h?.bar && h.bar.text.includes("carol@new.test") && !h.bar.text.includes("Brand-New"), h?.bar?.text);
      const save = h?.buttons.find((x) => x.primary);
      if (save) await p.mouse(save.x, save.y);
      await sleep(500);
      const c = await calls(p);
      const answer = c.find((m) => m.kind === "aegis.answer");
      check("click on Save sends answer=accept", answer?.answer === "accept", JSON.stringify(c.map((m) => m.kind)));
      const cap = c.find((m) => m.kind === "aegis.capture");
      check("capture carried form=login, the username, and the password once", cap?.form === "login" && cap.username === "carol@new.test" && cap.password === "Brand-New-Pass-77", JSON.stringify({ ...cap, password: "…" }));
      await p.close();
    });

    await area("save bar: \"Never for this site\" (8.2, canned background)", async () => {
      const p = await Page.open(b.cdp, `${origin}/spa-login.html`);
      await can(p, { logins: [] });
      await typeInto(p, "#u", "erin@new.test");
      await typeInto(p, "#p", "Brand-New-Pass-88");
      const go = await p.page("(() => { const r = document.getElementById('go').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()");
      await p.mouse(go[0], go[1]);
      const h = await overlayWhere(p, (x) => x.bar !== null, 6000);
      const never = h?.buttons.find((x) => /never for this site/i.test(x.text));
      check("the bar offers \"Never for this site\" next to \"Not now\"", never && h.buttons.some((x) => /not now/i.test(x.text)), JSON.stringify(h?.buttons));
      if (never) await p.mouse(never.x, never.y);
      await sleep(500);
      const c = await calls(p);
      check("a click on it sends answer=never and the bar closes", c.some((m) => m.kind === "aegis.answer" && m.answer === "never") && !(await p.overlay()).some((x) => x.bar), JSON.stringify(c.map((m) => m.answer ?? m.kind)));
      await p.close();
    });

    await area("save bar through the REAL background (page loads after the POST)", async () => {
      const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
      await typeInto(p, "#u", "dave@new.test");
      await typeInto(p, "#p", "Another-Pass-1234");
      const btn = await p.page("(() => { const r = document.querySelector('button[type=submit]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()");
      await p.mouse(btn[0], btn[1]);
      const h = await overlayWhere(p, (x) => x.bar !== null, 6000);
      check("the bar is drawn on the next page (push from the background)", h?.bar, "no bar");
      check("without the app the bar says so and holds no password", h?.bar && /could not reach aegis/i.test(h.bar.text) && !h.bar.text.includes("Another-Pass"), h?.bar?.text);
      console.log("    bar text:", h?.bar?.text);
      await p.close();
    });

    await area("two-step login (canned)", async () => {
      const p = await Page.open(b.cdp, `${origin}/two-step-spa.html`);
      await can(p, { logins: TWO });
      let h = await openMenuByIcon(p, 0);
      if (h?.items[0]) await p.mouse(h.items[0].x, h.items[0].y);
      await sleep(400);
      check("step 1: only the username was asked of the background, remember=true", (await calls(p)).some((c) => c.kind === "aegis.credentials" && c.part === "username" && c.remember === true), JSON.stringify(await calls(p)));
      await p.page("document.getElementById('next').click()");
      h = await overlayWhere(p, (x) => x.icons.length === 1 && x.menu === null);
      check("step 2: the icon moves to the password field", h?.icons.length === 1);
      await p.close();
    });

    await area("S1 guards (clickjacking) on real computed styles", async () => {
      const cases = [
        ["html opacity .5", "document.documentElement.style.opacity = '.5'", "document.documentElement.style.opacity = ''"],
        ["html filter: opacity(.5)", "document.documentElement.style.filter = 'opacity(.5)'", "document.documentElement.style.filter = ''"],
        ["html mask-image gradient", "document.documentElement.style.maskImage = 'linear-gradient(transparent, transparent)'; document.documentElement.style.webkitMaskImage = 'linear-gradient(transparent, transparent)'", "document.documentElement.style.maskImage = ''; document.documentElement.style.webkitMaskImage = ''"],
        ["host moved into an opacity:.3 div by the page", "(() => { const h = document.documentElement.lastElementChild; const d = document.createElement('div'); d.id = 'wrap'; d.style.opacity = '.3'; document.body.appendChild(d); d.appendChild(h); })()", "(() => { const d = document.getElementById('wrap'); if (d) d.remove(); })()"],
      ];
      for (const [label, on, off] of cases) {
        const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
        await can(p, { logins: TWO });
        const before = (await p.overlay())[0]?.icons[0];
        await p.page(on);
        await sleep(100);
        const icon = (await p.overlay())[0]?.icons[0] ?? before;
        await p.mouse(icon.x, icon.y);
        await sleep(500);
        const c = await calls(p);
        const menu = (await p.overlay())[0]?.menu;
        check(`${label}: a click on the see-through icon does nothing`, !menu && !c.some((m) => m.kind === "aegis.logins"), JSON.stringify({ menu: menu?.text, calls: c.map((m) => m.kind) }));
        check(`${label}: the host is back under <html> (or never left)`, await p.page("document.documentElement.lastElementChild.localName.startsWith('x-')"));
        await p.page(off);
        await sleep(100);
        const again = (await p.overlay())[0]?.icons[0];
        if (again) await p.mouse(again.x, again.y);
        const m2 = await overlayWhere(p, withMenu, 2500);
        check(`${label}: control, same click works once the page is normal again`, m2?.menu, "no menu");
        await p.close();
      }
      // No false alarms.
      const fine = [
        ["dark-theme extension: html filter invert+hue-rotate", "document.documentElement.style.filter = 'invert(1) hue-rotate(180deg)'"],
        ["html filter: none / blur on body only", "document.body.style.filter = 'blur(0px)'"],
        ["html opacity 1 after a finished fade-in", "document.documentElement.animate([{opacity: 0}, {opacity: 1}], {duration: 10})"],
      ];
      for (const [label, on] of fine) {
        const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
        await can(p, { logins: TWO });
        await p.page(on);
        await sleep(400);
        const h = await openMenuByIcon(p, 0);
        check(`${label}: no false alarm, the menu opens`, h?.menu, "no menu");
        await p.close();
      }
      const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
      const cs = await p.iso("(() => { const s = getComputedStyle(document.documentElement); return [s.opacity, s.filter, s.maskImage, s.webkitMaskImage].join(' | '); })()");
      check("computed opacity | filter | mask-image | -webkit-mask-image on a plain <html>", cs === "1 | none | none | none", cs);
      await p.close();
    });

    await area("storage and background (S5, S6 leftovers)", async () => {
      const p = await Page.open(b.cdp, `${origin}/classic-form.html`);
      const sess = await p.iso(`chrome.storage.session.get(null).then((v) => "readable " + JSON.stringify(v), (e) => "denied: " + e.message)`);
      check("storage.session is NOT accessible from the content script", String(sess).startsWith("denied"), sess);
      const sw = (await b.cdp.send("Target.getTargets")).targetInfos.find((t) => t.type === "service_worker" && t.url.includes(EXT_ID));
      const { sessionId } = await b.cdp.send("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
      const ev = async (expression) => (await b.cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
      const local = await ev("chrome.storage.local.get(null).then((v) => JSON.stringify(v))");
      check("storage.local is empty (the pairing key lives in IndexedDB)", local === "{}", local);
      const dbs = await ev("indexedDB.databases().then((d) => JSON.stringify(d.map((x) => x.name)))");
      console.log("    IndexedDB in the service worker:", dbs);
      check("IndexedDB is usable in the service worker", dbs.startsWith("["), dbs);
      const ping = await ev(`chrome.runtime.sendMessage({kind: "aegis.ping"}).then((r) => JSON.stringify(r), (e) => "err " + e.message)`);
      console.log("    aegis.ping from the worker itself:", ping);
      await b.cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
      await p.close();
    });

    await area("toolbar popup page", async () => {
      const p = await Page.open(b.cdp, `chrome-extension://${EXT_ID}/popup.html`, { width: 380, height: 500 });
      await sleep(800);
      const text = await p.page("document.body.innerText");
      check("popup renders text", text.trim().length > 0, text);
      console.log("    popup text:", text.replace(/\s+/g, " ").slice(0, 160));
      check("popup has no console error", !p.console.some((m) => m.startsWith("EXC")), p.console.join(" | "));
      await p.close();
    });

    await area("icon and the \"Never for this site\" list in the popup (8.2: D101/526, D102/533)", async () => {
      const url = `chrome-extension://${EXT_ID}/popup.html`;
      await iconAndNeverChecks({ openPopup: () => Page.open(b.cdp, url, { width: 380, height: 500 }), url, check });
    });

    await area("top layer and modal <dialog> (6.13: D111/630-631, D99/504)", async () => {
      await topLayerChecks({
        open: async (path) => {
          const p = await Page.open(b.cdp, `${origin}${path}`);
          await can(p, { logins: TWO });
          return p;
        },
        check,
        info,
        canned: true,
      });
      // The modal login of 6.9, kept as a picture.
      const p = await Page.open(b.cdp, `${origin}/check/modal.html`);
      await can(p, { logins: TWO });
      await p.page("document.getElementById('dlg').showModal()");
      await sleep(300);
      const icon = (await p.overlay()).find((h) => h.icons.length > 0)?.icons[0];
      const hit = icon ? await p.page(`(() => { const e = document.elementFromPoint(${icon.x}, ${icon.y}); return e ? e.localName + "#" + e.id : null; })()`) : null;
      if (icon) await p.mouse(icon.x, icon.y);
      const opened = await overlayWhere(p, withMenu);
      check("icon of a field inside a modal dialog is clickable (was not, before 6.13)", opened?.menu, `elementFromPoint=${hit}`);
      await p.screenshot(join(process.env.AEGIS_CHECK_OUT ?? tmpdir(), `modal-${name}.png`)).catch(() => {});
      await p.close();
    });

    await area("6.14: guard on the top layer, shadow-root dialogs, icons in the modal (D112/663, 664, 666)", async () => {
      await checks614({
        open: async (path) => {
          const p = await Page.open(b.cdp, `${origin}${path}`);
          await can(p, { logins: TWO });
          return p;
        },
        check,
        info,
        canned: true,
        calls,
      });
    });

    await area("passkeys (7.3): page script, relay, background; app absent or canned", async () => {
      await chromePasskeyChecks({ open: (path) => Page.open(b.cdp, `${origin}${path}`), origin, check, info });
    });

    await area("6.15: the page above our host in the top layer, fullscreen and popover ping-pong (D112/662)", async () => {
      await checks615({
        open: async (path) => {
          const p = await Page.open(b.cdp, `${origin}${path}`);
          await can(p, { logins: TWO });
          return p;
        },
        check,
        info,
        canned: true,
        calls,
      });
    });

    await area("6.17: fullscreen takes the host inside, the popup's fill prefers the modal (D113/671, 701)", async () => {
      // What the popup does: `aegis.fill` sent to the tab from the extension's background.
      const fillFromPopup = async (p) => {
        const sw = (await b.cdp.send("Target.getTargets")).targetInfos.find((t) => t.type === "service_worker" && t.url.includes(EXT_ID));
        const { sessionId } = await b.cdp.send("Target.attachToTarget", { targetId: sw.targetId, flatten: true });
        try {
          // The tab's url is not readable without the "tabs" permission: ask every tab, the one with the page answers.
          const expression = `chrome.tabs.query({}).then((tabs) => Promise.all(tabs.map((t) => chrome.tabs.sendMessage(t.id, { kind: "aegis.fill", entry: "${A}" }).catch(() => null)))).then((all) => JSON.stringify(all.find((r) => r) ?? { state: "no answer" }), (e) => JSON.stringify({ state: "error " + e.message }))`;
          const v = (await b.cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result.value;
          return JSON.parse(v);
        } finally {
          await b.cdp.send("Target.detachFromTarget", { sessionId }).catch(() => {});
        }
      };
      await checks617({
        open: async (path) => {
          const p = await Page.open(b.cdp, `${origin}${path}`);
          await can(p, { logins: TWO });
          return p;
        },
        check,
        info,
        canned: true,
        calls,
        fillFromPopup,
      });
    });
  } finally {
    await b.stop();
  }
}

const wanted = process.argv.slice(2).filter((a) => !a.startsWith("-"));
const names = wanted.length ? wanted : ["chrome", "edge"];
const srv = await serve();
try {
  for (const n of names) await runBrowser(n, srv);
} finally {
  await srv.close();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length} ok, ${failed.length} failed`);
for (const f of failed) console.log(`FAIL [${f.area}] ${f.name} :: ${f.detail}`);
process.exit(failed.length ? 1 : 0);
