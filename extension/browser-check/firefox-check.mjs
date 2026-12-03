// Step 6.13: the extension in a real Firefox, driven over WebDriver BiDi (bidi.mjs).
//
//   npm run build && node browser-check/firefox-check.mjs        (AEGIS_CHECK_HEADFUL=1 shows the window)
//
// What is real: Firefox with a throw-away profile, `dist/firefox` loaded as a temporary add-on
// (`webExtension.install`), the content script in its Xray sandbox, the closed-shadow-root UI, trusted mouse and
// keyboard input (`input.performActions`) and the background, whose native-messaging attempt fails (no host is
// registered: the menu says Aegis cannot be reached). Nothing is canned: BiDi cannot evaluate in the content
// script's world, so no login can be listed or filled here; the checks show that the icon and the menu are
// drawn, on top, and clickable (or ignored when the guard says so). Filling is checked in Chrome and Edge.

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { FxPage, installExtension, launchFirefox } from "./bidi.mjs";
import { guardChecks, topLayerChecks } from "./checks-613.mjs";
import { checks614 } from "./checks-614.mjs";
import { firefoxPasskeyChecks } from "./checks-passkey.mjs";
import { checks615 } from "./checks-615.mjs";
import { checks617 } from "./checks-617.mjs";
import { extensionRoot, serve, sleep } from "./lib.mjs";
import { jsdomCounts } from "./parity.mjs";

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
    if (v || Date.now() > end) return v;
    await sleep(60);
  }
}
const UNREACHABLE = /could not reach aegis|impossibile contattare aegis/i;

const srv = await serve();
const b = await launchFirefox({ headless: !process.env.AEGIS_CHECK_HEADFUL });
const open = (path) => FxPage.open(b.bidi, `${srv.origin}${path}`);
try {
  console.log(`\n=== firefox ${b.version}`);
  results.push({ area: "meta", name: "browser", ok: true, detail: `firefox ${b.version}` });
  const id = await installExtension(b.bidi, join(extensionRoot, "dist", "firefox"));

  await area("load", async () => {
    check("temporary add-on installed with the manifest's id", id === "aegis@aegis.local", id);
    const p = await open("/classic-form.html");
    const ov = await until(async () => {
      const o = await p.overlay();
      return o.length && o[0].icons.length === 2 ? o : null;
    });
    check("one overlay host, closed shadow root, 2 icons on the login form", ov && ov.length === 1 && ov[0].mode === "closed", JSON.stringify(ov));
    check(
      "the page sees an empty element with only popover=manual, in the top layer",
      await p.page(`(() => { const h = document.documentElement.lastElementChild; return /^x-[0-9a-f]{12}$/.test(h.localName) && h.attributes.length === 1 && h.getAttribute("popover") === "manual" && h.childElementCount === 0 && h.shadowRoot === null && h.matches(":popover-open"); })()`),
    );
    const box = await p.page(`(() => { const r = document.documentElement.lastElementChild.getBoundingClientRect(); return [r.left, r.top, r.width, r.height]; })()`);
    check("the UA popover styles are neutralised: the host stays at (0,0), 0x0", JSON.stringify(box) === "[0,0,0,0]", JSON.stringify(box));
    const u = await p.page(`(() => { const r = document.getElementById("u").getBoundingClientRect(); return [r.right, r.top + r.height / 2]; })()`);
    const icon = ov?.[0]?.icons[0];
    check("icons are inside the right edge of the field (as before 6.13)", icon && Math.abs(icon.x - (u[0] - 14)) <= 1 && Math.abs(icon.y - u[1]) <= 1, JSON.stringify({ icon, field: u }));
    await p.close();
  });

  await area("icon (8.2: D101/526)", async () => {
    // The add-on loaded with the icons named by its manifest (the toolbar button itself is outside what BiDi can see).
    const dir = join(extensionRoot, "dist", "firefox");
    const m = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
    const sizes = Object.entries({ ...m.icons, ...m.action.default_icon }).map(([n, path]) => {
      const png = readFileSync(join(dir, path));
      return `${n}:${png.readUInt32BE(16)}x${png.readUInt32BE(20)}`;
    });
    check("the manifest names PNG icons of 16, 32, 48, 96 and 128 pixels, all in the add-on", sizes.every((s) => s.split(":")[0] === s.split(":")[1].split("x")[0]) && sizes.length === 5, sizes.join(" "));
  });

  await area("detection (real background)", async () => {
    const expected = await jsdomCounts();
    const p = await FxPage.open(b.bidi);
    for (const [page, n] of Object.entries(expected)) {
      await p.goto(`${srv.origin}/${page}.html`);
      const ov = await p.overlay();
      const got = ov.reduce((s, h) => s + h.icons.length, 0);
      check(`${page}: ${n} icon(s), same as jsdom`, got === n, `got ${got}`);
    }
    await p.close();
  });

  await area("real background without the app", async () => {
    const p = await open("/classic-form.html");
    const icon = (await p.overlay())[0]?.icons[0];
    if (icon) await p.mouse(icon.x, icon.y);
    const h = await until(async () => (await p.overlay()).find((x) => x.menu));
    check("click on the icon opens a menu", h?.menu, "no menu");
    check("the menu says Aegis cannot be reached (no native host registered)", UNREACHABLE.test(h?.menu?.text ?? ""), h?.menu?.text);
    console.log("    menu text:", h?.menu?.text);
    await p.key("Escape");
    check("Esc closes the menu", await until(async () => !(await p.overlay()).some((x) => x.menu), 1500));
    await p.page("document.getElementById('u').focus()");
    await p.key("ArrowDown", { alt: true });
    check("Alt+ArrowDown opens the menu", await until(async () => (await p.overlay()).some((x) => x.menu)));
    await p.close();
  });

  await area("save bar through the real background (page loads after the POST)", async () => {
    const p = await open("/classic-form.html");
    await p.page(`(() => { const set = (id, v) => { const e = document.getElementById(id); e.focus(); e.value = v; e.dispatchEvent(new Event("input", { bubbles: true })); }; set("u", "dave@new.test"); set("p", "Another-Pass-1234"); return true; })()`);
    const btn = await p.page("(() => { const r = document.querySelector('button[type=submit]').getBoundingClientRect(); return [r.x + r.width / 2, r.y + r.height / 2]; })()");
    await p.mouse(btn[0], btn[1]);
    const h = await until(async () => (await p.overlay()).find((x) => x.bar), 6000);
    check("the bar is drawn on the next page (push from the background)", h?.bar, "no bar");
    check("the bar is a manual popover in the top layer", h?.popover === "manual" && (await p.page(`[...document.documentElement.children].filter((e) => /^x-/.test(e.localName)).every((e) => e.matches(":popover-open"))`)));
    check("without the app the bar says so and holds no password", h?.bar && UNREACHABLE.test(h.bar.text) && !h.bar.text.includes("Another-Pass"), h?.bar?.text);
    console.log("    bar text:", h?.bar?.text);
    await p.close();
  });

  await area("S1 guards (clickjacking) on real computed styles", async () => {
    await guardChecks({ open, check });
    const p = await open("/classic-form.html");
    const cs = await p.page("(() => { const s = getComputedStyle(document.documentElement); return [s.opacity, s.filter, s.maskImage].join(' | '); })()");
    check("computed opacity | filter | mask-image on a plain <html>", cs === "1 | none | none", cs);
    await p.close();
  });

  await area("top layer and modal <dialog> (6.13: D111/630-631, D99/504)", async () => {
    await topLayerChecks({ open, check, info, canned: false });
  });

  await area("6.14: guard on the top layer, shadow-root dialogs, icons in the modal (D112/663, 664, 666)", async () => {
    await checks614({ open, check, info, canned: false });
  });

  await area("passkeys (7.3): page script, relay, background; no app", async () => {
    await firefoxPasskeyChecks({ open, origin: srv.origin, check, info });
  });

  await area("6.15: the page above our host in the top layer, fullscreen and popover ping-pong (D112/662)", async () => {
    await checks615({ open, check, info, canned: false });
  });

  await area("6.17: fullscreen takes the host inside, the popup's fill prefers the modal (D113/671, 701)", async () => {
    await checks617({ open, check, info, canned: false });
  });
} finally {
  await b.stop();
  await srv.close();
}
const failed = results.filter((r) => !r.ok);
console.log(`\n${results.length - failed.length} ok, ${failed.length} failed`);
for (const f of failed) console.log(`FAIL [${f.area}] ${f.name} :: ${f.detail}`);
process.exit(failed.length ? 1 : 0);
