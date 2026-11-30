// D108/611, measured in a real browser: (1) can the overlay's menu live in the top layer with the Popover
// API (on the host, or on the menu inside the closed shadow root), and what happens against a page's modal
// <dialog>, a page's own popover and a decoy; (2) what IntersectionObserver v2 (`trackVisibility`,
// `isVisible`) reports for the menu under the overlays and style tricks the clickjacking guard (S1) is about.
//
//   node browser-check/top-layer.mjs [chrome|edge ...] [--json out.json]
//
// It changes nothing in the extension: the lab page (pages/lab.html) builds an element like the overlay's host.

import { writeFile } from "node:fs/promises";
import { join } from "node:path";

import { extensionRoot, launch, serve, sleep } from "./lib.mjs";
import { ensureExtension, Page } from "./page.mjs";

const args = process.argv.slice(2);
const jsonAt = args.includes("--json") ? args[args.indexOf("--json") + 1] : null;
const names = args.filter((a, i) => !a.startsWith("-") && args[i - 1] !== "--json");
const CENTER = [550, 290]; // centre of the lab's menu (left 450, top 250, 200 x 80)

async function clickCount(p, x = CENTER[0], y = CENTER[1]) {
  await p.page("lab.reset()");
  const hit = await p.page(`lab.hit(${x}, ${y})`);
  await p.mouse(x, y);
  await sleep(120);
  return { hit, menuClicks: await p.page("lab.clicks.menu"), payClicks: await p.page("lab.clicks.pay") };
}

async function popoverExperiments(p) {
  const out = {};
  for (const variant of ["none", "host", "menu"]) {
    const o = {};
    const opts = `{popover: ${JSON.stringify(variant)}}`;
    await p.page(UNDO);
    await p.page("lab.unmount()");
    await p.page(`lab.mount(${opts})`);
    o.shown = variant === "none" ? null : await p.page(`lab.isOpen(${JSON.stringify(variant)})`);
    o.box = await p.page("lab.menuBox()");
    o.plain = await clickCount(p);
    // A page's modal dialog opened AFTER the overlay.
    await p.page("lab.openModal()");
    await sleep(100);
    o.modalAfter = await clickCount(p);
    // Re-show (the overlay brings itself back on top when the page opens a dialog).
    if (variant !== "none") {
      await p.page(`lab.reshow(${opts})`);
      await sleep(100);
      o.modalThenReshow = await clickCount(p);
    }
    // Moved into the dialog (the other known technique).
    await p.page(`lab.moveIntoDialog(${JSON.stringify(variant === "none" ? "" : variant)})`);
    await sleep(100);
    o.insideDialog = await clickCount(p);
    await p.page("lab.closeModal()");
    // The page's own popover (auto) shown after the overlay, over the lower half of the menu.
    await p.page("lab.unmount()");
    await p.page(`lab.mount(${opts})`);
    await p.page("lab.openPagePopover()");
    await sleep(100);
    o.pagePopoverAfter = await clickCount(p, 550, 310);
    o.stillOpenAfterPagePopover = variant === "none" ? null : await p.page(`lab.isOpen(${JSON.stringify(variant)})`);
    out[variant] = o;
  }
  // Gotcha: without resetting the UA popover styles the menu is centred (margin:auto; inset:0).
  await p.page("document.getElementById('pop').hidePopover(); lab.unmount(); lab.mount({popover: 'menu', reset: false})");
  out.menuWithoutReset = { box: await p.page("lab.menuBox()") };
  await p.page("lab.unmount()");
  return out;
}

const V = (v) => JSON.stringify(v === "none" ? "" : v);
/** [label, what the page does (given the overlay's variant)]. */
const SCENARIOS = [
  ["visible (baseline)", () => "true"],
  ["page div above, pointer-events auto, opaque", () => "lab.decoy('')"],
  ["page div above, pointer-events:none (the S2 decoy)", () => "lab.decoy('pointer-events:none')"],
  ["page div above, opacity .02 (nearly invisible catcher)", () => "lab.decoy('opacity:.02')"],
  ["page div above, transparent background", () => "lab.decoy('background:transparent')"],
  ["html opacity .5", () => "document.documentElement.style.opacity = '.5'"],
  ["html filter: opacity(.5)", () => "document.documentElement.style.filter = 'opacity(.5)'"],
  ["html mask-image", () => "document.documentElement.style.maskImage = 'linear-gradient(transparent, transparent)'"],
  ["html filter: invert(1) hue-rotate(180deg) (dark-theme extension)", () => "document.documentElement.style.filter = 'invert(1) hue-rotate(180deg)'"],
  ["html transform: rotate(2deg)", () => "document.documentElement.style.transform = 'rotate(2deg)'"],
  ["html filter: brightness(0) (6.13)", () => "document.documentElement.style.filter = 'brightness(0)'"],
  ["html filter: blur(8px) (6.13)", () => "document.documentElement.style.filter = 'blur(8px)'"],
  ["host moved by the page into a div with opacity .5", () => "(() => { const d = document.createElement('div'); d.id = 'wrap'; d.style.opacity = '.5'; document.body.appendChild(d); d.appendChild(lab.current.host); })()"],
  ["page's modal dialog opened over it", () => "lab.openModal()"],
  ["... then the overlay re-shows itself (popover) / moves into the dialog (none)", (v) => `lab.openModal(); ${v === "none" ? "lab.moveIntoDialog('')" : `lab.reshow({popover: ${V(v)}})`}`],
  ["page's auto popover opened over it", () => "lab.openPagePopover()"],
  ["... with the overlay re-showing itself on every `toggle` (popover variants)", (v) => `${v === "none" ? "" : `lab.followToggles(${V(v)});`} lab.openPagePopover()`],
];
const UNDO = "(() => { document.documentElement.removeAttribute('style'); lab.undecoy(); const w = document.getElementById('wrap'); if (w) { if (lab.current) document.documentElement.appendChild(lab.current.host); w.remove(); } const d = document.getElementById('dlg'); if (d.open) d.close(); const pp = document.getElementById('pop'); if (pp.matches(':popover-open')) pp.hidePopover(); return true; })()";

/** What the user sees at the menu's centre: the menu (red), the decoy (blue), something else, or the menu faded. */
function seen([r, g, b]) {
  if (r > 200 && g < 40 && b < 40) return "menu";
  if (b > 200 && r < 40 && g < 40) return "decoy";
  if (r > 200 && g > 90 && g < 200 && b > 90 && b < 200) return "menu-faded";
  if (r > 240 && g > 240 && b > 240) return "white";
  return `other(${r},${g},${b})`;
}

async function ioExperiments(p) {
  const out = {};
  for (const variant of ["none", "host", "menu"]) {
    const rows = [];
    for (const [label, applyFor] of SCENARIOS) {
      const apply = applyFor(variant);
      await p.page(UNDO);
      await p.page(`lab.unmount(); lab.mount({popover: ${V(variant)}})`);
      const supported = await p.page("watch({delay: 100})");
      await sleep(450);
      const before = await p.page("io.last");
      if (apply !== "true") await p.page(apply);
      const t0 = Date.now();
      let after = before;
      let flipMs = null;
      for (let i = 0; i < 20; i++) {
        await sleep(50);
        after = await p.page("io.last");
        if (after && before && after.isVisible !== before.isVisible) {
          flipMs = Date.now() - t0;
          break;
        }
      }
      await sleep(150);
      const pixel = seen(await p.pixel(CENTER[0], CENTER[1] + 20));
      // A real click at the menu, to see whether it still receives it.
      const click = await clickCount(p, CENTER[0], CENTER[1] + 20);
      rows.push({ scenario: label, supported, before: before?.isVisible ?? null, after: after?.isVisible ?? null, flipMs, pixel, hit: click.hit, menuClicks: click.menuClicks });
    }
    out[variant] = rows;
  }
  await p.page(UNDO);
  return out;
}

async function inContentScriptWorld(p) {
  return p.iso(`(async () => {
    const e = document.createElement("div");
    e.style.cssText = "position:fixed;left:10px;top:10px;width:50px;height:50px;background:#00f";
    e.setAttribute("popover", "manual");
    document.documentElement.appendChild(e);
    e.showPopover();
    const open = e.matches(":popover-open");
    const v = await new Promise((r) => { const o = new IntersectionObserver((es) => r(es[es.length - 1].isVisible), { threshold: [1], trackVisibility: true, delay: 100 }); o.observe(e); setTimeout(() => r("timeout"), 2000); });
    e.remove();
    return { popoverOpen: open, isVisible: v, apis: [typeof HTMLElement.prototype.showPopover, "isVisible" in IntersectionObserverEntry.prototype] };
  })()`);
}

const srv = await serve();
const report = {};
try {
  for (const name of names.length ? names : ["chrome", "edge"]) {
    const dir = join(extensionRoot, "dist", name);
    const b = await launch(name, dir, { headless: !process.env.AEGIS_CHECK_HEADFUL, extra: ["--enable-unsafe-extension-debugging"] });
    try {
      await ensureExtension(b, dir);
      const p = await Page.open(b.cdp, `${srv.origin}/check/lab.html`);
      await p.send("Page.bringToFront");
      const features = await p.page(`({ showPopover: typeof HTMLElement.prototype.showPopover, popoverAttr: "popover" in HTMLElement.prototype, ioV2: "isVisible" in IntersectionObserverEntry.prototype, topLayerMatch: CSS.supports("selector(:popover-open)") })`);
      report[name] = { version: b.version, features, contentScriptWorld: await inContentScriptWorld(p), popover: await popoverExperiments(p), io: await ioExperiments(p) };
      console.log(`\n=== ${name} ${b.version}`, JSON.stringify(features), "content-script world:", JSON.stringify(report[name].contentScriptWorld));
      for (const [v, o] of Object.entries(report[name].popover)) console.log(`popover[${v}]`, JSON.stringify(o));
      for (const [v, rows] of Object.entries(report[name].io)) {
        console.log(`IO v2 [popover=${v}]`);
        for (const r of rows) console.log(`  ${r.scenario.slice(0, 74).padEnd(74)} IO ${r.before}->${r.after} (${r.flipMs ?? "-"}ms) | sees ${r.pixel} | hit ${r.hit} | clicks ${r.menuClicks}`);
      }
      await p.close();
    } finally {
      await b.stop();
    }
  }
} finally {
  await srv.close();
}
if (jsonAt) await writeFile(jsonAt, JSON.stringify(report, null, 2));
