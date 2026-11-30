// Step 6.13, before changing the overlay: does Firefox behave like Chrome and Edge (docs/browser-check-6.9.md §4)
// for the Popover API and the top layer? Same lab (pages/lab.html + pages/lab-core.js), run twice: in the page's
// world and in the content-script world of a throw-away probe extension (Firefox's Xray sandbox, where the
// real overlay lives). For each case: the colour REALLY painted at the menu (1x1 screenshot), what a hit-test
// sees and whether a real click reaches the menu. IntersectionObserver v2 does not exist in Firefox (632: not adopted).
//
//   node browser-check/firefox-lab.mjs [--json out.json]

import { mkdtemp, rm, writeFile, copyFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { FxPage, installExtension, launchFirefox } from "./bidi.mjs";
import { checkPagesDir, serve, sleep } from "./lib.mjs";

const args = process.argv.slice(2);
const jsonAt = args.includes("--json") ? args[args.indexOf("--json") + 1] : null;
const CENTER = [550, 290]; // centre of the lab's menu (left 450, top 250, 200 x 80)

/** A probe extension whose content script is the lab, answering the page's `aegis-lab` events. */
async function probeExtension() {
  const dir = await mkdtemp(join(tmpdir(), "aegis-probe-"));
  await copyFile(join(checkPagesDir, "lab-core.js"), join(dir, "lab-core.js"));
  await writeFile(
    join(dir, "probe.js"),
    `var lab = makeLab();
document.addEventListener("aegis-lab", function (e) {
  var out;
  try {
    var m = JSON.parse(e.detail);
    var cmd = m[0], a = m[1] || [];
    var value = cmd === "clicks" ? { menu: lab.clicks.menu, pay: lab.clicks.pay } : cmd === "styledWith" ? lab.styledWith : lab[cmd].apply(lab, a);
    out = { value: value === undefined ? null : value };
  } catch (err) { out = { error: String(err && err.message || err) }; }
  document.documentElement.setAttribute("data-lab-result", JSON.stringify(out));
}, true);
`,
  );
  await writeFile(
    join(dir, "manifest.json"),
    JSON.stringify({
      manifest_version: 3,
      name: "aegis lab probe",
      version: "1.0",
      browser_specific_settings: { gecko: { id: "aegis-lab-probe@aegis.local" } },
      content_scripts: [{ matches: ["http://localhost/*"], js: ["lab-core.js", "probe.js"], run_at: "document_end" }],
    }),
  );
  return dir;
}

function seen([r, g, b]) {
  if (r > 200 && g < 40 && b < 40) return "menu";
  if (b > 200 && r < 40 && g < 40) return "decoy";
  if (r > 200 && g > 90 && g < 200 && b > 90 && b < 200) return "menu-faded";
  if (r > 240 && g > 240 && b > 240) return "white";
  return `other(${r},${g},${b})`;
}

async function probe(p, L, x = CENTER[0], y = CENTER[1]) {
  await p.page(`${L}.reset()`);
  const pixel = seen(await p.pixel(x, y));
  const hit = await p.page(`lab.hit(${x}, ${y})`);
  await p.mouse(x, y);
  await sleep(150);
  const c = await p.page(`${L}.clicks`);
  return { pixel, hit, menuClicks: c.menu, payClicks: c.pay };
}

const UNDO = (L) =>
  `(() => { document.documentElement.removeAttribute('style'); ${L}.undecoy(); const w = document.getElementById('wrap'); if (w) { const h = document.querySelector('x-aaaaaaaaaaaa'); if (h) document.documentElement.appendChild(h); w.remove(); } const d = document.getElementById('dlg'); if (d.open) d.close(); const pp = document.getElementById('pop'); if (pp.matches(':popover-open')) pp.hidePopover(); return true; })()`;
const V = (v) => JSON.stringify(v === "none" ? "" : v);
const SCENARIOS = [
  ["visible (baseline)", () => "true"],
  ["page div above, opaque", (L) => `${L}.decoy('')`],
  ["page div above, pointer-events:none (S2 decoy)", (L) => `${L}.decoy('pointer-events:none')`],
  ["html opacity .5", () => "document.documentElement.style.opacity = '.5'"],
  ["html filter: opacity(.5)", () => "document.documentElement.style.filter = 'opacity(.5)'"],
  ["html mask-image", () => "document.documentElement.style.maskImage = 'linear-gradient(transparent, transparent)'"],
  ["html transform: rotate(2deg)", () => "document.documentElement.style.transform = 'rotate(2deg)'"],
  ["html filter: brightness(0)", () => "document.documentElement.style.filter = 'brightness(0)'"],
  ["html filter: blur(8px)", () => "document.documentElement.style.filter = 'blur(8px)'"],
  ["html filter: invert(1) hue-rotate(180deg) (dark theme)", () => "document.documentElement.style.filter = 'invert(1) hue-rotate(180deg)'"],
  ["host moved by the page into a div with opacity .5", () => "(() => { const d = document.createElement('div'); d.id = 'wrap'; d.style.opacity = '.5'; document.body.appendChild(d); d.appendChild(document.querySelector('x-aaaaaaaaaaaa')); })()"],
  ["page's modal dialog opened over it", (L) => `${L}.openModal()`],
  ["... then the overlay re-shows itself (popover)", (L, v) => (v === "none" ? null : `${L}.openModal(); ${L}.reshow({popover: ${V(v)}})`)],
  ["... then the overlay moves into the open dialog", (L, v) => `${L}.openModal(); ${L}.moveIntoDialog(${V(v)})`],
  ["page's auto popover opened over it", (L) => `${L}.openPagePopover()`],
  ["... with the overlay re-showing itself on every toggle (capture)", (L, v) => (v === "none" ? null : `${L}.followToggles(${V(v)}); ${L}.openPagePopover()`)],
];

async function world(p, L) {
  const out = { styledWith: null, rows: {}, boxes: {} };
  for (const variant of ["none", "host", "menu"]) {
    const rows = [];
    for (const [label, applyFor] of SCENARIOS) {
      const apply = applyFor(L, variant);
      if (apply === null) continue;
      await p.page(UNDO(L));
      await p.page(`${L}.unmount(); ${L}.mount({popover: ${V(variant)}})`);
      const open = variant === "none" ? null : await p.page(`${L}.isOpen(${V(variant)})`);
      await p.page(apply);
      await sleep(200);
      // The page's popover covers the lower half of the menu: measure there.
      const y = label.includes("popover opened") || label.includes("toggle") ? 310 : CENTER[1] + 20;
      const r = await probe(p, L, CENTER[0], y);
      const stillOpen = variant === "none" ? null : await p.page(`${L}.isOpen(${V(variant)})`);
      rows.push({ scenario: label, open, stillOpen, ...r });
    }
    out.rows[variant] = rows;
    await p.page(UNDO(L));
    await p.page(`${L}.unmount(); ${L}.mount({popover: ${V(variant)}})`);
    out.boxes[variant] = await p.page(`${L}.menuBox()`);
  }
  await p.page(UNDO(L));
  await p.page(`${L}.unmount(); ${L}.mount({popover: 'menu', reset: false})`);
  out.boxes.menuWithoutReset = await p.page(`${L}.menuBox()`);
  out.styledWith = await p.page(`${L}.styledWith`);
  await p.page(`${L}.unmount()`);
  return out;
}

const srv = await serve();
const probeDir = await probeExtension();
const b = await launchFirefox({ headless: !process.env.AEGIS_CHECK_HEADFUL });
const report = { version: b.version };
try {
  await installExtension(b.bidi, probeDir);
  const p = await FxPage.open(b.bidi, `${srv.origin}/check/lab.html`);
  report.features = await p.page(
    `({ showPopover: typeof HTMLElement.prototype.showPopover, popoverOpenSelector: CSS.supports("selector(:popover-open)"), toggleEvent: typeof ToggleEvent, ioV2: typeof IntersectionObserverEntry === "function" && "isVisible" in IntersectionObserverEntry.prototype, probe: (() => { try { cslab.reset(); return true; } catch (e) { return String(e); } })() })`,
  );
  console.log(`=== firefox ${b.version}`, JSON.stringify(report.features));
  for (const L of ["lab", "cslab"]) {
    report[L] = await world(p, L);
    console.log(`\n--- ${L === "lab" ? "page world" : "content-script world (probe extension)"}: styled with ${report[L].styledWith}; menu box ${JSON.stringify(report[L].boxes)}`);
    for (const [v, rows] of Object.entries(report[L].rows)) {
      console.log(`  [${v}]`);
      for (const r of rows) console.log(`    ${r.scenario.slice(0, 66).padEnd(66)} open ${r.open}->${r.stillOpen} | sees ${r.pixel} | hit ${r.hit} | clicks menu ${r.menuClicks} pay ${r.payClicks}`);
    }
  }
  await p.close();
} finally {
  await b.stop();
  await srv.close();
  await rm(probeDir, { recursive: true, force: true });
}
if (jsonAt) await writeFile(jsonAt, JSON.stringify(report, null, 2));
