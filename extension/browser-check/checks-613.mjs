// Step 6.13 (D111/630-631) in a real browser: the overlay's host in the top layer and inside the page's open
// modal <dialog>. Shared by check.mjs (Chrome, Edge: CDP) and firefox-check.mjs (Firefox: WebDriver BiDi);
// a page object only needs `page()`, `mouse()`, `key()`, `pixel()` and `overlay()`.
//
// `canned` (Chrome and Edge only): the background's answers are replaced in the content script's world, so a
// login can be chosen and filled; without it (Firefox) the menu opens on the real background's
// "could not reach Aegis" note, which is enough to show that the icon and the menu are drawn and clickable.

import { sleep } from "./lib.mjs";

async function until(fn, ms = 3000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > end) return v;
    await sleep(60);
  }
}
const hostWith = async (p, pred, ms) => {
  let last = [];
  await until(async () => (last = await p.overlay()).some(pred), ms);
  return last.find(pred) ?? null;
};
const withMenu = (h) => h.menu !== null && h.menu !== undefined;
const isGreen = ([r, g, b]) => g > 200 && r < 60 && b < 60;

/**
 * `open(path)` opens a page of the test server in a fresh tab (and cans the background when it can); `check`
 * and `info` record results; `canned` says whether logins can be filled.
 */
export async function topLayerChecks({ open, check, info, canned }) {
  // A decoy with pointer-events:none drawn by the page over the icon (S2): the user must see the icon.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(`(() => { const d = document.createElement("div"); d.id = "decoy"; d.style.cssText = "position:fixed;left:${icon.x - 40}px;top:${icon.y - 20}px;width:80px;height:40px;background:#0f0;z-index:2147483647;pointer-events:none"; document.documentElement.appendChild(d); return true; })()`);
    await sleep(150);
    const px = await p.pixel(Math.round(icon.x), Math.round(icon.y));
    check("S2 decoy (pointer-events:none, z-index max) over the icon: the icon is drawn above it", !isGreen(px), JSON.stringify(px));
    await p.mouse(icon.x, icon.y);
    check("... and the click opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // An opaque element of the page over the icon, z-index max: it used to take the click.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(`(() => { const d = document.createElement("div"); d.id = "cover"; d.style.cssText = "position:fixed;left:${icon.x - 40}px;top:${icon.y - 20}px;width:80px;height:40px;background:#0f0;z-index:2147483647"; document.documentElement.appendChild(d); return true; })()`);
    await sleep(150);
    const hit = await p.page(`(() => { const e = document.elementFromPoint(${icon.x}, ${icon.y}); return e ? e.localName : null; })()`);
    check("opaque page element (z-index max) over the icon: hit-testing finds the overlay", /^x-/.test(hit ?? ""), hit);
    await p.mouse(icon.x, icon.y);
    check("... and the click opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // The page opens a popover of its own over the open menu.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.mouse(icon.x, icon.y);
    const h = await hostWith(p, withMenu);
    check("page's popover: the menu opened first", h?.menu, "no menu");
    const m = h?.menu ?? { x: icon.x, y: icon.y + 40 };
    await p.page(`(() => { const d = document.createElement("div"); d.id = "pp"; d.setAttribute("popover", "auto"); d.style.cssText = "margin:0;inset:auto;position:fixed;left:${m.x - 150}px;top:${m.y - 60}px;width:300px;height:120px;background:#0f0;border:0"; document.body.appendChild(d); d.showPopover(); return true; })()`);
    await sleep(250);
    const px = await p.pixel(Math.round(m.x), Math.round(m.y));
    const hit = await p.page(`(() => { const e = document.elementFromPoint(${m.x}, ${m.y}); return e ? e.localName : null; })()`);
    check("page's popover opened over the menu: the menu is shown again above it (toggle)", !isGreen(px) && /^x-/.test(hit ?? ""), JSON.stringify({ px, hit }));
    const after = await hostWith(p, withMenu, 500);
    check("... the menu is still open", after?.menu, "closed");
    if (canned && after?.items[0]) {
      await p.mouse(after.items[0].x, after.items[0].y);
      await sleep(400);
      check("... and a click on a login in the menu fills", (await p.page("document.getElementById('p').value")) !== "", "not filled");
    }
    await p.close();
  }
  // A login inside a modal <dialog> (D99/504, 630).
  for (const variant of ["plain", "centred with transform"]) {
    const p = await open("/check/modal.html");
    if (variant !== "plain") await p.page(`(() => { const d = document.getElementById("dlg"); d.style.cssText = "position:fixed;left:50%;top:50%;margin:0;transform:translate(-50%,-50%)"; return true; })()`);
    await p.page("document.getElementById('dlg').showModal()");
    const h = await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    check(`modal dialog (${variant}): the host moved inside the open dialog`, h?.parent === "dialog", JSON.stringify(h && { parent: h.parent, icons: h.icons.length }));
    check(`modal dialog (${variant}): the host is in the top layer`, await p.page(`(() => { const e = [...document.querySelectorAll("*")].find((x) => /^x-[0-9a-f]{12}$/.test(x.localName)); return !!e && e.matches(":popover-open"); })()`));
    const u = await p.page(`(() => { const r = document.getElementById("u").getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()`);
    const icon = h?.icons[0];
    check(`modal dialog (${variant}): the icon is inside the right edge of the field`, icon && icon.x > u[0] && icon.x < u[2] && icon.y > u[1] && icon.y < u[3], JSON.stringify({ icon, field: u }));
    if (icon) await p.mouse(icon.x, icon.y);
    const hm = await hostWith(p, withMenu);
    check(`modal dialog (${variant}): a click on the icon opens the menu`, hm?.menu, "no menu");
    if (canned && hm?.items[0]) {
      await p.mouse(hm.items[0].x, hm.items[0].y);
      await sleep(400);
      const v = await p.page("[document.getElementById('u').value, document.getElementById('p').value]");
      check(`modal dialog (${variant}): choosing a login fills the dialog's fields`, v[0] !== "" && v[1] !== "", JSON.stringify(v.map((x) => x.length)));
    } else if (hm?.menu) {
      await p.key("Escape", { vk: 27 });
      await sleep(300);
      const after = await p.overlay();
      const dlgOpen = await p.page("document.getElementById('dlg').open");
      check(`modal dialog (${variant}): Esc closes our menu`, !after.some(withMenu));
      info(`modal dialog (${variant}): the page's dialog after that Esc is still open`, String(dlgOpen));
    }
    await p.page("document.getElementById('dlg').open && document.getElementById('dlg').close()");
    const back = await hostWith(p, (x) => x.parent === "html");
    check(`modal dialog (${variant}): closed, the host is back under <html>`, back?.parent === "html", back?.parent);
    await p.close();
  }
  // The page's own modal dialog made see-through: the host inside it does not act (guard).
  {
    const p = await open("/check/modal.html");
    await p.page(`(() => { const d = document.getElementById("dlg"); d.style.opacity = "0.05"; d.showModal(); return true; })()`);
    const h = await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    if (h?.icons[0]) await p.mouse(h.icons[0].x, h.icons[0].y);
    await sleep(500);
    check("see-through modal dialog (opacity .05): a click on the icon inside does nothing", !(await p.overlay()).some(withMenu));
    await p.page(`document.getElementById("dlg").style.opacity = ""`);
    await sleep(100);
    const again = (await p.overlay()).find((x) => x.icons.length > 0);
    if (again?.icons[0]) await p.mouse(again.icons[0].x, again.icons[0].y);
    check("... control: once opaque the same click opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // The page moves the host from the open dialog into an element of its own: ignored and put back.
  {
    const p = await open("/check/modal.html");
    await p.page("document.getElementById('dlg').showModal()");
    await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    await p.page(`(() => { const h = [...document.querySelectorAll("*")].find((x) => /^x-[0-9a-f]{12}$/.test(x.localName)); const d = document.createElement("div"); d.id = "trap"; d.style.opacity = ".3"; document.getElementById("dlg").appendChild(d); d.appendChild(h); return true; })()`);
    await sleep(150);
    const h = (await p.overlay()).find((x) => x.icons.length > 0);
    if (h?.icons[0]) await p.mouse(h.icons[0].x, h.icons[0].y);
    await sleep(500);
    const now = await p.overlay();
    check("host moved by the page from the dialog into its own see-through div: the click does nothing", !now.some(withMenu));
    check("... and the host is back in the open dialog", now.some((x) => x.parent === "dialog"), JSON.stringify(now.map((x) => x.parent)));
    await p.close();
  }
}

/** S1 guards on real computed styles, without canned answers (no request must reach the app: no menu at all). */
export async function guardChecks({ open, check }) {
  const cases = [
    ["html opacity .5", "document.documentElement.style.opacity = '.5'", "document.documentElement.style.opacity = ''"],
    ["html filter: opacity(.5)", "document.documentElement.style.filter = 'opacity(.5)'", "document.documentElement.style.filter = ''"],
    ["html mask-image gradient", "document.documentElement.style.maskImage = 'linear-gradient(transparent, transparent)'", "document.documentElement.style.maskImage = ''"],
    ["host moved into an opacity:.3 div by the page", "(() => { const h = document.documentElement.lastElementChild; const d = document.createElement('div'); d.id = 'wrap'; d.style.opacity = '.3'; document.body.appendChild(d); d.appendChild(h); })()", "(() => { const d = document.getElementById('wrap'); if (d) d.remove(); })()"],
  ];
  for (const [label, on, off] of cases) {
    const p = await open("/classic-form.html");
    const before = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(on);
    await sleep(100);
    const icon = (await p.overlay())[0]?.icons[0] ?? before;
    await p.mouse(icon.x, icon.y);
    await sleep(500);
    check(`${label}: a click on the see-through icon does nothing`, !(await p.overlay()).some(withMenu));
    check(`${label}: the host is back under <html> (or never left)`, await p.page("document.documentElement.lastElementChild.localName.startsWith('x-')"));
    await p.page(off);
    await sleep(100);
    const again = (await p.overlay())[0]?.icons[0];
    if (again) await p.mouse(again.x, again.y);
    check(`${label}: control, same click works once the page is normal again`, await hostWith(p, withMenu, 2500), "no menu");
    await p.close();
  }
}
