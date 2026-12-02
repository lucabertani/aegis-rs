// Step 6.14 (D112/663, 664, 666) in a real browser. Shared by check.mjs (Chrome, Edge: CDP) and firefox-check.mjs
// (Firefox: WebDriver BiDi), like checks-613.mjs. `calls(p)` (Chrome and Edge only) lists what the content script
// asked of the (canned) background; `canned` says whether logins can be filled.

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

/** The overlay's host (the one with icons) as the page sees it, also inside the page's open shadow roots. */
const HOSTS = `(() => { const out = []; const walk = (r) => { for (const e of r.querySelectorAll("*")) { if (/^x-[0-9a-f]{12}$/.test(e.localName)) out.push(e); if (e.shadowRoot) walk(e.shadowRoot); } }; walk(document); return out; })()`;
const HOST = `${HOSTS}[0]`;
const LOGINS = (calls) => calls.filter((m) => m.kind === "aegis.logins").length;

export async function checks614({ open, check, info, canned, calls = null }) {
  // 666 (C): the page hides our popover: shown again at once, without any action of the user.
  {
    const p = await open("/classic-form.html");
    await hostWith(p, (h) => h.icons.length > 0);
    await p.page(`${HOST}.hidePopover()`);
    await sleep(200);
    check("666: the page calls hidePopover() on our host: it is in the top layer again at once", await p.page(`${HOST}.matches(":popover-open")`));
    await p.page(`${HOST}.removeAttribute("popover")`);
    await sleep(200);
    check(
      "666: the page takes the popover attribute away: put back to manual, in the top layer",
      await p.page(`(() => { const h = ${HOST}; return h.getAttribute("popover") === "manual" && h.matches(":popover-open"); })()`),
    );
    await p.page(`${HOST}.setAttribute("popover", "auto")`);
    await sleep(200);
    check(
      "666: the page makes it popover=auto: back to manual, in the top layer",
      await p.page(`(() => { const h = ${HOST}; return h.getAttribute("popover") === "manual" && h.matches(":popover-open"); })()`),
    );
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.mouse(icon.x, icon.y);
    check("666: ... and the icon still opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // 666 (B): the page closes our popover and cancels every re-show; a decoy with pointer-events:none over the icon.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(`(() => {
      const h = ${HOST};
      window.__cancel = (e) => { if (e.newState === "open") e.preventDefault(); };
      h.addEventListener("beforetoggle", window.__cancel);
      h.hidePopover();
      const d = document.createElement("div"); d.id = "decoy";
      d.style.cssText = "position:fixed;left:${icon.x - 40}px;top:${icon.y - 20}px;width:80px;height:40px;background:#0f0;z-index:2147483647;pointer-events:none";
      document.documentElement.appendChild(d);
      return true;
    })()`);
    await sleep(200);
    check("666: re-show cancelled by the page: the host is out of the top layer", !(await p.page(`${HOST}.matches(":popover-open")`)));
    info("666: what the user sees at the icon (the decoy, green, is above the host out of the top layer)", JSON.stringify(await p.pixel(Math.round(icon.x), Math.round(icon.y))));
    await p.mouse(icon.x, icon.y);
    await sleep(500);
    check("666: a click through the decoy on the icon does nothing (no menu)", !(await p.overlay()).some(withMenu));
    if (calls) check("666: ... and nothing is asked of the background", LOGINS(await calls(p)) === 0, JSON.stringify((await calls(p)).map((m) => m.kind)));
    // The page stops cancelling: the next click shows the host again and is ignored, the one after acts.
    await p.page(`(() => { ${HOST}.removeEventListener("beforetoggle", window.__cancel); document.getElementById("decoy").remove(); return true; })()`);
    await p.mouse(icon.x, icon.y);
    await sleep(400);
    check("666: once the page stops: the first click puts the host back in the top layer", await p.page(`${HOST}.matches(":popover-open")`));
    check("666: ... and that click itself did nothing", !(await p.overlay()).some(withMenu));
    await p.mouse(icon.x, icon.y);
    check("666: ... the next click opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // 666: a page that closes our popover every time it opens: a bounded number of re-shows, then it stays closed.
  {
    const p = await open("/classic-form.html");
    await hostWith(p, (h) => h.icons.length > 0);
    await p.page(`(() => { const h = ${HOST}; window.__hides = 0; h.addEventListener("toggle", (e) => { if (e.newState === "open") { window.__hides++; h.hidePopover(); } }); h.hidePopover(); return true; })()`);
    await sleep(1500);
    const hides = await p.page("window.__hides");
    const later = await p.page("(async () => { const a = window.__hides; await new Promise((r) => setTimeout(r, 500)); return window.__hides - a; })()");
    check("666: a page that always closes our popover: at most 10 re-shows, then none", hides >= 1 && hides <= 11 && later === 0, JSON.stringify({ hides, later }));
    const icon = (await p.overlay()).find((h) => h.icons.length > 0)?.icons[0];
    if (icon) await p.mouse(icon.x, icon.y);
    await sleep(500);
    check("666: ... and a click on the icon there does nothing", !(await p.overlay()).some(withMenu));
    await p.close();
  }
  // 663: a login in a modal dialog inside a web component's (open) shadow root.
  {
    const p = await open("/check/shadow-modal.html");
    await p.page(`document.querySelector("login-box").open()`);
    const h = await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    check("663: the host moved inside the dialog of the shadow root", h?.parent === "dialog", JSON.stringify((await p.overlay()).map((x) => [x.parent, x.icons.length])));
    check(
      "663: ... it is that dialog's child, in the top layer",
      await p.page(`(() => { const h = ${HOST}; const d = document.querySelector("login-box").shadowRoot.getElementById("dlg"); return !!h && h.parentNode === d && h.matches(":popover-open"); })()`),
    );
    const u = await p.page(`(() => { const r = document.querySelector("login-box").shadowRoot.getElementById("u").getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()`);
    const icon = h?.icons[0];
    check("663: the icon is inside the right edge of the field", icon && icon.x > u[0] && icon.x < u[2] && icon.y > u[1] && icon.y < u[3], JSON.stringify({ icon, field: u }));
    if (icon) await p.mouse(icon.x, icon.y);
    const hm = await hostWith(p, withMenu);
    check("663: a click on the icon opens the menu (it was inert before 6.14)", hm?.menu, "no menu");
    if (canned && hm?.items[0]) {
      await p.mouse(hm.items[0].x, hm.items[0].y);
      await sleep(400);
      const v = await p.page(`(() => { const r = document.querySelector("login-box").shadowRoot; return [r.getElementById("u").value, r.getElementById("p").value]; })()`);
      check("663: choosing a login fills the fields of the shadow dialog", v[0] !== "" && v[1] !== "", JSON.stringify(v.map((x) => x.length)));
    }
    await p.page(`document.querySelector("login-box").close()`);
    const back = await hostWith(p, (x) => x.parent === "html");
    check("663: closed, the host is back under <html>", back?.parent === "html", back?.parent);
    await p.close();
  }
  // 663: the component made see-through by the page (its shadow host is an ancestor of the dialog).
  {
    const p = await open("/check/shadow-modal.html");
    await p.page(`(() => { const b = document.querySelector("login-box"); b.style.display = "block"; b.style.opacity = "0.05"; b.open(); return true; })()`);
    const h = await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    if (h?.icons[0]) await p.mouse(h.icons[0].x, h.icons[0].y);
    await sleep(500);
    check("663: a see-through web component around the dialog: a click on the icon does nothing", !(await p.overlay()).some(withMenu));
    await p.page(`document.querySelector("login-box").style.opacity = ""`);
    await sleep(100);
    const again = (await p.overlay()).find((x) => x.icons.length > 0)?.icons[0];
    if (again) await p.mouse(again.x, again.y);
    check("663: ... control: once opaque the same click opens the menu", await hostWith(p, withMenu), "no menu");
    await p.close();
  }
  // 664: a login in the page and one in a modal dialog: with the dialog open, only its icons.
  {
    const p = await open("/check/modal-two.html");
    const before = await hostWith(p, (x) => x.icons.length === 2);
    check("664: dialog closed: 2 icons, on the page's login", before?.icons.length === 2, JSON.stringify(before?.icons.length));
    await p.page("document.getElementById('dlg').showModal()");
    const h = await hostWith(p, (x) => x.parent === "dialog" && x.icons.length > 0);
    await sleep(300);
    const now = (await p.overlay()).find((x) => x.parent === "dialog");
    const rects = await p.page(`["u", "p", "u0", "p0"].map((id) => { const r = document.getElementById(id).getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })`);
    const inside = (icon, r) => icon.x > r[0] && icon.x < r[2] && icon.y > r[1] && icon.y < r[3];
    check(
      "664: dialog open: exactly 2 icons drawn, on the dialog's fields, none on the page's (inert) fields",
      h && now?.icons.length === 2 && inside(now.icons[0], rects[0]) && inside(now.icons[1], rects[1]),
      JSON.stringify({ icons: now?.icons, rects }),
    );
    const icon = now?.icons[0];
    if (icon) await p.mouse(icon.x, icon.y);
    check("664: ... the dialog's icon opens the menu", await hostWith(p, withMenu), "no menu");
    await p.key("Escape", { vk: 27 });
    await sleep(200);
    await p.page("document.getElementById('dlg').open && document.getElementById('dlg').close()");
    const back = await hostWith(p, (x) => x.parent === "html" && x.icons.length === 2);
    check("664: dialog closed: the page's 2 icons are back", back && inside(back.icons[0], rects[2]), JSON.stringify(back?.icons));
    await p.close();
  }
}
