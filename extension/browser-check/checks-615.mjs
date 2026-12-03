// Step 6.15 (D112/662) in a real browser: the page puts an element of its own above our host in the top layer,
// (a) with requestFullscreen() (no `toggle`; since step 6.17 the host goes inside that element: the scenarios below say what the user sees then) and (b) by showing its popover again at every `toggle` of ours
// (ping-pong); step 6.16 (D113/700): the clicks refused while the page is above. Shared by check.mjs (Chrome, Edge: CDP) and firefox-check.mjs (Firefox: WebDriver BiDi), like
// checks-613.mjs and checks-614.mjs. The fullscreen is asked from a trusted click on a button of the page (the
// Fullscreen API needs a user gesture). `canned` says whether logins can be filled; `calls(p)` (Chrome and Edge)
// lists what the content script asked of the (canned) background.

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

const HOST = `[...document.querySelectorAll("*")].find((x) => /^x-[0-9a-f]{12}$/.test(x.localName))`;
/** `promise`, or `fallback` after `ms` (a page in an endless loop can keep the browser from answering). */
const within = (ms, promise, fallback) => Promise.race([promise, sleep(ms).then(() => fallback)]);
const LOGINS = (calls) => calls.filter((m) => m.kind === "aegis.logins").length;

/**
 * A button at the top left of the page that asks fullscreen for the element `target` (an expression) when
 * clicked; then a trusted click on it. Resolves whether the page went fullscreen.
 */
async function fullscreen(p, target) {
  await p.page(`(() => {
    const b = document.createElement("button"); b.id = "fsbtn"; b.textContent = "fs";
    b.style.cssText = "position:fixed;left:0;top:0;width:60px;height:30px;z-index:2147483647";
    b.onclick = () => { window.__fsErr = null; (${target}).requestFullscreen().catch((e) => { window.__fsErr = String(e); }); };
    document.documentElement.appendChild(b);
    return true;
  })()`);
  await p.mouse(30, 15);
  return Boolean(await until(() => p.page("!!document.fullscreenElement"), 3000));
}

/** Counts the page's fullscreenchange events, and the prefixed ones (Chrome and Edge also fire `webkitfullscreenchange`). */
const COUNT_EVENTS = `(() => { window.__fsc = 0; window.__wfsc = 0; document.addEventListener("fullscreenchange", () => window.__fsc++); document.addEventListener("webkitfullscreenchange", () => window.__wfsc++); return true; })()`;

export async function checks615({ open, check, info, canned, calls = null }) {
  // (a1) The page makes a green element with pointer-events:none fullscreen: it covers the viewport, above our host.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(COUNT_EVENTS);
    await p.page(`(() => { const d = document.createElement("div"); d.id = "fs"; d.style.cssText = "background:#0f0;pointer-events:none"; document.body.appendChild(d); return true; })()`);
    const fs = await fullscreen(p, 'document.getElementById("fs")');
    check("662 fullscreen decoy: the page went fullscreen (trusted click)", fs, await p.page("window.__fsErr"));
    await sleep(400);
    info("662 fullscreen decoy: fullscreenchange / webkitfullscreenchange events seen by the page", JSON.stringify(await p.page("[window.__fsc, window.__wfsc]")));
    check("662 fullscreen decoy: our host is still open in the top layer", await p.page(`${HOST}.matches(":popover-open")`));
    // Measured in the three browsers (6.15): everything outside the fullscreen element is inert, the top layer
    // included (like outside a modal dialog). Since 6.17 (question 701) the host goes INSIDE the fullscreen element
    // and draws only the icons of the fields there: the decoy has none, so no icon is drawn over it at all.
    check("701 fullscreen decoy: the host moved inside the decoy", await until(async () => (await p.page(`(() => { const h = ${HOST}; return !!h && h.parentNode === document.getElementById("fs"); })()`))), "not inside");
    check("701 fullscreen decoy: no icon is drawn (no field of the page is inside it)", (await p.overlay()).every((h) => h.icons.length === 0), JSON.stringify(await p.overlay()));
    const now = icon;
    const px = await p.pixel(Math.round(now.x), Math.round(now.y));
    check("701 fullscreen decoy: the decoy (green) is what the user sees where the icon was: nothing of ours looks clickable", isGreen(px), JSON.stringify(px));
    await p.mouse(now.x, now.y);
    await sleep(500);
    check("662 fullscreen decoy: a click through the decoy on the icon does nothing (no menu)", !(await p.overlay()).some(withMenu));
    if (calls) check("662 fullscreen decoy: ... and nothing is asked of the background", LOGINS(await calls(p)) === 0, JSON.stringify((await calls(p)).map((m) => m.kind)));
    // The page leaves fullscreen: the host stays on top and usable.
    await p.page("document.exitFullscreen().catch(() => {})");
    await until(() => p.page("!document.fullscreenElement"), 3000);
    await sleep(300);
    check("662 after the page leaves fullscreen: our host is open in the top layer", await p.page(`${HOST}.matches(":popover-open")`));
    check("701 after the page leaves fullscreen: the host is back under <html>, the icons are back", (await p.page(`${HOST}.parentNode === document.documentElement`)) && Boolean(await hostWith(p, (h) => h.icons.length > 0)));
    await p.close();
  }
  // (a2) The page makes <html> itself fullscreen, with a decoy (pointer-events:none, z-index max) over the icon.
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    const fs = await fullscreen(p, "document.documentElement");
    check("662 fullscreen <html>: the page went fullscreen (trusted click)", fs, await p.page("window.__fsErr"));
    await sleep(400);
    const now = (await hostWith(p, (h) => h.icons.length > 0)).icons[0] ?? icon;
    await p.page(`(() => { const d = document.createElement("div"); d.id = "decoy"; d.style.cssText = "position:fixed;left:${now.x - 40}px;top:${now.y - 20}px;width:80px;height:40px;background:#0f0;z-index:2147483647;pointer-events:none"; document.documentElement.appendChild(d); return true; })()`);
    await sleep(200);
    const px = await p.pixel(Math.round(now.x), Math.round(now.y));
    check("662 fullscreen <html> + decoy over the icon: the icon is drawn above it", !isGreen(px), JSON.stringify(px));
    await p.mouse(now.x, now.y);
    check("662 fullscreen <html>: the click on the icon opens the menu", await hostWith(p, withMenu), "no menu");
    await p.page("document.exitFullscreen().catch(() => {})");
    await p.close();
  }
  // (a1w) The same with the prefixed webkitRequestFullscreen() (Chrome and Edge: it fires only webkitfullscreenchange).
  {
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    if (await p.page("typeof document.documentElement.webkitRequestFullscreen === 'function'")) {
      await p.page(COUNT_EVENTS);
      await p.page(`(() => { const d = document.createElement("div"); d.id = "fs"; d.style.cssText = "background:#0f0;pointer-events:none"; document.body.appendChild(d); return true; })()`);
      await p.page(`(() => {
        const b = document.createElement("button"); b.id = "fsbtn"; b.textContent = "fs";
        b.style.cssText = "position:fixed;left:0;top:0;width:60px;height:30px;z-index:2147483647";
        b.onclick = () => document.getElementById("fs").webkitRequestFullscreen();
        document.documentElement.appendChild(b);
        return true;
      })()`);
      await p.mouse(30, 15);
      const fs = await until(() => p.page("!!document.webkitFullscreenElement"), 3000);
      check("662 webkitRequestFullscreen decoy: the page went fullscreen (trusted click)", fs);
      await sleep(400);
      info("662 webkitRequestFullscreen decoy: fullscreenchange / webkitfullscreenchange events seen by the page", JSON.stringify(await p.page("[window.__fsc, window.__wfsc]")));
      check("701 webkitRequestFullscreen decoy: the host moved inside the decoy", await until(async () => (await p.page(`(() => { const h = ${HOST}; return !!h && h.parentNode === document.getElementById("fs"); })()`))), "not inside");
      const now = icon;
      const px = await p.pixel(Math.round(now.x), Math.round(now.y));
      check("701 webkitRequestFullscreen decoy: no icon over it (the decoy, green, is what the user sees)", isGreen(px) && (await p.overlay()).every((h) => h.icons.length === 0), JSON.stringify(px));
      await p.mouse(now.x, now.y);
      await sleep(500);
      check("701 webkitRequestFullscreen decoy: a click where the icon was does nothing", !(await p.overlay()).some(withMenu));
      await p.page("document.webkitExitFullscreen && document.webkitExitFullscreen()");
    } else info("662 webkitRequestFullscreen", "not in this browser");
    await p.close();
  }
  // (a3) Fullscreen again from the page at every toggle of ours (the user's click is the gesture): does it get through?
  {
    const p = await open("/classic-form.html");
    await hostWith(p, (h) => h.icons.length > 0);
    await p.page(`(() => {
      const a = document.createElement("div"); a.id = "fsa"; a.style.cssText = "background:#0f0;pointer-events:none"; document.body.appendChild(a);
      const b = document.createElement("div"); b.id = "fsb"; b.style.cssText = "background:#0f0;pointer-events:none"; document.body.appendChild(b);
      window.__again = 0; window.__againErr = 0;
      ${HOST}.addEventListener("toggle", (e) => {
        if (e.newState !== "open" || !document.fullscreenElement) return;
        const next = document.fullscreenElement === a ? b : a;
        next.requestFullscreen().then(() => window.__again++, () => window.__againErr++);
      });
      return true;
    })()`);
    const fs = await fullscreen(p, 'document.getElementById("fsa")');
    check("662 fullscreen ping-pong: the page went fullscreen (trusted click)", fs, await p.page("window.__fsErr"));
    await sleep(2000);
    const counts = await p.page("[window.__again, window.__againErr]");
    const later = await p.page("(async () => { const a = window.__again + window.__againErr; await new Promise((r) => setTimeout(r, 500)); return window.__again + window.__againErr - a; })()");
    info("662 fullscreen ping-pong: the page's fullscreen requests at our toggles [granted, refused], then in 500 ms more", JSON.stringify({ counts, later }));
    check("662 fullscreen ping-pong: bounded (no endless loop)", later === 0, JSON.stringify({ counts, later }));
    const icon = (await p.overlay()).find((h) => h.icons.length > 0)?.icons[0];
    if (icon) {
      const px = await p.pixel(Math.round(icon.x), Math.round(icon.y));
      info("662 fullscreen ping-pong: what the user sees at the icon at the end (green = the page's element)", JSON.stringify(px));
    }
    await p.page("document.exitFullscreen().catch(() => {})");
    await p.close();
  }
  // (b) The page shows its popover (green, pointer-events:none, over the icon) again at every toggle of ours.
  // Step 6.16 (D113/700): once the limit denied a raise the guard refuses clicks and keys, and the refused click
  // raises the host once. (b1): the page keeps answering, every click is refused. (b2): the page stops after the
  // loop, the refused click puts the host back on top and the next click works.
  for (const stops of [false, true]) {
    const tag = stops ? "700 popover ping-pong, then the page stops" : "700 popover ping-pong, the page keeps answering";
    const p = await open("/classic-form.html");
    const icon = (await hostWith(p, (h) => h.icons.length > 0)).icons[0];
    await p.page(`(() => {
      const d = document.createElement("div"); d.id = "pp"; d.setAttribute("popover", "manual");
      d.style.cssText = "margin:0;inset:auto;position:fixed;left:${icon.x - 40}px;top:${icon.y - 20}px;width:80px;height:40px;background:#0f0;border:0;pointer-events:none";
      document.body.appendChild(d);
      window.__pp = 0; window.__ppOn = true;
      ${HOST}.addEventListener("toggle", (e) => { if (window.__ppOn && e.newState === "open") { window.__pp++; d.hidePopover(); d.showPopover(); } });
      d.showPopover();
      return true;
    })()`);
    await sleep(1500);
    const n = await p.page("window.__pp");
    const later = await p.page("(async () => { const a = window.__pp; await new Promise((r) => setTimeout(r, 500)); return window.__pp - a; })()");
    check(`${tag}: at most 10 raises of ours a second, then the loop stops`, n >= 1 && n <= 11 && later === 0, JSON.stringify({ n, later }));
    const px = await p.pixel(Math.round(icon.x), Math.round(icon.y));
    check(`${tag}: the page's popover is above the icon (green)`, isGreen(px), JSON.stringify(px));
    if (stops) await p.page("(() => { window.__ppOn = false; return true; })()");
    const before = await p.page("window.__pp");
    // First click through the decoy: refused (no menu, nothing asked of the background), and the host raised once.
    const clicked = await within(5000, p.mouse(icon.x, icon.y).then(() => true), false);
    await sleep(500);
    check(`${tag}: the click is delivered (no endless loop)`, clicked);
    const menu = clicked ? await within(5000, p.overlay().then((o) => o.some(withMenu)), "no answer") : "click not delivered in 5 s";
    check(`${tag}: the click through the page's popover (pointer-events:none) is refused: no menu (S2 closed)`, menu === false, String(menu));
    if (calls) check(`${tag}: ... and nothing is asked of the background`, LOGINS(await calls(p)) === 0, JSON.stringify(LOGINS(await calls(p))));
    const answered = (await p.page("window.__pp")) - before;
    const px2 = await p.pixel(Math.round(icon.x), Math.round(icon.y));
    if (stops) {
      check(`${tag}: the refused click raised the host: the icon is drawn above the page's popover`, !isGreen(px2), JSON.stringify(px2));
      await p.mouse(icon.x, icon.y);
      check(`${tag}: the next click (host back on top) opens the menu`, await hostWith(p, withMenu), "no menu");
      if (calls) check(`${tag}: ... and asks the background for the logins`, LOGINS(await calls(p)) >= 1, JSON.stringify(LOGINS(await calls(p))));
    } else {
      info(`${tag}: the page's answers to the raise of the refused click, and the colour at the icon after it`, JSON.stringify({ answered, px: px2 }));
      check(`${tag}: the page answered the raise and is above again (green)`, answered >= 1 && answered <= 11 && isGreen(px2), JSON.stringify({ answered, px: px2 }));
      await sleep(300);
      const again = await within(5000, p.mouse(icon.x, icon.y).then(() => true), false);
      await sleep(500);
      const menu2 = again ? await within(5000, p.overlay().then((o) => o.some(withMenu)), "no answer") : "click not delivered in 5 s";
      check(`${tag}: a second click is refused too (no menu)`, menu2 === false, String(menu2));
      if (calls) check(`${tag}: ... and still nothing is asked of the background`, LOGINS(await calls(p)) === 0, JSON.stringify(LOGINS(await calls(p))));
      const late = await p.page("(async () => { const a = window.__pp; await new Promise((r) => setTimeout(r, 500)); return window.__pp - a; })()");
      check(`${tag}: after the clicks the loop stops again`, late === 0, JSON.stringify({ late }));
    }
    await within(5000, p.close(), null);
  }
  void canned;
}
