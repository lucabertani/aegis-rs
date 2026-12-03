// Step 6.17 (D113/671, 701) in a real browser: (a) the page's element in fullscreen takes the host inside it and only
// the icons of the fields there are drawn (they work: the host is no longer inert); (b) an element that cannot hold
// the host (<video>): no overlay until the page leaves fullscreen; (c) fullscreen and a modal dialog together;
// (d) the fill asked by the popup without a field with the focus takes the group inside the dialog / the fullscreen
// element. Shared by check.mjs (Chrome, Edge: CDP) and firefox-check.mjs (Firefox: WebDriver BiDi), like
// checks-615.mjs. `calls(p)` (Chrome and Edge) lists what the content script asked of the (canned) background;
// `fillFromPopup(p)` (Chrome and Edge only) sends `aegis.fill` to the page from the extension's background, as the
// popup does, and resolves the page's answer. The fullscreen is asked from a trusted click on a button of the page.

import { sleep } from "./lib.mjs";

async function until(fn, ms = 3000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > end) return v;
    await sleep(60);
  }
}
const withMenu = (h) => h.menu !== null && h.menu !== undefined;
const HOST = `[...document.querySelectorAll("*")].find((x) => /^x-[0-9a-f]{12}$/.test(x.localName))`;
const PARENT = `(() => { const h = ${HOST}; const p = h && h.parentNode; return !p ? null : p === document.documentElement ? "html" : p.id || p.localName; })()`;
const LOGINS = (calls) => calls.filter((m) => m.kind === "aegis.logins").length;
const icons = async (p) => (await p.overlay()).flatMap((h) => h.icons);
const iconsAre = async (p, n, ms = 3000) => Boolean(await until(async () => (await icons(p)).length === n, ms));
const field = (id) => `(() => { const r = document.getElementById("${id}").getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()`;
const filled = (p, id) => p.page(`document.getElementById("${id}").value !== ""`);

/**
 * A button that asks fullscreen for the element `target` (an expression) when clicked, in `container` (an expression;
 * inside the open dialog when there is one: the rest of the page is inert), then a trusted click on it. `call` is
 * the method (the prefixed one in Chrome and Edge). Resolves whether the page went fullscreen.
 */
async function fullscreen(p, target, { container = "document.documentElement", call = "requestFullscreen", prefixed = false } = {}) {
  await p.page(`(() => {
    document.getElementById("fsbtn")?.remove();
    const b = document.createElement("button"); b.id = "fsbtn"; b.textContent = "fs";
    b.style.cssText = "position:fixed;left:0;top:0;width:60px;height:30px;z-index:2147483647";
    b.onclick = () => { try { const r = (${target}).${call}(); if (r && r.catch) r.catch((e) => { window.__fsErr = String(e); }); } catch (e) { window.__fsErr = String(e); } };
    (${container}).appendChild(b);
    return true;
  })()`);
  await p.mouse(30, 15);
  const prop = prefixed ? "webkitFullscreenElement" : "fullscreenElement";
  return Boolean(await until(() => p.page(`!!document.${prop}`), 3000));
}
const leave = async (p) => {
  await p.page("(document.exitFullscreen ? document.exitFullscreen() : Promise.resolve()).catch(() => {})");
  await until(() => p.page("!document.fullscreenElement"), 3000);
};

export async function checks617({ open, check, info, canned, calls = null, fillFromPopup = null }) {
  void canned;
  // (a) A div with a login of its own goes fullscreen (the unprefixed call, then the prefixed one of Chrome and Edge).
  for (const prefixed of [false, true]) {
    const tag = prefixed ? "701 webkitRequestFullscreen() of a <div>" : "701 fullscreen of a <div>";
    const p = await open("/check/fullscreen.html");
    if (prefixed && !(await p.page("typeof document.documentElement.webkitRequestFullscreen === 'function'"))) {
      info(`${tag}`, "not in this browser");
      await p.close();
      continue;
    }
    check(`${tag}: before: 4 icons, the host under <html>`, (await iconsAre(p, 4)) && (await p.page(PARENT)) === "html", await p.page(PARENT));
    const fs = await fullscreen(p, 'document.getElementById("player")', prefixed ? { call: "webkitRequestFullscreen", prefixed: true } : {});
    check(`${tag}: the page went fullscreen (trusted click)`, fs, await p.page("window.__fsErr"));
    check(`${tag}: the host moved inside the fullscreen element`, await until(async () => (await p.page(PARENT)) === "player"), await p.page(PARENT));
    check(`${tag}: ... and it is open in the top layer`, await p.page(`${HOST}.matches(":popover-open")`));
    check(`${tag}: only the 2 icons of the fields inside the element are drawn`, await iconsAre(p, 2), String((await icons(p)).length));
    const [l, t, r, bt] = await p.page(`(() => { const r = document.getElementById("player").getBoundingClientRect(); return [r.left, r.top, r.right, r.bottom]; })()`);
    const now = await icons(p);
    check(`${tag}: ... and they are inside the element on the screen`, now.length > 0 && now.every((i) => i.x >= l && i.x <= r && i.y >= t && i.y <= bt), JSON.stringify({ now, box: [l, t, r, bt] }));
    if (now[0]) {
      const hit = await p.page(`(() => { const e = document.elementFromPoint(${now[0].x}, ${now[0].y}); return e ? e.localName : null; })()`);
      check(`${tag}: hit-testing at the icon finds the host (no longer inert: question 701)`, /^x-/.test(hit ?? ""), hit);
      await p.mouse(now[0].x, now[0].y);
      check(`${tag}: a click on the icon opens the menu`, await until(async () => (await p.overlay()).some(withMenu)), "no menu");
      if (calls) check(`${tag}: ... and asks the background for the logins`, LOGINS(await calls(p)) >= 1, JSON.stringify((await calls(p)).map((m) => m.kind)));
    }
    await p.page(`document.${prefixed ? "webkitExitFullscreen" : "exitFullscreen"}()`).catch(() => {});
    await until(() => p.page("!document.fullscreenElement"), 3000);
    check(`${tag}: leaving fullscreen: the host is back under <html>`, await until(async () => (await p.page(PARENT)) === "html"), await p.page(PARENT));
    check(`${tag}: ... on top, with the 4 icons again`, (await p.page(`${HOST}.matches(":popover-open")`)) && (await iconsAre(p, 4)));
    await p.close();
  }
  // (b) A <video> goes fullscreen: it cannot hold the host, so nothing of ours is drawn until the page leaves it.
  {
    const p = await open("/check/fullscreen.html");
    await iconsAre(p, 4);
    const fs = await fullscreen(p, 'document.getElementById("vid")');
    check("701 fullscreen of a <video>: the page went fullscreen (trusted click)", fs, await p.page("window.__fsErr"));
    await sleep(400);
    check("701 fullscreen of a <video>: no icon is drawn", await iconsAre(p, 0), String((await icons(p)).length));
    check("701 fullscreen of a <video>: our host is closed (nothing of ours above the video)", !(await p.page(`${HOST}.matches(":popover-open")`)));
    await p.mouse(400, 300);
    await sleep(300);
    check("701 fullscreen of a <video>: a click in the middle of the screen does nothing", !(await p.overlay()).some(withMenu));
    await leave(p);
    check("701 leaving fullscreen: the host is open again, under <html>", await until(async () => (await p.page(`${HOST}.matches(":popover-open")`)) && (await p.page(PARENT)) === "html"));
    check("701 leaving fullscreen: the 4 icons are back", await iconsAre(p, 4));
    await p.close();
  }
  // (b2) Step 6.19 (D116/742): a shadow host in fullscreen is a non-container when its root is closed or has no default slot.
  for (const [id, what] of [["closedhost", "a shadow host with a CLOSED root"], ["namedhost", "a shadow host with an open root and a named slot only"]]) {
    const p = await open("/check/fullscreen.html");
    await iconsAre(p, 4);
    const fs = await fullscreen(p, `document.getElementById("${id}")`);
    check(`742 fullscreen of ${what}: the page went fullscreen (trusted click)`, fs, await p.page("window.__fsErr"));
    await sleep(400);
    check(`742 fullscreen of ${what}: no icon is drawn`, await iconsAre(p, 0), String((await icons(p)).length));
    check(`742 fullscreen of ${what}: our host is closed and not inside it`, !(await p.page(`${HOST}.matches(":popover-open")`)) && (await p.page(PARENT)) !== id, await p.page(PARENT));
    await p.mouse(400, 300);
    await sleep(300);
    check(`742 fullscreen of ${what}: a click in the middle of the screen does nothing`, !(await p.overlay()).some(withMenu));
    await leave(p);
    check(`742 leaving fullscreen (${what}): the host is open again, under <html>`, await until(async () => (await p.page(`${HOST}.matches(":popover-open")`)) && (await p.page(PARENT)) === "html"));
    check(`742 leaving fullscreen (${what}): the 4 icons are back`, await iconsAre(p, 4));
    await p.close();
  }
  // (c) Fullscreen and a modal dialog open together. The dialog wins unless the fullscreen element is inside it (question 740).
  {
    const p = await open("/check/fullscreen.html");
    await iconsAre(p, 4);
    await p.page('document.getElementById("dlg").showModal()');
    check("740 modal dialog open: the host is inside it, 4 icons (its fields)", (await until(async () => (await p.page(PARENT)) === "dlg")) && (await iconsAre(p, 4)), await p.page(PARENT));
    // (c1) an element outside the dialog goes fullscreen (the button is in the dialog: the rest is inert).
    const fs = await fullscreen(p, 'document.getElementById("player")', { container: 'document.getElementById("dlg")' });
    check("740 fullscreen of an element outside the open dialog: the page went fullscreen", fs, await p.page("window.__fsErr"));
    await sleep(400);
    const parent = await p.page(PARENT);
    info("740 fullscreen of an element outside the open dialog: the host's parent, its icons, whether the dialog's icon takes a click", `${parent}, ${(await icons(p)).length} icons`);
    check("740 ... the host stays in the dialog (the dialog wins)", parent === "dlg", parent);
    const ic = (await icons(p))[0];
    if (ic) {
      const hit = await p.page(`(() => { const e = document.elementFromPoint(${ic.x}, ${ic.y}); return e ? e.localName : null; })()`);
      info("740 ... hit-testing at its icon", hit);
      await p.mouse(ic.x, ic.y);
      info("740 ... a click on its icon opens the menu", String(Boolean(await until(async () => (await p.overlay()).some(withMenu), 1500))));
    }
    await leave(p);
    // (c2) an element inside the dialog goes fullscreen.
    await p.page(`(() => { document.getElementById("dlg").open || document.getElementById("dlg").showModal(); return true; })()`);
    await sleep(300);
    const fs2 = await fullscreen(p, 'document.getElementById("dlgplayer")', { container: 'document.getElementById("dlg")' });
    check("701 fullscreen of an element inside the open dialog: the page went fullscreen", fs2, await p.page("window.__fsErr"));
    check("701 ... the host moved inside that element", await until(async () => (await p.page(PARENT)) === "dlgplayer"), await p.page(PARENT));
    check("701 ... only the 2 icons of its fields are drawn", await iconsAre(p, 2), String((await icons(p)).length));
    const ic2 = (await icons(p))[0];
    if (ic2) {
      await p.mouse(ic2.x, ic2.y);
      check("701 ... a click on its icon opens the menu", await until(async () => (await p.overlay()).some(withMenu)), "no menu");
    }
    await leave(p);
    check("701 leaving fullscreen: the host is back in the dialog, 4 icons", (await until(async () => (await p.page(PARENT)) === "dlg")) && (await iconsAre(p, 4)), await p.page(PARENT));
    // (d1) the fill asked by the popup, the dialog open, nothing focused: the dialog's fields, not the page's first group.
    if (fillFromPopup) {
      await p.page("document.activeElement && document.activeElement.blur(); true");
      const reply = await fillFromPopup(p);
      check("671 popup fill with a modal dialog open and no field focused: answered ok", reply?.state === "ok", JSON.stringify(reply));
      check("671 ... the dialog's group is filled", (await filled(p, "u3")) && (await filled(p, "p3")), "not filled");
      check("671 ... the page's first group (inert behind the dialog) is not", !(await filled(p, "u")) && !(await filled(p, "p")) && !(await filled(p, "u2")), "filled");
    } else info("671 popup fill", "not run in this browser (no way to send aegis.fill to the page here)");
    await p.close();
  }
  // (d2) The fill asked by the popup while an element is in fullscreen: the fields inside it.
  if (fillFromPopup) {
    const p = await open("/check/fullscreen.html");
    await iconsAre(p, 4);
    const fs = await fullscreen(p, 'document.getElementById("player")');
    check("671 fullscreen of a <div>: the page went fullscreen", fs, await p.page("window.__fsErr"));
    await sleep(400);
    await p.page("document.activeElement && document.activeElement.blur(); true");
    const reply = await fillFromPopup(p);
    check("671 popup fill during fullscreen: answered ok", reply?.state === "ok", JSON.stringify(reply));
    check("671 ... the fields inside the fullscreen element are filled, the first group of the page is not", (await filled(p, "u2")) && (await filled(p, "p2")) && !(await filled(p, "u")), "wrong group");
    await leave(p);
    await p.close();
  }
  void field;
}
