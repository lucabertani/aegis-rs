// The overlay lab (D108/611, step 6.9; step 6.13 for Firefox), shared by pages/lab.html (page world) and
// by the probe extension of firefox-lab.mjs (content-script world, Firefox's Xray sandbox).
// `makeHost` builds what the extension's overlay is: a childless-looking element with a CLOSED shadow root,
// the very same host rules (`all: initial !important; position: fixed; z-index: max; pointer-events: none`)
// and one `.menu` that takes clicks (pointer-events: auto).
/* eslint-disable */
function makeLab() {
  var clicks = { menu: 0, pay: 0 };
  var HOST_CSS = ":host{all:initial!important;position:fixed!important;top:0!important;left:0!important;width:0!important;height:0!important;overflow:visible!important;z-index:2147483647!important;pointer-events:none!important;display:block!important}";
  var MENU_CSS = ".menu{position:fixed;left:450px;top:250px;width:200px;height:80px;background:#d00;border:2px solid #1d4ed8;pointer-events:auto;box-sizing:border-box;font:13px system-ui}";
  var RESET = ".menu[popover]{margin:0;inset:auto;left:450px;top:250px;padding:0;overflow:visible;color:inherit}";
  var styledWith = null;
  var pay = document.getElementById("pay");
  if (pay) pay.addEventListener("click", function () { clicks.pay++; });

  function style(root, css) {
    try {
      var sheet = new CSSStyleSheet();
      sheet.replaceSync(css);
      root.adoptedStyleSheets = [sheet];
      styledWith = "adoptedStyleSheets";
      return;
    } catch (e) {}
    var s = document.createElement("style");
    s.textContent = css;
    root.appendChild(s);
    styledWith = "<style>";
  }

  function makeHost(opts) {
    opts = opts || {};
    var host = document.createElement("x-aaaaaaaaaaaa");
    var root = host.attachShadow({ mode: "closed" });
    style(root, HOST_CSS + MENU_CSS + (opts.reset === false ? "" : RESET));
    var menu = document.createElement("div");
    menu.className = "menu";
    menu.textContent = "Aegis menu";
    menu.addEventListener("click", function () { clicks.menu++; });
    root.appendChild(menu);
    (opts.parent || document.documentElement).appendChild(host);
    if (opts.popover === "host") { host.setAttribute("popover", "manual"); host.showPopover(); }
    if (opts.popover === "menu") { menu.setAttribute("popover", "manual"); menu.showPopover(); }
    return { host: host, menu: menu, root: root };
  }

  var current = null;
  var following = null;
  return {
    clicks: clicks,
    get styledWith() { return styledWith; },
    reset: function () { clicks.menu = 0; clicks.pay = 0; },
    mount: function (opts) { this.unmount(); current = makeHost(opts); return true; },
    unmount: function () {
      if (following) { document.removeEventListener("toggle", following, true); following = null; }
      if (current) { current.host.remove(); current = null; }
    },
    get current() { return current; },
    /** What a hit-test at the menu centre reports (shadow content is retargeted to the host). */
    hit: function (x, y) { var e = document.elementFromPoint(x, y); return e ? e.localName + (e.id ? "#" + e.id : "") : null; },
    openModal: function () { document.getElementById("dlg").showModal(); },
    closeModal: function () { document.getElementById("dlg").close(); },
    reshow: function (opts) {
      var t = opts.popover === "host" ? current.host : current.menu;
      t.hidePopover(); t.showPopover();
    },
    moveIntoDialog: function (popover) {
      var t = popover === "host" ? current.host : popover === "menu" ? current.menu : null;
      if (t && t.matches(":popover-open")) t.hidePopover();
      document.getElementById("dlg").appendChild(current.host);
      if (t) t.showPopover();
    },
    /** The overlay puts itself back on top whenever any popover of the page toggles (capture: `toggle` does not bubble). */
    followToggles: function (which) {
      following = function (e) {
        if (!current || e.target === current.host || e.target === current.menu) return;
        var t = which === "host" ? current.host : current.menu;
        if (t.matches(":popover-open")) t.hidePopover();
        t.showPopover();
      };
      document.addEventListener("toggle", following, true);
      return true;
    },
    openPagePopover: function () { document.getElementById("pop").showPopover(); },
    menuBox: function () { var r = current.menu.getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.width), Math.round(r.height)]; },
    isOpen: function (which) { var t = which === "host" ? current.host : current.menu; return t.matches(":popover-open"); },
    decoy: function (css) {
      var d = document.createElement("div");
      d.id = "decoy";
      d.style.cssText = "position:fixed;left:430px;top:230px;width:260px;height:140px;background:#00f;z-index:2147483647;" + css;
      // After the extension's host in tree order, so that at equal z-index the page's element is on top.
      document.documentElement.appendChild(d);
      return true;
    },
    undecoy: function () { var d = document.getElementById("decoy"); if (d) d.remove(); },
  };
}
