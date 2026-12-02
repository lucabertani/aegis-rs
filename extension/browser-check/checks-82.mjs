// Step 8.2 in a real browser: the icon files the manifest names load as images, and the "Never for this site"
// list (D102/533) is reachable only through the toolbar popup. The popup logic itself is in the
// jsdom tests (test/never.test.ts); CDP cannot open the real popup, only the page in a tab.

const SEED = `new Promise((resolve, reject) => {
  const open = indexedDB.open("aegis", 1);
  open.onupgradeneeded = () => { if (!open.result.objectStoreNames.contains("secrets")) open.result.createObjectStore("secrets"); };
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const tx = open.result.transaction("secrets", "readwrite");
    tx.objectStore("secrets").put(["shop.test", "example.test:8443"], "never-sites");
    tx.oncomplete = () => resolve(true);
    tx.onerror = () => reject(tx.error);
  };
})`;

const STORED = `new Promise((resolve, reject) => {
  const open = indexedDB.open("aegis", 1);
  open.onerror = () => reject(open.error);
  open.onsuccess = () => {
    const get = open.result.transaction("secrets").objectStore("secrets").get("never-sites");
    get.onsuccess = () => resolve(JSON.stringify(get.result ?? null));
  };
})`;

export async function iconAndNeverChecks({ openPopup, url, check }) {
  const p = await openPopup();
  // The icons the manifest names are real PNGs of the right size.
  const sizes = await p.page(`Promise.all([16, 32, 48, 96, 128].map((n) => new Promise((resolve) => {
    const img = new Image();
    img.onload = () => resolve(img.naturalWidth + "x" + img.naturalHeight);
    img.onerror = () => resolve("error");
    img.src = "icons/icon-" + n + ".png";
  })))`);
  check("the icons load as PNGs of 16, 32, 48, 96 and 128 pixels", sizes.join(",") === "16x16,32x32,48x48,96x96,128x128", sizes.join(","));
  const manifest = await p.page("JSON.stringify(chrome.runtime.getManifest())");
  const m = JSON.parse(manifest);
  check("the manifest names the icons for the toolbar and the extension pages", m.icons?.["128"] === "icons/icon-128.png" && m.action?.default_icon?.["16"] === "icons/icon-16.png", manifest.slice(0, 200));

  // The popup requests come only from the toolbar popup. This page is the same file opened in a TAB (CDP cannot open the
  // real popup): the browser gives its messages a `sender.tab`, and the background must refuse them, for the list too.
  await p.page(SEED);
  const reply = await p.page(`chrome.runtime.sendMessage({ kind: "aegis.popup.never_remove", site: "shop.test" }).then((r) => JSON.stringify(r), (e) => "err " + e.message)`);
  check("a removal asked from an extension page in a tab (sender.tab) is refused", reply === "null", reply);
  check("...and the list in the extension's IndexedDB is untouched", (await p.page(STORED)) === '["shop.test","example.test:8443"]', await p.page(STORED));
  await p.page(`new Promise((resolve) => { const open = indexedDB.open("aegis", 1); open.onsuccess = () => { const tx = open.result.transaction("secrets", "readwrite"); tx.objectStore("secrets").delete("never-sites"); tx.oncomplete = () => resolve(true); }; })`);
  check("popup page has no console error", !p.console.some((m) => m.startsWith("EXC")), p.console.join(" | "));
  await p.close();
}
