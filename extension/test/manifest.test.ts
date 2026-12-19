// Step 6.8: the manifest of each browser, as build.mjs makes it (base.json + <browser>.json), keeps the
// surface the security review checked. A change here must go through a new review.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const read = (name: string) => JSON.parse(readFileSync(join(root, "manifest", name), "utf8")) as Record<string, any>;
const merged = (browser: string) => ({ ...read("base.json"), ...read(`${browser}.json`) });

for (const browser of ["firefox", "chrome", "edge", "safari"]) {
  test(`manifest (${browser}): minimal permissions, nothing exposed to pages, default CSP`, () => {
    const m = merged(browser);
    assert.equal(m.manifest_version, 3);
    assert.deepEqual([...m.permissions].sort(), ["activeTab", "nativeMessaging", "storage"]);
    for (const key of ["host_permissions", "optional_permissions", "optional_host_permissions"]) assert.equal(m[key], undefined, key);
    // No resource a page could load to learn the extension is installed, and no page or other extension may message it.
    assert.equal(m.web_accessible_resources, undefined);
    assert.equal(m.externally_connectable, undefined);
    // The browsers' default extension CSP (no remote or inline script, no eval) is not relaxed.
    assert.equal(m.content_security_policy, undefined);
    // Content scripts only on http(s) pages (and their about:blank frames); the background serves only the top frame.
    assert.equal(m.content_scripts.length, 3);
    for (const cs of m.content_scripts) assert.deepEqual(cs.matches, ["http://*/*", "https://*/*"]);
    assert.deepEqual(m.content_scripts[0].js, ["content.js"]);
    // Passkeys (step 7.3): the relay (isolated world) and the page script (main world), top frame only, before the
    // page's scripts (document_start), so that `navigator.credentials` is replaced before the page takes it.
    const [, relay, main] = m.content_scripts;
    assert.deepEqual(relay, { matches: ["http://*/*", "https://*/*"], js: ["passkey-relay.js"], run_at: "document_start" });
    assert.deepEqual(main, { matches: ["http://*/*", "https://*/*"], js: ["passkey-page.js"], run_at: "document_start", world: "MAIN" });
  });
}

test("manifest: Chrome and Edge carry the same public key (fixed id, D105/551); Firefox its add-on id", () => {
  const chrome = merged("chrome");
  const edge = merged("edge");
  assert.equal(typeof chrome.key, "string");
  assert.equal(chrome.key, edge.key);
  assert.doesNotMatch(JSON.stringify(chrome), /PRIVATE/);
  assert.equal(read("base.json").key, undefined);
  const firefox = merged("firefox");
  assert.equal(firefox.key, undefined);
  assert.equal(firefox.browser_specific_settings.gecko.id, "aegis@aegis.local");
  // Firefox's data consent: the extension sends nothing anywhere but the local app.
  assert.deepEqual(firefox.browser_specific_settings.gecko.data_collection_permissions, { required: ["none"] });
  // The data consent key exists from Firefox 140 (Android 142): an older minimum makes AMO warn at every upload.
  assert.equal(firefox.browser_specific_settings.gecko.strict_min_version, "140.0");
  assert.equal(firefox.browser_specific_settings.gecko_android.strict_min_version, "142.0");
});
