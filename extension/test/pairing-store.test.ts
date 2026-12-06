// Step 6.10 (D108/614): the pairing key in the IndexedDB of the extension's origin, moved there from
// `storage.local`, without ever being lost on the way.

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { toBase64, toHex } from "../src/bytes.ts";
import { Connection } from "../src/native.ts";
import { DB_NAME, PAIRING_KEY, STORE, indexedDbStore, pairingStorage } from "../src/pairing-store.ts";
import { FakeApp } from "./fake-app.ts";
import { FakeArea, FakeIdb } from "./fake-idb.ts";

const src = join(dirname(fileURLToPath(import.meta.url)), "..", "src");

const ID = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
const KEY = new Uint8Array(32).map((_, i) => i + 1);
const OTHER = new Uint8Array(32).map((_, i) => 200 - i);
const stored = (id: Uint8Array, key: Uint8Array) => ({ id: toHex(id), key: toBase64(key) });

function setup() {
  const idb = new FakeIdb();
  const area = new FakeArea();
  const storage = () => pairingStorage(indexedDbStore(idb.asFactory()), area);
  const inDb = () => idb.peek(DB_NAME, STORE, PAIRING_KEY);
  return { idb, area, storage, inDb };
}

test("a new pairing goes to IndexedDB only, and comes back from there", async () => {
  const { area, storage, inDb } = setup();
  const s = storage();
  assert.equal(await s.load(), null);
  await s.save({ id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.deepEqual(area.data, {}, "nothing in storage.local");
  assert.deepEqual(await storage().load(), { id: ID, key: KEY }, "a new background (a restart) reads it");
  await s.clear();
  assert.equal(inDb(), undefined);
  assert.equal(await storage().load(), null);
});

test("migration: the key of storage.local moves to IndexedDB once, then leaves storage.local", async () => {
  const { area, storage, inDb } = setup();
  area.data[PAIRING_KEY] = stored(ID, KEY);
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.equal(PAIRING_KEY in area.data, false, "removed from storage.local after the write");
  assert.deepEqual(await storage().load(), { id: ID, key: KEY }, "and still there on the next start");
});

test("migration with IndexedDB out of reach: the old copy keeps working and stays, the next start moves it", async () => {
  const { idb, area, storage, inDb } = setup();
  area.data[PAIRING_KEY] = stored(ID, KEY);
  idb.failOpen = true;
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.ok(PAIRING_KEY in area.data, "not removed: it is the only copy");
  idb.failOpen = false;
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.equal(PAIRING_KEY in area.data, false);
});

test("migration whose write fails: nothing is committed, the old copy stays; the same store retries", async () => {
  const { idb, area, storage, inDb } = setup();
  area.data[PAIRING_KEY] = stored(ID, KEY);
  const s = storage();
  idb.failWrites = true;
  assert.deepEqual(await s.load(), { id: ID, key: KEY });
  assert.equal(inDb(), undefined);
  assert.ok(PAIRING_KEY in area.data);
  idb.failWrites = false;
  assert.deepEqual(await s.load(), { id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.equal(PAIRING_KEY in area.data, false);
});

test("migration whose removal fails: the key is in both places, the next load removes the old one", async () => {
  const { area, storage, inDb } = setup();
  area.data[PAIRING_KEY] = stored(ID, KEY);
  area.failRemove = true;
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.ok(PAIRING_KEY in area.data);
  area.failRemove = false;
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.equal(PAIRING_KEY in area.data, false);
});

test("two background startups at once: both get the same key, written once, and storage.local is emptied", async () => {
  const { area, storage, inDb } = setup();
  area.data[PAIRING_KEY] = stored(ID, KEY);
  const [a, b, c] = await Promise.all([storage().load(), storage().load(), storage().load()]);
  assert.deepEqual(a, { id: ID, key: KEY });
  assert.deepEqual(b, a);
  assert.deepEqual(c, a);
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.equal(PAIRING_KEY in area.data, false);
});

test("a key already in IndexedDB wins over an old copy in storage.local, which is removed", async () => {
  const { idb, area, storage, inDb } = setup();
  await storage().save({ id: ID, key: KEY });
  area.data[PAIRING_KEY] = stored(ID, OTHER);
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.equal(PAIRING_KEY in area.data, false);
  // The same inside the migration's transaction: a valid record is kept, not overwritten.
  const store = indexedDbStore(idb.asFactory());
  assert.deepEqual(await store.putUnlessValid(stored(ID, OTHER), () => true), stored(ID, KEY));
  assert.deepEqual(inDb(), stored(ID, KEY));
});

test("a damaged record is replaced by the migration; damaged copies everywhere read as no pairing", async () => {
  const { idb, area, storage, inDb } = setup();
  await indexedDbStore(idb.asFactory()).put({ id: "zz", key: "short" });
  area.data[PAIRING_KEY] = stored(ID, KEY);
  assert.deepEqual(await storage().load(), { id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));
  const other = setup();
  other.area.data[PAIRING_KEY] = { id: "nothex", key: 1 };
  assert.equal(await other.storage().load(), null);
});

test("clear removes the old copy first: a failure there leaves the new copy, so the key never comes back", async () => {
  const { area, storage, inDb } = setup();
  const s = storage();
  await s.save({ id: ID, key: KEY });
  area.data[PAIRING_KEY] = stored(ID, KEY);
  area.failRemove = true;
  await assert.rejects(s.clear());
  area.failRemove = false;
  await s.clear();
  assert.equal(inDb(), undefined);
  assert.deepEqual(area.data, {});
  assert.equal(await storage().load(), null);
});

test("an existing association keeps working after the update: no new approval, the key moved", async () => {
  const { area, storage, inDb } = setup();
  const pairings = new Map([[toHex(ID), KEY]]);
  area.data[PAIRING_KEY] = stored(ID, KEY);
  let asked = 0;
  const app = new FakeApp({ pairings, approve: () => (asked++, true) });
  const c = await Connection.open({ connect: () => app, storage: storage(), browser: "firefox", extension: "0.1.0", pairingName: "Firefox", handshakeTimeoutMs: 1000 });
  c.close();
  assert.equal(asked, 0, "the old key opened the session");
  assert.deepEqual(inDb(), stored(ID, KEY));
  assert.deepEqual(area.data, {});
});

/** The modules a bundle entry pulls in, by following the relative imports. */
async function imports(entry: string): Promise<Map<string, string>> {
  const seen = new Map<string, string>();
  const visit = async (file: string): Promise<void> => {
    if (seen.has(file)) return;
    const text = await readFile(file, "utf8");
    seen.set(file, text);
    for (const m of text.matchAll(/^\s*import\s+(?:type\s+)?[^;]*?from\s+"(\.[^"]+)"/gm)) {
      if (/^\s*import\s+type\s/.test(m[0])) continue; // erased at build time
      await visit(resolve(dirname(file), m[1]!));
    }
  };
  await visit(join(src, entry));
  return seen;
}

test("the content script's bundle has no way to the key: no pairing store, no storage.local, no IndexedDB, and no popup strings", async () => {
  const files = await imports("content.ts");
  assert.ok(files.size > 3, "the import graph was followed");
  for (const [file, text] of files) {
    const code = text.replace(/\/\/.*$/gm, "").replace(/\/\*[\s\S]*?\*\//g, "");
    assert.doesNotMatch(code, /pairing-store|storage\.local|indexedDB|popup-strings/, file);
  }
  // And the only reference to storage.local left in the extension is the migration's legacy area.
  const background = await readFile(join(src, "background.ts"), "utf8");
  assert.match(background, /pairingStorage\(indexedDbStore\(indexedDB\), chrome\.storage\.local\)/);
});

test("EXT-B02: transient IDB error without a legacy copy propagates instead of returning null or overwriting pairing", async () => {
  const { idb, storage, inDb } = setup();
  const s = storage();
  await s.save({ id: ID, key: KEY });
  assert.deepEqual(inDb(), stored(ID, KEY));

  // Transient read failure on an already-migrated browser (no legacy copy in storage.local).
  idb.failReads = true;
  await assert.rejects(s.load(), /request failed/);

  // Connection.open must fail rather than treating the error as "never paired" and overwriting the stored pairing.
  let asked = 0;
  const app = new FakeApp({ approve: () => (asked++, true) });
  await assert.rejects(
    Connection.open({ connect: () => app, storage: s, browser: "firefox", extension: "0.1.0", pairingName: "Firefox", handshakeTimeoutMs: 1000 }),
  );
  assert.equal(asked, 0, "never started a fresh association on transient IDB error");
  assert.deepEqual(inDb(), stored(ID, KEY), "existing pairing preserved");

  // Once the transient failure passes, the stored pairing loads again cleanly.
  idb.failReads = false;
  assert.deepEqual(await s.load(), { id: ID, key: KEY });
});

test("EXT-B02: db.onclose and InvalidStateError recover transparently on a fresh handle, and stores share one opener", async () => {
  const idb = new FakeIdb();
  const factory = idb.asFactory();
  const pairingKeyStore = indexedDbStore(factory, PAIRING_KEY);
  const neverKeyStore = indexedDbStore(factory, "never-sites");

  await pairingKeyStore.put(stored(ID, KEY));
  await neverKeyStore.put(["example.test"]);
  assert.equal(idb.opens, 1, "pairingStore and never share a single IndexedDB opener");

  // Browser fires onclose: cached handle resets and next call reopens cleanly.
  idb.lastDb!.simulateBrowserClose(true);
  assert.deepEqual(await pairingKeyStore.get(), stored(ID, KEY));
  assert.equal(idb.opens, 2, "reopened after onclose");

  // Handle closed WITHOUT firing onclose yet: db.transaction throws InvalidStateError and retries once transparently.
  idb.lastDb!.simulateBrowserClose(false);
  assert.deepEqual(await pairingKeyStore.get(), stored(ID, KEY));
  assert.equal(idb.opens, 3, "retried once after InvalidStateError");
  assert.deepEqual(await neverKeyStore.get(), ["example.test"]);
  assert.equal(idb.opens, 3, "shared reopened handle reused by never store too");
});
