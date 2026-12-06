// Where the pairing (association) key lives (step 6.10, D108/614): the IndexedDB of the extension's
// own origin (`moz-extension://…` / `chrome-extension://…`), no longer `storage.local`.
//
// Why IndexedDB: `storage.local` is an extension API that content scripts can call too, so a page whose
// renderer is compromised could read the key through the content script's `chrome.storage`. IndexedDB
// is a web storage bound to the ORIGIN of the context that opens it: a content script runs in the
// page's origin, and its `indexedDB` is the page's own database, never the extension's. Only the
// contexts that run in the extension's origin (the background, the popup, other extension pages) reach
// the database opened here; in Chrome and Edge the browser process checks that origin against the
// process asking, so a page's renderer cannot open it at all.
//
// Migration from `storage.local` (where versions up to step 6.8 kept it, docs/protocol.md §4.1): on load,
// a key found only there is written here in one transaction that keeps a key already present (so two
// background startups at the same time end with the same key), and only after that transaction has
// committed is it removed from `storage.local`. Every step can fail without losing the key:
//   - IndexedDB cannot be opened or read: the key is read from `storage.local` and left there; the next
//     load tries again;
//   - the write fails: the same;
//   - the removal fails: the key is in both places; the next load finds it here and removes it again.

import { fromBase64, fromHex, toBase64, toHex } from "./bytes.ts";
import { KEY_LEN } from "./crypto.ts";
import type { Pairing, PairingStorage } from "./native.ts";

/** The name of the old `storage.local` item, and of the record here. */
export const PAIRING_KEY = "pairing";
export const DB_NAME = "aegis";
export const DB_VERSION = 1;
export const STORE = "secrets";

/** One record, kept by the background: the stored form of the pairing. */
export interface KeyStore {
  get(): Promise<unknown>;
  /** Writes `value` unless a record that `valid` accepts is already there; resolves with the record kept, once committed. */
  putUnlessValid(value: unknown, valid: (stored: unknown) => boolean): Promise<unknown>;
  put(value: unknown): Promise<void>;
  delete(): Promise<void>;
}

/** The part of `storage.local` the migration reads and empties. */
export interface LegacyArea {
  get(key: string): Promise<Record<string, unknown>>;
  remove(key: string): Promise<void>;
}

/** The stored form: id in hex, key in base64 (the same as in `storage.local` before). */
function encode(pairing: Pairing): { id: string; key: string } {
  return { id: toHex(pairing.id), key: toBase64(pairing.key) };
}

function decode(stored: unknown): Pairing | null {
  if (typeof stored !== "object" || stored === null) return null;
  const { id, key } = stored as { id?: unknown; key?: unknown };
  const idBytes = typeof id === "string" ? fromHex(id) : null;
  const keyBytes = typeof key === "string" ? fromBase64(key) : null;
  return idBytes && idBytes.length > 0 && keyBytes && keyBytes.length === KEY_LEN ? { id: idBytes, key: keyBytes } : null;
}

const isValid = (stored: unknown): boolean => decode(stored) !== null;

/** The pairing in `store`, moved there from `legacy` (`storage.local`) the first time. */
export function pairingStorage(store: KeyStore, legacy: LegacyArea): PairingStorage {
  const readLegacy = async (): Promise<Pairing | null> => {
    try {
      return decode((await legacy.get(PAIRING_KEY))[PAIRING_KEY]);
    } catch {
      return null;
    }
  };
  const dropLegacy = () => legacy.remove(PAIRING_KEY).catch(() => undefined);
  return {
    async load() {
      let stored: unknown;
      try {
        stored = await store.get();
      } catch (e) {
        // IndexedDB out of reach: keep working with the old copy if one exists, migrate next time.
        // Without a legacy copy, propagate the error so transient IDB failures never look like "never paired".
        const old = await readLegacy();
        if (old) return old;
        throw e;
      }
      const here = decode(stored);
      if (here) {
        await dropLegacy(); // a removal that failed before
        return here;
      }
      const old = await readLegacy();
      if (!old) {
        // Another background may have just moved it (it removes the old copy after its write).
        return decode(await store.get());
      }
      let kept: unknown;
      try {
        kept = await store.putUnlessValid(encode(old), isValid);
      } catch {
        return old; // not written: the old copy stays, the next load tries again
      }
      const now = decode(kept);
      if (!now) return old;
      await dropLegacy();
      return now;
    },
    async save(pairing) {
      await store.put(encode(pairing));
      await dropLegacy();
    },
    async clear() {
      // The old copy first: left behind, the next load would migrate a key the app no longer knows.
      await legacy.remove(PAIRING_KEY);
      await store.delete();
    },
  };
}

interface DbHandle {
  open(): Promise<IDBDatabase>;
  reset(expected?: Promise<IDBDatabase>): void;
}

/** One shared IndexedDB opener per factory for database `DB_NAME` (shared between `pairingStore` and `never`). */
const handles = new WeakMap<IDBFactory, DbHandle>();

function handleFor(factory: IDBFactory): DbHandle {
  let handle = handles.get(factory);
  if (handle) return handle;
  let opening: Promise<IDBDatabase> | null = null;
  const reset = (expected?: Promise<IDBDatabase>): void => {
    if (expected === undefined || opening === expected) opening = null;
  };
  const open = (): Promise<IDBDatabase> => {
    if (opening) return opening;
    const attempt = new Promise<IDBDatabase>((resolve, reject) => {
      let request: IDBOpenDBRequest;
      try {
        request = factory.open(DB_NAME, DB_VERSION);
      } catch (e) {
        reject(e);
        return;
      }
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(STORE)) db.createObjectStore(STORE);
      };
      request.onsuccess = () => {
        const db = request.result;
        // A newer version elsewhere (a future update): let it go and open again on the next call.
        db.onversionchange = () => {
          db.close();
          reset(attempt);
        };
        // Browser closed the connection unexpectedly: reopen on the next call.
        db.onclose = () => {
          reset(attempt);
        };
        resolve(db);
      };
      request.onerror = () => reject(request.error ?? new Error("indexedDB open failed"));
      request.onblocked = () => reject(new Error("indexedDB open blocked"));
    }).catch((e: unknown) => {
      reset(attempt); // the next call tries again
      throw e;
    });
    opening = attempt;
    return attempt;
  };
  handle = { open, reset };
  handles.set(factory, handle);
  return handle;
}

function isInvalidState(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { name?: unknown }).name === "InvalidStateError";
}

/** `store` for one record in the IndexedDB of the extension's origin. */
export function indexedDbStore(factory: IDBFactory, record = PAIRING_KEY): KeyStore {
  const handle = handleFor(factory);
  /** Runs `body` in one transaction; resolves with what it set once the transaction has committed. */
  const runOnce = async <T>(mode: IDBTransactionMode, body: (store: IDBObjectStore, done: (value: T) => void) => void): Promise<T> => {
    const current = handle.open();
    const db = await current;
    return new Promise<T>((resolve, reject) => {
      let result: T | undefined;
      let tx: IDBTransaction;
      try {
        tx = mode === "readwrite" ? db.transaction(STORE, mode, { durability: "strict" }) : db.transaction(STORE, mode);
      } catch (e) {
        handle.reset(current);
        reject(e);
        return;
      }
      tx.oncomplete = () => resolve(result as T);
      tx.onerror = () => reject(tx.error ?? new Error("indexedDB transaction failed"));
      tx.onabort = () => reject(tx.error ?? new Error("indexedDB transaction aborted"));
      try {
        body(tx.objectStore(STORE), (value) => void (result = value));
      } catch (e) {
        try {
          tx.abort();
        } catch {
          // Already over.
        }
        reject(e);
      }
    });
  };
  const run = async <T>(mode: IDBTransactionMode, body: (store: IDBObjectStore, done: (value: T) => void) => void): Promise<T> => {
    try {
      return await runOnce(mode, body);
    } catch (e) {
      if (!isInvalidState(e)) throw e;
      handle.reset();
      return runOnce(mode, body);
    }
  };
  return {
    get: () =>
      run<unknown>("readonly", (store, done) => {
        const request = store.get(record);
        request.onsuccess = () => done(request.result);
      }),
    putUnlessValid: (value, valid) =>
      run<unknown>("readwrite", (store, done) => {
        const request = store.get(record);
        request.onsuccess = () => {
          if (valid(request.result)) return done(request.result);
          store.put(value, record);
          done(value);
        };
      }),
    put: (value) => run<void>("readwrite", (store) => void store.put(value, record)),
    delete: () => run<void>("readwrite", (store) => void store.delete(record)),
  };
}
