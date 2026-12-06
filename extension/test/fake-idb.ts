// A small IndexedDB for the tests of pairing-store.ts: one origin, the calls the store makes
// (`open` with an upgrade, transactions on one object store, `get` / `put` / `delete`), asynchronous
// like the real one, transactions run one after another, values copied by structured clone.
// Failures can be switched on to check that the key is never lost.

type Handler = ((this: unknown, ev: unknown) => void) | null;

class FakeRequest<T = unknown> {
  result: T | undefined = undefined;
  error: Error | null = null;
  onsuccess: Handler = null;
  onerror: Handler = null;
}

class FakeOpenRequest extends FakeRequest<FakeDatabase> {
  onupgradeneeded: Handler = null;
  onblocked: Handler = null;
}

export class FakeIdb {
  /** The databases of the origin: name → store name → key → value. */
  readonly data = new Map<string, Map<string, Map<string, unknown>>>();
  readonly versions = new Map<string, number>();
  failOpen = false;
  failWrites = false;
  failReads = false;
  opens = 0;
  lastDb: FakeDatabase | null = null;
  #queue: Promise<void> = Promise.resolve();

  /** Runs transactions one at a time, like readwrite transactions on the same store. */
  enqueue(job: () => Promise<void>): void {
    this.#queue = this.#queue.then(job, job);
  }

  open(name: string, version: number): FakeOpenRequest {
    this.opens++;
    const request = new FakeOpenRequest();
    setTimeout(() => {
      if (this.failOpen) {
        request.error = new Error("open failed");
        request.onerror?.call(request, {});
        return;
      }
      if (!this.data.has(name)) this.data.set(name, new Map());
      const db = new FakeDatabase(this, name);
      this.lastDb = db;
      request.result = db;
      if ((this.versions.get(name) ?? 0) < version) {
        this.versions.set(name, version);
        request.onupgradeneeded?.call(request, {});
      }
      request.onsuccess?.call(request, {});
    }, 0);
    return request;
  }

  /** What is stored, read directly (tests only). */
  peek(db: string, store: string, key: string): unknown {
    return this.data.get(db)?.get(store)?.get(key);
  }

  asFactory(): IDBFactory {
    return this as unknown as IDBFactory;
  }
}

export class FakeDatabase {
  readonly #idb: FakeIdb;
  readonly #name: string;
  onversionchange: Handler = null;
  onclose: Handler = null;
  closed = false;

  constructor(idb: FakeIdb, name: string) {
    this.#idb = idb;
    this.#name = name;
  }

  get objectStoreNames(): { contains(name: string): boolean } {
    const stores = this.#idb.data.get(this.#name)!;
    return { contains: (n) => stores.has(n) };
  }

  createObjectStore(name: string): void {
    this.#idb.data.get(this.#name)!.set(name, new Map());
  }

  close(): void {
    this.closed = true;
  }

  /** Simulates the browser abruptly closing the IDB handle (optionally firing `onclose`). */
  simulateBrowserClose(fireEvent = true): void {
    this.closed = true;
    if (fireEvent) this.onclose?.call(this, {});
  }

  transaction(name: string, mode: string): FakeTransaction {
    if (this.closed) {
      const err = new Error("The database connection is closing.");
      err.name = "InvalidStateError";
      throw err;
    }
    const store = this.#idb.data.get(this.#name)?.get(name);
    if (!store) throw new Error("NotFoundError");
    return new FakeTransaction(this.#idb, store, mode);
  }
}

class FakeTransaction {
  oncomplete: Handler = null;
  onerror: Handler = null;
  onabort: Handler = null;
  error: Error | null = null;
  readonly #idb: FakeIdb;
  readonly #mode: string;
  readonly #pending: (() => void)[] = [];
  #aborted = false;
  readonly #store: { working: Map<string, unknown>; original: Map<string, unknown> };

  constructor(idb: FakeIdb, store: Map<string, unknown>, mode: string) {
    this.#idb = idb;
    this.#mode = mode;
    this.#store = { working: new Map(), original: store };
    idb.enqueue(async () => {
      // Its turn: writes go to a copy of the store as it is NOW, committed at the end, so an aborted
      // transaction leaves nothing behind and the previous one's writes are seen.
      this.#store.working = new Map(store);
      await new Promise((r) => setTimeout(r, 0));
      while (this.#pending.length > 0 && !this.#aborted) {
        this.#pending.shift()!();
        await new Promise((r) => setTimeout(r, 0));
      }
      if (this.#aborted) {
        this.onabort?.call(this, {});
        return;
      }
      if (this.#mode === "readwrite") {
        this.#store.original.clear();
        for (const [k, v] of this.#store.working) this.#store.original.set(k, v);
      }
      this.oncomplete?.call(this, {});
    });
  }

  abort(): void {
    this.#aborted = true;
  }

  objectStore(): unknown {
    const op = <T>(run: () => T, write: boolean): FakeRequest<T> => {
      if (write && this.#mode !== "readwrite") throw new Error("ReadOnlyError");
      const request = new FakeRequest<T>();
      this.#pending.push(() => {
        if ((write && this.#idb.failWrites) || (!write && this.#idb.failReads)) {
          request.error = new Error("request failed");
          this.error = request.error;
          this.#aborted = true;
          request.onerror?.call(request, {});
          this.onerror?.call(this, {});
          return;
        }
        request.result = run();
        request.onsuccess?.call(request, {});
      });
      return request;
    };
    const s = this.#store;
    return {
      get: (key: string) => op(() => structuredClone(s.working.get(key)), false),
      put: (value: unknown, key: string) => op(() => void s.working.set(key, structuredClone(value)), true),
      delete: (key: string) => op(() => void s.working.delete(key), true),
    };
  }
}

/** `storage.local` as the migration sees it, with failures that can be switched on. */
export class FakeArea {
  readonly data: Record<string, unknown> = {};
  failGet = false;
  failRemove = false;
  async get(key: string): Promise<Record<string, unknown>> {
    await new Promise((r) => setTimeout(r, 0));
    if (this.failGet) throw new Error("get failed");
    return key in this.data ? { [key]: structuredClone(this.data[key]) } : {};
  }
  async remove(key: string): Promise<void> {
    await new Promise((r) => setTimeout(r, 0));
    if (this.failRemove) throw new Error("remove failed");
    delete this.data[key];
  }
}
