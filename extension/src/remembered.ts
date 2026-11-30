// The entry chosen on the first step of a two-step login, kept per tab until the second step (D99/505).
// Only the entry id, the tab id and the host (`URL.host`, with the port) of the page it was chosen on are kept,
// with an expiry: no username, no password, no URL. The host lets the second step fill at once only on the
// same host (D110/621).
// In the browser it lives in `storage.session`, so it survives the termination of the service worker
// (Chrome / Edge) or the event page (Firefox) and goes away with the browser session. `storage.session`
// is not exposed to content scripts unless an extension asks for it (`setAccessLevel`), and this one does not.

export interface RememberedStore {
  get(tabId: number, now: number): Promise<string | null>;
  /** The host (and port) the entry was remembered on, or null when unknown or expired. */
  getHost(tabId: number, now: number): Promise<string | null>;
  set(tabId: number, entry: string, until: number, now: number, host?: string): Promise<void>;
  delete(tabId: number): Promise<void>;
}

/** What is kept for one tab. */
interface Item {
  entry: string;
  until: number;
  host?: string;
}

type Table = Record<string, Item>;

/** The most tabs remembered at once: the oldest go first. */
export const MAX_REMEMBERED = 32;

function isItem(x: unknown): x is Item {
  return typeof x === "object" && x !== null && typeof (x as Item).entry === "string" && typeof (x as Item).until === "number";
}

function clean(raw: unknown, now: number): Table {
  const table: Table = {};
  if (typeof raw !== "object" || raw === null) return table;
  for (const [tab, item] of Object.entries(raw)) {
    if (isItem(item) && item.until >= now && /^\d+$/.test(tab)) table[tab] = { entry: item.entry, until: item.until, ...(typeof item.host === "string" ? { host: item.host } : {}) };
  }
  return table;
}

/** Plain memory: for tests, and the default when no browser storage is given. */
export class MemoryRemembered implements RememberedStore {
  readonly #items = new Map<number, Item>();
  async get(tabId: number, now: number): Promise<string | null> {
    const item = this.#items.get(tabId);
    if (!item) return null;
    if (now > item.until) {
      this.#items.delete(tabId);
      return null;
    }
    return item.entry;
  }
  async getHost(tabId: number, now: number): Promise<string | null> {
    return (await this.get(tabId, now)) === null ? null : (this.#items.get(tabId)?.host ?? null);
  }
  async set(tabId: number, entry: string, until: number, _now?: number, host?: string): Promise<void> {
    this.#items.set(tabId, { entry, until, ...(host !== undefined ? { host } : {}) });
  }
  async delete(tabId: number): Promise<void> {
    this.#items.delete(tabId);
  }
}

export interface SessionArea {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

const KEY = "remembered";

/** The table in `storage.session`. Reads and writes run one at a time, so none overwrites another. */
export function sessionRemembered(area: SessionArea): RememberedStore {
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive = <T>(task: () => Promise<T>): Promise<T> => {
    const result = tail.then(task);
    tail = result.catch(() => undefined);
    return result;
  };
  const read = async (now: number): Promise<Table> => clean((await area.get(KEY))[KEY], now);
  return {
    get: (tabId, now) =>
      exclusive(async () => {
        const item = (await read(now))[String(tabId)];
        return item ? item.entry : null;
      }),
    getHost: (tabId, now) =>
      exclusive(async () => (await read(now))[String(tabId)]?.host ?? null),
    set: (tabId, entry, until, now, host) =>
      exclusive(async () => {
        const table = await read(now);
        delete table[String(tabId)];
        table[String(tabId)] = { entry, until, ...(host !== undefined ? { host } : {}) };
        // Integer-like keys do not keep insertion order: the soonest to expire go first.
        const byExpiry = Object.entries(table).sort((a, b) => a[1].until - b[1].until);
        for (const [old] of byExpiry.slice(0, Math.max(0, byExpiry.length - MAX_REMEMBERED))) delete table[old];
        await area.set({ [KEY]: table });
      }),
    delete: (tabId) =>
      exclusive(async () => {
        const table = clean((await area.get(KEY))[KEY], 0);
        if (!(String(tabId) in table)) return;
        delete table[String(tabId)];
        await area.set({ [KEY]: table });
      }),
  };
}
