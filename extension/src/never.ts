// "Never for this site" (D102/533, step 8.2): the sites where the user asked the bar not to propose saving or
// updating a login. Only the host (`URL.host`, with the port: the unit the bar and the first step use, D108/612) is
// kept: no URL, no username, no password.
//
// In the browser the list lives in the IndexedDB of the extension's origin, like the pairing key (pairing-store.ts):
// `storage.local` can be read by a content script, and the list tells which sites the user visits. Only the
// background and the popup (through the background) reach it.

import type { KeyStore } from "./pairing-store.ts";

/** The record of the list in the IndexedDB. */
export const NEVER_RECORD = "never-sites";
/** The most sites kept: past this the list does not grow (the bar then simply asks again). */
export const MAX_NEVER = 500;

export interface NeverStore {
  list(): Promise<string[]>;
  has(site: string): Promise<boolean>;
  /** False when `site` is not a valid host or the list is full. */
  add(site: string): Promise<boolean>;
  remove(site: string): Promise<void>;
}

/** A host as `URL.host` gives it: lower case, no scheme, path, user information or spaces. */
export function isSite(x: unknown): x is string {
  if (typeof x !== "string" || x === "" || x.length > 260) return false;
  try {
    return new URL(`https://${x}/`).host === x;
  } catch {
    return false;
  }
}

function clean(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<string>();
  for (const x of raw) if (isSite(x)) seen.add(x);
  return [...seen].slice(0, MAX_NEVER).sort();
}

/** Plain memory: for tests, and the default when no storage is given. */
export class MemoryNever implements NeverStore {
  readonly #sites = new Set<string>();
  async list(): Promise<string[]> {
    return [...this.#sites].sort();
  }
  async has(site: string): Promise<boolean> {
    return this.#sites.has(site);
  }
  async add(site: string): Promise<boolean> {
    if (!isSite(site) || (!this.#sites.has(site) && this.#sites.size >= MAX_NEVER)) return false;
    this.#sites.add(site);
    return true;
  }
  async remove(site: string): Promise<void> {
    this.#sites.delete(site);
  }
}

/** The list in `store`. Reads and writes run one at a time, so none overwrites another. A store that fails reads as empty. */
export function keyStoreNever(store: KeyStore): NeverStore {
  let tail: Promise<unknown> = Promise.resolve();
  const exclusive = <T>(task: () => Promise<T>): Promise<T> => {
    const result = tail.then(task);
    tail = result.catch(() => undefined);
    return result;
  };
  const read = async (): Promise<string[]> => {
    try {
      return clean(await store.get());
    } catch {
      return [];
    }
  };
  return {
    list: () => exclusive(read),
    has: (site) => exclusive(async () => (await read()).includes(site)),
    add: (site) =>
      exclusive(async () => {
        if (!isSite(site)) return false;
        const sites = await read();
        if (sites.includes(site)) return true;
        if (sites.length >= MAX_NEVER) return false;
        await store.put([...sites, site].sort());
        return true;
      }),
    remove: (site) =>
      exclusive(async () => {
        const sites = await read();
        if (sites.includes(site)) await store.put(sites.filter((s) => s !== site));
      }),
  };
}
