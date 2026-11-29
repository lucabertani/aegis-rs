// "Shown once per browser session" flags (D102/536: the bar that says the app is not running).
// In the browser the flag lives in `storage.session`, so it survives the termination of the service
// worker (Chrome / Edge) or the event page (Firefox) and goes away when the browser closes. Only a
// boolean is kept: no site, no tab, no username.

import type { SessionArea } from "./remembered.ts";

export interface OnceFlag {
  /** True the first time it is called in a browser session (and marks it), false afterwards. */
  claim(): Promise<boolean>;
}

/** Plain memory: for tests, and the default when no browser storage is given. */
export class MemoryOnce implements OnceFlag {
  #used = false;
  async claim(): Promise<boolean> {
    const first = !this.#used;
    this.#used = true;
    return first;
  }
}

/**
 * The flag `key` in `storage.session`. Claims run one at a time, so two at once do not both win. A
 * storage that fails counts as "not shown yet": the message is shown rather than lost.
 */
export function sessionOnce(area: SessionArea, key: string): OnceFlag {
  let tail: Promise<unknown> = Promise.resolve();
  return {
    claim() {
      const result = tail.then(async () => {
        try {
          if ((await area.get(key))[key] === true) return false;
        } catch {
          return true;
        }
        await area.set({ [key]: true }).catch(() => undefined);
        return true;
      });
      tail = result.catch(() => undefined);
      return result;
    },
  };
}
