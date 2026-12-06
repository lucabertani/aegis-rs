// The background's side of the popup (step 6.5): who may ask, which tab and URL are used, and what
// the popup gets back. The popup never names a tab or a URL: the background reads the active tab
// (`activeTab` permission, granted by the click on the toolbar button) and asks the app about its URL.
// A chosen login is not fetched here: the main frame's content script is told the entry id and
// fetches the credentials itself, through the gateway, exactly as the menu of step 6.3 does.

import { parseFillReply, type FillReply, type LoginItem, type PageCommand } from "./bridge.ts";
import { isServedUrl, type Link } from "./gateway.ts";
import { isAppUnavailable } from "./native.ts";
import { MemoryNever, type NeverStore } from "./never.ts";
import { parsePopupRequest, type NeverReply, type Snapshot, type SnapshotState, type UnlockReply } from "./popup-protocol.ts";
import { RemoteError } from "./wire.ts";

/** The part of a `runtime.MessageSender` used here. */
export interface PopupSender {
  id?: string;
  url?: string;
  tab?: unknown;
}

export interface ActiveTab {
  id?: number;
  /** Only present when the browser grants it (`activeTab` after the click on the button). */
  url?: string;
}

/** Terminal outcome of a pairing attempt held until an explicit retry or popup close (EXT-B01). */
export type PairingError = "denied" | "timeout";

/** What the background knows about an association in progress. */
export interface PairingWatch {
  /** The confirmation code now being shown in the app's window, if any. */
  current(): string | null;
  /** Calls back whenever the code changes; returns the way to stop. */
  subscribe(listener: (code: string | null) => void): () => void;
  /** Terminal error from the last pairing attempt (null when none). */
  lastError?(): PairingError | null;
  /** Clears any stored pairing error so the next snapshot may connect again. */
  clearError?(): void;
}

export interface PopupServiceOptions {
  connect: () => Promise<Link>;
  extensionId: string;
  /** The base URL of the extension's own pages (`runtime.getURL("")`). */
  extensionOrigin: string;
  pairing: PairingWatch;
  /** The active tab of the window the user was in. */
  activeTab: () => Promise<ActiveTab | null>;
  /** Sends a command to the main frame (frame 0) of a tab and resolves with the content script's answer. */
  tellTab: (tabId: number, command: PageCommand) => Promise<unknown>;
  /** The "Never for this site" list (step 8.2), the same the proposals use. Default: memory. */
  never?: NeverStore;
}

/**
 * True for a page of this extension that is not in a tab (the popup, the background's own console):
 * never a content script, which always has `sender.tab`, and never another extension.
 */
export function fromExtensionPage(sender: PopupSender, extensionId: string, extensionOrigin: string): boolean {
  return sender.id === extensionId && sender.tab === undefined && typeof sender.url === "string" && sender.url.startsWith(extensionOrigin);
}

export class PopupService {
  readonly #options: PopupServiceOptions;
  readonly #never: NeverStore;

  constructor(options: PopupServiceOptions) {
    this.#options = options;
    this.#never = options.never ?? new MemoryNever();
  }

  /** True for the popup (an extension page: not a tab, so not a content script, and not another extension). */
  #fromPopup(sender: PopupSender): boolean {
    return fromExtensionPage(sender, this.#options.extensionId, this.#options.extensionOrigin);
  }

  /** Answers a message from the popup, or null when it is not for us. */
  async handle(message: unknown, sender: PopupSender): Promise<Snapshot | UnlockReply | FillReply | NeverReply | null> {
    if (!this.#fromPopup(sender)) return null;
    if (typeof message === "object" && message !== null && (message as { kind?: unknown }).kind === "aegis.popup.close") {
      this.#options.pairing.clearError?.();
      return null;
    }
    const request = parsePopupRequest(message);
    if (!request) return null;
    switch (request.kind) {
      case "aegis.popup.snapshot": {
        const retry = typeof message === "object" && message !== null && (message as { retry?: unknown }).retry === true;
        return this.snapshot({ retry });
      }
      case "aegis.popup.unlock":
        return this.unlock();
      case "aegis.popup.fill":
        return this.fill(request.entry);
      case "aegis.popup.never_remove":
        await this.#never.remove(request.site);
        return { never: await this.#neverList() };
    }
  }

  async snapshot(options: { retry?: boolean } = {}): Promise<Snapshot> {
    if (options.retry) this.#options.pairing.clearError?.();
    const [state, never] = await Promise.all([this.#state(), this.#neverList()]);
    return { ...state, never };
  }

  async #neverList(): Promise<string[]> {
    try {
      return await this.#never.list();
    } catch {
      return [];
    }
  }

  async #state(): Promise<SnapshotState> {
    const { pairing } = this.#options;
    const pairingError = pairing.lastError?.() ?? null;
    if (pairingError !== null) return pairingError === "denied" ? { conn: "denied" } : { conn: "error" };
    const tab = await this.#tab();
    const url = isServedUrl(tab?.url) ? tab.url : null;
    const site = url === null ? null : new URL(url).host;
    const attempt = this.#options.connect().then(
      (link) => ({ link }),
      (error: unknown) => ({ error }),
    );
    // An association waits for the user in the app, up to minutes: the popup shows the code meanwhile.
    let stop: () => void = () => undefined;
    const shown = new Promise<{ code: string }>((resolve) => {
      const now = pairing.current();
      if (now !== null) resolve({ code: now });
      stop = pairing.subscribe((code) => {
        if (code !== null) resolve({ code });
      });
    });
    let first;
    try {
      first = await Promise.race([attempt, shown]);
    } finally {
      stop();
    }
    if ("code" in first) return { conn: "pairing", code: first.code };
    if ("error" in first) return connectionProblem(first.error);
    return this.#connected(first.link, url, site);
  }

  async #connected(link: Link, url: string | null, site: string | null): Promise<SnapshotState> {
    try {
      if (url === null) {
        const status = await link.request({ type: "status" });
        if (status.type !== "status") return { conn: "error" };
        return status.locked ? { conn: "connected", locked: true, site } : { conn: "connected", locked: false, site, logins: [] };
      }
      const response = await link.request({ type: "get_logins", url });
      if (response.type === "error") return response.code === "locked" ? { conn: "connected", locked: true, site } : { conn: "error" };
      if (response.type !== "logins") return { conn: "error" };
      const logins: LoginItem[] = response.logins.map(({ entry, title, username, totp }) => ({ entry, title, username, totp }));
      return { conn: "connected", locked: false, site, logins };
    } catch {
      return { conn: "error" };
    }
  }

  /** Asks the app to show its unlock request; the result arrives as the `unlocked` event. */
  async unlock(): Promise<UnlockReply> {
    let link: Link;
    try {
      link = await this.#options.connect();
    } catch (e) {
      return { state: isAppUnavailable(e) ? "app_unavailable" : "error" };
    }
    try {
      const response = await link.request({ type: "unlock" });
      return response.type === "unlock_shown" ? { state: "ok" } : { state: "error" };
    } catch {
      return { state: "error" };
    }
  }

  /** Tells the main frame of the active tab to fill with `entry`. */
  async fill(entry: string): Promise<FillReply> {
    const tab = await this.#tab();
    if (typeof tab?.id !== "number" || !isServedUrl(tab.url)) return { state: "blocked" };
    try {
      return parseFillReply(await this.#options.tellTab(tab.id, { kind: "aegis.fill", entry }));
    } catch {
      // No content script there (the page was open before the extension was installed or updated).
      return { state: "error" };
    }
  }

  async #tab(): Promise<ActiveTab | null> {
    try {
      return await this.#options.activeTab();
    } catch {
      return null;
    }
  }
}

function connectionProblem(error: unknown): SnapshotState {
  if (isAppUnavailable(error)) return { conn: "app_unavailable" };
  if (error instanceof RemoteError && error.code === "denied") return { conn: "denied" };
  return { conn: "error" };
}
