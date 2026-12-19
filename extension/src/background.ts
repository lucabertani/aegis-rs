// Background script (service worker in Chrome / Edge / Safari, event page in Firefox).
// Opens the connection to the native host, answers a ping (step 6.1) and serves the content scripts'
// requests for logins and credentials (step 6.3, see gateway.ts).

import { onCommand } from "./commands.ts";
import { Gateway } from "./gateway.ts";
import { ApprovalTimeout, Connection, HOST_NAME, appStateAfter, retryingConnect, type AppState, type NativePort } from "./native.ts";
import { PagePorts, type PagePort } from "./page-link.ts";
import { indexedDbStore, pairingStorage } from "./pairing-store.ts";
import { keyStoreNever, NEVER_RECORD } from "./never.ts";
import { Passkeys } from "./passkeys.ts";
import { POPUP_CHANGED } from "./popup-protocol.ts";
import { PopupService, fromExtensionPage, type PairingError, type PairingWatch } from "./popup-service.ts";
import { sessionOnce } from "./once.ts";
import { sessionRemembered } from "./remembered.ts";
import { SafariPort, type SafariRuntime } from "./safari.ts";
import { RemoteError } from "./wire.ts";

const PAIRING_NAMES = { firefox: "Firefox", chrome: "Chrome", edge: "Edge", safari: "Safari" } as const;

/** How each browser writes its version there: Safari as `Version/27.3 Safari/605.1.15`. */
const VERSION_TOKENS = { firefox: "Firefox", chrome: "Chrome", edge: "Edg", safari: "Version" } as const;

/** Extracts the browser version from `navigator.userAgent` for `hello.browser_version`. */
function detectBrowserVersion(browser: keyof typeof VERSION_TOKENS, userAgent: string): string {
  const token = VERSION_TOKENS[browser];
  const match = new RegExp(`\\b${token}/(\\d+(?:\\.\\d+)*)`).exec(userAgent);
  return match?.[1] ?? "";
}

let current: Promise<Connection> | null = null;

/**
 * The pairing key, in the IndexedDB of the extension's origin, out of the content scripts' reach
 * (D108/614, see pairing-store.ts); moved there from `storage.local` on the first load.
 */
const pairingStore = pairingStorage(indexedDbStore(indexedDB), chrome.storage.local);

/** The last known state of the app: "app_unavailable" when `nm-host` says the app is not running. */
let appState: AppState = "error";

/** The code of an association waiting for the user in the app (null when none): the popup shows it. */
let pairingCode: string | null = null;
/** Terminal outcome of the last pairing attempt, held until an explicit retry or popup close (EXT-B01). */
let lastPairingError: PairingError | null = null;
const pairingListeners = new Set<(code: string | null) => void>();
const pairing: PairingWatch = {
  current: () => pairingCode,
  subscribe(listener) {
    pairingListeners.add(listener);
    return () => void pairingListeners.delete(listener);
  },
  lastError: () => lastPairingError,
  clearError: () => {
    lastPairingError = null;
  },
};

/** Tells an open popup that something changed; it asks for a new snapshot. No popup open: no receiver, no harm. */
function popupChanged(): void {
  chrome.runtime.sendMessage({ kind: POPUP_CHANGED }).catch(() => undefined);
}

function connection(): Promise<Connection> {
  if (!current) {
    let hadPairingCode = false;
    const pending = Connection.open({
      connect: () =>
        __AEGIS_BROWSER__ === "safari"
          ? new SafariPort(chrome.runtime as unknown as SafariRuntime)
          : (chrome.runtime.connectNative(HOST_NAME) as unknown as NativePort),
      storage: pairingStore,
      browser: __AEGIS_BROWSER__,
      browserVersion: detectBrowserVersion(__AEGIS_BROWSER__, globalThis.navigator?.userAgent ?? ""),
      extension: __AEGIS_VERSION__,
      pairingName: PAIRING_NAMES[__AEGIS_BROWSER__],
      // The pairing confirmation code, to compare with the app's approval window: the popup shows it.
      onPairingCode: (code) => {
        if (code !== null) hadPairingCode = true;
        pairingCode = code;
        for (const listener of [...pairingListeners]) listener(code);
      },
      onEvent: (event) => {
        console.log("[aegis] event", event.type);
        gateway.onAppEvent(event);
        popupChanged();
      },
      onClose: (reason) => {
        console.log("[aegis] connection closed:", reason?.message);
        if (current === pending) current = null;
        appState = "error";
        popupChanged();
      },
    }).then(
      (opened) => {
        appState = appStateAfter(null);
        lastPairingError = null;
        if (hadPairingCode) popupChanged();
        return opened;
      },
      (e: unknown) => {
        // The next call opens a new connection: an app started in the meantime is found then.
        if (current === pending) current = null;
        appState = appStateAfter(e);
        if (e instanceof RemoteError && e.code === "denied") {
          lastPairingError = "denied";
        } else if (hadPairingCode && e instanceof ApprovalTimeout) {
          lastPairingError = "timeout";
        }
        if (hadPairingCode) popupChanged();
        throw e;
      },
    );
    current = pending;
  }
  return current;
}

/**
 * What the other parts use to reach the app: a request that finds the connection closed (the app was restarted) is made
 * again on a new one, so the extension keeps working across a restart of the app without restarting the browser.
 */
const appLink = retryingConnect(connection);

/** The sites the user said "never" to (step 8.2): the same IndexedDB as the pairing key, never the content scripts' reach. */
const never = keyStoreNever(indexedDbStore(indexedDB, NEVER_RECORD));

/** Safari loses `tabs.sendMessage` in some tabs: there the pages open a port, used whenever it is there (page-link.ts). */
const pages = __AEGIS_BROWSER__ === "safari" ? new PagePorts(chrome.runtime.id) : null;
if (pages) chrome.runtime.onConnect.addListener((port) => pages.accept(port as unknown as PagePort));

const tellFrame = (tabId: number, frameId: number, message: unknown): Promise<unknown> =>
  pages?.send(tabId, frameId, message) ?? chrome.tabs.sendMessage(tabId, message, { frameId });

const gateway = new Gateway({
  never,
  connect: appLink,
  extensionId: chrome.runtime.id,
  // The first-step choice survives the termination of the background (D99/505).
  remembered: sessionRemembered(chrome.storage.session),
  // "Aegis is not running" after a login: once per browser session (D102/536).
  unavailableOnce: sessionOnce(chrome.storage.session, "unavailableShown"),
  push: (target, push) => tellFrame(target.tabId, target.frameId, push),
});
chrome.tabs.onRemoved.addListener((tabId) => gateway.forgetTab(tabId));

// Passkeys (step 7.3): `navigator.credentials.create/get` of the top frames, relayed by passkey-relay.js.
const passkeys = new Passkeys({ connect: appLink, extensionId: chrome.runtime.id });
// A tab closed while the app asks the user about its passkey request: the window there goes (D126).
chrome.tabs.onRemoved.addListener((tabId) => passkeys.cancelTab(tabId));
// A page finished loading: a proposal to save the credentials just submitted is drawn there (step 6.6).
// `status` is delivered without the `tabs` permission (the URL is not, and is not used).
chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "complete") gateway.tabLoaded(tabId);
});

async function activeTab(): Promise<{ id?: number; url?: string } | null> {
  // `url` is present only because of `activeTab`, granted by the click on the toolbar button.
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  return tab ? { id: tab.id, url: tab.url } : null;
}

const popup = new PopupService({
  connect: appLink,
  extensionId: chrome.runtime.id,
  extensionOrigin: chrome.runtime.getURL(""),
  pairing,
  never,
  activeTab,
  tellTab: (tabId, command) => tellFrame(tabId, 0, command),
});

chrome.commands.onCommand.addListener((command, tab) => {
  void onCommand(command, tab, {
    activeTabId: async () => (await activeTab())?.id,
    tellFrames: (tabId, message) => pages?.sendAll(tabId, message) ?? chrome.tabs.sendMessage(tabId, message),
  });
});

/** Connects when needed and asks the app whether the database is locked. */
export async function ping(): Promise<{ locked: boolean }> {
  return (await connection()).ping();
}

async function pingAndLog(): Promise<void> {
  try {
    const result = await ping();
    console.log("[aegis] pong from the app, locked =", result.locked);
  } catch (e) {
    console.log(appState === "app_unavailable" ? "[aegis] the Aegis app is not running" : `[aegis] ping failed: ${(e as Error).message}`);
  }
}

chrome.runtime.onInstalled.addListener(() => void pingAndLog());
chrome.runtime.onStartup.addListener(() => void pingAndLog());

// `chrome.runtime.sendMessage({ type: "aegis.ping" })` from another extension page.
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  // Requests of the popup (step 6.5): it has no tab, the content scripts do.
  if (typeof message === "object" && message !== null && String((message as { kind?: unknown }).kind).startsWith("aegis.popup.")) {
    popup.handle(message, sender).then(
      (reply) => sendResponse(reply),
      () => sendResponse({ conn: "error", state: "error" }),
    );
    return true;
  }
  // Passkey requests of the relay (step 7.3); the URL is the sender's. Malformed or not served: the browser's authenticator.
  if (typeof message === "object" && message !== null && ["aegis.passkey", "aegis.passkey.cancel"].includes(String((message as { kind?: unknown }).kind))) {
    passkeys.handle(message, sender).then(
      (reply) => sendResponse(reply ?? { state: "fallback" }),
      () => sendResponse({ state: "fallback" }),
    );
    return true;
  }
  // Requests of the content scripts (icon and menu). The URL is the sender's, never the message's.
  if (typeof message === "object" && message !== null && String((message as { kind?: unknown }).kind).startsWith("aegis.")) {
    gateway.handle(message, sender).then(
      (reply) => sendResponse(reply),
      () => sendResponse({ state: "error" }),
    );
    return true;
  }
  // Only from the extension's own pages: a content script (a page's renderer) has no business here (step 6.8).
  if (
    typeof message === "object" &&
    message !== null &&
    (message as { type?: unknown }).type === "aegis.ping" &&
    fromExtensionPage(sender, chrome.runtime.id, chrome.runtime.getURL(""))
  ) {
    ping().then(
      (result) => sendResponse({ ok: true, ...result }),
      (e: unknown) => sendResponse({ ok: false, state: appState, error: (e as Error).message }),
    );
    return true;
  }
  return false;
});

// For a manual test: open the background page's console and run `await aegisPing()`.
(globalThis as unknown as { aegisPing: typeof ping }).aegisPing = ping;
