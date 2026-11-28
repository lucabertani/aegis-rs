// Background script (service worker in Chrome / Edge, event page in Firefox).
// Step 6.1: opens the connection to the native host and answers a ping. Nothing else yet.

import { Connection, HOST_NAME, appStateAfter, chromeStorage, type AppState, type NativePort } from "./native.ts";

const PAIRING_NAMES = { firefox: "Firefox", chrome: "Chrome", edge: "Edge" } as const;

let current: Promise<Connection> | null = null;

/** The last known state of the app: "app_unavailable" when `nm-host` says the app is not running. */
let appState: AppState = "error";

function connection(): Promise<Connection> {
  current ??= Connection.open({
    connect: () => chrome.runtime.connectNative(HOST_NAME) as unknown as NativePort,
    storage: chromeStorage(chrome.storage.local),
    browser: __AEGIS_BROWSER__,
    extension: __AEGIS_VERSION__,
    pairingName: PAIRING_NAMES[__AEGIS_BROWSER__],
    // The pairing confirmation code, to compare with the app's approval window (the popup of
    // step 6.5 will show it; for now it goes to the console).
    onPairingCode: (code) => console.log(code ? `[aegis] pairing code ${code}: approve it in the app` : "[aegis] pairing wait over"),
    onEvent: (event) => console.log("[aegis] event", event.type),
    onClose: (reason) => {
      console.log("[aegis] connection closed:", reason?.message);
      current = null;
      appState = "error";
    },
  }).then(
    (opened) => {
      appState = appStateAfter(null);
      return opened;
    },
    (e: unknown) => {
      // The next call opens a new connection: an app started in the meantime is found then.
      current = null;
      appState = appStateAfter(e);
      throw e;
    },
  );
  return current;
}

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

// `chrome.runtime.sendMessage({ type: "aegis.ping" })` from another extension page (the popup, later).
chrome.runtime.onMessage.addListener((message: unknown, _sender, sendResponse) => {
  if (typeof message === "object" && message !== null && (message as { type?: unknown }).type === "aegis.ping") {
    ping().then(
      (result) => sendResponse({ ok: true, ...result }),
      (e: unknown) => sendResponse({ ok: false, state: appState, error: (e as Error).message }),
    );
    return true;
  }
  // The popup (step 6.5) asks for the state without connecting.
  if (typeof message === "object" && message !== null && (message as { type?: unknown }).type === "aegis.state") {
    sendResponse({ state: appState });
    return false;
  }
  return false;
});

// For a manual test: open the background page's console and run `await aegisPing()`.
(globalThis as unknown as { aegisPing: typeof ping }).aegisPing = ping;
