// Entry of the popup page (`action.default_popup`).

import { POPUP_CHANGED } from "../popup-protocol.ts";
import { PopupView } from "./view.ts";

const view = new PopupView(document, {
  bridge: { send: (request) => chrome.runtime.sendMessage(request) },
  language: chrome.i18n.getUILanguage(),
  safari: __AEGIS_BROWSER__ === "safari",
  close: () => window.close(),
});

// The background says so when the app locks / unlocks or an association ends.
chrome.runtime.onMessage.addListener((message: unknown, sender) => {
  if (sender.id === chrome.runtime.id && typeof message === "object" && message !== null && (message as { kind?: unknown }).kind === POPUP_CHANGED) void view.refresh();
  return false;
});

window.addEventListener("pagehide", () => {
  chrome.runtime.sendMessage({ kind: "aegis.popup.close" }).catch(() => undefined);
});

void view.refresh();
