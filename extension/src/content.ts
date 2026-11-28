// Content script (every frame): detects login fields (step 6.2) and draws the icon and the menu on
// them (step 6.3). It talks only to the extension's background, through `runtime` messages; it
// exposes nothing to the page (no global, no `postMessage`, no custom events).

import type { Bridge } from "./bridge.ts";
import { FieldDetector } from "./detect/detector.ts";
import { Controller } from "./ui/controller.ts";

export const detector = new FieldDetector(document);
detector.start();

const bridge: Bridge = { send: (message) => chrome.runtime.sendMessage(message) };

const controller = new Controller({ doc: document, detector, bridge, language: chrome.i18n.getUILanguage() });
controller.start();

// `locked` / `unlocked` from the background; the page cannot send these (only extension contexts can).
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  controller.onPush(message);
  // From the popup (fill) or the keyboard command (open the menu): only the background sends these.
  const reply = controller.onCommand(message);
  if (!reply) return false;
  void reply.then(sendResponse);
  return true;
});
