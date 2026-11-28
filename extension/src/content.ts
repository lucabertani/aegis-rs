// Content script (every frame): detects login fields (step 6.2) and draws the icon and the menu on
// them (step 6.3); in the main frame it also notices a submitted login, registration or password change
// and draws the bar that proposes to save it (step 6.6). It talks only to the extension's background,
// through `runtime` messages; it exposes nothing to the page (no global, no `postMessage`, no custom events).

import type { Bridge } from "./bridge.ts";
import { Capture } from "./capture.ts";
import { FieldDetector } from "./detect/detector.ts";
import { Controller } from "./ui/controller.ts";
import { FilledRegistry } from "./ui/fill.ts";
import { ProposalController } from "./ui/proposal.ts";

export const detector = new FieldDetector(document);
detector.start();

const bridge: Bridge = { send: (message) => chrome.runtime.sendMessage(message) };
const filled = new FilledRegistry();
const language = chrome.i18n.getUILanguage();

const controller = new Controller({ doc: document, detector, bridge, language, filled });
controller.start();

// Proposals to save or update only in the main frame: the background serves nothing else (question 500).
const proposals = window.parent === window ? new ProposalController({ doc: document, detector, bridge, language }) : null;
if (proposals) new Capture({ doc: document, detector, bridge, filled, onPending: (passwords) => proposals.watch(passwords) }).start();

// `locked` / `unlocked` / `show-proposal` from the background; the page cannot send these (only extension contexts can).
chrome.runtime.onMessage.addListener((message: unknown, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id) return false;
  controller.onPush(message);
  proposals?.onPush(message);
  // From the popup (fill) or the keyboard command (open the menu): only the background sends these.
  const reply = controller.onCommand(message);
  if (!reply) return false;
  void reply.then(sendResponse);
  return true;
});
