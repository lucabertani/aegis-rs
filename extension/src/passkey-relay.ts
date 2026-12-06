// Content script (top frame, document_start): relays the passkey requests of the page script (passkey-page.ts) to
// the background. See src/passkey/relay.ts.

import type { PasskeyAsk, PasskeyCancel } from "./passkey/channel.ts";
import { Relay } from "./passkey/relay.ts";

if (window.isSecureContext) {
  new Relay({ win: window, send: (message: PasskeyAsk | PasskeyCancel) => chrome.runtime.sendMessage(message) }).start();
}
