// Content script (top frame, document_start): relays the passkey requests of the page script (passkey-page.ts) to
// the background. See src/passkey/relay.ts.

import type { PasskeyAsk } from "./passkey/channel.ts";
import { Relay } from "./passkey/relay.ts";

new Relay({ win: window, send: (message: PasskeyAsk) => chrome.runtime.sendMessage(message) }).start();
