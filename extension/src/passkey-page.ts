// Page script (main world, top frame, document_start): passkeys through Aegis. See src/passkey/shim.ts.

import { installPasskeyShim, type ShimWindow } from "./passkey/shim.ts";

if (window.isSecureContext) installPasskeyShim(window as unknown as ShimWindow);
