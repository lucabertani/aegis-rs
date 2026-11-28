// Content script (every frame): detects login fields and keeps the result up to date.
// This step only detects; the icon, the menu and the filling arrive with steps 6.3 and 6.4,
// which will read `detector` from this module. Nothing is exposed to the page.

import { FieldDetector } from "./detect/detector.ts";

export const detector = new FieldDetector(document);
detector.start();
