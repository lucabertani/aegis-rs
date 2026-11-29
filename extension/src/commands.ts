// The keyboard command that opens the menu of the login field with the focus (D99/501). The
// manifest declares it (`commands`) without a default key: the user assigns one in the browser's
// shortcut settings (question 521).

import type { PageCommand } from "./bridge.ts";

/** The command's name in the manifest. */
export const OPEN_MENU_COMMAND = "aegis-open-menu";

export interface CommandDeps {
  /** The active tab of the window the user was in. */
  activeTabId: () => Promise<number | undefined>;
  /** Sends the command to every frame of the tab: only the frame that has a login field with the focus answers it. */
  tellFrames: (tabId: number, command: PageCommand) => Promise<unknown>;
}

/** Handles `commands.onCommand`. `tab` is what the browser passes, when it does. */
export async function onCommand(command: string, tab: { id?: number } | undefined, deps: CommandDeps): Promise<void> {
  if (command !== OPEN_MENU_COMMAND) return;
  const tabId = tab?.id ?? (await deps.activeTabId());
  if (typeof tabId !== "number") return;
  // No content script in that tab (a browser page, an old tab): nothing to open.
  await deps.tellFrames(tabId, { kind: "aegis.open-menu" }).catch(() => undefined);
}
