// Messages between the popup page and the background (`runtime.sendMessage` / `runtime.onMessage`).
// The popup never carries a URL, a tab or a secret: the background reads the active tab itself, and
// credentials go from the background to the page's content script, never through the popup.

import type { LoginItem, Problem } from "./bridge.ts";
import { isSite } from "./never.ts";

export type PopupRequest =
  /** The state of the connection, the database and the logins of the active tab's site; `retry` after "Try again". */
  | { kind: "aegis.popup.snapshot"; retry?: true }
  /** The popup is closing: a pairing error it was showing is forgotten (EXT-B01). */
  | { kind: "aegis.popup.close" }
  /** Ask the app to show its unlock request (D23). */
  | { kind: "aegis.popup.unlock" }
  /** Fill the active tab with this login. */
  | { kind: "aegis.popup.fill"; entry: string }
  /** Take a site off the "Never for this site" list (step 8.2, D102/533). */
  | { kind: "aegis.popup.never_remove"; site: string };

/** Background to the popup, when something changed (the popup then asks for a new snapshot). */
export const POPUP_CHANGED = "aegis.popup.changed";

/** What the connection and the database allow the popup to show. */
export type SnapshotState =
  /** `nm-host` says the app is not running. */
  | { conn: "app_unavailable" }
  /** The browser is not associated yet: the code to compare with the app's window. */
  | { conn: "pairing"; code: string }
  /** The user refused the association in the app. */
  | { conn: "denied" }
  | { conn: "error" }
  | { conn: "connected"; locked: true; site: string | null }
  | {
      conn: "connected";
      locked: false;
      /** The host of the active tab, null when the page is not an `http(s)` page. */
      site: string | null;
      logins: LoginItem[];
    };

/** The state, and the sites the user said "never" to (kept by the background, shown in every state). */
export type Snapshot = SnapshotState & { never: string[] };

/** The list after a removal. */
export interface NeverReply {
  never: string[];
}

export type UnlockReply = { state: "ok" } | { state: Extract<Problem, "app_unavailable" | "error"> };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

export function parsePopupRequest(message: unknown): PopupRequest | null {
  if (!isRecord(message)) return null;
  switch (message.kind) {
    case "aegis.popup.snapshot":
      return message.retry === true ? { kind: "aegis.popup.snapshot", retry: true } : { kind: "aegis.popup.snapshot" };
    case "aegis.popup.close":
      return { kind: "aegis.popup.close" };
    case "aegis.popup.unlock":
      return { kind: "aegis.popup.unlock" };
    case "aegis.popup.fill":
      return typeof message.entry === "string" && UUID.test(message.entry) ? { kind: "aegis.popup.fill", entry: message.entry } : null;
    case "aegis.popup.never_remove":
      return isSite(message.site) ? { kind: "aegis.popup.never_remove", site: message.site } : null;
    default:
      return null;
  }
}

function parseNever(x: unknown): string[] {
  return Array.isArray(x) ? x.filter(isSite) : [];
}

/** Reads the background's answer to a removal; anything malformed is an empty list. */
export function parseNeverReply(reply: unknown): NeverReply {
  return { never: isRecord(reply) ? parseNever(reply.never) : [] };
}

/** Reads the background's snapshot; anything malformed is `error`. */
export function parseSnapshot(reply: unknown): Snapshot {
  return { ...parseState(reply), never: isRecord(reply) ? parseNever(reply.never) : [] };
}

function parseState(reply: unknown): SnapshotState {
  if (!isRecord(reply)) return { conn: "error" };
  switch (reply.conn) {
    case "app_unavailable":
    case "denied":
    case "error":
      return { conn: reply.conn };
    case "pairing":
      return typeof reply.code === "string" ? { conn: "pairing", code: reply.code } : { conn: "error" };
    case "connected": {
      const site = typeof reply.site === "string" ? reply.site : null;
      if (reply.locked === true) return { conn: "connected", locked: true, site };
      if (reply.locked !== false || !Array.isArray(reply.logins)) return { conn: "error" };
      const logins: LoginItem[] = [];
      for (const item of reply.logins) {
        if (!isRecord(item) || typeof item.entry !== "string" || typeof item.title !== "string" || typeof item.username !== "string") return { conn: "error" };
        logins.push({ entry: item.entry, title: item.title, username: item.username, totp: item.totp === true });
      }
      return { conn: "connected", locked: false, site, logins };
    }
    default:
      return { conn: "error" };
  }
}

export function parseUnlockReply(reply: unknown): UnlockReply {
  if (isRecord(reply) && reply.state === "ok") return { state: "ok" };
  return { state: isRecord(reply) && reply.state === "app_unavailable" ? "app_unavailable" : "error" };
}
