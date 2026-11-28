// Messages between the content script and the background script (`runtime.sendMessage` only).
// The content script never carries a URL: the background takes it from the sender (docs/protocol.md, section 1).

/** What the content script may show of a login: never the password. */
export interface LoginItem {
  entry: string;
  title: string;
  username: string;
}

/** Which parts of the credentials the content script is allowed to receive. */
export type Part = "username" | "password" | "both";

export type ToBackground =
  /** The logins for the sender's page. `unlock`: also ask the app to show its unlock request when locked. */
  | { kind: "aegis.logins"; unlock: boolean }
  /** The credentials of one entry; `remember`: keep the choice for the second step of this tab. */
  | { kind: "aegis.credentials"; entry: string; part: Part; remember: boolean }
  /** The menu closed: no more pushes. */
  | { kind: "aegis.close" };

/** Failures a menu shows as a state of its own. */
export type Problem = "locked" | "app_unavailable" | "blocked" | "error";

export type LoginsReply = { state: "ok"; logins: LoginItem[]; remembered: string | null } | { state: Problem };

export type CredentialsReply = { state: "ok"; username?: string; password?: string } | { state: Problem };

/** Background to content script, by `tabs.sendMessage` to the frames that have a menu open. */
export type Push = { kind: "aegis.locked" } | { kind: "aegis.unlocked" };

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

/** Reads a message from a content script; anything unexpected (extra fields are ignored) gives null. */
export function parseToBackground(message: unknown): ToBackground | null {
  if (!isRecord(message)) return null;
  switch (message.kind) {
    case "aegis.logins":
      return typeof message.unlock === "boolean" ? { kind: "aegis.logins", unlock: message.unlock } : null;
    case "aegis.credentials": {
      const { entry, part, remember } = message;
      if (typeof entry !== "string" || !UUID.test(entry)) return null;
      if (part !== "username" && part !== "password" && part !== "both") return null;
      if (typeof remember !== "boolean") return null;
      return { kind: "aegis.credentials", entry, part, remember };
    }
    case "aegis.close":
      return { kind: "aegis.close" };
    default:
      return null;
  }
}

export function parsePush(message: unknown): Push | null {
  if (!isRecord(message)) return null;
  return message.kind === "aegis.locked" || message.kind === "aegis.unlocked" ? { kind: message.kind } : null;
}

const PROBLEMS: readonly string[] = ["locked", "app_unavailable", "blocked", "error"];

function problem(state: unknown): Problem {
  return typeof state === "string" && PROBLEMS.includes(state) ? (state as Problem) : "error";
}

/** Reads the background's answer; a malformed one counts as `error`. */
export function parseLoginsReply(reply: unknown): LoginsReply {
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  if (!Array.isArray(reply.logins)) return { state: "error" };
  const logins: LoginItem[] = [];
  for (const item of reply.logins) {
    if (!isRecord(item) || typeof item.entry !== "string" || typeof item.title !== "string" || typeof item.username !== "string") return { state: "error" };
    logins.push({ entry: item.entry, title: item.title, username: item.username });
  }
  return { state: "ok", logins, remembered: typeof reply.remembered === "string" ? reply.remembered : null };
}

export function parseCredentialsReply(reply: unknown): CredentialsReply {
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  const out: CredentialsReply = { state: "ok" };
  if (typeof reply.username === "string") out.username = reply.username;
  if (typeof reply.password === "string") out.password = reply.password;
  return out;
}

/**
 * Background to the main frame of a tab, by `tabs.sendMessage` (never carries a secret):
 * the popup chose a login (`aegis.fill`; the content script then asks for the credentials the same
 * way the menu does), or the keyboard command asks for the menu of the field with the focus.
 */
export type PageCommand = { kind: "aegis.fill"; entry: string } | { kind: "aegis.open-menu" };

export function parsePageCommand(message: unknown): PageCommand | null {
  if (!isRecord(message)) return null;
  if (message.kind === "aegis.open-menu") return { kind: "aegis.open-menu" };
  if (message.kind === "aegis.fill" && typeof message.entry === "string" && UUID.test(message.entry)) return { kind: "aegis.fill", entry: message.entry };
  return null;
}

/** What the content script answers to `aegis.fill`. */
export type FillReply =
  | { state: "ok" }
  /** The page has no login field. */
  | { state: "no_fields" }
  /** A field already held another value and was left as it is (D100/511). */
  | { state: "kept" }
  | { state: "too_long"; limit: number }
  | { state: Problem };

export function parseFillReply(reply: unknown): FillReply {
  if (!isRecord(reply)) return { state: "error" };
  switch (reply.state) {
    case "ok":
    case "no_fields":
    case "kept":
      return { state: reply.state };
    case "too_long":
      return typeof reply.limit === "number" ? { state: "too_long", limit: reply.limit } : { state: "error" };
    default:
      return { state: problem(reply.state) };
  }
}

/** How the content script reaches the background. Tests plug the gateway in directly. */
export interface Bridge {
  send(message: ToBackground): Promise<unknown>;
}
