// Messages between the content script and the background script (`runtime.sendMessage` only).
// The content script never carries a URL: the background takes it from the sender (docs/protocol.md, section 1).

/** What the content script may show of a login: never the password. */
export interface LoginItem {
  entry: string;
  title: string;
  username: string;
  /** The entry has a TOTP: it can fill the code field of a second factor (step 6.7). The secret never travels. */
  totp: boolean;
}

/** How well a login matches the page, as the app says in `get_logins` (docs/protocol.md). */
export type Match = "path" | "host" | "domain";

/** A login for the menu of the page: also how well it matches (step 6.10, D108/610). */
export interface PageLogin extends LoginItem {
  match: Match;
}

/**
 * The page the logins are for, as the BACKGROUND read it from `sender.url` (never from the page):
 * `host` is `URL.host`, so in Punycode and with the port when it is not the default; `secure` is `https`.
 */
export interface PageSite {
  host: string;
  secure: boolean;
}

/** Which parts of the credentials the content script is allowed to receive. */
export type Part = "username" | "password" | "both";

export type ToBackground =
  /** The logins for the sender's page. `unlock`: also ask the app to show its unlock request when locked. */
  | { kind: "aegis.logins"; unlock: boolean }
  /** The credentials of one entry; `remember`: keep the choice for the second step of this tab. */
  | { kind: "aegis.credentials"; entry: string; part: Part; remember: boolean }
  /**
   * The current TOTP code of one entry, for the code field of a second factor (step 6.7). Asked only at the
   * moment of filling; the background hands it over once and keeps nothing.
   */
  | { kind: "aegis.totp"; entry: string }
  /**
   * A new password from the app's generator, for the new password of a registration or change form (D151). Asked
   * only when the user chose it in the menu; the background hands it over once and keeps nothing.
   */
  | { kind: "aegis.generate" }
  /** The menu closed: no more pushes. */
  | { kind: "aegis.close" }
  /**
   * The user submitted a login, registration or change-password form (step 6.6). The password is sent
   * once, here, and kept by the background only until the proposal is answered. No URL: the sender's.
   */
  | { kind: "aegis.capture"; form: CaptureForm; username: string | null; password: string }
  /** The user submitted the first step of a two-step login: only the username, kept for the second step. */
  | { kind: "aegis.capture-step"; username: string }
  /** The page asks what the background proposes for this tab, to draw it. */
  | { kind: "aegis.pending" }
  /** The user answered the proposal in the bar. */
  /** `group` (step 6.20): the group chosen in the bar for a new login, one the background offered; absent or null: the default. */
  | { kind: "aegis.answer"; answer: Answer; entry: string | null; group?: string | null };

export type CaptureForm = "login" | "register" | "change";
/** `never`: do not propose again for this site (D102/533, step 8.2). */
export type Answer = "accept" | "dismiss" | "unlock" | "never";

/** Limit on the text of a username or a password taken from a page (the protocol allows 16 KiB). */
export const MAX_CAPTURED = 16 * 1024;

/** Failures a menu shows as a state of its own. */
export type Problem = "locked" | "app_unavailable" | "blocked" | "error";

export type LoginsReply = { state: "ok"; logins: PageLogin[]; remembered: string | null; site: PageSite } | { state: Problem };

export type TotpReply = { state: "ok"; code: string; expiresIn: number } | { state: Problem | "no_totp" };

export type CredentialsReply = { state: "ok"; username?: string; password?: string } | { state: Problem };

/** The answer to `aegis.generate` (D151). */
export type GenerateReply = { state: "ok"; password: string } | { state: Problem };

/** Background to content script, by `tabs.sendMessage` to the frames that have a menu open. */
export type Push = { kind: "aegis.locked" } | { kind: "aegis.unlocked" } | { kind: "aegis.show-proposal" };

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
    case "aegis.totp":
      return typeof message.entry === "string" && UUID.test(message.entry) ? { kind: "aegis.totp", entry: message.entry } : null;
    case "aegis.close":
      return { kind: "aegis.close" };
    case "aegis.generate":
      return { kind: "aegis.generate" };
    case "aegis.capture": {
      const { form, username, password } = message;
      if (form !== "login" && form !== "register" && form !== "change") return null;
      if (username !== null && typeof username !== "string") return null;
      if (typeof username === "string" && username.length > MAX_CAPTURED) return null;
      if (typeof password !== "string" || password === "" || password.length > MAX_CAPTURED) return null;
      return { kind: "aegis.capture", form, username, password };
    }
    case "aegis.capture-step":
      return typeof message.username === "string" && message.username !== "" && message.username.length <= MAX_CAPTURED
        ? { kind: "aegis.capture-step", username: message.username }
        : null;
    case "aegis.pending":
      return { kind: "aegis.pending" };
    case "aegis.answer": {
      const { answer, entry, group } = message;
      if (answer !== "accept" && answer !== "dismiss" && answer !== "unlock" && answer !== "never") return null;
      if (entry !== null && (typeof entry !== "string" || !UUID.test(entry))) return null;
      if (group !== undefined && group !== null && (typeof group !== "string" || !UUID.test(group))) return null;
      return { kind: "aegis.answer", answer, entry: entry ?? null, group: group ?? null };
    }
    default:
      return null;
  }
}

export function parsePush(message: unknown): Push | null {
  if (!isRecord(message)) return null;
  const kind = message.kind;
  return kind === "aegis.locked" || kind === "aegis.unlocked" || kind === "aegis.show-proposal" ? { kind } : null;
}

const PROBLEMS: readonly string[] = ["locked", "app_unavailable", "blocked", "error"];

function problem(state: unknown): Problem {
  return typeof state === "string" && PROBLEMS.includes(state) ? (state as Problem) : "error";
}

/** Reads the background's answer; a malformed one counts as `error`. */
export function parseLoginsReply(reply: unknown): LoginsReply {
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  if (!Array.isArray(reply.logins)) return { state: "error" };
  const site = reply.site;
  if (!isRecord(site) || typeof site.host !== "string" || typeof site.secure !== "boolean") return { state: "error" };
  const logins: PageLogin[] = [];
  for (const item of reply.logins) {
    if (!isRecord(item) || typeof item.entry !== "string" || typeof item.title !== "string" || typeof item.username !== "string") return { state: "error" };
    // Anything but a known quality counts as the weakest: the menu opens instead of filling at once.
    const match: Match = item.match === "path" || item.match === "host" ? item.match : "domain";
    logins.push({ entry: item.entry, title: item.title, username: item.username, totp: item.totp === true, match });
  }
  return { state: "ok", logins, remembered: typeof reply.remembered === "string" ? reply.remembered : null, site: { host: site.host, secure: site.secure } };
}

/** Reads the background's answer to `aegis.totp`; a malformed one counts as `error`. */
export function parseTotpReply(reply: unknown): TotpReply {
  if (isRecord(reply) && reply.state === "no_totp") return { state: "no_totp" };
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  if (typeof reply.code !== "string" || reply.code === "" || typeof reply.expiresIn !== "number" || !Number.isFinite(reply.expiresIn)) return { state: "error" };
  return { state: "ok", code: reply.code, expiresIn: reply.expiresIn };
}

/** Reads the background's answer to `aegis.generate`; a malformed one counts as `error`. */
export function parseGenerateReply(reply: unknown): GenerateReply {
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  if (typeof reply.password !== "string" || reply.password === "" || reply.password.length > MAX_CAPTURED) return { state: "error" };
  return { state: "ok", password: reply.password };
}

export function parseCredentialsReply(reply: unknown): CredentialsReply {
  if (!isRecord(reply) || reply.state !== "ok") return { state: problem(isRecord(reply) ? reply.state : null) };
  const out: CredentialsReply = { state: "ok" };
  if (typeof reply.username === "string") out.username = reply.username;
  if (typeof reply.password === "string") out.password = reply.password;
  return out;
}

/** What the background proposes to do with the credentials just submitted (step 6.6). Never a password. */
export interface ProposalTarget {
  entry: string;
  title: string;
  username: string;
}

/** A group a new login can be saved to (step 6.20): its UUID and its path, as the app sent them. */
export interface ProposalGroup {
  group: string;
  path: string;
}

export type ProposalView =
  /**
   * Save a new login. `username` null: the bar is on a page of another host and does not show it (D108/612).
   * `groups` (step 6.20): the groups to choose from, with `group` the database's default; empty (an older app, an
   * error, another site): no choice, the app uses its default.
   */
  | { kind: "save"; host: string; username: string | null; groups: ProposalGroup[]; group: string | null }
  /** Replace the password of one of `targets` (one, or several to choose from). */
  | { kind: "update"; host: string; username: string | null; targets: ProposalTarget[] }
  /** The database is locked: the credentials wait for the user to unlock it. */
  | { kind: "locked"; host: string }
  /** The app is not running: the credentials were dropped. */
  | { kind: "app_unavailable"; host: string }
  /** The app could not be reached for another reason: the credentials were dropped. */
  | { kind: "error"; host: string };

export type CaptureReply = { state: "ok"; pending: boolean } | { state: "blocked" | "error" };

export type ProposalReply = { state: "ok"; view: ProposalView } | { state: "none" | "blocked" | "error" };

export type AnswerReply =
  | { state: "saved" }
  /** Dismissed, or unlock asked of the app: nothing more to say. */
  | { state: "done" }
  | { state: "locked" }
  | { state: "app_unavailable" }
  /** Nothing pending (expired, answered, another tab). */
  | { state: "gone" }
  | { state: "busy" }
  | { state: "blocked" | "error" };

export function parseCaptureReply(reply: unknown): CaptureReply {
  if (!isRecord(reply)) return { state: "error" };
  if (reply.state === "ok") return { state: "ok", pending: reply.pending === true };
  return { state: reply.state === "blocked" ? "blocked" : "error" };
}

/** At most this many groups are offered (the app sends at most 1000). */
export const MAX_GROUPS = 1000;

function parseGroups(raw: unknown): ProposalGroup[] | null {
  if (raw === undefined) return [];
  if (!Array.isArray(raw) || raw.length > MAX_GROUPS) return null;
  const out: ProposalGroup[] = [];
  for (const g of raw) {
    if (!isRecord(g) || typeof g.group !== "string" || !UUID.test(g.group) || typeof g.path !== "string") return null;
    out.push({ group: g.group, path: g.path });
  }
  return out;
}

function parseTargets(raw: unknown): ProposalTarget[] | null {
  if (!Array.isArray(raw)) return null;
  const out: ProposalTarget[] = [];
  for (const t of raw) {
    if (!isRecord(t) || typeof t.entry !== "string" || typeof t.title !== "string" || typeof t.username !== "string") return null;
    out.push({ entry: t.entry, title: t.title, username: t.username });
  }
  return out;
}

export function parseProposalReply(reply: unknown): ProposalReply {
  if (!isRecord(reply)) return { state: "error" };
  if (reply.state === "none" || reply.state === "blocked") return { state: reply.state };
  if (reply.state !== "ok" || !isRecord(reply.view) || typeof reply.view.host !== "string") return { state: "error" };
  const { kind, host, username } = reply.view;
  switch (kind) {
    case "save": {
      if (typeof username !== "string" && username !== null) return { state: "error" };
      const groups = parseGroups(reply.view.groups);
      const group = reply.view.group;
      if (groups === null || (group !== undefined && group !== null && typeof group !== "string")) return { state: "error" };
      // a default that is not in the list selects nothing in particular: the first one is shown
      const chosen = typeof group === "string" && groups.some((g) => g.group === group) ? group : (groups[0]?.group ?? null);
      return { state: "ok", view: { kind, host, username, groups, group: chosen } };
    }
    case "update": {
      const targets = parseTargets(reply.view.targets);
      if (!targets || targets.length === 0 || (username !== null && typeof username !== "string")) return { state: "error" };
      return { state: "ok", view: { kind, host, username: username ?? null, targets } };
    }
    case "locked":
    case "app_unavailable":
    case "error":
      return { state: "ok", view: { kind, host } };
    default:
      return { state: "error" };
  }
}

const ANSWERS: readonly string[] = ["saved", "done", "locked", "app_unavailable", "gone", "busy", "blocked"];

export function parseAnswerReply(reply: unknown): AnswerReply {
  if (!isRecord(reply) || typeof reply.state !== "string" || !ANSWERS.includes(reply.state)) return { state: "error" };
  return { state: reply.state } as AnswerReply;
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
  /** The page has no login field (and no field for a code). */
  | { state: "no_fields" }
  /** The page asks for a code and the chosen login has no TOTP. */
  | { state: "no_totp" }
  | { state: "too_long"; limit: number }
  | { state: Problem };

export function parseFillReply(reply: unknown): FillReply {
  if (!isRecord(reply)) return { state: "error" };
  switch (reply.state) {
    case "ok":
    case "no_fields":
    case "no_totp":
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
