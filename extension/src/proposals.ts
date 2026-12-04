// Proposals to save a new login or to update a changed password (step 6.6): the background's side.
//
// The content script reports what the user submitted (`aegis.capture`); the background compares it with
// the logins of the sender's site, decides what to propose, and keeps the credentials until the user
// answers in the bar (`aegis.answer`). The password is held HERE and nowhere else:
//
// - in the memory of the background only (never `storage.session`, never `storage.local`), at most
//   one proposal per tab and `MAX_PENDING` in all;
// - until the user answers, the tab closes, or `PENDING_MS` pass, whichever comes first (a timer clears
//   it on top of the check on every access);
// - never sent back to the content script: the bar gets the host, the username and the titles of the
//   entries it may update (`ProposalView`), nothing else.
//
// The URL sent to the app is the sender's, taken when the form was submitted (the main frame, checked by
// the gateway): never a field of a message. After a navigation the bar may be drawn by a page of
// another site (a login that redirects); the save still goes to the site the credentials were typed on,
// and the bar names that site. On a page of another host the bar carries no username and no titles of
// entries (D108/612): only "save / update the login of `host`?". An update with several entries to choose
// from cannot be asked that way, so it is not drawn there (question 620); it is if a page of the login's
// host asks again.
//
// The username of the first step of a two-step login serves only a second step on the same host
// (D108/612): a second step on another site in the same tab does not get it.
//
// "Was the password changed?" is answered by the app, with `check_password` for the entry that has the
// same username (step 5.7, D102/531): the typed password goes to the app, which answers yes or no; the
// saved password never comes to the extension.
//
// The app is not running: the bar says so once per browser session (D102/536, `unavailableOnce`); after
// that such a proposal is dropped without a word.
//
// The group of a new login (step 6.20, D137): when the proposal becomes "save", the groups and the
// database's default are asked of the app (`get_groups`) and kept with it. The bar offers them; the
// answer names one by UUID, which must be one of those kept, else the save goes without a group (the
// app's default). An older app answers `unknown_type`: no choice is offered, `save_login` carries no
// group. On a page of another host the bar offers no groups either (as for the username, D108/612).

import type { AnswerReply, CaptureForm, CaptureReply, ProposalGroup, ProposalReply, ProposalTarget, ProposalView, Push, ToBackground } from "./bridge.ts";
import type { Link, Target, Where } from "./gateway.ts";
import type { Event, Login, Request, Response } from "./message.ts";
import { isAppUnavailable } from "./native.ts";
import { MemoryNever, type NeverStore } from "./never.ts";
import { MemoryOnce, type OnceFlag } from "./once.ts";

export interface ProposalsOptions {
  /** A connection to the app, opened when needed. */
  connect: () => Promise<Link>;
  /** Delivers a push to a frame. A rejection means "no receiver yet": the push is tried again. */
  push: (target: Target, push: Push) => void | Promise<unknown>;
  now: () => number;
  /** The entry chosen on the first step of a two-step login in this tab (D99/505), if any. */
  recall: (tabId: number) => Promise<string | null>;
  /** How long the credentials wait for an answer. */
  pendingMs?: number;
  /** How long after the submission a navigation can still bring the bar (the user may have navigated for another reason later). */
  navigationMs?: number;
  /** How long the username of a first step is kept. */
  stepMs?: number;
  /** Pause between two tries to hand the bar to a page that is still loading. */
  retryMs?: number;
  /** "Aegis is not running" was shown in this browser session (D102/536); default: memory. */
  unavailableOnce?: OnceFlag;
  /** The sites the user said "never" to (step 8.2): a submission there is not even held. Default: memory. */
  never?: NeverStore;
}

export const PENDING_MS = 2 * 60 * 1000;
export const NAVIGATION_MS = 20 * 1000;
export const STEP_MS = 10 * 60 * 1000;
export const MAX_PENDING = 16;
/** The most entries offered in one "update" proposal. */
const MAX_TARGETS = 8;
/** Beyond this many candidates the saved passwords are not compared one by one. */
const MAX_COMPARED = 3;

type Stage = "analysing" | "save" | "update" | "locked" | "app_unavailable" | "error" | "none";

interface Pending {
  tab: number;
  url: string;
  /** The hostname, for the bar's texts. */
  host: string;
  /** `URL.host` (with the port): pages of another one get the bar without username or titles (D108/612). */
  site: string;
  form: CaptureForm;
  username: string | null;
  /** Null once dropped. */
  password: string | null;
  created: number;
  expires: number;
  /** The bar was drawn at least once: from now on it stays until answered. */
  shown: boolean;
  busy: boolean;
  stage: Stage;
  targets: ProposalTarget[];
  /** "save": the groups the app offered, and its default (null: none offered). */
  groups: ProposalGroup[];
  defaultGroup: string | null;
  ready: Promise<void>;
  /** Whether this proposal may show "Aegis is not running" (asked once per proposal). */
  notice: Promise<boolean> | null;
  timer: ReturnType<typeof setTimeout> | null;
}

type Captured = Extract<ToBackground, { kind: "aegis.capture" }>;
type Answered = Extract<ToBackground, { kind: "aegis.answer" }>;

const sameUser = (a: string, b: string): boolean => a.trim() !== "" && a.trim().toLowerCase() === b.trim().toLowerCase();

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

/** `URL.host`: host and port, the unit "same site" is decided on for the bar and the first step (D108/612). */
function siteKey(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}

/**
 * The URL a new entry is saved with (D108/613): `scheme://host[:port]/path`, without user information,
 * query or fragment. `URL.host` is in Punycode and leaves out the default port, as the browser shows it.
 */
export function savedUrl(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}${u.pathname}`;
  } catch {
    return url;
  }
}

/** The bar for a page of another host: no username, no titles of entries (D108/612). Null: it cannot be drawn there. */
function forAnotherSite(view: ProposalView): ProposalView | null {
  switch (view.kind) {
    case "save":
      return { kind: "save", host: view.host, username: null, groups: [], group: null };
    case "update": {
      const [only] = view.targets;
      if (view.targets.length !== 1 || !only) return null; // a choice without titles is no choice (question 620)
      return { kind: "update", host: view.host, username: null, targets: [{ entry: only.entry, title: "", username: "" }] };
    }
    default:
      return view;
  }
}

export class Proposals {
  readonly #options: ProposalsOptions;
  readonly #pending = new Map<number, Pending>();
  readonly #steps = new Map<number, { username: string; site: string; until: number }>();
  readonly #unavailableOnce: OnceFlag;
  readonly #never: NeverStore;

  constructor(options: ProposalsOptions) {
    this.#options = options;
    this.#never = options.never ?? new MemoryNever();
    this.#unavailableOnce = options.unavailableOnce ?? new MemoryOnce();
  }

  /** Tests: how many passwords are held right now. */
  get held(): number {
    let n = 0;
    for (const p of this.#pending.values()) if (p.password !== null) n++;
    return n;
  }

  /** The user submitted credentials in `where`'s page. */
  async capture(where: Where, message: Captured): Promise<CaptureReply> {
    const now = this.#options.now();
    const tab = where.target.tabId;
    this.#drop(tab);
    while (this.#pending.size >= MAX_PENDING) {
      const oldest = this.#pending.keys().next().value;
      if (oldest === undefined) break;
      this.#drop(oldest);
    }
    const ms = this.#options.pendingMs ?? PENDING_MS;
    const p: Pending = {
      tab,
      url: where.url,
      host: hostOf(where.url),
      site: siteKey(where.url),
      form: message.form,
      username: message.username,
      password: message.password,
      created: now,
      expires: now + ms,
      shown: false,
      busy: false,
      stage: "analysing",
      targets: [],
      groups: [],
      defaultGroup: null,
      ready: Promise.resolve(),
      notice: null,
      timer: null,
    };
    p.timer = setTimeout(() => this.#expire(p), ms);
    (p.timer as { unref?: () => void }).unref?.();
    // Registered BEFORE anything is awaited: on a fast page the browser reports "loaded" within milliseconds of the
    // submission, and `tabLoaded` must find the proposal then (it waits for `ready`), or the bar is never drawn.
    this.#pending.set(tab, p);
    p.ready = this.#prepare(p).catch(() => this.#fail(p, "error"));
    await p.ready;
    return { state: "ok", pending: this.#pending.get(tab) === p };
  }

  /** "Never for this site" (step 8.2): nothing is held, the app is not asked, no bar is drawn. Otherwise: analyse. */
  async #prepare(p: Pending): Promise<void> {
    if (await this.#isNever(p.url)) return this.#discard(p);
    await this.#analyse(p);
  }

  async #isNever(url: string): Promise<boolean> {
    try {
      return await this.#never.has(siteKey(url));
    } catch {
      return false; // the list cannot be read: the bar asks as usual
    }
  }

  /** The first step of a two-step login was submitted: only the username is kept, until the second step. */
  captureStep(where: Where, username: string): CaptureReply {
    const now = this.#options.now();
    const tab = where.target.tabId;
    this.#drop(tab);
    for (const [t, s] of this.#steps) if (s.until < now) this.#steps.delete(t);
    this.#steps.delete(tab);
    while (this.#steps.size >= MAX_PENDING) {
      const oldest = this.#steps.keys().next().value;
      if (oldest === undefined) break;
      this.#steps.delete(oldest);
    }
    this.#steps.set(tab, { username, site: siteKey(where.url), until: now + (this.#options.stepMs ?? STEP_MS) });
    return { state: "ok", pending: false };
  }

  /** What the bar should draw for this tab, or `none`. Marks the proposal as shown. */
  async view(where: Where): Promise<ProposalReply> {
    const p = this.#live(where.target.tabId);
    if (!p) return { state: "none" };
    await p.ready;
    if (this.#pending.get(p.tab) !== p || p.stage === "none" || p.stage === "analysing") return { state: "none" };
    if (!p.shown && this.#options.now() > p.created + (this.#options.navigationMs ?? NAVIGATION_MS)) return { state: "none" };
    if (!p.shown && p.stage === "app_unavailable") {
      // D102/536: once per browser session. A bar already drawn (the app went away after it) keeps its message.
      p.notice ??= this.#unavailableOnce.claim().catch(() => true);
      if (!(await p.notice)) {
        this.#discard(p);
        return { state: "none" };
      }
      if (this.#pending.get(p.tab) !== p) return { state: "none" };
    }
    let view: ProposalView;
    switch (p.stage) {
      case "save":
        view = { kind: "save", host: p.host, username: p.username ?? "", groups: p.groups, group: p.defaultGroup };
        break;
      case "update":
        view = { kind: "update", host: p.host, username: p.username, targets: p.targets };
        break;
      default:
        view = { kind: p.stage, host: p.host };
    }
    if (siteKey(where.url) !== p.site) {
      const stripped = forAnotherSite(view);
      if (stripped === null) return { state: "none" };
      view = stripped;
    }
    p.shown = true;
    return { state: "ok", view };
  }

  /** The user answered. The URL and the credentials are the ones kept when the form was submitted. */
  async answer(where: Where, message: Answered): Promise<AnswerReply> {
    const tab = where.target.tabId;
    const p = this.#live(tab);
    if (!p) return { state: "gone" };
    if (message.answer === "dismiss") {
      this.#drop(tab);
      return { state: "done" };
    }
    if (message.answer === "never") {
      // The site the credentials were typed on, the one the bar names (not the page the bar may be drawn on).
      const site = p.site;
      this.#drop(tab);
      try {
        return (await this.#never.add(site)) ? { state: "done" } : { state: "error" };
      } catch {
        return { state: "error" };
      }
    }
    await p.ready;
    if (this.#pending.get(tab) !== p) return { state: "gone" };
    if (p.busy) return { state: "busy" };
    p.busy = true;
    try {
      return message.answer === "unlock" ? await this.#unlock(p) : await this.#accept(p, message.entry, message.group ?? null);
    } finally {
      p.busy = false;
    }
  }

  async #unlock(p: Pending): Promise<AnswerReply> {
    const link = await this.#link();
    if (typeof link === "string") {
      this.#fail(p, link);
      return { state: link };
    }
    try {
      await link.request({ type: "unlock" });
    } catch {
      return { state: "error" };
    }
    return { state: "done" };
  }

  async #accept(p: Pending, chosen: string | null, group: string | null): Promise<AnswerReply> {
    if (p.stage === "locked") return { state: "locked" };
    if (p.stage === "app_unavailable" || p.stage === "error") return { state: p.stage };
    const { password } = p;
    if (password === null || (p.stage !== "save" && p.stage !== "update")) return { state: "gone" };
    let request: Request;
    if (p.stage === "save") {
      if (p.username === null) return { state: "gone" };
      // Only what the entry keeps (D108/613): the app trims the URL too, this keeps the rest off the pipe.
      request = { type: "save_login", url: savedUrl(p.url), username: p.username, password };
      // only a group the app offered for this proposal; the default needs no field
      if (group !== null && group !== p.defaultGroup && p.groups.some((g) => g.group === group)) request.group = group;
    } else {
      const entry = chosen ?? (p.targets.length === 1 ? (p.targets[0]?.entry ?? null) : null);
      if (entry === null || !p.targets.some((t) => t.entry === entry)) return { state: "error" };
      request = { type: "update_password", url: p.url, entry, password };
    }
    const link = await this.#link();
    if (typeof link === "string") {
      this.#fail(p, link);
      return { state: link };
    }
    let response: Response;
    try {
      response = await link.request(request);
    } catch {
      return { state: "error" };
    }
    if (response.type === "error") {
      if (response.code !== "locked") return { state: "error" };
      p.stage = "locked";
      return { state: "locked" };
    }
    if (response.type !== "saved") return { state: "error" };
    this.#steps.delete(p.tab);
    this.#drop(p.tab);
    return { state: "saved" };
  }

  /** The app unlocked: proposals that waited for it are looked at again, and a bar showing "locked" is told. */
  async onAppEvent(event: Event): Promise<void> {
    if (event.type !== "unlocked") return;
    const waiting = [...this.#pending.values()].filter((p) => p.stage === "locked");
    await Promise.all(
      waiting.map(async (p) => {
        const shown = p.shown;
        p.ready = this.#analyse(p).catch(() => this.#fail(p, "error"));
        await p.ready;
        if (shown) this.#pushShow({ tabId: p.tab, frameId: 0 }, 1);
      }),
    );
  }

  /** A page finished loading in `tabId`: the bar goes there when a proposal waits for it. */
  async tabLoaded(tabId: number): Promise<void> {
    const p = this.#live(tabId);
    if (!p) return;
    if (!p.shown && this.#options.now() > p.created + (this.#options.navigationMs ?? NAVIGATION_MS)) return;
    await p.ready;
    if (this.#pending.get(tabId) !== p) return;
    this.#pushShow({ tabId, frameId: 0 }, 4);
  }

  /** The tab closed. */
  forget(tabId: number): void {
    this.#drop(tabId);
    this.#steps.delete(tabId);
  }

  #pushShow(target: Target, tries: number): void {
    const again = () => {
      if (tries <= 1) return;
      const t = setTimeout(() => this.#pushShow(target, tries - 1), this.#options.retryMs ?? 500);
      (t as { unref?: () => void }).unref?.();
    };
    try {
      Promise.resolve(this.#options.push(target, { kind: "aegis.show-proposal" })).catch(again);
    } catch {
      again();
    }
  }

  #live(tab: number): Pending | null {
    const p = this.#pending.get(tab);
    if (!p) return null;
    if (this.#options.now() > p.expires) {
      this.#drop(tab);
      return null;
    }
    return p;
  }

  #expire(p: Pending): void {
    if (this.#pending.get(p.tab) === p) this.#drop(p.tab);
  }

  /** Forgets the proposal of a tab and the password with it. */
  #drop(tab: number): void {
    const p = this.#pending.get(tab);
    if (!p) return;
    if (p.timer !== null) clearTimeout(p.timer);
    p.timer = null;
    p.password = null;
    p.stage = "none";
    this.#pending.delete(tab);
  }

  /** Nothing to propose: forgets this proposal (not a newer one of the same tab) and its password. */
  #discard(p: Pending): void {
    if (this.#pending.get(p.tab) === p) this.#drop(p.tab);
    else p.password = null;
  }

  /** The app is out of reach: say so, and keep no password. */
  #fail(p: Pending, why: "app_unavailable" | "error"): void {
    p.password = null;
    p.targets = [];
    p.stage = why;
  }

  async #link(): Promise<Link | "app_unavailable" | "error"> {
    try {
      return await this.#options.connect();
    } catch (e) {
      return isAppUnavailable(e) ? "app_unavailable" : "error";
    }
  }

  /**
   * Decides what to propose: compares the submitted username with the site's logins and, for a login
   * with the same username, the password with the saved one. Sets `stage` (and `targets`); a submission
   * with nothing to propose is dropped.
   */
  async #analyse(p: Pending): Promise<void> {
    p.stage = "analysing";
    const link = await this.#link();
    if (typeof link === "string") return this.#fail(p, link);
    let response: Response;
    try {
      response = await link.request({ type: "get_logins", url: p.url });
    } catch {
      return this.#fail(p, "error");
    }
    if (response.type === "error") {
      if (response.code === "locked") {
        p.stage = "locked";
        return;
      }
      return this.#fail(p, "error");
    }
    if (response.type !== "logins") return this.#fail(p, "error");
    const logins = response.logins;

    const username = p.username ?? (await this.#earlierUsername(p, logins));
    let candidates: Login[];
    if (username !== null) {
      p.username = username;
      candidates = logins.filter((l) => sameUser(l.username, username));
      if (candidates.length === 0) {
        await this.#loadGroups(link, p);
        p.stage = "save";
        return;
      }
    } else if (p.form === "change") {
      candidates = logins; // a change-password page that does not say whose password it changes
    } else {
      return this.#discard(p); // a second step with no known username: nothing to propose
    }
    if (candidates.length === 0) return this.#discard(p);

    if (candidates.length <= MAX_COMPARED) {
      const password = p.password;
      for (const l of candidates) {
        const same = await this.#compare(link, p.url, l.entry, password);
        if (same === "locked") {
          p.stage = "locked";
          return;
        }
        if (same === "same") return this.#discard(p); // not changed: nothing to propose
      }
    }
    p.targets = candidates.slice(0, MAX_TARGETS).map((l) => ({ entry: l.entry, title: l.title, username: l.username }));
    p.stage = "update";
  }

  /** The groups for a new login (step 6.20). Any failure (an older app: `unknown_type`) leaves no choice. */
  async #loadGroups(link: Link, p: Pending): Promise<void> {
    p.groups = [];
    p.defaultGroup = null;
    try {
      const response = await link.request({ type: "get_groups" });
      if (response.type !== "groups" || !response.groups.some((g) => g.group === response.default)) return;
      p.groups = response.groups.map((g) => ({ group: g.group, path: g.path }));
      p.defaultGroup = response.default;
    } catch {
      // no choice: the app's default
    }
  }

  /** The username of the first step: the one submitted there, or else the one of the entry chosen with Aegis. */
  async #earlierUsername(p: Pending, logins: readonly Login[]): Promise<string | null> {
    const step = this.#steps.get(p.tab);
    // Only a second step on the host of the first (D108/612): another site never gets that username.
    if (step && step.until >= this.#options.now() && step.site === p.site) return step.username;
    let entry: string | null = null;
    try {
      entry = await this.#options.recall(p.tab);
    } catch {
      // No remembered choice.
    }
    const chosen = entry === null ? undefined : logins.find((l) => l.entry === entry);
    return chosen && chosen.username !== "" ? chosen.username : null;
  }

  /**
   * Is `password` the one saved in `entry`? Asked of the app with `check_password` (D102/531): the app
   * compares and answers yes or no. An answer that cannot be had (an older app answers `unknown_type`)
   * counts as "different": the update is proposed, and nothing falls back to `get_credentials`.
   */
  async #compare(link: Link, url: string, entry: string, password: string | null): Promise<"same" | "different" | "locked"> {
    if (password === null) return "different";
    try {
      const response = await link.request({ type: "check_password", url, entry, password });
      if (response.type === "error") return response.code === "locked" ? "locked" : "different";
      return response.type === "password_checked" && response.entry === entry && response.same ? "same" : "different";
    } catch {
      return "different";
    }
  }
}
