// Ties the detector, the overlay and the background together: icon click or Alt+ArrowDown on a
// login field asks the background for the logins; one match on the same host of an `https` page fills
// at once, several (or one that matches only by domain, or a page on `http`: D108/610) open the menu,
// and a locked database / a stopped app / no match are menu states of their own.
//
// The content script never holds a password before the user has chosen: the background sends
// the credentials only for `aegis.credentials`, and only the part the step needs.
//
// The field for the code of a second factor (step 6.7) works the same way, with logins that have a TOTP:
// the code is asked of the app (`aegis.totp`) only when the user has chosen, written into the field and
// dropped; it is never stored.
//
// The new password of a registration or change form (D151) has an icon too, with one choice in its menu: a password
// from the app's generator (`aegis.generate`), asked only when the user chose it and written into the new password
// and its confirmation. It is not marked as filled by Aegis, so the bar proposes to save it after the form is sent.

import {
  parseCredentialsReply,
  parseGenerateReply,
  parseLoginsReply,
  parsePageCommand,
  parsePush,
  parseTotpReply,
  type Bridge,
  type FillReply,
  type PageLogin,
  type PageSite,
  type Part,
  type Problem,
  type ToBackground,
  type TotpReply,
} from "../bridge.ts";
import type { LoginGroup, OtpGroup, PasswordForm } from "../detect/classify.ts";
import type { FieldDetector, FieldInfo } from "../detect/detector.ts";
import { fillGroup, fillNewPassword, fillOtp, type FilledRegistry, type GroupField, type OtpResult } from "./fill.ts";
import { within } from "./layer.ts";
import { Overlay, type MenuView } from "./overlay.ts";
import { stringsFor } from "./strings.ts";

export interface ControllerOptions {
  doc: Document;
  detector: Pick<FieldDetector, "groups" | "forms" | "infoFor" | "onChange" | "otpGroups" | "otpFor">;
  bridge: Bridge;
  /** The browser's UI language (`chrome.i18n.getUILanguage()`). */
  language?: string;
  /** Tests only: what counts as an event from the user. */
  isTrusted?: (event: Event) => boolean;
  /** Fields Aegis fills are recorded here, so that the proposal to save leaves them alone (step 6.6). */
  filled?: FilledRegistry;
  /** Waiting time before the "looking" message shows. */
  loadingDelayMs?: number;
  /**
   * A code with fewer seconds left than this is not written: the next one is asked for instead, once it
   * has started (question 540). 0 writes whatever the app gives.
   */
  minCodeSeconds?: number;
  /** Extra wait after the old code's expiry before asking for the next one, in ms. */
  codeSlackMs?: number;
}

/** Default for `minCodeSeconds`. */
export const MIN_CODE_SECONDS = 3;
const CODE_SLACK_MS = 500;

const PART: Record<FieldInfo["step"], Part> = { single: "both", first: "username", second: "password" };

/** The id of the generator's choice in the menu of a new password (D151): not a UUID, so never an entry's. */
const GENERATE = "aegis:generate";

/** The field of `group` that `field` is, for the rule of D150: a fill replaces that field and the ones after it. */
function roleOf(group: LoginGroup, field: Element): GroupField {
  return field === group.password ? "password" : "username";
}

/**
 * Whether the only login of the page may be filled on the first click (D99), or the menu must open
 * first (D108/610): only when it matches the very host (`host` or `path`) on an `https` page. A login
 * that matches only by domain (another subdomain) or a page on plain `http` gets the menu, with the
 * page's host above it, so the user sees where the password goes before it goes.
 */
export function fillsAtOnce(login: PageLogin, site: PageSite): boolean {
  return site.secure && login.match !== "domain";
}

/** The menu for `logins`; a single one that is not filled at once carries the page's host (D108/610). */
function menuOf(logins: readonly PageLogin[], site: PageSite): MenuView {
  const items = logins.map((l) => ({ id: l.entry, title: l.title, username: l.username }));
  const [only] = logins;
  return logins.length === 1 && only && !fillsAtOnce(only, site) ? { kind: "items", items, host: site.host } : { kind: "items", items };
}

/** The menu of a new-password field: the generator's choice only. */
function generateMenu(strings: ReturnType<typeof stringsFor>): MenuView {
  return { kind: "items", items: [{ id: GENERATE, title: strings.generate, username: strings.generateHint }] };
}

export class Controller {
  readonly #options: ControllerOptions;
  readonly #overlay: Overlay;
  readonly #trusted: (event: Event) => boolean;
  /** Bumped by every new activation and every close: an answer for an older one is dropped. */
  #token = 0;
  #field: Element | null = null;
  #view: MenuView["kind"] | null = null;
  #unsubscribe: (() => void) | null = null;
  readonly #strings: ReturnType<typeof stringsFor>;

  constructor(options: ControllerOptions) {
    this.#options = options;
    this.#trusted = options.isTrusted ?? ((e) => e.isTrusted);
    this.#strings = stringsFor(options.language);
    this.#overlay = new Overlay(options.doc, {
      strings: this.#strings,
      isTrusted: options.isTrusted,
      handlers: {
        onIcon: (field) => this.#onIcon(field),
        onChoose: (id) => void this.#choose(id),
        onDismiss: () => this.#afterClose(),
      },
    });
  }

  /** The overlay, for tests that need its host element. */
  get overlay(): Overlay {
    return this.#overlay;
  }

  start(): void {
    this.#unsubscribe = this.#options.detector.onChange(() => this.#sync());
    this.#options.doc.addEventListener("keydown", this.#onKey, true);
    this.#sync();
  }

  stop(): void {
    this.#unsubscribe?.();
    this.#unsubscribe = null;
    this.#options.doc.removeEventListener("keydown", this.#onKey, true);
    this.#token++;
    this.#overlay.destroy();
  }

  /** A message from the background (`locked` / `unlocked` while a menu is open). */
  onPush(message: unknown): void {
    const push = parsePush(message);
    if (!push || !this.#overlay.isMenuOpen || !this.#field) return;
    if (push.kind === "aegis.locked") {
      this.#token++;
      this.#show(this.#field, "locked");
    } else if (push.kind === "aegis.unlocked" && this.#view === "locked") {
      void this.#activate(this.#field, false);
    }
  }

  /**
   * A command from the background (`aegis.fill` from the popup, `aegis.open-menu` from the keyboard
   * command). Returns the answer for the background, or null when the message is not for this frame:
   * then nothing is sent back. Only the entry id arrives here; the credentials are fetched the same
   * way the menu does, with `aegis.credentials`.
   */
  onCommand(message: unknown): Promise<FillReply> | null {
    const command = parsePageCommand(message);
    if (!command) return null;
    if (command.kind === "aegis.open-menu") {
      const field = this.#focusedField();
      if (!field) return null;
      void this.#activate(field, true);
      return Promise.resolve({ state: "ok" });
    }
    return this.#fillFor(command.entry);
  }

  /** The element with the focus, looking through open shadow roots. */
  #active(): Element | null {
    let active: Element | null = this.#options.doc.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    return active;
  }

  /** The detected field with the focus (for a code in boxes: its first box, where the icon is). */
  #focusedField(): Element | null {
    const active = this.#active();
    if (!active) return null;
    if (this.#options.detector.infoFor(active) || this.#formOf(active)) return active;
    return this.#options.detector.otpFor(active)?.fields[0] ?? null;
  }

  /** The registration or change form whose new password (or its confirmation) `field` is (D151). */
  #formOf(field: Element): PasswordForm | null {
    return this.#options.detector.forms().find((f) => f.fresh === field || f.confirm === field) ?? null;
  }

  /** The popup chose `entry`: fill the group with the focus, or else the first group of the page (login fields first, then the code). */
  async #fillFor(entry: string): Promise<FillReply> {
    const { detector } = this.#options;
    // With a modal dialog open (or the page in fullscreen) only the fields inside it can be used: the others are inert
    // (D113/671, same search as the icons, D112/663-664). None of them inside: nothing to fill, rather than an inert field.
    const scope = this.#overlay.layer?.scope ?? null;
    const usable = (el: Element | null | undefined): boolean => !el || scope === null || within(el, scope);
    const all = detector.groups();
    const groups = scope === null ? all : all.filter((g) => [g.username, g.password].some((f) => f && usable(f)));
    const otps = scope === null ? detector.otpGroups() : detector.otpGroups().filter((g) => g.fields[0] && usable(g.fields[0]));
    const active = this.#active();
    const usableActive = active && usable(active) ? active : null;
    const focusedCode = usableActive ? (otps.find((g) => g.fields.includes(usableActive as HTMLInputElement)) ?? null) : null;
    const focusedLogin = usableActive ? groups.find((g) => g.username === usableActive || g.password === usableActive) : undefined;
    const code = focusedCode ?? (focusedLogin || groups.length > 0 ? null : (otps[0] ?? null));
    if (code) return this.#fillCodeFor(code, entry);
    const group = focusedLogin ?? groups[0];
    const field = group?.username ?? group?.password;
    const info = field ? detector.infoFor(field) : null;
    if (!field || !info) return { state: "no_fields" };
    const token = ++this.#token;
    const reply = parseCredentialsReply(await this.#send({ kind: "aegis.credentials", entry, part: PART[info.step], remember: info.step === "first" }));
    if (token !== this.#token) return { state: "error" };
    if (reply.state !== "ok") return { state: reply.state };
    const now = this.#options.detector.infoFor(field);
    if (!now) return { state: "no_fields" };
    // The popup's choice replaces the focused field and the ones after it, or the whole group when no field has the
    // focus (D150).
    const from = focusedLogin && usableActive ? roleOf(now.group, usableActive) : roleOf(now.group, field);
    const result = fillGroup(now.group, reply, { registry: this.#options.filled, from });
    if (result.limit !== undefined) return { state: "too_long", limit: result.limit };
    return { state: "ok" };
  }

  /** The popup's choice for the code field: the TOTP of `entry`, written into `group`. */
  async #fillCodeFor(group: OtpGroup, entry: string): Promise<FillReply> {
    const token = ++this.#token;
    const anchor = group.fields[0];
    const reply = await this.#obtainCode(entry, token, anchor);
    if (reply === null) return { state: "error" };
    if (reply.state !== "ok") return { state: reply.state };
    const now = anchor ? this.#options.detector.otpFor(anchor) : null;
    if (!now) return { state: "no_fields" };
    return this.#codeReply(fillOtp(now, reply.code, { registry: this.#options.filled, overwrite: "always" }));
  }

  #codeReply(result: OtpResult): FillReply {
    switch (result.outcome) {
      case "too_long":
        return { state: "too_long", limit: result.limit ?? 0 };
      case "mismatch":
        return { state: "error" };
      case "none":
        return { state: "no_fields" };
      default:
        return { state: "ok" };
    }
  }

  /**
   * The code of `entry` from the app, or null when the answer is no longer wanted. A code with fewer than
   * `minCodeSeconds` left is dropped and the next one is asked for once the clock has turned over.
   */
  async #obtainCode(entry: string, token: number, field: Element | undefined): Promise<TotpReply | null> {
    const ask = async (): Promise<TotpReply | null> => {
      const reply = parseTotpReply(await this.#send({ kind: "aegis.totp", entry }));
      return token === this.#token ? reply : null;
    };
    let reply = await ask();
    const min = this.#options.minCodeSeconds ?? MIN_CODE_SECONDS;
    if (reply?.state === "ok" && min > 0 && reply.expiresIn < min) {
      const wait = Math.max(0, reply.expiresIn) * 1000 + (this.#options.codeSlackMs ?? CODE_SLACK_MS);
      reply = null; // the old code is not kept while waiting
      if (field?.isConnected) this.#show(field, "loading");
      await new Promise((resolve) => setTimeout(resolve, wait));
      if (token !== this.#token) return null;
      reply = await ask();
    }
    return reply;
  }

  #sync(): void {
    const fields: Element[] = [];
    for (const g of this.#options.detector.groups()) {
      if (g.username) fields.push(g.username);
      if (g.password) fields.push(g.password);
    }
    // The code field of a second factor: one icon, on its first box.
    for (const g of this.#options.detector.otpGroups()) if (g.fields[0]) fields.push(g.fields[0]);
    // The new password of a registration or change form, and its confirmation: the generator (D151).
    for (const f of this.#options.detector.forms()) {
      fields.push(f.fresh);
      if (f.confirm) fields.push(f.confirm);
    }
    this.#overlay.setFields([...new Set(fields)]);
    if (!this.#overlay.isMenuOpen && this.#view !== null) this.#afterClose();
  }

  readonly #onKey = (e: KeyboardEvent): void => {
    if (e.key !== "ArrowDown" || !e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (!this.#trusted(e) || this.#overlay.isMenuOpen) return;
    const target = e.composedPath()[0];
    if (!target || (target as Node).nodeType !== 1) return;
    const { detector } = this.#options;
    const field = detector.infoFor(target as Element) || this.#formOf(target as Element) ? (target as Element) : (detector.otpFor(target as Element)?.fields[0] ?? null);
    if (!field) return;
    e.preventDefault();
    e.stopPropagation();
    void this.#activate(field, true);
  };

  #onIcon(field: Element): void {
    if (this.#overlay.menuField === field) {
      this.#overlay.closeMenu();
      this.#afterClose();
      return;
    }
    (field as HTMLElement).focus?.();
    void this.#activate(field, true);
  }

  #send(message: ToBackground): Promise<unknown> {
    return this.#options.bridge.send(message).catch((): unknown => ({ state: "error" }));
  }

  /** The menu went away (by the user, or because its field did): tell the background. */
  #afterClose(): void {
    this.#token++;
    this.#field = null;
    this.#view = null;
    void this.#send({ kind: "aegis.close" });
  }

  #show(field: Element, kind: MenuView["kind"], view?: MenuView): void {
    if (!field.isConnected) {
      if (this.#overlay.isMenuOpen) {
        this.#overlay.closeMenu();
        this.#afterClose();
      } else {
        this.#field = null;
        this.#view = null;
      }
      return;
    }
    this.#field = field;
    this.#view = kind;
    this.#overlay.showMenu(field, view ?? ({ kind } as MenuView));
  }

  /**
   * The logins for the page. `fresh`: the user just asked (icon or key), so a locked database gets the
   * app's unlock request and a single match is filled at once. Not fresh (the menu refreshing itself
   * after `unlocked`): the list is only shown, nothing is filled without a new action (question 502).
   */
  async #activate(field: Element, fresh: boolean): Promise<void> {
    const info = this.#options.detector.infoFor(field);
    const isCode = info === null && this.#options.detector.otpFor(field) !== null;
    if (!info && !isCode) {
      // A new password: the generator's choice, with nothing asked of the app until it is chosen (D151).
      if (!this.#formOf(field)) return;
      this.#token++;
      return this.#show(field, "items", generateMenu(this.#strings));
    }
    const token = ++this.#token;
    this.#field = field;
    const delay = this.#options.loadingDelayMs ?? 250;
    const timer = setTimeout(() => {
      if (token === this.#token) this.#show(field, "loading");
    }, delay);
    const reply = parseLoginsReply(await this.#send({ kind: "aegis.logins", unlock: fresh }));
    clearTimeout(timer);
    if (token !== this.#token || !field.isConnected) return;
    if (reply.state !== "ok") return this.#show(field, reply.state);
    const { logins, remembered, site } = reply;
    if (isCode) return this.#offerCodes(field, logins, remembered, site, fresh, token);
    // Second step of a two-step login: the entry chosen on the first step, when there is one.
    const known = fresh && info?.step === "second" && remembered !== null ? remembered : null;
    if (known !== null) return void (await this.#fill(field, known, token));
    if (logins.length === 0) return this.#show(field, "empty");
    const [only] = logins;
    if (fresh && logins.length === 1 && only && fillsAtOnce(only, site)) return void (await this.#fill(field, only.entry, token));
    this.#show(field, "items", menuOf(logins, site));
  }

  /** The menu of a code field: the logins that have a TOTP; the one remembered from the login page or the only one fills at once. */
  async #offerCodes(field: Element, logins: PageLogin[], remembered: string | null, site: PageSite, fresh: boolean, token: number): Promise<void> {
    const withCode = logins.filter((l) => l.totp);
    const known = fresh && remembered !== null && withCode.some((l) => l.entry === remembered) ? remembered : null;
    if (known !== null) return void (await this.#fillCode(field, known, token));
    const [only] = withCode;
    if (!only) return this.#show(field, logins.length === 0 ? "empty" : "no_totp");
    if (fresh && withCode.length === 1 && fillsAtOnce(only, site)) return void (await this.#fillCode(field, only.entry, token));
    this.#show(field, "items", menuOf(withCode, site));
  }

  async #choose(entry: string): Promise<void> {
    const field = this.#field;
    if (!field) return;
    const token = ++this.#token;
    if (entry === GENERATE) await this.#generate(field, token);
    else if (this.#options.detector.otpFor(field)) await this.#fillCode(field, entry, token);
    else await this.#fill(field, entry, token);
  }

  /** The generator's choice (D151): a new password from the app, into the new password and its confirmation. */
  async #generate(field: Element, token: number): Promise<void> {
    const reply = parseGenerateReply(await this.#send({ kind: "aegis.generate" }));
    if (token !== this.#token || !field.isConnected) return;
    if (reply.state !== "ok") return this.#show(field, reply.state satisfies Problem);
    // The form may have changed while the app answered: use the field's current one.
    const form = this.#formOf(field);
    if (!form) return this.#show(field, "error");
    const result = fillNewPassword(form, reply.password);
    if (result.outcome === "too_long") return this.#show(field, "too_long", { kind: "too_long", limit: result.limit ?? 0 });
    if (result.outcome !== "filled") return this.#show(field, "error");
    this.#overlay.closeMenu();
    this.#afterClose();
  }

  async #fillCode(field: Element, entry: string, token: number): Promise<void> {
    const reply = await this.#obtainCode(entry, token, field);
    if (reply === null || !field.isConnected) return;
    if (reply.state === "no_totp") return this.#show(field, "no_code");
    if (reply.state !== "ok") return this.#show(field, reply.state satisfies Problem);
    const group = this.#options.detector.otpFor(field);
    if (group) {
      // Chosen from the menu of the code field: an earlier code in it is replaced (D150).
      const result = fillOtp(group, reply.code, { registry: this.#options.filled, overwrite: "always" });
      if (result.outcome === "too_long") return this.#show(field, "too_long", { kind: "too_long", limit: result.limit ?? 0 });
      if (result.outcome === "mismatch") return this.#show(field, "error");
    }
    this.#overlay.closeMenu();
    this.#afterClose();
  }

  async #fill(field: Element, entry: string, token: number): Promise<void> {
    const info = this.#options.detector.infoFor(field);
    if (!info) return;
    const reply = parseCredentialsReply(await this.#send({ kind: "aegis.credentials", entry, part: PART[info.step], remember: info.step === "first" }));
    if (token !== this.#token || !field.isConnected) return;
    if (reply.state !== "ok") return this.#show(field, reply.state satisfies Problem);
    // The group may have changed while the app answered: use the field's current group.
    const now = this.#options.detector.infoFor(field);
    if (now) {
      // The field the menu belongs to and the ones after it take the entry's values, whatever they held (D150); a
      // field before it keeps what the user put there.
      const result = fillGroup(now.group, reply, { registry: this.#options.filled, from: roleOf(now.group, field) });
      // A value that does not fit the field is the one outcome the user must hear about.
      if (result.limit !== undefined) return this.#show(field, "too_long", { kind: "too_long", limit: result.limit });
    }
    this.#overlay.closeMenu();
    this.#afterClose();
  }
}
