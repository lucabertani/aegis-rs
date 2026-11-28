// Ties the detector, the overlay and the background together: icon click or Alt+ArrowDown on a
// login field asks the background for the logins; one match fills at once, several open the menu,
// and a locked database / a stopped app / no match are menu states of their own.
//
// The content script never holds a password before the user has chosen: the background sends
// the credentials only for `aegis.credentials`, and only the part the step needs.

import {
  parseCredentialsReply,
  parseLoginsReply,
  parsePageCommand,
  parsePush,
  type Bridge,
  type FillReply,
  type Part,
  type Problem,
  type ToBackground,
} from "../bridge.ts";
import type { FieldDetector, FieldInfo } from "../detect/detector.ts";
import { fillGroup, type FilledRegistry } from "./fill.ts";
import { Overlay, type MenuView } from "./overlay.ts";
import { stringsFor } from "./strings.ts";

export interface ControllerOptions {
  doc: Document;
  detector: Pick<FieldDetector, "groups" | "infoFor" | "onChange">;
  bridge: Bridge;
  /** The browser's UI language (`chrome.i18n.getUILanguage()`). */
  language?: string;
  /** Tests only: what counts as an event from the user. */
  isTrusted?: (event: Event) => boolean;
  /** Fields Aegis fills are recorded here, so that the proposal to save leaves them alone (step 6.6). */
  filled?: FilledRegistry;
  /** Waiting time before the "looking" message shows. */
  loadingDelayMs?: number;
}

const PART: Record<FieldInfo["step"], Part> = { single: "both", first: "username", second: "password" };

export class Controller {
  readonly #options: ControllerOptions;
  readonly #overlay: Overlay;
  readonly #trusted: (event: Event) => boolean;
  /** Bumped by every new activation and every close: an answer for an older one is dropped. */
  #token = 0;
  #field: Element | null = null;
  #view: MenuView["kind"] | null = null;
  #unsubscribe: (() => void) | null = null;

  constructor(options: ControllerOptions) {
    this.#options = options;
    this.#trusted = options.isTrusted ?? ((e) => e.isTrusted);
    this.#overlay = new Overlay(options.doc, {
      strings: stringsFor(options.language),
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

  /** The detected field with the focus, looking through open shadow roots. */
  #focusedField(): Element | null {
    let active: Element | null = this.#options.doc.activeElement;
    while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
    return active && this.#options.detector.infoFor(active) ? active : null;
  }

  /** The popup chose `entry`: fill the group with the focus, or else the first group of the page. */
  async #fillFor(entry: string): Promise<FillReply> {
    const groups = this.#options.detector.groups();
    const focused = this.#focusedField();
    const group = groups.find((g) => g.username === focused || g.password === focused) ?? groups[0];
    const field = group?.username ?? group?.password;
    const info = field ? this.#options.detector.infoFor(field) : null;
    if (!field || !info) return { state: "no_fields" };
    const token = ++this.#token;
    const reply = parseCredentialsReply(await this.#send({ kind: "aegis.credentials", entry, part: PART[info.step], remember: info.step === "first" }));
    if (token !== this.#token) return { state: "error" };
    if (reply.state !== "ok") return { state: reply.state };
    const now = this.#options.detector.infoFor(field);
    if (!now) return { state: "no_fields" };
    const result = fillGroup(now.group, reply, { registry: this.#options.filled });
    if (result.limit !== undefined) return { state: "too_long", limit: result.limit };
    if (result.username === "kept" || result.password === "kept") return { state: "kept" };
    return { state: "ok" };
  }

  #sync(): void {
    const fields: Element[] = [];
    for (const g of this.#options.detector.groups()) {
      if (g.username) fields.push(g.username);
      if (g.password) fields.push(g.password);
    }
    this.#overlay.setFields(fields);
    if (!this.#overlay.isMenuOpen && this.#view !== null) this.#afterClose();
  }

  readonly #onKey = (e: KeyboardEvent): void => {
    if (e.key !== "ArrowDown" || !e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (!this.#trusted(e) || this.#overlay.isMenuOpen) return;
    const target = e.composedPath()[0];
    if (!target || (target as Node).nodeType !== 1 || !this.#options.detector.infoFor(target as Element)) return;
    e.preventDefault();
    e.stopPropagation();
    void this.#activate(target as Element, true);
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
    if (!info) return;
    const token = ++this.#token;
    this.#field = field;
    const delay = this.#options.loadingDelayMs ?? 250;
    const timer = setTimeout(() => {
      if (token === this.#token) this.#show(field, "loading");
    }, delay);
    const reply = parseLoginsReply(await this.#send({ kind: "aegis.logins", unlock: fresh }));
    clearTimeout(timer);
    if (token !== this.#token) return;
    if (reply.state !== "ok") return this.#show(field, reply.state);
    const { logins, remembered } = reply;
    // Second step of a two-step login: the entry chosen on the first step, when there is one.
    const known = fresh && info.step === "second" && remembered !== null ? remembered : null;
    if (known !== null) return void (await this.#fill(field, known, token));
    if (logins.length === 0) return this.#show(field, "empty");
    const [only] = logins;
    if (fresh && logins.length === 1 && only) return void (await this.#fill(field, only.entry, token));
    this.#show(field, "items", { kind: "items", items: logins.map((l) => ({ id: l.entry, title: l.title, username: l.username })) });
  }

  async #choose(entry: string): Promise<void> {
    const field = this.#field;
    if (!field) return;
    await this.#fill(field, entry, ++this.#token);
  }

  async #fill(field: Element, entry: string, token: number): Promise<void> {
    const info = this.#options.detector.infoFor(field);
    if (!info) return;
    const reply = parseCredentialsReply(await this.#send({ kind: "aegis.credentials", entry, part: PART[info.step], remember: info.step === "first" }));
    if (token !== this.#token) return;
    if (reply.state !== "ok") return this.#show(field, reply.state satisfies Problem);
    // The group may have changed while the app answered: use the field's current group.
    const now = this.#options.detector.infoFor(field);
    if (now) {
      const result = fillGroup(now.group, reply, { registry: this.#options.filled });
      // A value that does not fit the field is the one outcome the user must hear about.
      if (result.limit !== undefined) return this.#show(field, "too_long", { kind: "too_long", limit: result.limit });
      // A field with a different value was left alone (D100/511): the menu stays open and says so.
      if (result.username === "kept" || result.password === "kept") return this.#show(field, "kept");
    }
    this.#overlay.closeMenu();
    this.#afterClose();
  }
}
