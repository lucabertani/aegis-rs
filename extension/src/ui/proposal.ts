// Ties the capture, the bar and the background together (step 6.6).
//
// When the bar is drawn:
//   - the page changed in place (a single-page app: the password fields went away after the click, no
//     page load): `watch()` looks for that for a few seconds, then draws;
//   - a new page loaded in the tab: the background pushes `aegis.show-proposal` (only when it holds a
//     proposal), then the bar is drawn here. In Safari the page also asks by itself (`askWhenLoaded`).
// In both cases only when the page has no password field to fill any more: a login page that comes back
// (wrong password) or a form that stays means the credentials were not accepted, and nothing is proposed.
//
// The content script gets the host, the username and the titles to draw, never a password; "Save" and
// "Update" only say which entry (when there were several), the background does the rest with the URL and
// the credentials it kept.

import {
  parseAnswerReply,
  parsePush,
  parseProposalReply,
  type Answer,
  type AnswerReply,
  type Bridge,
  type ProposalView,
  type ToBackground,
} from "../bridge.ts";
import type { FieldDetector } from "../detect/detector.ts";
import { isVisible } from "../detect/visibility.ts";
import { ProposalBar, type BarView } from "./bar.ts";
import { stringsFor } from "./strings.ts";

export interface ProposalControllerOptions {
  doc: Document;
  detector: Pick<FieldDetector, "groups" | "forms" | "scanNow">;
  bridge: Bridge;
  language?: string;
  isTrusted?: (event: Event) => boolean;
  /** How long the page is watched for its password fields to go away. */
  watchMs?: number;
  pollMs?: number;
  /** How long "Saved" stays. */
  savedMs?: number;
}

export class ProposalController {
  readonly #options: ProposalControllerOptions;
  readonly #bar: ProposalBar;
  #watch: number | null = null;
  #watchEnd: number | null = null;
  #host = "";
  #lastEntry: string | null = null;
  /** The group chosen for a new login (step 6.20), kept for "Try again". */
  #lastGroup: string | null = null;
  /** Whether the current proposal is an update (kept across "failed" → "Try again"). */
  #isUpdate = false;
  /** Bumped by every `show`: an answer for an older one is dropped. */
  #token = 0;
  #onPageShow: (() => void) | null = null;

  constructor(options: ProposalControllerOptions) {
    this.#options = options;
    this.#bar = new ProposalBar(options.doc, {
      strings: stringsFor(options.language),
      isTrusted: options.isTrusted,
      handlers: {
        onAccept: (entry, group) => void this.#accept(entry, group),
        onUnlock: () => void this.#unlock(),
        onDismiss: () => void this.#send({ kind: "aegis.answer", answer: "dismiss", entry: null }),
        onNever: () => void this.#send({ kind: "aegis.answer", answer: "never", entry: null }),
        onClosed: () => void this.#send({ kind: "aegis.answer", answer: "dismiss", entry: null }),
      },
    });
  }

  /** The bar, for tests that need its host element. */
  get bar(): ProposalBar {
    return this.#bar;
  }

  stop(): void {
    this.#stopWatching();
    if (this.#onPageShow) this.#options.doc.defaultView?.removeEventListener("pageshow", this.#onPageShow);
    this.#onPageShow = null;
    this.#token++;
    this.#bar.destroy();
  }

  /** A message from the background: a page loaded in this tab and a proposal waits for it. */
  onPush(message: unknown): void {
    if (parsePush(message)?.kind === "aegis.show-proposal") void this.#show();
  }

  /**
   * Safari: in some tabs `tabs.sendMessage` never reaches the page, and its promise resolves with `undefined`
   * as if it had (measured on 27.3: 23 messages lost of 23 in one tab, none of 39 in another). What the page
   * asks is always answered, so there the page asks once it has loaded (or comes back from the page cache)
   * instead of waiting for the push, which may be there before the page's port (page-link.ts). Where the push
   * arrives too, the same bar is drawn again.
   */
  askWhenLoaded(): void {
    const { doc } = this.#options;
    if (this.#onPageShow || !doc.defaultView) return;
    this.#onPageShow = () => void this.#show();
    doc.defaultView.addEventListener("pageshow", this.#onPageShow);
    if (doc.readyState === "complete") void this.#show();
  }

  /**
   * The background holds a proposal for `passwords`, the fields just submitted. If the page does not
   * navigate, the bar is drawn once those fields are gone (a single-page app); if it navigates, the push does it.
   */
  watch(passwords: readonly HTMLInputElement[]): void {
    this.#stopWatching();
    const gone = () => passwords.every((p) => !p.isConnected || !isVisible(p));
    const view = this.#options.doc.defaultView;
    if (!view) return;
    this.#watch = view.setInterval(() => {
      if (!gone()) return;
      this.#stopWatching();
      void this.#show();
    }, this.#options.pollMs ?? 250);
    this.#watchEnd = view.setTimeout(() => this.#stopWatching(), this.#options.watchMs ?? 10_000);
  }

  #stopWatching(): void {
    const view = this.#options.doc.defaultView;
    if (this.#watch !== null) view?.clearInterval(this.#watch);
    if (this.#watchEnd !== null) view?.clearTimeout(this.#watchEnd);
    this.#watch = null;
    this.#watchEnd = null;
  }

  #send(message: ToBackground): Promise<unknown> {
    return this.#options.bridge.send(message).catch((): unknown => ({ state: "error" }));
  }

  /** Asks the background what to draw, unless the page still has a password field to fill. */
  async #show(): Promise<void> {
    if (!this.#bar.isOpen) {
      this.#options.detector.scanNow();
      if (this.#options.detector.groups().some((g) => g.password) || this.#options.detector.forms().length > 0) return;
    }
    const token = ++this.#token;
    const reply = parseProposalReply(await this.#send({ kind: "aegis.pending" }));
    if (token !== this.#token) return;
    if (reply.state !== "ok") {
      this.#bar.close();
      return;
    }
    this.#host = reply.view.host;
    this.#lastEntry = null;
    this.#lastGroup = null;
    this.#isUpdate = reply.view.kind === "update";
    this.#bar.show(toBarView(reply.view));
  }

  async #accept(chosen: string | null, group: string | null | undefined): Promise<void> {
    const entry = chosen ?? this.#lastEntry;
    this.#lastEntry = entry;
    // "Try again" has no list: the group chosen the first time
    if (group !== undefined) this.#lastGroup = group;
    const token = ++this.#token;
    const reply = parseAnswerReply(await this.#send({ kind: "aegis.answer", answer: "accept", entry, group: this.#lastGroup }));
    if (token !== this.#token) return;
    this.#afterAnswer(reply, "accept");
  }

  async #unlock(): Promise<void> {
    const token = ++this.#token;
    const reply = parseAnswerReply(await this.#send({ kind: "aegis.answer", answer: "unlock", entry: null }));
    if (token !== this.#token) return;
    this.#afterAnswer(reply, "unlock");
  }

  #afterAnswer(reply: AnswerReply, answer: Answer): void {
    const host = this.#host;
    switch (reply.state) {
      case "saved":
        this.#bar.show({ kind: "saved", host, updated: this.#isUpdate }, this.#options.savedMs ?? 2500);
        break;
      case "done":
        // Unlock asked: the app shows its own request; `unlocked` brings the proposal back.
        if (answer === "unlock") this.#bar.show({ kind: "waiting", host });
        break;
      case "locked":
        this.#bar.show({ kind: "locked", host });
        break;
      case "app_unavailable":
        this.#bar.show({ kind: "app_unavailable", host });
        break;
      case "gone":
        this.#bar.close();
        break;
      case "busy":
        break;
      default:
        this.#bar.show({ kind: "failed", host });
    }
  }
}

function toBarView(view: ProposalView): BarView {
  return view;
}
