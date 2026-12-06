// Content script: what the user submits (step 6.6). Watches for a submission of a login, registration or
// change-password form and tells the background what was typed, ONCE, at that moment.
//
// What counts as a submission, all of them only when the user did it (`isTrusted`):
//   - the form's `submit` event;
//   - a click on a button of the form, or, for fields outside any `<form>` (single-page apps), on a
//     button of the block that holds them;
//   - Enter in one of the fields.
// A click and the `submit` it causes are one submission (the second is ignored for a moment).
//
// What it never does: read a value while the user types. There is no `input`/`keyup` listener here, and
// a value is read only inside the handler of one of the events above. Fields still holding what Aegis
// filled, untouched since, are never reported (the proposal would offer back what is already saved).
// Nothing is stored here: the values go to the background in one message and out of this function.
// Nothing is announced to the page: no event, no global, no node.

import type { Bridge, CaptureForm, ToBackground } from "./bridge.ts";
import { parseCaptureReply } from "./bridge.ts";
import type { FieldDetector } from "./detect/detector.ts";
import { hasToken } from "./detect/signals.ts";
import type { FilledRegistry } from "./ui/fill.ts";

export interface CaptureOptions {
  doc: Document;
  detector: Pick<FieldDetector, "groups" | "forms">;
  bridge: Bridge;
  filled?: FilledRegistry;
  /** Tests only: what counts as an event from the user. */
  isTrusted?: (event: Event) => boolean;
  /** The background holds a proposal for these password fields: the page may navigate, or change in place. */
  onPending?: (passwords: readonly HTMLInputElement[]) => void;
  /** A second trigger on the same fields within this time is the same submission. */
  dedupeMs?: number;
}

/** One submittable thing on the page: a login group or a registration / change form. */
interface Candidate {
  /** The field the submission is known by. */
  anchor: HTMLInputElement;
  fields: HTMLInputElement[];
  /** The password fields: when they are gone, the page moved on. */
  passwords: HTMLInputElement[];
  form: HTMLFormElement | null;
  /** The message to send (values read now), or null when there is nothing worth proposing. */
  read(): ToBackground | null;
}

const BUTTONS = "button, input[type=submit], input[type=button], input[type=image], [role=button]";
const MAX_BLOCK_LEVELS = 6;
/** How far up from the clicked node a button is looked for (an icon inside a few wrappers inside the button). */
const MAX_BUTTON_LEVELS = 10;

function isTypingField(el: Element): boolean {
  if (el.localName === "textarea" || el.localName === "select") return true;
  if (el.localName !== "input") return false;
  const type = (el as HTMLInputElement).type;
  return type !== "submit" && type !== "button" && type !== "image" && type !== "reset";
}

/** Buttons that are not "send the form": they show the password, cancel, generate one, sign in elsewhere. */
const NOT_SUBMIT: ReadonlySet<string> = new Set([
  "show", "hide", "toggle", "reveal", "visibility", "eye", "peek", "mostra", "nascondi",
  "cancel", "annulla", "back", "indietro", "close", "chiudi", "reset", "forgot", "dimenticato", "dimenticata",
  "recover", "recupera", "help", "aiuto", "generate", "suggest", "genera", "suggerisci",
  "google", "apple", "facebook", "github", "microsoft", "twitter", "passkey", "sso",
]);

function composedParent(el: Element): Element | null {
  if (el.parentElement) return el.parentElement;
  const root = el.getRootNode() as Partial<ShadowRoot>;
  return root.host ?? null;
}

function composedContains(ancestor: Element, el: Element): boolean {
  for (let n: Element | null = el; n; n = composedParent(n)) if (n === ancestor) return true;
  return false;
}

function labelOf(button: Element): string {
  const own = ["aria-label", "title", "id", "name", "data-testid", "value"].map((a) => button.getAttribute(a) ?? "").join(" ");
  const text = (button.textContent ?? "").trim().slice(0, 60);
  // A button with a visible label says what it does in it ("Sign in", even with `class="show-loader"`); an icon-only
  // one (the eye that shows the password) says it only in its class.
  const visible = ["aria-label", "title", "value"].map((a) => button.getAttribute(a) ?? "").join(" ") + text;
  const iconOnly = !/[\p{L}\p{N}]/u.test(visible);
  return iconOnly ? `${own} ${text} ${button.getAttribute("class") ?? ""}` : `${own} ${text}`;
}

function trimmed(field: HTMLInputElement | null): string | null {
  const v = field?.value.trim() ?? "";
  return v === "" ? null : v;
}

export class Capture {
  readonly #options: CaptureOptions;
  readonly #trusted: (event: Event) => boolean;
  #last: { anchor: HTMLInputElement; at: number } | null = null;
  #started = false;

  constructor(options: CaptureOptions) {
    this.#options = options;
    this.#trusted = options.isTrusted ?? ((e) => e.isTrusted);
  }

  start(): void {
    if (this.#started) return;
    this.#started = true;
    const doc = this.#options.doc;
    doc.addEventListener("submit", this.#onSubmit, true);
    doc.addEventListener("click", this.#onClick, true);
    doc.addEventListener("keydown", this.#onKey, true);
  }

  stop(): void {
    if (!this.#started) return;
    this.#started = false;
    const doc = this.#options.doc;
    doc.removeEventListener("submit", this.#onSubmit, true);
    doc.removeEventListener("click", this.#onClick, true);
    doc.removeEventListener("keydown", this.#onKey, true);
  }

  readonly #onSubmit = (e: Event): void => {
    if (!this.#trusted(e)) return;
    const form = e.composedPath?.()[0] ?? e.target;
    if (!form || (form as Element).localName !== "form") return;
    for (const c of this.#candidates()) if (c.form === form) this.#submit(c);
  };

  readonly #onClick = (e: Event): void => {
    if (!this.#trusted(e)) return;
    const button = this.#buttonOf(e);
    if (!button) return;
    const candidates = this.#candidates();
    const form = (button as Partial<HTMLButtonElement>).form ?? null;
    if (form) {
      for (const c of candidates) if (c.form === form) this.#submit(c);
      return;
    }
    // No form: the nearest block around the button that holds the fields of a candidate.
    let level = 0;
    for (let a = composedParent(button); a && level < MAX_BLOCK_LEVELS; a = composedParent(a), level++) {
      const here = candidates.filter((c) => c.form === null && c.fields.every((f) => composedContains(a, f)));
      if (here.length > 0) {
        for (const c of here) this.#submit(c);
        return;
      }
    }
  };

  readonly #onKey = (e: KeyboardEvent): void => {
    if (e.key !== "Enter" || e.isComposing || e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return;
    if (!this.#trusted(e)) return;
    const target = e.composedPath()[0];
    if (!target || (target as Node).nodeType !== 1) return;
    for (const c of this.#candidates()) if (c.fields.includes(target as HTMLInputElement)) this.#submit(c);
  };

  /** The submit-like button an event came from, or null (a link, a toggle, anything else). */
  #buttonOf(e: Event): Element | null {
    const path = e.composedPath();
    const first = path[0] as Element | undefined;
    // a click in a field (even one inside a clickable container) is not a click on a button
    if (first && first.nodeType === 1 && isTypingField(first)) return null;
    const levels = Math.min(path.length, MAX_BUTTON_LEVELS);
    for (let i = 0; i < levels; i++) {
      const node = path[i];
      if (!node || (node as Node).nodeType !== 1) continue;
      const el = node as Element;
      const tag = el.localName;
      if (tag === "form" || tag === "body" || tag === "html") break;
      if (!el.matches(BUTTONS)) continue;
      if ((el as HTMLButtonElement).type === "reset") return null;
      return hasToken(labelOf(el), NOT_SUBMIT) ? null : el;
    }
    return null;
  }

  #candidates(): Candidate[] {
    const out: Candidate[] = [];
    const filled = this.#options.filled;
    for (const g of this.#options.detector.groups()) {
      const fields = [g.username, g.password].filter((f): f is HTMLInputElement => f !== null);
      const anchor = g.password ?? g.username;
      if (!anchor) continue;
      out.push({
        anchor,
        fields,
        passwords: g.password ? [g.password] : [],
        form: g.form,
        read: () => {
          if (g.step === "first") {
            const username = trimmed(g.username);
            return username === null ? null : { kind: "aegis.capture-step", username };
          }
          const password = g.password?.value ?? "";
          if (password === "" || filled?.intact(g.password)) return null;
          return { kind: "aegis.capture", form: "login", username: trimmed(g.username), password };
        },
      });
    }
    for (const f of this.#options.detector.forms()) {
      const fields = [f.username, f.current, f.fresh, f.confirm].filter((x): x is HTMLInputElement => x !== null);
      out.push({
        anchor: f.fresh,
        fields,
        passwords: [f.current, f.fresh, f.confirm].filter((x): x is HTMLInputElement => x !== null),
        form: f.form,
        read: () => {
          const password = f.fresh.value;
          // A confirmation that differs is a form the page will refuse: nothing was chosen yet.
          if (password === "" || (f.confirm !== null && f.confirm.value !== password)) return null;
          if (filled?.intact(f.fresh)) return null;
          const form: CaptureForm = f.kind;
          return { kind: "aegis.capture", form, username: trimmed(f.username), password };
        },
      });
    }
    return out;
  }

  #submit(candidate: Candidate): void {
    const now = Date.now();
    const within = this.#options.dedupeMs ?? 1500;
    if (this.#last && this.#last.anchor === candidate.anchor && now - this.#last.at < within) return;
    // The only place a value is read: here, for this submission.
    const message = candidate.read();
    if (!message) return;
    this.#last = { anchor: candidate.anchor, at: now };
    void this.#options.bridge.send(message).then(
      (reply) => {
        const parsed = parseCaptureReply(reply);
        if (message.kind === "aegis.capture" && parsed.state === "ok" && parsed.pending) {
          this.#options.onPending?.(candidate.passwords);
        }
      },
      () => undefined,
    );
  }
}
