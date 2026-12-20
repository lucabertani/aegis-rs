// Writing credentials into the fields of a login group, in a way the page's own code notices.
//
// Pages do not read `input.value` when the user presses "sign in": React, Vue and Angular keep a
// model of their own and update it from events. A bare `field.value = x` changes what is shown and
// nothing else, so the form stays "empty" for the page and the submit button stays disabled.
//
// Sequence for each field (what a user typing would cause, minus the typing itself):
//
//   1. focus()                       frameworks mark a field "touched" on blur; some listen to focus.
//   2. keydown                       once, key "Unidentified" (what an IME / autofill reports): pages
//                                    that enable their button from key events (the "vanilla" kind)
//                                    need at least one key event. Never one per character: it would
//                                    be slow, would hand the page the secret one key at a time, and
//                                    buys nothing a single pair does not.
//   3. value = x, through the        React defines its own `value` property on every controlled input
//      prototype's setter            to remember the last value it saw; an assignment through that
//                                    property makes the following `input` event look like "nothing
//                                    changed" and React drops it. The native setter of
//                                    `HTMLInputElement.prototype` bypasses it. Vue and Angular do not
//                                    care which setter was used.
//   4. input (InputEvent,            The event every framework listens to: React `onChange`, Vue
//      insertReplacementText)        `v-model`, Angular `DefaultValueAccessor`. `inputType` says
//                                    "replaced by a program"; `data` stays null so the event object
//                                    does not carry the secret around. Bubbles, not cancelable.
//   5. keyup                         closes the key pair of step 2 (validation on `keyup`).
//   6. change                        forms using `v-model.lazy`, `updateOn: "change"` and plain
//                                    `onchange` handlers.
//   7. blur()                        Angular `touched`, `updateOn: "blur"` and validation on `blur`.
//
// After the last field the focus goes back to the element that had it, so the user is where they
// were. No `compositionstart` / `compositionend`: Vue skips `input` events only while a composition
// it has seen start is open, and none is ever opened here, so there is nothing to close.
//
// Which fields are replaced (D150, revising D100/511): the user chose an entry from the menu of one field, so
// that field and the ones after it (username, then password) take the values of the entry even when they
// already hold something else; a field before it keeps a different value the user put there. Chosen from
// the username: both; from the password: the password only (the username is written only when empty).
//
// Left alone, never written: `readonly` and `disabled` fields; a field before the one chosen from that
// already holds a different value (see `FillOptions.from`); and every field of the group when one of the
// values is longer than the `maxlength` of its field (a script ignores `maxlength`, but the page's own
// validation does not, and a cut password is worse than none).
//
// The code of a second factor (step 6.7, `fillOtp`) goes through the same sequence, with the same rules, into
// the one field or, when the page spreads it over one-digit boxes, one digit per box in order.
//
// Nothing here puts a node, a property or a listener in the page: only the value and the standard
// events above, all dispatched from the field itself.

import type { LoginGroup, OtpGroup, PasswordForm } from "../detect/classify.ts";

export interface Credentials {
  username?: string;
  password?: string;
}

/** What happened to one field. */
export type FieldOutcome =
  /** The value was written and the events fired. */
  | "filled"
  /** Not touched: it holds a different, non-empty value and it comes before the field the fill started from. */
  | "kept"
  /** Not touched: `readonly` or `disabled`. */
  | "readonly"
  /** Not touched: the value is longer than the field's `maxlength`. */
  | "too_long"
  /** Nothing to do: no such field in the group, no such value, or the field left the page. */
  | "none";

export interface FillResult {
  username: FieldOutcome;
  password: FieldOutcome;
  /** The `maxlength` of the first field that is too short for its value, when one is. */
  limit?: number;
}

/** `never`: a field with a different non-empty value is left as it is. `always`: it is replaced. */
export type Overwrite = "never" | "always";

/** A field of a login group, in the order the fill goes through them. */
export type GroupField = "username" | "password";
const ORDER: readonly GroupField[] = ["username", "password"];

export interface FillOptions {
  /**
   * The field the user chose the entry from (D150): it and the fields after it are replaced, the ones
   * before it keep a different value. Omitted: nothing is replaced (for a code: see `overwrite`).
   */
  from?: GroupField;
  /** For a code (`fillOtp`): whether boxes holding another code are replaced. Omitted: `never`. */
  overwrite?: Overwrite;
  /** Told which fields were written, so that a form sent unchanged is not offered back for saving (step 6.6). */
  registry?: FilledRegistry;
}

/**
 * The fields Aegis filled and the user has not touched since. It keeps no value: only "this field still
 * holds what Aegis wrote". The first trusted `input` event on the field (typing, pasting, the browser's
 * own autofill) removes it; events a page dispatches do not count.
 */
export class FilledRegistry {
  readonly #fields = new WeakSet<Element>();
  readonly #listening = new WeakSet<Element>();
  readonly #trusted: (event: Event) => boolean;

  constructor(isTrusted: (event: Event) => boolean = (e) => e.isTrusted) {
    this.#trusted = isTrusted;
  }

  /** `field` was just written by Aegis (after its own events were fired). */
  mark(field: HTMLInputElement): void {
    this.#fields.add(field);
    if (this.#listening.has(field)) return;
    this.#listening.add(field);
    field.addEventListener("input", this.#onInput, { capture: true, passive: true });
  }

  /** Still holds what Aegis wrote. */
  intact(field: Element | null): boolean {
    return field !== null && this.#fields.has(field);
  }

  readonly #onInput = (e: Event): void => {
    if (this.#trusted(e) && e.currentTarget) this.#fields.delete(e.currentTarget as Element);
  };
}

function nativeSetter(view: Window & typeof globalThis): ((this: HTMLInputElement, value: string) => void) | null {
  const descriptor = Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, "value");
  return descriptor?.set ?? null;
}

/** The deepest focused element, walking through open shadow roots. */
function deepActiveElement(doc: Document): Element | null {
  let active: Element | null = doc.activeElement;
  while (active?.shadowRoot?.activeElement) active = active.shadowRoot.activeElement;
  return active;
}

function isDisabled(field: HTMLInputElement): boolean {
  try {
    return field.matches(":disabled");
  } catch {
    return field.disabled;
  }
}

/**
 * Writes `value` into `field` and fires the events of the sequence above. Does not check anything:
 * `fillGroup` decides whether the field may be written.
 */
export function setValue(field: HTMLInputElement, value: string): void {
  const view = field.ownerDocument.defaultView;
  if (!view) return;
  const key = { key: "Unidentified", bubbles: true, composed: true };
  if (deepActiveElement(field.ownerDocument) !== field) field.focus();
  field.dispatchEvent(new view.KeyboardEvent("keydown", key));
  const set = nativeSetter(view);
  if (set) set.call(field, value);
  else field.value = value;
  field.dispatchEvent(new view.InputEvent("input", { bubbles: true, composed: true, inputType: "insertReplacementText", data: null }));
  field.dispatchEvent(new view.KeyboardEvent("keyup", key));
  field.dispatchEvent(new view.Event("change", { bubbles: true }));
  field.blur();
}

interface Planned {
  field: HTMLInputElement;
  value: string;
}

function judge(field: HTMLInputElement | null, value: string | undefined, overwrite: Overwrite): FieldOutcome | Planned {
  if (field === null || value === undefined || !field.isConnected) return "none";
  if (field.readOnly || isDisabled(field)) return "readonly";
  if (field.maxLength >= 0 && value.length > field.maxLength) return "too_long";
  if (overwrite === "never" && field.value.trim() !== "" && field.value !== value) return "kept";
  return { field, value };
}

/** What `fillOtp` did: the outcome of the group as a whole (all boxes or none). */
export type OtpOutcome = FieldOutcome | "mismatch";

export interface OtpResult {
  outcome: OtpOutcome;
  /** The `maxlength` (or the number of boxes) that is too small for the code, when that is the reason. */
  limit?: number;
}

/**
 * Writes the code into the field of `group`, or one digit into each box. Nothing is written unless all of
 * it can be: a field with another value, a `readonly` one, a code longer than the field, or a row of boxes
 * that is not as long as the code leave the whole group alone. `mismatch`: more boxes than digits.
 */
export function fillOtp(group: OtpGroup, code: string, options: FillOptions = {}): OtpResult {
  const overwrite = options.overwrite ?? "never";
  const fields = group.fields;
  if (fields.length === 0 || code === "" || fields.some((f) => !f.isConnected)) return { outcome: "none" };
  const parts = fields.length === 1 ? [code] : Array.from(code);
  if (fields.length > 1) {
    if (parts.length > fields.length) return { outcome: "too_long", limit: fields.length };
    if (parts.length < fields.length) return { outcome: "mismatch" };
  }
  const verdicts = fields.map((f, n) => judge(f, parts[n], overwrite));
  const stop = (["too_long", "readonly", "kept", "none"] as const).find((o) => verdicts.includes(o));
  if (stop) {
    const result: OtpResult = { outcome: stop };
    if (stop === "too_long") result.limit = fields[verdicts.indexOf("too_long")]?.maxLength;
    return result;
  }
  const doc = fields[0]!.ownerDocument;
  const before = deepActiveElement(doc);
  for (const v of verdicts) {
    if (typeof v === "string") continue;
    setValue(v.field, v.value);
    options.registry?.mark(v.field);
  }
  if (before && before !== doc.body && before.isConnected) (before as HTMLElement).focus?.();
  return { outcome: "filled" };
}

/** What `fillNewPassword` did: the outcome of the new password and its confirmation together. */
export interface NewPasswordResult {
  outcome: "filled" | "readonly" | "too_long" | "none";
  /** The `maxlength` that is too small for the password, when that is the reason. */
  limit?: number;
}

/**
 * Writes a password the app generated (D151) into the new password of `form` and into its confirmation, both or
 * neither: a confirmation that differs would make the page refuse the form. They are replaced whatever they hold
 * (the user chose it from their menu, D150). They are NOT marked in a `FilledRegistry`: unlike a saved login, this
 * password is in no entry yet, and the proposal to save it after the form is sent is the point (step 6.6).
 */
export function fillNewPassword(form: PasswordForm, password: string): NewPasswordResult {
  const fields = [form.fresh, form.confirm].filter((f): f is HTMLInputElement => f !== null);
  const verdicts = fields.map((f) => judge(f, password, "always"));
  const stop = (["too_long", "readonly", "none"] as const).find((o) => verdicts.includes(o));
  if (stop) {
    const result: NewPasswordResult = { outcome: stop };
    if (stop === "too_long") result.limit = fields[verdicts.indexOf("too_long")]?.maxLength;
    return result;
  }
  const doc = form.fresh.ownerDocument;
  const before = deepActiveElement(doc);
  for (const v of verdicts) if (typeof v !== "string") setValue(v.field, v.value);
  if (before && before !== doc.body && before.isConnected) (before as HTMLElement).focus?.();
  return { outcome: "filled" };
}

/** Fills what is present in `credentials` into the fields of `group` that are still in the page. */
export function fillGroup(group: LoginGroup, credentials: Credentials, options: FillOptions = {}): FillResult {
  const start = options.from === undefined ? ORDER.length : ORDER.indexOf(options.from);
  const mode = (name: GroupField): Overwrite => (ORDER.indexOf(name) >= start ? "always" : "never");
  const verdicts = {
    username: judge(group.username, credentials.username, mode("username")),
    password: judge(group.password, credentials.password, mode("password")),
  };
  const result: FillResult = { username: "none", password: "none" };
  const limited = (["username", "password"] as const).find((name) => verdicts[name] === "too_long");
  if (limited) {
    // All or nothing: a form with a username and no password is no better than an empty one.
    for (const name of ["username", "password"] as const) {
      const v = verdicts[name];
      result[name] = typeof v === "string" ? v : "none";
    }
    result.limit = group[limited]?.maxLength;
    return result;
  }
  const doc = (group.username ?? group.password)?.ownerDocument;
  const before = doc ? deepActiveElement(doc) : null;
  for (const name of ["username", "password"] as const) {
    const v = verdicts[name];
    if (typeof v === "string") {
      result[name] = v;
      continue;
    }
    setValue(v.field, v.value);
    options.registry?.mark(v.field);
    result[name] = "filled";
  }
  if (before && before !== doc?.body && before.isConnected) (before as HTMLElement).focus?.();
  return result;
}
