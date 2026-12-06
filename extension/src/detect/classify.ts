// Classification of the inputs of ONE document into login groups. Pure heuristics over
// the inputs, in composed tree order; no mutation, no observation, no messaging.
//
// A login group is one of:
//   "single": a password field and the username field that goes with it;
//   "first":  a lone username/email field of a two-step login (password comes in a later view);
//   "second": a lone password field (second step of a two-step login, or a password-only form).
//
// Not login groups, reported on their own as `PasswordForm` (step 6.6, D98/494): registration (a new
// password and usually its confirmation) and change of password (the current one, the new one and
// usually its confirmation). Excluded altogether: search, newsletter, one-time codes, hidden or
// disabled fields.

import {
  CURRENT_PASSWORD,
  LOGIN_BUTTON,
  LOGIN_CONTEXT,
  NEWSLETTER,
  NEW_PASSWORD,
  NOT_OTP,
  OTHER_DATA,
  OTP,
  OTP_CONTEXT,
  OTP_STRONG,
  OTP_WEAK,
  SEARCH,
  SUBSCRIBE_BUTTON,
  USERNAME_STRONG,
  USERNAME_WEAK,
  describe,
  hasToken,
  labelText,
  tokens,
} from "./signals.ts";
import { isUsable, isVisible } from "./visibility.ts";

export type LoginStep = "single" | "first" | "second";

export interface LoginGroup {
  step: LoginStep;
  username: HTMLInputElement | null;
  password: HTMLInputElement | null;
  form: HTMLFormElement | null;
}

/**
 * A form that sets a password instead of using one: `register` (a new account: the new password, its
 * confirmation, and a username or email when the form has one) or `change` (the current password is
 * asked for, or there is no username on the page at all, as on a reset page).
 */
export interface PasswordForm {
  kind: "register" | "change";
  username: HTMLInputElement | null;
  /** The password in use now (change forms only). */
  current: HTMLInputElement | null;
  /** The new password. */
  fresh: HTMLInputElement;
  /** The field that repeats the new password, when there is one. */
  confirm: HTMLInputElement | null;
  form: HTMLFormElement | null;
}

/**
 * The field (or the row of one-digit boxes) that takes the code of a second factor (step 6.7). Not a
 * login group: it has no username and no password, and is filled with the TOTP of an entry.
 */
export interface OtpGroup {
  /** One field, or the boxes of a code spread over one-digit fields, in order. */
  fields: HTMLInputElement[];
  form: HTMLFormElement | null;
}

export interface Classified {
  logins: LoginGroup[];
  forms: PasswordForm[];
  otps: OtpGroup[];
}

export interface ClassifyOptions {
  /** Path of the page (lower weight signal for the two-step first view). */
  pathname?: string;
  /** Password fields that were detected before and may now be shown as text ("show password"). */
  knownPasswords?: WeakSet<Element>;
}

/** How many ancestor levels count as "the same block" for fields outside a `<form>`. */
const NEAR_LEVELS = 5;
const FIRST_STEP_MIN_SCORE = 2;

const TEXT_TYPES = new Set(["", "text", "email", "tel"]);
const BAD_AUTOCOMPLETE = new Set([
  "one-time-code", "new-password", "given-name", "family-name", "additional-name", "name", "street-address",
  "address-line1", "address-line2", "address-level1", "address-level2", "postal-code", "country", "country-name",
  "organization", "cc-number", "cc-name", "cc-exp", "cc-csc", "bday", "sex", "url", "transaction-amount", "nickname",
]);

interface Info {
  el: HTMLInputElement;
  order: number;
  chain: Element[];
  isPassword: boolean;
  isText: boolean;
  visible: boolean;
  usable: boolean;
  auto: string[];
  desc: string;
}

function composedParent(el: Element): Element | null {
  if (el.parentElement) return el.parentElement;
  const root = el.getRootNode() as Partial<ShadowRoot>;
  return root.host ?? null;
}

function chainOf(el: Element): Element[] {
  const out: Element[] = [];
  for (let n = composedParent(el); n && out.length < 12; n = composedParent(n)) out.push(n);
  return out;
}

/** Levels up from each element to the first shared ancestor, or null if farther than `NEAR_LEVELS`. */
function near(a: Info, b: Info): boolean {
  if (a.el.form || b.el.form) return a.el.form === b.el.form;
  const inB = new Map<Element, number>();
  b.chain.forEach((x, i) => inB.set(x, i + 1));
  for (let i = 0; i < a.chain.length && i < NEAR_LEVELS; i++) {
    const j = inB.get(a.chain[i]!);
    if (j !== undefined) return j <= NEAR_LEVELS;
  }
  return false;
}

function inspect(el: HTMLInputElement, order: number, known: WeakSet<Element> | undefined): Info {
  const type = (el.getAttribute("type") ?? "").trim().toLowerCase();
  const auto = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  // A "password" field that asks for a one-time code is a code field, not a password (step 6.7).
  const isPassword = (type === "password" && !auto.includes("one-time-code")) || (known?.has(el) === true && (type === "text" || type === ""));
  const isText = !isPassword && TEXT_TYPES.has(type);
  const visible = isVisible(el);
  return {
    el,
    order,
    chain: chainOf(el),
    isPassword,
    isText,
    visible,
    usable: visible && isUsable(el),
    auto,
    desc: `${describe(el)} ${labelText(el)}`,
  };
}

function isNewPasswordField(i: Info): boolean {
  if (i.auto.includes("new-password")) return true;
  const own = describe(i.el, ["name", "id", "placeholder", "aria-label", "formcontrolname"]) + " " + labelText(i.el);
  return hasToken(own, NEW_PASSWORD);
}

/** The element whose attributes describe the block the field lives in. */
function container(i: Info): Element | null {
  if (i.el.form) return i.el.form;
  for (const a of i.chain.slice(0, NEAR_LEVELS)) {
    if (a.matches("form, [role=form], [role=search], dialog, section, main, fieldset")) return a;
  }
  return i.chain[1] ?? i.chain[0] ?? null; // the grandparent: the field's own "row" and its block
}

function containerText(c: Element | null): string {
  if (!c) return "";
  return `${describe(c, ["id", "class", "name", "action", "aria-label", "data-testid", "role"])}`;
}

function buttonsOf(c: Element | null): string[] {
  if (!c) return [];
  const out: string[] = [];
  for (const b of Array.from(c.querySelectorAll("button, input[type=submit], input[type=button], [role=button]")).slice(0, 8)) {
    out.push(b.localName === "input" ? (b as HTMLInputElement).value : (b.textContent ?? "").trim().slice(0, 40));
    out.push(b.getAttribute("aria-label") ?? "");
  }
  return out;
}

/**
 * The page's own code calls the field a username: `autocomplete=username`, or a username word in its
 * `name` / `id` with no word of other data there. Such a field is not excluded by other data mentioned
 * only in its placeholder or label, as in the ADFS page whose placeholder reads "Username (n.surname)".
 */
function namedUsername(i: Info): boolean {
  if (i.auto.includes("username")) return true;
  const own = describe(i.el, ["name", "id"]);
  return hasToken(own, USERNAME_STRONG) && !hasToken(own, OTHER_DATA);
}

/** Hard reasons why a text field is not a username: search, newsletter, OTP, other data. */
function isDistractor(i: Info, c: Element | null, signup = false): boolean {
  const type = (i.el.getAttribute("type") ?? "").toLowerCase();
  if (type === "search") return true;
  if (i.auto.some((a) => BAD_AUTOCOMPLETE.has(a) || a.startsWith("cc-"))) return true;
  if (i.el.closest("[role=search]") || c?.matches("[role=search]")) return true;
  if (hasToken(i.desc, SEARCH) || hasToken(i.desc, OTP) || hasToken(i.desc, NEWSLETTER)) return true;
  if (hasToken(i.desc, OTHER_DATA) && !namedUsername(i)) return true;
  const mode = (i.el.getAttribute("inputmode") ?? "").toLowerCase();
  const max = Number(i.el.getAttribute("maxlength") ?? "");
  if ((mode === "numeric" || i.el.getAttribute("pattern")?.startsWith("[0-9]")) && max > 0 && max <= 8) return true;
  const ctx = containerText(c) + " " + containerText(i.chain[0] ?? null);
  if (hasToken(ctx, SEARCH) || (!signup && hasToken(ctx, NEWSLETTER))) return true;
  if (!signup) for (const b of buttonsOf(c)) if (hasToken(b, SUBSCRIBE_BUTTON)) return true;
  return false;
}

function usernameScore(i: Info): number {
  let s = 0;
  if (i.auto.includes("username")) s += 3;
  if (hasToken(i.desc, USERNAME_STRONG)) s += 2;
  else if (hasToken(i.desc, USERNAME_WEAK)) s += 1;
  return s; // type=email alone proves nothing: newsletters and contact forms use it too
}

/** The best username candidate before `password` in the same form or block, or null. */
function pickUsername(password: Info, texts: readonly Info[], claimed: ReadonlySet<HTMLInputElement>, signup = false): Info | null {
  let best: Info | null = null;
  let bestScore = -1;
  for (const t of texts) {
    if (t.order > password.order || claimed.has(t.el) || !near(t, password)) continue;
    const c = container(t);
    if (isDistractor(t, c, signup)) continue;
    const score = usernameScore(t);
    if (score > bestScore || (score === bestScore && best !== null && t.order > best.order)) {
      best = t;
      bestScore = score;
    }
  }
  return best;
}

function isCurrentPasswordField(i: Info): boolean {
  if (i.auto.includes("current-password")) return true;
  const own = describe(i.el, ["name", "id", "placeholder", "aria-label", "formcontrolname"]) + " " + labelText(i.el);
  return hasToken(own, CURRENT_PASSWORD) && !hasToken(own, NEW_PASSWORD);
}

/** What a cluster of one to three usable password fields is, or null when it is none of the known shapes. */
function passwordForm(members: readonly Info[], texts: readonly Info[], claimed: Set<HTMLInputElement>): PasswordForm | null {
  const m = members.filter((i) => i.usable).sort((a, b) => a.order - b.order);
  const first = m[0];
  if (!first || m.length > 3) return null;
  let current: Info | null = null;
  let fresh: Info = first;
  let confirm: Info | null = null;
  if (m.length === 3) {
    [current, fresh, confirm] = [m[0]!, m[1]!, m[2]!];
  } else if (m.length === 2) {
    if (isCurrentPasswordField(first)) {
      current = first;
      fresh = m[1]!;
    } else {
      confirm = m[1]!;
    }
  }
  const user = pickUsername(first, texts, claimed, true); // a "Sign up" button is what a registration has
  if (user) claimed.add(user.el);
  // A lone new password with no username around is a reset page: it changes a password already saved.
  const kind = current !== null || (m.length === 1 && user === null) ? "change" : "register";
  return {
    kind,
    username: user?.el ?? null,
    current: current?.el ?? null,
    fresh: fresh.el,
    confirm: confirm?.el ?? null,
    form: fresh.el.form,
  };
}

const OTP_MIN_BOXES = 6;
const OTP_MAX_BOXES = 8;
/** Points a single field needs, with at least one hint from its name, label or surroundings, to count as a code field. */
const OTP_MIN_SCORE = 2;
const DIGITS_PLACEHOLDER = /^[0-9\u2022\u00b7*\s-]{4,10}$/;

function ownText(i: Info): string {
  return describe(i.el, ["name", "id", "placeholder", "aria-label", "formcontrolname"]) + " " + labelText(i.el);
}

function hasDigitHint(el: HTMLInputElement): boolean {
  const mode = (el.getAttribute("inputmode") ?? "").toLowerCase();
  const pattern = el.getAttribute("pattern") ?? "";
  return mode === "numeric" || (el.getAttribute("type") ?? "").toLowerCase() === "number" || /^(\[0-9\]|\\d)/.test(pattern);
}

/** Could hold a code at all: usable, free, text-like (or a "password" asking for a one-time code), not SMS, phone, card... */
function otpCandidate(i: Info, claimed: ReadonlySet<HTMLInputElement>): boolean {
  if (claimed.has(i.el) || !i.usable) return false;
  const type = (i.el.getAttribute("type") ?? "").trim().toLowerCase();
  if (type === "password") return i.auto.includes("one-time-code");
  if (type !== "number" && !TEXT_TYPES.has(type)) return false;
  const otherData = i.auto.some((a) => a !== "one-time-code" && (BAD_AUTOCOMPLETE.has(a) || a.startsWith("cc-") || a.startsWith("tel") || a === "email" || a === "username"));
  if (otherData || i.el.closest("[role=search]")) return false;
  const own = ownText(i);
  return !hasToken(own, NOT_OTP) && !hasToken(own, SEARCH) && !hasToken(own, NEWSLETTER);
}

function otpScore(i: Info, c: Element | null): number {
  let score = 0;
  let named = false;
  if (i.auto.includes("one-time-code")) {
    score += 3;
    named = true;
  }
  const own = ownText(i);
  if (hasToken(own, OTP_STRONG)) {
    score += 3;
    named = true;
  } else {
    const weak = new Set(tokens(own).filter((t) => OTP_WEAK.has(t)));
    if (weak.size > 0) {
      score += Math.min(weak.size, 2);
      named = true;
    }
  }
  if (hasDigitHint(i.el)) score += 1;
  const max = i.el.maxLength;
  if (max >= OTP_MIN_BOXES && max <= OTP_MAX_BOXES) score += 1;
  if (DIGITS_PLACEHOLDER.test(i.el.getAttribute("placeholder") ?? "")) score += 1;
  const around = c ? `${containerText(c)} ${(c.textContent ?? "").slice(0, 300)}` : "";
  if (hasToken(around, OTP_CONTEXT)) {
    score += 1;
    named = true;
  }
  return named ? score : 0; // digits and a length alone do not make a code field
}

/** Rows of 6 to 8 one-digit boxes next to each other, and the single fields that look like a code field. */
function findOtp(infos: readonly Info[], claimed: ReadonlySet<HTMLInputElement>): OtpGroup[] {
  const groups: OtpGroup[] = [];
  const used = new Set<HTMLInputElement>();
  let row: Info[] = [];
  const flush = (): void => {
    const hint = row.some((i) => i.auto.includes("one-time-code") || hasDigitHint(i.el) || hasToken(ownText(i), OTP_STRONG) || tokens(ownText(i)).some((t) => OTP_WEAK.has(t)));
    if (row.length >= OTP_MIN_BOXES && row.length <= OTP_MAX_BOXES && (row.length === OTP_MIN_BOXES || hint)) {
      groups.push({ fields: row.map((i) => i.el), form: row[0]!.el.form });
      for (const i of row) used.add(i.el);
    }
    row = [];
  };
  for (const i of infos) {
    if (!i.visible) continue; // a hidden field between the boxes does not break the row
    const box = otpCandidate(i, claimed) && i.el.maxLength === 1;
    if (box && (row.length === 0 || near(row[0]!, i))) {
      row.push(i);
      continue;
    }
    flush();
    if (box) row = [i];
  }
  flush();
  for (const i of infos) {
    if (used.has(i.el) || !otpCandidate(i, claimed)) continue;
    if (otpScore(i, container(i)) >= OTP_MIN_SCORE) groups.push({ fields: [i.el], form: i.el.form });
  }
  const at = (g: OtpGroup): number => infos.findIndex((i) => i.el === g.fields[0]);
  return groups.sort((a, b) => at(a) - at(b));
}

export function classify(inputs: readonly HTMLInputElement[], opts: ClassifyOptions = {}): LoginGroup[] {
  return classifyAll(inputs, opts).logins;
}

export function classifyAll(inputs: readonly HTMLInputElement[], opts: ClassifyOptions = {}): Classified {
  const infos = inputs.map((el, n) => inspect(el, n, opts.knownPasswords));
  const passwords = infos.filter((i) => i.isPassword && i.visible);
  const groups: LoginGroup[] = [];
  const forms: PasswordForm[] = [];
  let otps: OtpGroup[] = [];

  // 1. Cluster the visible passwords: same form, or close together outside a form.
  const parent = passwords.map((_, n) => n);
  const find = (n: number): number => (parent[n] === n ? n : (parent[n] = find(parent[n]!)));
  for (let a = 0; a < passwords.length; a++) {
    for (let b = a + 1; b < passwords.length; b++) {
      if (near(passwords[a]!, passwords[b]!)) parent[find(b)] = find(a);
    }
  }
  const clusters = new Map<number, Info[]>();
  passwords.forEach((p, n) => {
    const r = find(n);
    clusters.set(r, [...(clusters.get(r) ?? []), p]);
  });

  const claimed = new Set<HTMLInputElement>();
  const texts = infos.filter((i) => i.isText && i.usable);

  for (const members of clusters.values()) {
    const only = members.length === 1 ? members[0]! : null;
    if (!only || isNewPasswordField(only)) {
      // Registration or change of password: not a login, but reported (step 6.6).
      const form = passwordForm(members, texts, claimed);
      if (form) forms.push(form);
      continue;
    }
    if (!only.usable) continue;

    // 2. The username: best text field before the password, in the same form or block.
    const best = pickUsername(only, texts, claimed);
    if (best) claimed.add(best.el);
    groups.push({
      step: best ? "single" : "second",
      username: best?.el ?? null,
      password: only.el,
      form: only.el.form,
    });
  }

  // 3. Code fields of a second factor (step 6.7), before the first-step test: a code is no username.
  otps = findOtp(infos, claimed);
  const codes = new Set(otps.flatMap((g) => g.fields));

  // 4. First step of a two-step login: a lone text field, no password around, with login signals.
  for (const t of texts) {
    if (claimed.has(t.el) || codes.has(t.el)) continue;
    if (passwords.some((p) => near(t, p))) continue; // belongs to a registration/change form
    const c = container(t);
    if (isDistractor(t, c)) continue;
    // More than one fillable text field in the block: a data form, not a lone identifier step.
    const others = texts.filter((o) => o !== t && !claimed.has(o.el) && !codes.has(o.el) && near(o, t) && !isDistractor(o, container(o)));
    if (others.length > 0) continue;
    let score = usernameScore(t);
    if (hasToken(containerText(c), LOGIN_CONTEXT)) score += 1;
    if (buttonsOf(c).some((b) => tokens(b).some((w) => LOGIN_BUTTON.has(w)))) score += 1;
    if (opts.pathname && hasToken(opts.pathname, LOGIN_CONTEXT)) score += 1;
    if (score < FIRST_STEP_MIN_SCORE) continue;
    claimed.add(t.el);
    groups.push({ step: "first", username: t.el, password: null, form: t.el.form });
  }

  return { logins: groups, forms, otps };
}
