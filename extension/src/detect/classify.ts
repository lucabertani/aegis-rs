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

import { isFillableInput } from "./collect.ts";
import {
  CURRENT_PASSWORD,
  LOGIN_BUTTON,
  LOGIN_CONTEXT,
  NEWSLETTER,
  NEW_PASSWORD,
  OTP,
  OTP_CONTEXT,
  OTP_STRONG,
  OTP_WEAK,
  SEARCH,
  SUBSCRIBE_BUTTON,
  USERNAME_STRONG,
  USERNAME_WEAK,
  describeParts,
  fromSegments,
  hasExactToken,
  hasNotOtp,
  hasOtherData,
  hasTokenized,
  labelParts,
  tokenizeSegments,
  withoutUserCodes,
  type Tokenized,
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
  /** Fillable inputs that were invisible during this scan (for ancestor watching). */
  invisible: HTMLInputElement[];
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

const NAME_ID_ATTRS = ["name", "id"] as const;
const OWN_EXTRA_ATTRS = ["placeholder", "aria-label", "formcontrolname"] as const;
const DESC_EXTRA_ATTRS = ["class", "data-testid", "data-test"] as const;
const CONTAINER_ATTRS = ["id", "class", "name", "action", "aria-label", "data-testid", "role"] as const;

interface Info {
  el: HTMLInputElement;
  order: number;
  type: string;
  chain: Element[];
  isPassword: boolean;
  isPasswordOtp: boolean;
  isText: boolean;
  usable: boolean;
  auto: string[];
  desc: Tokenized;
  own: Tokenized;
  nameId: Tokenized;
  /** The `name` attribute alone: the key the server receives. */
  submitName: Tokenized;
  /** `desc` and `own` without "codice" where it names an identifier ("Codice utente"): for the code-field checks. */
  codeDesc: Tokenized;
  codeOwn: Tokenized;
}

class ScanCache {
  private readonly containers = new Map<Info, Element | null>();
  private readonly containerToks = new Map<Element, Tokenized>();
  private readonly otpContextToks = new Map<Element, Tokenized>();
  private readonly buttonToks = new Map<Element, Tokenized[]>();
  readonly distractorNoPw = new Map<Info, boolean>();
  readonly distractorWithPw = new Map<Info, boolean>();

  container(i: Info): Element | null {
    if (this.containers.has(i)) return this.containers.get(i)!;
    let c: Element | null;
    if (i.el.form) {
      c = i.el.form;
    } else {
      c = null;
      const limit = Math.min(i.chain.length, NEAR_LEVELS);
      for (let k = 0; k < limit; k++) {
        const a = i.chain[k]!;
        if (a.matches("form, [role=form], [role=search], dialog, section, main, fieldset")) {
          c = a;
          break;
        }
      }
      if (!c) c = i.chain[1] ?? i.chain[0] ?? null; // the grandparent: the field's own "row" and its block
    }
    this.containers.set(i, c);
    return c;
  }

  containerTok(c: Element): Tokenized {
    let tok = this.containerToks.get(c);
    if (!tok) {
      tok = tokenizeSegments(describeParts(c, CONTAINER_ATTRS));
      this.containerToks.set(c, tok);
    }
    return tok;
  }

  otpContextTok(c: Element): Tokenized {
    let tok = this.otpContextToks.get(c);
    if (!tok) {
      const parts = describeParts(c, CONTAINER_ATTRS);
      const text = limitedText(c, 300);
      if (text) parts.push(text);
      tok = tokenizeSegments(parts);
      this.otpContextToks.set(c, tok);
    }
    return tok;
  }

  buttons(c: Element): Tokenized[] {
    let list = this.buttonToks.get(c);
    if (!list) {
      list = [];
      const nodes = c.querySelectorAll("button, input[type=submit], input[type=button], [role=button]");
      const limit = Math.min(nodes.length, 8);
      for (let k = 0; k < limit; k++) {
        const b = nodes[k]!;
        const text = b.localName === "input" ? (b as HTMLInputElement).value : (b.textContent ?? "").trim().slice(0, 40);
        if (text) list.push(tokenizeSegments([text]));
        const aria = b.getAttribute("aria-label");
        if (aria) list.push(tokenizeSegments([aria]));
      }
      this.buttonToks.set(c, list);
    }
    return list;
  }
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

/** True when `a` and `b` share a `<form>` or a composed ancestor within `NEAR_LEVELS`. */
function near(a: Info, b: Info): boolean {
  if (a.el.form || b.el.form) return a.el.form === b.el.form;
  const aLen = Math.min(a.chain.length, NEAR_LEVELS);
  const bLen = Math.min(b.chain.length, NEAR_LEVELS);
  for (let i = 0; i < aLen; i++) {
    const anc = a.chain[i]!;
    for (let j = 0; j < bLen; j++) {
      if (b.chain[j] === anc) return true;
    }
  }
  return false;
}

/** Reads at most `maxChars` of visible text from `el` without serializing the entire subtree. */
function limitedText(el: Element, maxChars = 300): string {
  const doc = el.ownerDocument;
  const showText = doc.defaultView?.NodeFilter?.SHOW_TEXT ?? 4;
  const walker = doc.createTreeWalker(el, showText);
  let out = "";
  let node: Node | null;
  while ((node = walker.nextNode()) !== null) {
    const parentTag = node.parentElement?.localName;
    if (parentTag === "script" || parentTag === "style") continue;
    const chunk = node.nodeValue;
    if (!chunk) continue;
    const remaining = maxChars - out.length;
    if (chunk.length >= remaining) {
      out += chunk.slice(0, remaining);
      break;
    }
    out += chunk;
  }
  return out;
}

/** Builds `Info` for a fillable, already-verified-visible input. */
function inspectVisible(el: HTMLInputElement, order: number, known: WeakSet<Element> | undefined): Info {
  const type = (el.getAttribute("type") ?? "").trim().toLowerCase();
  const auto = (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
  const nameIdTok = tokenizeSegments(describeParts(el, NAME_ID_ATTRS));
  const ownExtraParts = describeParts(el, OWN_EXTRA_ATTRS);
  for (const lp of labelParts(el)) ownExtraParts.push(lp);
  const ownExtraTok = tokenizeSegments(ownExtraParts);
  const descExtraTok = tokenizeSegments(describeParts(el, DESC_EXTRA_ATTRS));
  const ownSegs = ownExtraTok.segments.length > 0 ? [...nameIdTok.segments, ...ownExtraTok.segments] : nameIdTok.segments;
  const own = ownSegs === nameIdTok.segments ? nameIdTok : fromSegments(ownSegs);
  const desc = descExtraTok.segments.length > 0 ? fromSegments([...ownSegs, ...descExtraTok.segments]) : own;

  // A "password" field asking for a one-time code is a code field, not a login password (step 6.7, EXT-D09).
  // Require `one-time-code` OR a strong OTP name without `NOT_OTP` (allowing `pin` alongside a strong OTP token,
  // e.g. `totpPin`) so static PINs/access codes stay passwords. A field that also names a password
  // ("Password + OTP" of VPN portals, `mfa_password`) stays a password.
  const isPasswordOtp =
    type === "password" &&
    (auto.includes("one-time-code") ||
      (hasTokenized(own, OTP_STRONG) && !hasNotOtp(own, true) && !hasTokenized(own, PASSWORD_WORDS)));
  const isPassword =
    (type === "password" && !isPasswordOtp) ||
    (known?.has(el) === true && (type === "text" || type === ""));
  const isText = !isPassword && TEXT_TYPES.has(type);
  return {
    el,
    order,
    type,
    chain: chainOf(el),
    isPassword,
    isPasswordOtp,
    isText,
    usable: isUsable(el),
    auto,
    desc,
    own,
    nameId: nameIdTok,
    submitName: tokenizeSegments(describeParts(el, ["name"])),
    codeDesc: withoutUserCodes(desc),
    codeOwn: withoutUserCodes(own),
  };
}

function isNewPasswordField(i: Info): boolean {
  if (i.auto.includes("new-password")) return true;
  return hasTokenized(i.own, NEW_PASSWORD);
}

/**
 * The page's own code calls the field a username: `autocomplete=username`, or a username word in its
 * `name` / `id` with no word of other data there. Such a field is not excluded by other data mentioned
 * only in its placeholder or label, as in the ADFS page whose placeholder reads "Username (n.surname)".
 * The `name` attribute, the key the server receives, wins over the `id`: the Reply OWL portal sends its
 * username as `name="username"` from a field with `id="nome"` ("first name" in Italian).
 */
function namedUsername(i: Info): boolean {
  if (i.auto.includes("username")) return true;
  const isEmail = i.type === "email";
  if (hasTokenized(i.submitName, USERNAME_STRONG) && !hasOtherData(i.submitName, isEmail)) return true;
  return hasTokenized(i.nameId, USERNAME_STRONG) && !hasOtherData(i.nameId, isEmail);
}

/**
 * The page's own code calls the field a username and its `name` / `id` names no code: a one-time-code word
 * in its label or placeholder does not make it a code field, as on RelaxBanking, whose username field
 * (`autocomplete=username`) is labelled "Codice utente o nickname".
 */
function namedLogin(i: Info): boolean {
  return namedUsername(i) && !hasTokenized(withoutUserCodes(i.nameId), OTP);
}

/** Hard reasons why a text field is not a username: search, newsletter, OTP, other data. */
function isDistractor(i: Info, cache: ScanCache, hasPassword = false): boolean {
  const map = hasPassword ? cache.distractorWithPw : cache.distractorNoPw;
  const cached = map.get(i);
  if (cached !== undefined) return cached;
  const res = computeDistractor(i, cache, hasPassword);
  map.set(i, res);
  return res;
}

function computeDistractor(i: Info, cache: ScanCache, hasPassword: boolean): boolean {
  if (i.type === "search") return true;
  if (i.auto.some((a) => BAD_AUTOCOMPLETE.has(a) || a.startsWith("cc-"))) return true;
  const c = cache.container(i);
  if (i.el.closest("[role=search]") || c?.matches("[role=search]")) return true;
  if (hasTokenized(i.desc, SEARCH)) return true;
  if (hasTokenized(i.codeDesc, OTP) && !namedLogin(i)) return true;
  if (!hasPassword && hasTokenized(i.desc, NEWSLETTER)) return true;
  if (hasOtherData(i.desc, i.type === "email") && !namedUsername(i)) return true;
  const mode = (i.el.getAttribute("inputmode") ?? "").toLowerCase();
  const max = Number(i.el.getAttribute("maxlength") ?? "");
  if ((mode === "numeric" || i.el.getAttribute("pattern")?.startsWith("[0-9]")) && max > 0 && max <= 8) return true;
  const cTok = c ? cache.containerTok(c) : null;
  const p = i.chain[0] ?? null;
  const pTok = p && p !== c ? cache.containerTok(p) : null;
  if ((cTok && hasTokenized(cTok, SEARCH)) || (pTok && hasTokenized(pTok, SEARCH))) return true;
  if (!hasPassword && ((cTok && hasTokenized(cTok, NEWSLETTER)) || (pTok && hasTokenized(pTok, NEWSLETTER)))) return true;
  if (!hasPassword && c) {
    for (const b of cache.buttons(c)) if (hasTokenized(b, SUBSCRIBE_BUTTON)) return true;
  }
  return false;
}

function usernameScore(i: Info): number {
  let s = 0;
  if (i.auto.includes("username")) s += 3;
  if (hasTokenized(i.desc, USERNAME_STRONG)) s += 2;
  else if (hasTokenized(i.desc, USERNAME_WEAK)) s += 1;
  return s; // type=email alone proves nothing: newsletters and contact forms use it too
}

/** The best username candidate before `password` in the same form or block, or null. */
function pickUsername(password: Info, texts: readonly Info[], claimed: ReadonlySet<HTMLInputElement>, cache: ScanCache): Info | null {
  let best: Info | null = null;
  let bestScore = -1;
  for (const t of texts) {
    if (t.order > password.order || claimed.has(t.el) || !near(t, password)) continue;
    // A form/block that already has a visible password is not a newsletter, so skip newsletter/subscribe checks.
    if (isDistractor(t, cache, true)) continue;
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
  return hasTokenized(i.own, CURRENT_PASSWORD) && !hasTokenized(i.own, NEW_PASSWORD);
}

/** What a cluster of one to three usable password fields is, or null when it is none of the known shapes. */
function passwordForm(members: readonly Info[], texts: readonly Info[], claimed: Set<HTMLInputElement>, cache: ScanCache): PasswordForm | null {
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
  const user = pickUsername(first, texts, claimed, cache);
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

function hasDigitHint(el: HTMLInputElement, type: string): boolean {
  const mode = (el.getAttribute("inputmode") ?? "").toLowerCase();
  const pattern = el.getAttribute("pattern") ?? "";
  return mode === "numeric" || type === "number" || /^(\[0-9\]|\\d)/.test(pattern);
}

/** Could hold a code at all: usable, free, text-like (or a "password" asking for a one-time code), not SMS, phone, card... */
function otpCandidate(i: Info, claimed: ReadonlySet<HTMLInputElement>): boolean {
  if (claimed.has(i.el) || !i.usable) return false;
  if (i.type === "password") return i.isPasswordOtp;
  if (i.type !== "number" && !TEXT_TYPES.has(i.type)) return false;
  const otherData = i.auto.some((a) => a !== "one-time-code" && (BAD_AUTOCOMPLETE.has(a) || a.startsWith("cc-") || a.startsWith("tel") || a === "email" || a === "username"));
  if (otherData || i.el.closest("[role=search]")) return false;
  const allowPin = i.auto.includes("one-time-code") || hasTokenized(i.own, OTP_STRONG);
  return !hasNotOtp(i.own, allowPin) && !hasTokenized(i.own, SEARCH) && !hasTokenized(i.own, NEWSLETTER);
}

function otpScore(i: Info, cache: ScanCache): number {
  let score = 0;
  let named = false;
  if (i.auto.includes("one-time-code")) {
    score += 3;
    named = true;
  }
  if (hasTokenized(i.own, OTP_STRONG)) {
    score += 3;
    named = true;
  } else {
    let weakCount = 0;
    for (const t of i.codeOwn.tokenSet) {
      if (OTP_WEAK.has(t)) {
        weakCount++;
        if (weakCount >= 2) break;
      }
    }
    if (weakCount > 0) {
      score += weakCount;
      named = true;
    }
  }
  if (hasDigitHint(i.el, i.type)) score += 1;
  const max = i.el.maxLength;
  if (max >= OTP_MIN_BOXES && max <= OTP_MAX_BOXES) score += 1;
  if (DIGITS_PLACEHOLDER.test(i.el.getAttribute("placeholder") ?? "")) score += 1;
  const c = cache.container(i);
  if (c && hasTokenized(cache.otpContextTok(c), OTP_CONTEXT)) {
    score += 1;
    named = true;
  }
  return named ? score : 0; // digits and a length alone do not make a code field
}

/** Words that make a field a password even when it also names a one-time code. */
const PASSWORD_WORDS: ReadonlySet<string> = new Set(["password", "passwd", "pwd", "pass"]);

/**
 * A box of a relaxed row (D104/543: rows of 6–8 one-digit boxes): one character, or numeric without a length; only the
 * first box may take more characters (up to the whole code, so that a pasted code fits).
 */
function isRelaxedOtpBox(i: Info, first: boolean): boolean {
  const max = i.el.maxLength;
  if (max === 1) return true;
  if (max > 1) return first && max <= OTP_MAX_BOXES;
  return hasDigitHint(i.el, i.type);
}

/** Rows of 6 to 8 one-digit boxes next to each other, and the single fields that look like a code field. */
function findOtp(infos: readonly Info[], claimed: ReadonlySet<HTMLInputElement>, cache: ScanCache): OtpGroup[] {
  const groups: { order: number; group: OtpGroup }[] = [];
  const used = new Set<HTMLInputElement>();

  // Pass 1: strict rows of 6..8 one-character boxes (`maxlength="1"`).
  let row: Info[] = [];
  const flushStrict = (): void => {
    const hint = row.some((i) => i.auto.includes("one-time-code") || hasDigitHint(i.el, i.type) || hasTokenized(i.own, OTP_STRONG) || hasExactToken(i.codeOwn, OTP_WEAK));
    if (row.length >= OTP_MIN_BOXES && row.length <= OTP_MAX_BOXES && (row.length === OTP_MIN_BOXES || hint)) {
      groups.push({ order: row[0]!.order, group: { fields: row.map((i) => i.el), form: row[0]!.el.form } });
      for (const i of row) used.add(i.el);
    }
    row = [];
  };
  for (const i of infos) {
    const box = otpCandidate(i, claimed) && i.el.maxLength === 1;
    if (box && (row.length === 0 || near(row[0]!, i))) {
      row.push(i);
      continue;
    }
    flushStrict();
    if (box) row = [i];
  }
  flushStrict();

  // Pass 2 (D15.1): multi-box OTP widgets without `maxlength="1"` (e.g. `maxlength="6"` on first box
  // for paste support, or `type="number"` without `maxlength`), ONLY with an explicit OTP signal.
  row = [];
  const flushRelaxed = (): void => {
    if (row.length >= OTP_MIN_BOXES && row.length <= OTP_MAX_BOXES) {
      const c = cache.container(row[0]!);
      const explicitSignal =
        row.some((i) => i.auto.includes("one-time-code") || hasTokenized(i.own, OTP_STRONG)) ||
        (c !== null && hasTokenized(cache.otpContextTok(c), OTP_CONTEXT));
      if (explicitSignal) {
        groups.push({ order: row[0]!.order, group: { fields: row.map((i) => i.el), form: row[0]!.el.form } });
        for (const i of row) used.add(i.el);
      }
    }
    row = [];
  };
  for (const i of infos) {
    const candidate = !used.has(i.el) && otpCandidate(i, claimed);
    if (candidate && row.length > 0 && near(row[0]!, i) && isRelaxedOtpBox(i, false)) {
      row.push(i);
      continue;
    }
    flushRelaxed();
    if (candidate && isRelaxedOtpBox(i, true)) row = [i];
  }
  flushRelaxed();

  // Pass 3: single-field OTP inputs.
  for (const i of infos) {
    if (used.has(i.el) || !otpCandidate(i, claimed)) continue;
    if (otpScore(i, cache) >= OTP_MIN_SCORE) groups.push({ order: i.order, group: { fields: [i.el], form: i.el.form } });
  }
  return groups.sort((a, b) => a.order - b.order).map((g) => g.group);
}

export function classify(inputs: readonly HTMLInputElement[], opts: ClassifyOptions = {}): LoginGroup[] {
  return classifyAll(inputs, opts).logins;
}

export function classifyAll(inputs: readonly HTMLInputElement[], opts: ClassifyOptions = {}): Classified {
  const infos: Info[] = [];
  const invisible: HTMLInputElement[] = [];
  for (let n = 0; n < inputs.length; n++) {
    const el = inputs[n]!;
    if (!isFillableInput(el)) continue;
    if (!isVisible(el)) {
      invisible.push(el);
      continue;
    }
    infos.push(inspectVisible(el, n, opts.knownPasswords));
  }

  const cache = new ScanCache();
  const passwords = infos.filter((i) => i.isPassword);
  const groups: LoginGroup[] = [];
  const forms: PasswordForm[] = [];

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
    const list = clusters.get(r);
    if (list) list.push(p);
    else clusters.set(r, [p]);
  });

  const claimed = new Set<HTMLInputElement>();
  const texts = infos.filter((i) => i.isText && i.usable);

  for (const members of clusters.values()) {
    const only = members.length === 1 ? members[0]! : null;
    if (!only || isNewPasswordField(only)) {
      // Registration or change of password: not a login, but reported (step 6.6).
      const form = passwordForm(members, texts, claimed, cache);
      if (form) forms.push(form);
      continue;
    }
    if (!only.usable) continue;

    // 2. The username: best text field before the password, in the same form or block.
    const best = pickUsername(only, texts, claimed, cache);
    if (best) claimed.add(best.el);
    groups.push({
      step: best ? "single" : "second",
      username: best?.el ?? null,
      password: only.el,
      form: only.el.form,
    });
  }

  // 3. Code fields of a second factor (step 6.7), before the first-step test: a code is no username.
  const otps = findOtp(infos, claimed, cache);
  const codes = new Set(otps.flatMap((g) => g.fields));

  // 4. First step of a two-step login: a lone text field, no password around, with login signals.
  const pathnameTok = opts.pathname ? tokenizeSegments([opts.pathname]) : null;
  const candidateTexts = texts.filter((t) => !claimed.has(t.el) && !codes.has(t.el) && !isDistractor(t, cache, false));
  for (const t of candidateTexts) {
    if (claimed.has(t.el)) continue;
    if (passwords.some((p) => near(t, p))) continue; // belongs to a registration/change form
    // More than one fillable text field in the block: a data form, not a lone identifier step.
    if (candidateTexts.some((o) => o !== t && !claimed.has(o.el) && near(o, t))) continue;
    const c = cache.container(t);
    let score = usernameScore(t);
    if (c && hasTokenized(cache.containerTok(c), LOGIN_CONTEXT)) score += 1;
    if (c && cache.buttons(c).some((b) => hasExactToken(b, LOGIN_BUTTON))) score += 1;
    if (pathnameTok && hasTokenized(pathnameTok, LOGIN_CONTEXT)) score += 1;
    if (score < FIRST_STEP_MIN_SCORE) continue;
    claimed.add(t.el);
    groups.push({ step: "first", username: t.el, password: null, form: t.el.form });
  }

  return { logins: groups, forms, otps, invisible };
}
