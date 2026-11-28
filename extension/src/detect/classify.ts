// Classification of the inputs of ONE document into login groups. Pure heuristics over
// the inputs, in composed tree order; no mutation, no observation, no messaging.
//
// A login group is one of:
//   "single": a password field and the username field that goes with it;
//   "first":  a lone username/email field of a two-step login (password comes in a later view);
//   "second": a lone password field (second step of a two-step login, or a password-only form).
//
// Excluded on purpose: search, newsletter, one-time codes, registration (two or more
// passwords, or "new"/"confirm" password), change password (three), hidden or disabled fields.

import {
  LOGIN_BUTTON,
  LOGIN_CONTEXT,
  NEWSLETTER,
  NEW_PASSWORD,
  OTHER_DATA,
  OTP,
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
  const isPassword = type === "password" || (known?.has(el) === true && (type === "text" || type === ""));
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
    auto: (el.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/).filter(Boolean),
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

/** Hard reasons why a text field is not a username: search, newsletter, OTP, other data. */
function isDistractor(i: Info, c: Element | null): boolean {
  const type = (i.el.getAttribute("type") ?? "").toLowerCase();
  if (type === "search") return true;
  if (i.auto.some((a) => BAD_AUTOCOMPLETE.has(a) || a.startsWith("cc-"))) return true;
  if (i.el.closest("[role=search]") || c?.matches("[role=search]")) return true;
  if (hasToken(i.desc, SEARCH) || hasToken(i.desc, OTP) || hasToken(i.desc, OTHER_DATA) || hasToken(i.desc, NEWSLETTER)) {
    return true;
  }
  const mode = (i.el.getAttribute("inputmode") ?? "").toLowerCase();
  const max = Number(i.el.getAttribute("maxlength") ?? "");
  if ((mode === "numeric" || i.el.getAttribute("pattern")?.startsWith("[0-9]")) && max > 0 && max <= 8) return true;
  const ctx = containerText(c) + " " + containerText(i.chain[0] ?? null);
  if (hasToken(ctx, SEARCH) || hasToken(ctx, NEWSLETTER)) return true;
  for (const b of buttonsOf(c)) if (hasToken(b, SUBSCRIBE_BUTTON)) return true;
  return false;
}

function usernameScore(i: Info): number {
  let s = 0;
  if (i.auto.includes("username")) s += 3;
  if (hasToken(i.desc, USERNAME_STRONG)) s += 2;
  else if (hasToken(i.desc, USERNAME_WEAK)) s += 1;
  return s; // type=email alone proves nothing: newsletters and contact forms use it too
}

export function classify(inputs: readonly HTMLInputElement[], opts: ClassifyOptions = {}): LoginGroup[] {
  const infos = inputs.map((el, n) => inspect(el, n, opts.knownPasswords));
  const passwords = infos.filter((i) => i.isPassword && i.visible);
  const groups: LoginGroup[] = [];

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
    if (!only || isNewPasswordField(only)) continue; // registration or change of password
    if (!only.usable) continue;

    // 2. The username: best text field before the password, in the same form or block.
    let best: Info | null = null;
    let bestScore = -1;
    for (const t of texts) {
      if (t.order > only.order || claimed.has(t.el) || !near(t, only)) continue;
      const c = container(t);
      if (isDistractor(t, c)) continue;
      const score = usernameScore(t);
      if (score > bestScore || (score === bestScore && best !== null && t.order > best.order)) {
        best = t;
        bestScore = score;
      }
    }
    if (best) claimed.add(best.el);
    groups.push({
      step: best ? "single" : "second",
      username: best?.el ?? null,
      password: only.el,
      form: only.el.form,
    });
  }

  // 3. First step of a two-step login: a lone text field, no password around, with login signals.
  for (const t of texts) {
    if (claimed.has(t.el)) continue;
    if (passwords.some((p) => near(t, p))) continue; // belongs to a registration/change form
    const c = container(t);
    if (isDistractor(t, c)) continue;
    // More than one fillable text field in the block: a data form, not a lone identifier step.
    const others = texts.filter((o) => o !== t && !claimed.has(o.el) && near(o, t) && !isDistractor(o, container(o)));
    if (others.length > 0) continue;
    let score = usernameScore(t);
    if (hasToken(containerText(c), LOGIN_CONTEXT)) score += 1;
    if (buttonsOf(c).some((b) => tokens(b).some((w) => LOGIN_BUTTON.has(w)))) score += 1;
    if (opts.pathname && hasToken(opts.pathname, LOGIN_CONTEXT)) score += 1;
    if (score < FIRST_STEP_MIN_SCORE) continue;
    claimed.add(t.el);
    groups.push({ step: "first", username: t.el, password: null, form: t.el.form });
  }

  return groups;
}

