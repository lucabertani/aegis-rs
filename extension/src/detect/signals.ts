// Textual signals on form fields: tokenisation of attributes and the vocabularies
// used by the classifier. Pure functions, no DOM mutation.

export interface TokenSegment {
  readonly tokens: readonly string[];
  readonly joined: string;
}

export interface Tokenized {
  readonly segments: readonly TokenSegment[];
  readonly tokenSet: ReadonlySet<string>;
}

/** Splits an identifier or a phrase into lowercase tokens (camelCase, `_`, `-`, spaces). */
export function tokens(text: string): string[] {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9À-ɏ]+/)
    .filter((t) => t.length > 0);
}

/** Tokenizes a list of separate identifying segments (never fusing across segment boundaries). */
export function tokenizeSegments(parts: readonly string[]): Tokenized {
  const segments: TokenSegment[] = [];
  const tokenSet = new Set<string>();
  for (const part of parts) {
    if (!part) continue;
    const ts = tokens(part);
    if (ts.length === 0) continue;
    for (const t of ts) tokenSet.add(t);
    segments.push({ tokens: ts, joined: ts.join("") });
  }
  return { segments, tokenSet };
}

/** Builds a `Tokenized` view from already-tokenized segments without re-running regexes. */
export function fromSegments(segments: readonly TokenSegment[]): Tokenized {
  const tokenSet = new Set<string>();
  for (const seg of segments) {
    for (const t of seg.tokens) tokenSet.add(t);
  }
  return { segments, tokenSet };
}

/** True when any token (or any single segment's concatenation) is in `words`. */
export function hasTokenized(tok: Tokenized, words: ReadonlySet<string>): boolean {
  if (tok.tokenSet.size === 0) return false;
  if (tok.tokenSet.size <= words.size) {
    for (const t of tok.tokenSet) if (words.has(t)) return true;
  } else {
    for (const w of words) if (tok.tokenSet.has(w)) return true;
  }
  for (const seg of tok.segments) {
    if (seg.joined.length < 6) continue;
    for (const w of words) if (w.length >= 6 && seg.joined.includes(w)) return true;
  }
  return false;
}

/** True when any exact token is in `words` (no substring/joined matching). */
export function hasExactToken(tok: Tokenized, words: ReadonlySet<string>): boolean {
  if (tok.tokenSet.size === 0) return false;
  if (tok.tokenSet.size <= words.size) {
    for (const t of tok.tokenSet) if (words.has(t)) return true;
  } else {
    for (const w of words) if (tok.tokenSet.has(w)) return true;
  }
  return false;
}

/**
 * True when `tok` matches non-login personal/data words (`OTHER_DATA`).
 * - Ignores `"address"` only when the field is explicitly an email field (`type="email"` or
 *   `"email"` / `"mail"` / `"emailaddress"` signal present), keeping postal addresses blocked.
 * - Handles `"nome utente"` (`nomeutente`) before standalone `"nome"` so Italian username
 *   labels are not mistaken for a first-name field.
 */
export function hasOtherData(tok: Tokenized, isEmailType = false): boolean {
  if (tok.segments.length === 0) return false;
  const isEmail =
    isEmailType ||
    tok.tokenSet.has("email") ||
    tok.tokenSet.has("mail") ||
    tok.tokenSet.has("emailaddress") ||
    tok.segments.some((s) => s.joined.includes("emailaddress"));
  for (const seg of tok.segments) {
    const ts = seg.tokens;
    for (let i = 0; i < ts.length; i++) {
      const t = ts[i]!;
      if (t === "address" && isEmail) continue;
      if (t === "nome" && ts[i + 1] === "utente") continue;
      if (OTHER_DATA.has(t)) return true;
    }
    if (seg.joined.length >= 6) {
      for (const w of OTHER_DATA) {
        if (w.length < 6) continue;
        if (w === "address" && isEmail) continue;
        if (seg.joined.includes(w)) return true;
      }
    }
  }
  return false;
}

/** Nouns after "codice" that make it the name of an identifier, not of a one-time code: "Codice utente", "codice cliente". */
export const USER_CODE_NOUNS: ReadonlySet<string> = new Set([
  "utente", "cliente", "titolare", "adesione", "identificativo", "contratto", "user", "customer", "client",
]);
const USER_CODE_LINKS: ReadonlySet<string> = new Set(["di", "del", "dell", "della", "d"]);
const CODE_WORDS: ReadonlySet<string> = new Set(["codice", "code"]);
const FUSED_USER_CODE = new RegExp(
  `^(?:(?:codice|code)(?:${[...USER_CODE_LINKS].join("|")})?(${[...USER_CODE_NOUNS].join("|")})|(${[...USER_CODE_NOUNS].join("|")})code)$`,
);

/**
 * `tok` without the word "codice" / "code" where it names an identifier ("Codice utente o nickname", "codice del
 * titolare", "user code", `codiceCliente`, `codiceutente`), so that only a code of a second factor counts as one.
 * The noun stays ("utente" is still a username word). Returns `tok` itself when there is nothing to drop.
 */
export function withoutUserCodes(tok: Tokenized): Tokenized {
  let changed = false;
  const segments: TokenSegment[] = [];
  for (const seg of tok.segments) {
    const ts = seg.tokens;
    const out: string[] = [];
    for (let i = 0; i < ts.length; i++) {
      const t = ts[i]!;
      if (CODE_WORDS.has(t)) {
        let j = i + 1;
        while (j < ts.length && USER_CODE_LINKS.has(ts[j]!)) j++;
        const after = j < ts.length && USER_CODE_NOUNS.has(ts[j]!);
        const before = t === "code" && i > 0 && USER_CODE_NOUNS.has(ts[i - 1]!);
        if (after || before) {
          changed = true;
          continue;
        }
      }
      const fused = FUSED_USER_CODE.exec(t);
      if (fused) {
        changed = true;
        out.push((fused[1] ?? fused[2])!);
        continue;
      }
      out.push(t);
    }
    if (out.length > 0) segments.push(out.length === ts.length && !changed ? seg : { tokens: out, joined: out.join("") });
  }
  return changed ? fromSegments(segments) : tok;
}

/**
 * True when `tok` matches a non-TOTP word (`NOT_OTP`).
 * When `allowPin` is true (the field explicitly identifies as an OTP via `OTP_STRONG` or
 * `autocomplete="one-time-code"`, e.g. Google's `name="totpPin"`), the generic `"pin"` token
 * is ignored while non-TOTP channels and unrelated data (`sms`, `phone`, `email`, `card`, …)
 * remain blocked.
 */
export function hasNotOtp(tok: Tokenized, allowPin = false): boolean {
  if (tok.tokenSet.size === 0) return false;
  if (!allowPin) return hasTokenized(tok, NOT_OTP);
  for (const t of tok.tokenSet) {
    if (t === "pin") continue;
    if (NOT_OTP.has(t)) return true;
  }
  for (const seg of tok.segments) {
    if (seg.joined.length < 6) continue;
    for (const w of NOT_OTP) {
      if (w.length >= 6 && seg.joined.includes(w)) return true;
    }
  }
  return false;
}

/** True when any token (or the concatenation of all tokens) is in `words`. */
export function hasToken(text: string, words: ReadonlySet<string>): boolean {
  const ts = tokens(text);
  if (ts.some((t) => words.has(t))) return true;
  const joined = ts.join("");
  for (const w of words) if (w.length >= 6 && joined.includes(w)) return true;
  return false;
}

const set = (...w: string[]): ReadonlySet<string> => new Set(w);

export const USERNAME_STRONG = set(
  "username", "user", "userid", "uname", "login", "loginid", "signin", "account",
  "accountid", "identifier", "uid", "utente", "nomeutente", "accesso",
);
export const USERNAME_WEAK = set("email", "mail", "emailaddress");

export const SEARCH = set("search", "query", "q", "cerca", "ricerca", "find", "lookup", "keyword", "keywords");
export const NEWSLETTER = set("newsletter", "subscribe", "subscription", "iscriviti", "mailing", "signup", "waitlist");
export const OTP = set(
  "otp", "totp", "hotp", "2fa", "mfa", "verification", "captcha", "pin", "passcode", "onetimecode", "codice",
);
/** Names that say "this is the code of a second factor" (step 6.7). */
export const OTP_STRONG = set(
  "otp", "totp", "hotp", "2fa", "mfa", "tfa", "2sv", "twofactor", "twofa", "authenticator", "onetimecode",
  "onetimepassword", "otc", "authcode",
);
/** Names that fit a code field but also many others: they need a second hint (length, digits, context). */
export const OTP_WEAK = set(
  "code", "token", "verification", "verify", "codice", "passcode", "securitycode", "authentication",
  "autenticazione", "verifica", "digit", "digits", "cifre",
);
/** Words around the field that make a code field likely (a heading, a label, the form's id). */
export const OTP_CONTEXT = set(
  "authenticator", "totp", "otp", "2fa", "mfa", "twofactor", "twostep", "2step", "autenticatore", "verification",
  "verifica", "autenticazione",
);
/** Fields that ask for a code, or a number of the same shape, that is not a TOTP: SMS, phone, card, postcode, ... */
export const NOT_OTP = set(
  "sms", "phone", "telephone", "tel", "mobile", "cell", "cellulare", "telefono", "card", "cc", "cvv", "cvc", "csc",
  "zip", "zipcode", "postal", "postcode", "cap", "iban", "coupon", "promo", "voucher", "gift", "referral", "invite",
  "invitation", "captcha", "search", "newsletter", "email", "mail", "pin", "discount", "vat", "prefix", "country",
);
export const OTHER_DATA = set(
  "coupon", "promo", "voucher", "zip", "zipcode", "postal", "postcode", "city", "address", "firstname",
  "lastname", "fname", "lname", "fullname", "surname", "nome", "cognome", "company",
  "comment", "message", "subject",
);
/** Tokens marking a password field as a new or confirmation password. */
export const NEW_PASSWORD = set(
  "new", "newpassword", "confirm", "confirmation", "repeat", "retype", "again", "nuova", "conferma",
);
/** Tokens marking a password field as the one in use now (the first of a change-password form). */
export const CURRENT_PASSWORD = set("current", "old", "existing", "attuale", "vecchia", "corrente", "precedente");
export const LOGIN_CONTEXT = set("login", "signin", "logon", "auth", "authenticate", "session", "accedi", "accesso", "entra");
export const LOGIN_BUTTON = set("next", "continue", "login", "signin", "avanti", "continua", "accedi", "entra", "proceed");
export const SUBSCRIBE_BUTTON = set("subscribe", "iscriviti", "join", "register", "signup", "registrati", "search", "cerca");

export const FIELD_ATTRS = [
  "name", "id", "placeholder", "aria-label", "class", "data-testid", "data-test", "formcontrolname",
];

/** Individual attribute values of an element as separate segments (`class` split per class token; never the field value). */
export function describeParts(el: Element, attrs: readonly string[] = FIELD_ATTRS): string[] {
  const out: string[] = [];
  for (const a of attrs) {
    const v = el.getAttribute(a);
    if (!v) continue;
    if (a === "class") {
      for (const cls of v.split(/\s+/)) if (cls) out.push(cls);
    } else {
      out.push(v);
    }
  }
  return out;
}

/** Attribute values of an element joined in one string (never the field value). */
export function describe(el: Element, attrs: readonly string[] = FIELD_ATTRS): string {
  return attrs.map((a) => el.getAttribute(a) ?? "").join(" ");
}

/** Texts of the labels tied to the input (`for`, wrapping label, `aria-labelledby`) as separate segments. */
export function labelParts(el: HTMLInputElement): string[] {
  const out: string[] = [];
  let len = 0;
  const push = (text: string | null | undefined): void => {
    if (!text || len >= 200) return;
    const trimmed = text.trim();
    if (!trimmed) return;
    const remaining = 200 - len;
    const chunk = trimmed.length > remaining ? trimmed.slice(0, remaining) : trimmed;
    out.push(chunk);
    len += chunk.length;
  };
  try {
    const labels = el.labels;
    if (labels) for (const l of Array.from(labels)) push(l.textContent);
  } catch {
    // Some environments do not implement `labels`.
  }
  const by = el.getAttribute("aria-labelledby");
  if (by && len < 200) {
    const root = el.getRootNode() as Document | ShadowRoot;
    for (const id of by.split(/\s+/)) {
      if (!id) continue;
      const target = root.getElementById?.(id);
      if (target) push(target.textContent);
      if (len >= 200) break;
    }
  }
  return out;
}

/** Text of the labels tied to the input (`for`, wrapping label, `aria-labelledby`). */
export function labelText(el: HTMLInputElement): string {
  return labelParts(el).join(" ").slice(0, 200);
}
