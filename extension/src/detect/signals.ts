// Textual signals on form fields: tokenisation of attributes and the vocabularies
// used by the classifier. Pure functions, no DOM mutation.

/** Splits an identifier or a phrase into lowercase tokens (camelCase, `_`, `-`, spaces). */
export function tokens(text: string): string[] {
  return text
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9À-ɏ]+/)
    .filter((t) => t.length > 0);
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

/** Attribute values of an element joined in one string (never the field value). */
export function describe(el: Element, attrs: readonly string[] = FIELD_ATTRS): string {
  return attrs.map((a) => el.getAttribute(a) ?? "").join(" ");
}

/** Text of the labels tied to the input (`for`, wrapping label, `aria-labelledby`). */
export function labelText(el: HTMLInputElement): string {
  const out: string[] = [];
  try {
    const labels = el.labels;
    if (labels) for (const l of Array.from(labels)) out.push(l.textContent ?? "");
  } catch {
    // Some environments do not implement `labels`.
  }
  const by = el.getAttribute("aria-labelledby");
  if (by) {
    const root = el.getRootNode() as Document | ShadowRoot;
    for (const id of by.split(/\s+/)) {
      const target = root.getElementById?.(id);
      if (target) out.push(target.textContent ?? "");
    }
  }
  return out.join(" ").slice(0, 200);
}
