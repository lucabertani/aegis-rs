// Visible texts of the icon and the menu, in the browser's language (Italian or English).
// The language is the browser's, never the page's.

export interface Strings {
  /** Accessible name of the icon. */
  icon: string;
  menu: string;
  loading: string;
  noMatch: string;
  /** A code field, and no login of this site has a TOTP (step 6.7). */
  noTotp: string;
  /** The login chosen for a code field has no TOTP (the list said it had one, the app says no). */
  noCode: string;
  lockedTitle: string;
  lockedBody: string;
  unavailableTitle: string;
  unavailableBody: string;
  blocked: string;
  error: string;
  /** The field accepts fewer characters than the value has; nothing was filled. */
  tooLong: (limit: number) => string;
  /** A field already held a different value and was left as it is (D100/511). */
  alreadyFilled: string;
  /** Shown for a login without a username. */
  noUsername: string;
  /** Above a single login that was not filled at once (D108/610): the page's host, in Punycode. */
  fillOn: (host: string) => string;
  /** The bar that proposes to save or update a login (step 6.6). */
  bar: BarStrings;
}

export interface BarStrings {
  /** Accessible name of the bar. */
  label: string;
  saveTitle: string;
  /** "Username on host"; null when the bar is drawn on another site than the login's (D108/612). */
  saveBody: (username: string | null, host: string) => string;
  updateTitle: string;
  updateBody: (username: string | null, host: string) => string;
  chooseTitle: (host: string) => string;
  save: string;
  /** The caption of the list of groups of a new login (step 6.20). */
  group: string;
  update: string;
  /** One button per login when several could be updated. */
  updateEntry: (title: string, username: string) => string;
  notNow: string;
  /** Stops the proposals for this site (step 8.2, D102/533); the popup lists the sites to undo it. */
  never: string;
  close: string;
  retry: string;
  unlock: string;
  lockedTitle: string;
  lockedBody: string;
  waiting: string;
  unavailableTitle: string;
  unavailableBody: (host: string) => string;
  errorBody: (host: string) => string;
  failed: string;
  saved: string;
  updated: string;
}

const EN: Strings = {
  icon: "Fill with Aegis",
  menu: "Aegis logins",
  loading: "Looking for logins…",
  noMatch: "No logins for this site.",
  noTotp: "No login for this site has a verification code.",
  noCode: "This login has no verification code.",
  lockedTitle: "Database locked",
  lockedBody: "Unlock it in the Aegis app.",
  unavailableTitle: "Aegis is not running",
  unavailableBody: "Start the Aegis app, then try again.",
  blocked: "Aegis does not fill in this frame.",
  error: "Could not reach Aegis. Try again.",
  tooLong: (limit) => `This field accepts only ${limit} characters, so Aegis did not fill the form.`,
  alreadyFilled: "Field already filled: Aegis left it as it is.",
  noUsername: "(no username)",
  fillOn: (host) => `Fill on ${host}?`,
  bar: {
    label: "Aegis",
    saveTitle: "Save this login in Aegis?",
    saveBody: (username, host) => (username === null ? `A login for ${host}.` : `${username} on ${host}`),
    updateTitle: "Update the password in Aegis?",
    updateBody: (username, host) => (username === null ? `The password for ${host} changed.` : `${username} on ${host}`),
    chooseTitle: (host) => `Which login on ${host} did you change?`,
    save: "Save",
    group: "Group",
    update: "Update password",
    updateEntry: (title, username) => (username === "" ? title : `${title} (${username})`),
    notNow: "Not now",
    never: "Never for this site",
    close: "Close",
    retry: "Try again",
    unlock: "Unlock",
    lockedTitle: "Aegis is locked",
    lockedBody: "Unlock it to save this login.",
    waiting: "Waiting for you to unlock in the Aegis app…",
    unavailableTitle: "Aegis is not running",
    unavailableBody: (host) => `The login for ${host} was not saved.`,
    errorBody: (host) => `Could not reach Aegis: the login for ${host} was not saved.`,
    failed: "Could not save. Try again.",
    saved: "Saved in Aegis.",
    updated: "Password updated in Aegis.",
  },
};

const IT: Strings = {
  icon: "Compila con Aegis",
  menu: "Accessi di Aegis",
  loading: "Cerco gli accessi…",
  noMatch: "Nessun accesso per questo sito.",
  noTotp: "Nessun accesso di questo sito ha un codice di verifica.",
  noCode: "Questo accesso non ha un codice di verifica.",
  lockedTitle: "Database bloccato",
  lockedBody: "Sbloccalo nell'app Aegis.",
  unavailableTitle: "Aegis non è in esecuzione",
  unavailableBody: "Avvia l'app Aegis, poi riprova.",
  blocked: "Aegis non compila in questo riquadro.",
  error: "Impossibile contattare Aegis. Riprova.",
  tooLong: (limit) => `Questo campo accetta solo ${limit} caratteri: Aegis non ha compilato il modulo.`,
  alreadyFilled: "Campo già compilato: Aegis l'ha lasciato com'è.",
  noUsername: "(senza nome utente)",
  fillOn: (host) => `Compilare su ${host}?`,
  bar: {
    label: "Aegis",
    saveTitle: "Salvare questo accesso in Aegis?",
    saveBody: (username, host) => (username === null ? `Un accesso a ${host}.` : `${username} su ${host}`),
    updateTitle: "Aggiornare la password in Aegis?",
    updateBody: (username, host) => (username === null ? `La password di ${host} è cambiata.` : `${username} su ${host}`),
    chooseTitle: (host) => `Quale accesso di ${host} hai cambiato?`,
    save: "Salva",
    group: "Gruppo",
    update: "Aggiorna la password",
    updateEntry: (title, username) => (username === "" ? title : `${title} (${username})`),
    notNow: "Non ora",
    never: "Mai per questo sito",
    close: "Chiudi",
    retry: "Riprova",
    unlock: "Sblocca",
    lockedTitle: "Aegis è bloccato",
    lockedBody: "Sbloccalo per salvare questo accesso.",
    waiting: "In attesa che tu sblocchi nell'app Aegis…",
    unavailableTitle: "Aegis non è in esecuzione",
    unavailableBody: (host) => `L'accesso a ${host} non è stato salvato.`,
    errorBody: (host) => `Impossibile contattare Aegis: l'accesso a ${host} non è stato salvato.`,
    failed: "Impossibile salvare. Riprova.",
    saved: "Salvato in Aegis.",
    updated: "Password aggiornata in Aegis.",
  },
};

/** Italian for `it` and `it-*`; English for everything else. */
export function stringsFor(language: string | undefined): Strings {
  return /^it(\b|-|_)/i.test(language ?? "") ? IT : EN;
}
