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
  /** The toolbar popup (step 6.5). */
  popup: PopupStrings;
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

export interface PopupStrings {
  title: string;
  connecting: string;
  retry: string;
  pairingTitle: string;
  pairingBody: string;
  pairingCode: string;
  deniedTitle: string;
  deniedBody: string;
  errorTitle: string;
  errorBody: string;
  unlock: string;
  unlockWaiting: string;
  unlockFailed: string;
  loginsFor: (host: string) => string;
  noLogins: string;
  unsupportedPage: string;
  noFields: string;
  /** The chosen login has no TOTP, and the page asks for a code (step 6.7). */
  noTotp: string;
  lockedAgain: string;
  fillFailed: string;
  /** Accessible name of the list of logins. */
  list: string;
  /** The label next to a login with a TOTP (D104/548), and its longer description. */
  twoFactor: string;
  twoFactorHint: string;
  /** The "Never for this site" list (step 8.2). */
  neverTitle: string;
  neverHint: string;
  neverRemove: string;
  neverRemoveFor: (site: string) => string;
  neverList: string;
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
  popup: {
    title: "Aegis",
    connecting: "Connecting to Aegis…",
    retry: "Try again",
    pairingTitle: "Approve this browser",
    pairingBody: "In the Aegis app, check that the code is the same, then approve.",
    pairingCode: "Code",
    deniedTitle: "Browser not approved",
    deniedBody: "The Aegis app refused this browser. Try again to ask once more.",
    errorTitle: "Could not reach Aegis",
    errorBody: "Check that the Aegis app is running and up to date, then try again.",
    unlock: "Unlock in the app",
    unlockWaiting: "Waiting for you to unlock in the Aegis app…",
    unlockFailed: "Could not ask the app to unlock. Try again.",
    loginsFor: (host) => `Logins for ${host}`,
    noLogins: "No logins for this site.",
    unsupportedPage: "Aegis does not fill this kind of page.",
    noFields: "No login fields found on this page.",
    noTotp: "This login has no verification code.",
    lockedAgain: "The database was locked meanwhile. Unlock it in the app.",
    fillFailed: "Could not fill the page. Reload it and try again.",
    list: "Logins",
    twoFactor: "2FA",
    twoFactorHint: "Has a verification code (TOTP)",
    neverTitle: "Never for this site",
    neverHint: "Aegis does not offer to save logins on these sites.",
    neverRemove: "Remove",
    neverRemoveFor: (site) => `Remove ${site} from the list`,
    neverList: "Sites without save offers",
  },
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
  popup: {
    title: "Aegis",
    connecting: "Connessione ad Aegis…",
    retry: "Riprova",
    pairingTitle: "Approva questo browser",
    pairingBody: "Nell'app Aegis controlla che il codice sia lo stesso, poi approva.",
    pairingCode: "Codice",
    deniedTitle: "Browser non approvato",
    deniedBody: "L'app Aegis ha rifiutato questo browser. Riprova per chiedere di nuovo.",
    errorTitle: "Impossibile contattare Aegis",
    errorBody: "Controlla che l'app Aegis sia in esecuzione e aggiornata, poi riprova.",
    unlock: "Sblocca nell'app",
    unlockWaiting: "In attesa che tu sblocchi nell'app Aegis…",
    unlockFailed: "Impossibile chiedere all'app di sbloccare. Riprova.",
    loginsFor: (host) => `Accessi per ${host}`,
    noLogins: "Nessun accesso per questo sito.",
    unsupportedPage: "Aegis non compila questo tipo di pagina.",
    noFields: "Nessun campo di accesso in questa pagina.",
    noTotp: "Questo accesso non ha un codice di verifica.",
    lockedAgain: "Nel frattempo il database è stato bloccato. Sbloccalo nell'app.",
    fillFailed: "Impossibile compilare la pagina. Ricaricala e riprova.",
    list: "Accessi",
    twoFactor: "2FA",
    twoFactorHint: "Ha un codice di verifica (TOTP)",
    neverTitle: "Mai per questo sito",
    neverHint: "Aegis non propone di salvare gli accessi su questi siti.",
    neverRemove: "Togli",
    neverRemoveFor: (site) => `Togli ${site} dall'elenco`,
    neverList: "Siti senza proposte di salvataggio",
  },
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
