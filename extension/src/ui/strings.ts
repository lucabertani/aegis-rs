// Visible texts of the icon and the menu, in the browser's language (Italian or English).
// The language is the browser's, never the page's.

export interface Strings {
  /** Accessible name of the icon. */
  icon: string;
  menu: string;
  loading: string;
  noMatch: string;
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
  /** The toolbar popup (step 6.5). */
  popup: PopupStrings;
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
  lockedAgain: string;
  fillFailed: string;
  /** Accessible name of the list of logins. */
  list: string;
}

const EN: Strings = {
  icon: "Fill with Aegis",
  menu: "Aegis logins",
  loading: "Looking for logins…",
  noMatch: "No logins for this site.",
  lockedTitle: "Database locked",
  lockedBody: "Unlock it in the Aegis app.",
  unavailableTitle: "Aegis is not running",
  unavailableBody: "Start the Aegis app, then try again.",
  blocked: "Aegis does not fill in this frame.",
  error: "Could not reach Aegis. Try again.",
  tooLong: (limit) => `This field accepts only ${limit} characters, so Aegis did not fill the form.`,
  alreadyFilled: "Field already filled: Aegis left it as it is.",
  noUsername: "(no username)",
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
    lockedAgain: "The database was locked meanwhile. Unlock it in the app.",
    fillFailed: "Could not fill the page. Reload it and try again.",
    list: "Logins",
  },
};

const IT: Strings = {
  icon: "Compila con Aegis",
  menu: "Accessi di Aegis",
  loading: "Cerco gli accessi…",
  noMatch: "Nessun accesso per questo sito.",
  lockedTitle: "Database bloccato",
  lockedBody: "Sbloccalo nell'app Aegis.",
  unavailableTitle: "Aegis non è in esecuzione",
  unavailableBody: "Avvia l'app Aegis, poi riprova.",
  blocked: "Aegis non compila in questo riquadro.",
  error: "Impossibile contattare Aegis. Riprova.",
  tooLong: (limit) => `Questo campo accetta solo ${limit} caratteri: Aegis non ha compilato il modulo.`,
  alreadyFilled: "Campo già compilato: Aegis l'ha lasciato com'è.",
  noUsername: "(senza nome utente)",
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
    lockedAgain: "Nel frattempo il database è stato bloccato. Sbloccalo nell'app.",
    fillFailed: "Impossibile compilare la pagina. Ricaricala e riprova.",
    list: "Accessi",
  },
};

/** Italian for `it` and `it-*`; English for everything else. */
export function stringsFor(language: string | undefined): Strings {
  return /^it(\b|-|_)/i.test(language ?? "") ? IT : EN;
}
