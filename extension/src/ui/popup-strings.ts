// Visible texts of the toolbar popup (step 6.5), in the browser's language (Italian or English).
// Kept separate from `strings.ts` so `content.js` does not bundle popup strings into every frame.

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
  /** Safari shows a page to the extension only after the user allows the website (M5.6 of PLAN-MACOS.md). */
  safariPageTitle: string;
  safariPageBody: string;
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

const EN: PopupStrings = {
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
  safariPageTitle: "Aegis cannot see this page",
  safariPageBody: "If it is a website, allow it in Safari > Settings > Extensions > Aegis, then reload the page. You can allow one website or all of them.",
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
};

const IT: PopupStrings = {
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
  safariPageTitle: "Aegis non può vedere questa pagina",
  safariPageBody: "Se è un sito, consentilo in Safari > Impostazioni > Estensioni > Aegis, poi ricarica la pagina. Puoi consentire un sito solo o tutti.",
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
};

/** Italian for `it` and `it-*`; English for everything else. */
export function popupStringsFor(language: string | undefined): PopupStrings {
  return /^it(\b|-|_)/i.test(language ?? "") ? IT : EN;
}
