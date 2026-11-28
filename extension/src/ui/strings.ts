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
  /** Shown for a login without a username. */
  noUsername: string;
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
  noUsername: "(no username)",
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
  noUsername: "(senza nome utente)",
};

/** Italian for `it` and `it-*`; English for everything else. */
export function stringsFor(language: string | undefined): Strings {
  return /^it(\b|-|_)/i.test(language ?? "") ? IT : EN;
}
