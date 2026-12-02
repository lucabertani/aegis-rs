//! The texts of the browser link (step 5.2), kept apart from the long lists of `en.rs` and `it.rs`.

use super::BrowserMsg;

/// The English text.
pub(super) fn en(msg: &BrowserMsg) -> String {
    match msg {
        BrowserMsg::AssociateTitle => "Connect a browser".into(),
        BrowserMsg::AssociateText {
            browser,
            name,
            code,
        } => format!(
            "{name} ({browser}) wants to connect to Aegis.\n\nCode: {code}\n\nConnect it only if the browser extension shows the same code."
        ),
        BrowserMsg::AssociateButton => "Connect".into(),
        BrowserMsg::PairingNotSaved => {
            "The browser is connected, but Aegis could not save the approval: it will ask again at the next start."
                .into()
        }
        BrowserMsg::PasskeyCreatePrompt { site, user } => {
            format!("Create a passkey on {site} for {user}")
        }
        BrowserMsg::PasskeyUsePrompt { site, user } => {
            format!("Sign in to {site} as {user} with a passkey")
        }
    }
}

/// The Italian text.
pub(super) fn it(msg: &BrowserMsg) -> String {
    match msg {
        BrowserMsg::AssociateTitle => "Collega un browser".into(),
        BrowserMsg::AssociateText {
            browser,
            name,
            code,
        } => format!(
            "{name} ({browser}) vuole collegarsi ad Aegis.\n\nCodice: {code}\n\nCollegalo solo se l'estensione del browser mostra lo stesso codice."
        ),
        BrowserMsg::AssociateButton => "Collega".into(),
        BrowserMsg::PairingNotSaved => {
            "Il browser è collegato, ma Aegis non ha potuto salvare l'approvazione: la chiederà di nuovo al prossimo avvio."
                .into()
        }
        BrowserMsg::PasskeyCreatePrompt { site, user } => {
            format!("Crea una passkey su {site} per {user}")
        }
        BrowserMsg::PasskeyUsePrompt { site, user } => {
            format!("Accedi a {site} come {user} con una passkey")
        }
    }
}
