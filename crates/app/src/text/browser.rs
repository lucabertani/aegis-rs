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
        BrowserMsg::RemoveBrowserTitle => "Remove authorized browser".into(),
        BrowserMsg::RemoveBrowserText { name } => format!(
            "Remove {name} from the authorized browsers? The extension will need to be authorized again to reconnect."
        ),
        BrowserMsg::RemoveBrowserButton => "Remove".into(),
        BrowserMsg::RemovalNotSaved => {
            "The browser was removed for this session, but Aegis could not save the change to disk."
                .into()
        }
        BrowserMsg::PasskeyCreateQuestion { site, user } => {
            format!("Save a new passkey for {site} as {user}?")
        }
        BrowserMsg::PasskeyUseQuestion { site, user } => {
            format!("Use the passkey {user} on {site}?")
        }
        BrowserMsg::PasskeyChooseQuestion { site } => {
            format!("Choose the passkey to use on {site}")
        }
        BrowserMsg::PasskeySaveButton => "Save".into(),
        BrowserMsg::PasskeyUseButton => "Use".into(),
        BrowserMsg::PasskeyNoUser => "(no user name)".into(),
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
        BrowserMsg::RemoveBrowserTitle => "Rimuovi browser autorizzato".into(),
        BrowserMsg::RemoveBrowserText { name } => format!(
            "Rimuovere {name} dai browser autorizzati? L'estensione dovrà essere autorizzata di nuovo per ricollegarsi."
        ),
        BrowserMsg::RemoveBrowserButton => "Rimuovi".into(),
        BrowserMsg::RemovalNotSaved => {
            "Il browser è stato rimosso per questa sessione, ma Aegis non ha potuto salvare la modifica su disco."
                .into()
        }
        BrowserMsg::PasskeyCreateQuestion { site, user } => {
            format!("Salvare una nuova passkey per {site} come {user}?")
        }
        BrowserMsg::PasskeyUseQuestion { site, user } => {
            format!("Usare la passkey {user} su {site}?")
        }
        BrowserMsg::PasskeyChooseQuestion { site } => {
            format!("Scegli la passkey da usare su {site}")
        }
        BrowserMsg::PasskeySaveButton => "Salva".into(),
        BrowserMsg::PasskeyUseButton => "Usa".into(),
        BrowserMsg::PasskeyNoUser => "(senza nome utente)".into(),
    }
}
