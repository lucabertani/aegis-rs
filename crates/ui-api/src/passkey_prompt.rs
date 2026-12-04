//! The confirmation window of a passkey (D126, step 7.8).
//!
//! Every creation and every use of a passkey is confirmed in a small window of the app, over the
//! browser. The window is data like the other surfaces: the app words the question, the GUI draws
//! it and sends back [`PasskeyAction`](crate::PasskeyAction)s. The window shows the site and the
//! account and nothing the web page can influence besides them.

/// What a site wants to do with a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasskeyOperation {
    /// Create (register) a new passkey.
    Create,
    /// Sign in with an existing passkey.
    Use,
}

/// The window that asks the user to confirm a passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyPrompt {
    /// Create or use.
    pub operation: PasskeyOperation,
    /// The question, translated: "Save a new passkey for example.com as bob?", "Use the passkey
    /// bob on example.com?", or, with a list, "Choose the passkey to use on example.com".
    pub message: String,
    /// The site (relying party identifier), shown under the question.
    pub site: String,
    /// The accounts to choose from, one per passkey, when the site has several passkeys to use;
    /// empty for a creation and for a single passkey.
    pub accounts: Vec<String>,
    /// The account selected in [`accounts`](Self::accounts) (the first at the start).
    pub selected: usize,
    /// For a creation: the groups the new entry can go to, by readable path, root first (step
    /// 6.20, D137); empty for a use.
    pub groups: Vec<String>,
    /// The group selected in [`groups`](Self::groups): the database's default group for the
    /// entries saved from the browser at the start.
    pub group: usize,
    /// The caption of the button that confirms, translated ("Save", "Use").
    pub confirm: String,
}
