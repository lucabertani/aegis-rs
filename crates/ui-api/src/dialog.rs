//! Modal dialogs.
//!
//! A dialog is data: a kind (for its icon and layout), translated texts and the choices the
//! app offers. The GUI shows the choices as buttons and answers with
//! [`Action::Dialog`](crate::Action::Dialog). Which choice is the default and which one Escape
//! or the close button mean are given by the app, so a GUI never decides what a dialog does.

use crate::{ChoiceId, DialogId};

/// An open dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dialog {
    /// The dialog.
    pub id: DialogId,
    /// Kind of dialog.
    pub kind: DialogKind,
    /// Title, translated.
    pub title: String,
    /// Main text, translated.
    pub message: String,
    /// Extra text (technical detail of an error), shown smaller or folded.
    pub detail: Option<String>,
    /// Buttons, in display order.
    pub choices: Vec<DialogChoice>,
    /// The choice `Enter` activates; `None`: `Enter` does nothing.
    pub default_choice: Option<ChoiceId>,
    /// The choice Escape and the close button mean; `None`: the dialog cannot be dismissed
    /// that way.
    pub cancel_choice: Option<ChoiceId>,
}

/// One button of a dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DialogChoice {
    /// The choice.
    pub id: ChoiceId,
    /// Caption, translated.
    pub label: String,
    /// How the button looks.
    pub role: ChoiceRole,
}

/// How a dialog button looks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChoiceRole {
    /// The suggested action.
    Primary,
    /// An ordinary action.
    Neutral,
    /// An action that destroys data (delete for good, discard changes).
    Destructive,
    /// Cancels.
    Cancel,
}

/// What a dialog is about. The texts and choices are in the [`Dialog`]; the kind only adds what
/// a GUI needs to present it (icon, layout, extra fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogKind {
    /// Information.
    Info,
    /// A question before an action (delete, empty the recycle bin, restore a version).
    Confirm,
    /// Something failed.
    Error,
    /// The database file was changed by another program and there are local changes (D7).
    FileChangedOnDisk,
    /// Closing, locking or quitting with unsaved changes.
    UnsavedChanges,
    /// The database file cannot be written (D43).
    ReadOnlyFile,
    /// A browser asks to be associated with Aegis (D24, step 5.4).
    BrowserAssociation {
        /// The browser's name as it introduces itself.
        browser: String,
    },
    /// A site wants to create or use a passkey (D25, Phase 7).
    PasskeyConfirm {
        /// Create or use.
        operation: PasskeyOperation,
        /// The site (relying party identifier).
        relying_party: String,
        /// The user name at the site.
        user_name: String,
    },
}

/// What a site wants to do with a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PasskeyOperation {
    /// Create (register) a new passkey.
    Create,
    /// Sign in with an existing passkey.
    Use,
}
