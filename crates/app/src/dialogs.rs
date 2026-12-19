//! Modal dialogs: what the app asks, and what each answer does.
//!
//! A dialog is kept as a *spec* (messages as [`Msg`], not as rendered text) so that a change of
//! language re-renders it, and every choice carries the [`Pending`] action it stands for. The
//! GUI only ever answers with a dialog and a choice identifier.

use aegis_core::vault as core;
use aegis_ui_api as ui;

use crate::text::{Leaving, Msg, Texts};

/// What a dialog choice does when picked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Pending {
    /// Nothing: the dialog is only closed.
    Nothing,
    /// Move an entry to a group the user picked.
    MoveEntry(core::EntryId, core::GroupId),
    /// Move an entry to the recycle bin (step 4.17: asked too).
    DeleteEntryToBin(core::EntryId),
    /// Move a group to the recycle bin (step 4.17: asked too).
    DeleteGroupToBin(core::GroupId),
    /// Remove a custom field from the editor's draft.
    RemoveField(ui::FieldId),
    /// Remove one of the other URLs from the editor's draft.
    RemoveOtherUrl(ui::UrlId),
    /// Remove an attachment from the editor's draft.
    RemoveAttachment(ui::AttachmentId),
    /// Set the editor's tags to this list, which drops one (asked first).
    ReplaceTags(Vec<String>),
    /// Remove the one-time password from the editor's draft.
    RemoveTotp,
    /// Remove the password from the master key (database settings draft).
    RemoveMasterPassword,
    /// Remove the key file from the master key (database settings draft).
    RemoveMasterKeyFile,
    /// Delete an entry for good.
    DeleteEntryForever(core::EntryId),
    /// Delete a group for good.
    DeleteGroupForever(core::GroupId),
    /// Empty the recycle bin.
    EmptyBin,
    /// Remove the passkey of an entry.
    DeletePasskey(core::EntryId),
    /// Delete a history version.
    DeleteVersion(core::EntryId, usize),
    /// Restore a history version.
    RestoreVersion(core::EntryId, usize),
    /// Delete the whole history of an entry.
    ClearHistory(core::EntryId),
    /// Delete a custom icon.
    DeleteIcon(core::CustomIconId),
    /// Throw the editor's draft away.
    DiscardDraft,
    /// Lock, close or quit, saving first or not.
    Leave {
        /// What the user was doing.
        leaving: Leaving,
        /// Save the database before.
        save: bool,
    },
    /// Save over the file on disk although it changed.
    OverwriteSave,
    /// Read the file again, dropping the local changes.
    ReloadDiscard,
    /// Try the save again.
    RetrySave,
    /// The user answered the dialog that approves a browser (step 5.2): the connection that asked
    /// and the answer.
    BrowserApproval {
        /// The connection of the browser.
        connection: u64,
        /// Approved (true) or refused.
        approve: bool,
    },
    /// Open the system's settings where Aegis is allowed to type into other programs.
    OpenTypingSettings,
    /// Remove an approved browser from the authorized list.
    RemoveBrowser(aegis_ipc::crypto::PairingId),
}

/// The text of a button: a fixed label or a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Label {
    Key(ui::TextKey),
    Msg(Msg),
    /// A text that is not translated (the path of a group).
    Text(String),
}

/// One button.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChoiceSpec {
    pub id: ui::ChoiceId,
    pub label: Label,
    pub role: ui::ChoiceRole,
    pub then: Pending,
}

/// An open dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DialogSpec {
    pub id: ui::DialogId,
    pub kind: ui::DialogKind,
    pub title: Msg,
    pub message: Msg,
    pub detail: Option<String>,
    pub choices: Vec<ChoiceSpec>,
    /// Index of the choice `Enter` activates.
    pub default: Option<usize>,
    /// Index of the choice Escape means.
    pub cancel: Option<usize>,
}

impl DialogSpec {
    /// The dialog as the GUI draws it.
    pub(crate) fn render(&self, texts: &Texts) -> ui::Dialog {
        let choices: Vec<ui::DialogChoice> = self
            .choices
            .iter()
            .map(|choice| ui::DialogChoice {
                id: choice.id,
                label: match &choice.label {
                    Label::Key(key) => texts.label(*key).into_owned(),
                    Label::Msg(msg) => texts.msg(msg),
                    Label::Text(text) => text.clone(),
                },
                role: choice.role,
            })
            .collect();
        let pick = |index: Option<usize>| index.and_then(|i| self.choices.get(i)).map(|c| c.id);
        ui::Dialog {
            id: self.id,
            kind: self.kind.clone(),
            title: texts.msg(&self.title),
            message: texts.msg(&self.message),
            detail: self.detail.clone(),
            choices,
            default_choice: pick(self.default),
            cancel_choice: pick(self.cancel),
        }
    }

    /// What picking `choice` does, if it is one of this dialog's.
    pub(crate) fn action_for(&self, choice: ui::ChoiceId) -> Option<Pending> {
        self.choices
            .iter()
            .find(|c| c.id == choice)
            .map(|c| c.then.clone())
    }
}
