//! The database settings window: name, description, default user name, the default group for the
//! entries saved from the browser (step 6.20, D137, see `browser_group`), recycle bin, history
//! limits, encryption settings and the master key (D13, D45, D46, D55).
//!
//! The window edits a **draft** kept by the app, like the entry editor: nothing reaches the vault
//! until `Apply`. A new master password travels once, in the action, and sits in the draft as a
//! wiped [`SecretText`] until it is applied or the window is closed. Changing the master key or
//! the encryption settings saves the file at once (D46); the other settings only mark the
//! database as having unsaved changes.
//!
//! An automatic lock applies only the other settings of an edited draft: the master key and the
//! encryption settings are discarded with a warning ([`DbSettingsDraft::discard_sensitive`],
//! D62/183). A manual lock, close or quit asks first, like for the entry editor (D62/181).
//!
//! A database opened from key custody (the start already unlocked) holds no password or key
//! file: changing the master key or the encryption settings is refused with a message that says
//! to lock and unlock with the master password (D75/240); the other settings work. What the
//! master key is made of is then taken from the custody file. A change of the master password or
//! key file deletes the kept key (D38, see `custody`).

use std::path::PathBuf;

use aegis_core::vault::{CryptoSettings, GroupId, KeyFile};
use aegis_platform::PickRequest;
use aegis_ui_api::{
    CryptoForm, DatabaseSettings, DatabaseSettingsAction, KeyFileChoice, NoticeKind, SecretText,
    StateUpdate, Surface, TextKey,
};

use crate::App;
use crate::browser_group::{self, GroupChoice};
use crate::crypto;
use crate::dialogs::Pending;
use crate::errors::{edit_msg, error_msg};
use crate::text::{Msg, Texts};
use crate::unlock::PickPurpose;

const MIB: usize = 1024 * 1024;

/// What the draft does to the key file of the master key.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyFileDraft {
    /// Leave it as it is.
    Keep,
    /// Remove it.
    Remove,
    /// Use the file at this path.
    Existing(PathBuf),
    /// Generate a new key file at this path.
    Generate(PathBuf),
}

/// The values the window edits that are plain data, to tell whether anything changed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Plain {
    name: String,
    description: String,
    default_username: String,
    /// The default group for the entries saved from the browser.
    browser_group: GroupId,
    recycle_bin: bool,
    history_items: Option<u32>,
    history_size_mib: Option<u64>,
    crypto: CryptoForm,
}

/// The draft of the database settings window.
pub(crate) struct DbSettingsDraft {
    current: Plain,
    original: Plain,
    /// The groups the default group for the browser can be (see `browser_group::choices`).
    browser_groups: Vec<GroupChoice>,
    /// The exact Argon2 memory of the file when it is not a whole number of MiB.
    exact_memory: Option<u64>,
    has_password: bool,
    has_key_file: bool,
    format: String,
    new_password: Option<SecretText>,
    remove_password: bool,
    key_file: KeyFileDraft,
    error: Option<Msg>,
    /// The vault was opened from key custody: the master key and the encryption settings cannot
    /// change (D75/240).
    custody_only: bool,
}

impl DbSettingsDraft {
    /// A draft holding what the open database has now. `custody_flags`: what the master key is
    /// made of, for a vault opened from key custody (which cannot tell). `root_label`: how the
    /// root group is named in the list of groups.
    pub(crate) fn load(
        vault: &aegis_core::vault::Vault,
        custody_flags: Option<crate::custody::KeyFlags>,
        root_label: &str,
    ) -> Self {
        let meta = vault.metadata();
        let (crypto, exact_memory) = crypto::form_of(vault.crypto_settings());
        let size = meta.history_max_size();
        let plain = Plain {
            name: meta.name().unwrap_or_default().to_owned(),
            description: meta.description().unwrap_or_default().to_owned(),
            default_username: meta.default_username().unwrap_or_default().to_owned(),
            browser_group: browser_group::default_group(vault),
            recycle_bin: meta.recycle_bin_enabled(),
            history_items: meta
                .history_max_items()
                .and_then(|items| u32::try_from(items).ok()),
            history_size_mib: size.map(|bytes| (bytes / MIB) as u64),
            crypto,
        };
        let custody_only = vault.is_file_key_only();
        let (has_password, has_key_file) = match custody_flags {
            Some(flags) if custody_only => (flags.has_password, flags.has_key_file),
            _ => (vault.has_password(), vault.has_key_file()),
        };
        Self {
            current: plain.clone(),
            original: plain,
            browser_groups: browser_group::choices(vault, root_label),
            exact_memory,
            has_password,
            has_key_file,
            format: vault.format_version().to_string(),
            new_password: None,
            remove_password: false,
            key_file: KeyFileDraft::Keep,
            error: None,
            custody_only,
        }
    }

    /// True when `action` would change the master key or the encryption settings of a vault
    /// opened from key custody, which is refused (D75/240).
    fn refuses(&self, action: &DatabaseSettingsAction) -> bool {
        if !self.custody_only {
            return false;
        }
        match action {
            DatabaseSettingsAction::ChangePassword { .. }
            | DatabaseSettingsAction::RemovePassword
            | DatabaseSettingsAction::ChangeKeyFile(_)
            | DatabaseSettingsAction::RemoveKeyFile
            | DatabaseSettingsAction::BrowseKeyFile => true,
            DatabaseSettingsAction::SetCrypto(form) => *form != self.original.crypto,
            _ => false,
        }
    }

    /// True when the master key would change.
    fn master_key_changes(&self) -> bool {
        self.new_password.is_some() || self.remove_password || self.key_file != KeyFileDraft::Keep
    }

    /// True when the window holds changes not applied.
    pub(crate) fn is_dirty(&self) -> bool {
        self.current != self.original || self.master_key_changes()
    }

    /// Drops the sensitive part of the draft: the master key (new or removed password, key file
    /// set, removed or to be generated) and the encryption settings, which the user's `Apply`
    /// saves at once (D46). What is left is the other settings. The new password is wiped as it
    /// is dropped. True when something sensitive was held.
    ///
    /// This is the one definition of "sensitive": an automatic lock never applies it (D62/183).
    pub(crate) fn discard_sensitive(&mut self) -> bool {
        let held = self.master_key_changes() || self.current.crypto != self.original.crypto;
        self.new_password = None;
        self.remove_password = false;
        self.key_file = KeyFileDraft::Keep;
        self.current.crypto = self.original.crypto;
        held
    }

    fn password_after(&self) -> bool {
        self.new_password.is_some() || (self.has_password && !self.remove_password)
    }

    fn key_file_after(&self) -> bool {
        match self.key_file {
            KeyFileDraft::Keep => self.has_key_file,
            KeyFileDraft::Remove => false,
            KeyFileDraft::Existing(_) | KeyFileDraft::Generate(_) => true,
        }
    }

    /// The window as the GUI draws it.
    pub(crate) fn view(&self, texts: &Texts) -> DatabaseSettings {
        DatabaseSettings {
            name: self.current.name.clone(),
            description: self.current.description.clone(),
            default_username: self.current.default_username.clone(),
            browser_groups: self
                .browser_groups
                .iter()
                .map(|choice| choice.label.clone())
                .collect(),
            browser_group: self
                .browser_groups
                .iter()
                .position(|choice| choice.id == self.current.browser_group)
                .unwrap_or(0),
            recycle_bin_enabled: self.current.recycle_bin,
            history_max_items: self.current.history_items,
            history_max_size_mib: self.current.history_size_mib,
            crypto: self.current.crypto,
            crypto_limits: crypto::limits(),
            has_password: self.password_after(),
            has_key_file: self.key_file_after(),
            format: self.format.clone(),
            credentials_locked: self.custody_only,
            dirty: self.is_dirty(),
            busy: false,
            error: self.error.as_ref().map(|msg| texts.msg(msg)),
        }
    }
}

impl App {
    pub(crate) fn open_db_settings(&mut self) {
        if self.db_settings.is_some() {
            return;
        }
        let Some(db) = self.db.as_ref() else {
            return;
        };
        self.db_settings = Some(DbSettingsDraft::load(
            db.vault(),
            db.custody_flags,
            &db.root_label(),
        ));
        self.push_db_settings();
    }

    pub(crate) fn close_db_settings(&mut self) {
        if self.db_settings.take().is_some() {
            self.transient(aegis_ui_api::Transient::ClearSecretInputs);
            // the draft is gone, so the surface no longer counts as open: send it as global
            self.push_global(StateUpdate::DatabaseSettings(None));
        }
    }

    fn push_db_settings(&mut self) {
        let view = self
            .db_settings
            .as_ref()
            .map(|draft| Box::new(draft.view(&self.texts)));
        self.push(
            Surface::DatabaseSettings,
            StateUpdate::DatabaseSettings(view),
        );
    }

    pub(crate) fn db_settings_picked_key_file(&mut self, path: PathBuf) {
        if let Some(draft) = self.db_settings.as_mut() {
            if draft.custody_only {
                draft.error = Some(Msg::CustodyNeedsMasterPassword);
            } else {
                draft.key_file = KeyFileDraft::Existing(path);
                draft.error = None;
            }
            self.push_db_settings();
        }
    }

    pub(crate) fn on_db_settings_action(&mut self, action: DatabaseSettingsAction) {
        if self.db.is_none() || self.db_settings.is_none() {
            return;
        }
        if self
            .db_settings
            .as_ref()
            .is_some_and(|d| d.refuses(&action))
        {
            if matches!(action, DatabaseSettingsAction::ChangePassword { .. }) {
                // the typed password is dropped (wiped) here, and its boxes emptied
                self.transient(aegis_ui_api::Transient::ClearSecretInputs);
            }
            drop(action);
            if let Some(draft) = self.db_settings.as_mut() {
                draft.error = Some(Msg::CustodyNeedsMasterPassword);
            }
            self.push_db_settings();
            return;
        }
        match action {
            DatabaseSettingsAction::BrowseKeyFile => {
                self.request_pick(PickPurpose::DbSettingsKeyFile, PickRequest::OpenKeyFile);
                return;
            }
            DatabaseSettingsAction::Apply => {
                self.apply_db_settings();
                return;
            }
            DatabaseSettingsAction::Cancel => {
                self.close_db_settings();
                return;
            }
            DatabaseSettingsAction::RemovePassword
                if self.db_settings.as_ref().is_some_and(|d| {
                    (d.has_password || d.new_password.is_some()) && d.key_file_after()
                }) =>
            {
                // removals ask first (D123); the draft changes when the answer is yes
                self.ask_removal(
                    Msg::RemoveMasterPasswordTitle,
                    Msg::RemoveMasterPasswordText,
                    TextKey::Remove,
                    Pending::RemoveMasterPassword,
                );
                return;
            }
            DatabaseSettingsAction::RemoveKeyFile
                if self.db_settings.as_ref().is_some_and(|d| {
                    (d.has_key_file || d.key_file != KeyFileDraft::Keep) && (d.password_after())
                }) =>
            {
                self.ask_removal(
                    Msg::RemoveMasterKeyFileTitle,
                    Msg::RemoveMasterKeyFileText,
                    TextKey::Remove,
                    Pending::RemoveMasterKeyFile,
                );
                return;
            }
            other => self.edit_db_settings(other),
        }
        self.push_db_settings();
    }

    pub(crate) fn remove_master_credential_confirmed(&mut self, action: DatabaseSettingsAction) {
        if self.db.is_none() || self.db_settings.is_none() {
            return;
        }
        self.edit_db_settings(action);
        self.push_db_settings();
    }

    fn edit_db_settings(&mut self, action: DatabaseSettingsAction) {
        let Some(draft) = self.db_settings.as_mut() else {
            return;
        };
        draft.error = None;
        match action {
            DatabaseSettingsAction::SetName(name) => draft.current.name = name,
            DatabaseSettingsAction::SetDescription(text) => draft.current.description = text,
            DatabaseSettingsAction::SetDefaultUsername(text) => {
                draft.current.default_username = text;
            }
            DatabaseSettingsAction::SetBrowserGroup(position) => {
                if let Some(choice) = draft.browser_groups.get(position) {
                    draft.current.browser_group = choice.id;
                }
            }
            DatabaseSettingsAction::SetRecycleBinEnabled(on) => draft.current.recycle_bin = on,
            DatabaseSettingsAction::SetHistoryMaxItems(items) => {
                draft.current.history_items = items;
            }
            DatabaseSettingsAction::SetHistoryMaxSizeMib(mib) => {
                draft.current.history_size_mib = mib;
            }
            DatabaseSettingsAction::SetCrypto(form) => draft.current.crypto = form,
            DatabaseSettingsAction::ChangePassword {
                password,
                confirmation,
            } => {
                self.transient(aegis_ui_api::Transient::ClearSecretInputs);
                let Some(draft) = self.db_settings.as_mut() else {
                    return;
                };
                if password.as_str() != confirmation.as_str() {
                    draft.error = Some(Msg::PasswordsDiffer);
                } else if password.is_empty() {
                    // an empty password is not a password: removing it is its own action
                    draft.error = Some(Msg::NeedCredentials);
                } else {
                    draft.new_password = Some(password);
                    draft.remove_password = false;
                }
            }
            DatabaseSettingsAction::RemovePassword => {
                draft.new_password = None;
                // removing what is not there changes nothing
                draft.remove_password = draft.has_password;
                if !draft.key_file_after() && draft.remove_password {
                    draft.remove_password = false;
                    draft.error = Some(Msg::KeepOneCredential);
                }
            }
            DatabaseSettingsAction::ChangeKeyFile(choice) => {
                draft.key_file = match choice {
                    KeyFileChoice::None => KeyFileDraft::Remove,
                    KeyFileChoice::Existing(path) => KeyFileDraft::Existing(PathBuf::from(path)),
                    KeyFileChoice::Generate(path) => KeyFileDraft::Generate(PathBuf::from(path)),
                };
                if !draft.password_after() && draft.key_file == KeyFileDraft::Remove {
                    draft.key_file = KeyFileDraft::Keep;
                    draft.error = Some(Msg::KeepOneCredential);
                }
            }
            DatabaseSettingsAction::RemoveKeyFile => {
                // removing what is not there changes nothing
                draft.key_file = if draft.has_key_file {
                    KeyFileDraft::Remove
                } else {
                    KeyFileDraft::Keep
                };
                if !draft.password_after() && draft.key_file == KeyFileDraft::Remove {
                    draft.key_file = KeyFileDraft::Keep;
                    draft.error = Some(Msg::KeepOneCredential);
                }
            }
            DatabaseSettingsAction::BrowseKeyFile
            | DatabaseSettingsAction::Apply
            | DatabaseSettingsAction::Cancel => {}
        }
    }

    /// Applies the draft to the vault. The encryption settings and the key file are checked
    /// before anything is changed; a text the file cannot hold is refused when its turn comes, and
    /// what was applied before it stays applied (the window stays open with the reason). A
    /// change of the master key or of the encryption settings saves the file (D46).
    ///
    /// True when the draft was applied; false when it was refused (it is kept, with the reason).
    pub(crate) fn apply_db_settings(&mut self) -> bool {
        let Some(mut draft) = self.db_settings.take() else {
            return false;
        };
        if draft.master_key_changes() && !draft.custody_only {
            // D38: the kept key goes before anything changes (also if the apply then fails
            // halfway: when in doubt, the master password is asked at the next start)
            self.custody_master_key_changing();
        }
        match self.apply_draft_to_vault(&mut draft) {
            Ok(save_now) => {
                self.transient(aegis_ui_api::Transient::ClearSecretInputs);
                self.push_global(StateUpdate::DatabaseSettings(None));
                self.after_mutation();
                if save_now && !self.settings.values.save_automatically {
                    self.request_save(false);
                }
                self.notify(NoticeKind::Success, Msg::SettingsApplied);
                true
            }
            Err(msg) => {
                draft.error = Some(msg);
                self.db_settings = Some(draft);
                self.push_db_settings();
                false
            }
        }
    }

    /// Returns whether the file must be saved at once.
    fn apply_draft_to_vault(&mut self, draft: &mut DbSettingsDraft) -> Result<bool, Msg> {
        let Some(db) = self.db.as_mut() else {
            return Ok(false);
        };
        if draft.custody_only
            && (draft.master_key_changes() || draft.current.crypto != draft.original.crypto)
        {
            // never reached through the window, which refuses these edits (D75/240)
            return Err(Msg::CustodyNeedsMasterPassword);
        }
        // everything that can fail for a reason of the draft alone is checked first
        let wanted_crypto: Option<CryptoSettings> = if draft.current.crypto != draft.original.crypto
        {
            let settings = crypto::settings_of(&draft.current.crypto, draft.exact_memory);
            settings
                .validate_replacing(Some(db.vault().crypto_settings()))
                .map_err(|error| Msg::InvalidCrypto(crypto::problem_of(&error)))?;
            Some(settings)
        } else {
            None
        };
        let new_key_file = match &draft.key_file {
            KeyFileDraft::Keep | KeyFileDraft::Remove => None,
            KeyFileDraft::Existing(path) => Some(
                KeyFile::from_path(path)
                    .map_err(|error| crate::errors::key_file_read_msg(&error))?,
            ),
            KeyFileDraft::Generate(path) => {
                let key = KeyFile::generate()
                    .map_err(|error| Msg::KeyFileWriteFailed(error.to_string()))?;
                key.write_new(path)
                    .map_err(|error| Msg::KeyFileWriteFailed(error.to_string()))?;
                Some(key)
            }
        };
        let vault = db.vault_mut();
        let plain = &draft.current;
        let original = &draft.original;
        if plain.name != original.name {
            vault.set_name(&plain.name).map_err(|e| edit_msg(&e))?;
        }
        if plain.description != original.description {
            vault
                .set_description(&plain.description)
                .map_err(|e| edit_msg(&e))?;
        }
        if plain.default_username != original.default_username {
            vault
                .set_default_username(&plain.default_username)
                .map_err(|e| edit_msg(&e))?;
        }
        if plain.browser_group != original.browser_group {
            browser_group::set_default_group(vault, plain.browser_group)
                .map_err(|e| edit_msg(&e))?;
        }
        if plain.recycle_bin != original.recycle_bin {
            vault.set_recycle_bin_enabled(plain.recycle_bin);
        }
        if plain.history_items != original.history_items {
            vault
                .set_history_max_items(plain.history_items.map(|n| n as usize))
                .map_err(|e| edit_msg(&e))?;
        }
        if plain.history_size_mib != original.history_size_mib {
            let bytes = plain.history_size_mib.map(|mib| {
                usize::try_from(mib)
                    .unwrap_or(usize::MAX)
                    .saturating_mul(MIB)
            });
            vault
                .set_history_max_size(bytes)
                .map_err(|e| edit_msg(&e))?;
        }
        let mut save_now = false;
        if let Some(settings) = wanted_crypto {
            vault
                .set_crypto_settings(&settings)
                .map_err(|e| error_msg(&e))?;
            save_now = true;
        }
        let mut memo_password: Option<Option<SecretText>> = None;
        let mut memo_key_file: Option<Option<PathBuf>> = None;
        // additions first, so that a removal never finds the master key empty
        if let Some(password) = draft.new_password.take() {
            vault.set_password(password.as_str());
            memo_password = Some(Some(password));
            save_now = true;
        }
        if let (KeyFileDraft::Existing(path) | KeyFileDraft::Generate(path), Some(key)) =
            (&draft.key_file, new_key_file)
        {
            vault.set_key_file(key);
            memo_key_file = Some(Some(path.clone()));
            save_now = true;
        }
        if draft.remove_password {
            vault.remove_password().map_err(|e| error_msg(&e))?;
            memo_password = Some(None);
            save_now = true;
        }
        if draft.key_file == KeyFileDraft::Remove {
            vault.remove_key_file().map_err(|e| error_msg(&e))?;
            memo_key_file = Some(None);
            save_now = true;
        }
        // what a reload from disk (D7) must use to open the file again
        if let Some(password) = memo_password {
            db.memo.password = password;
        }
        if let Some(key_file) = memo_key_file {
            db.memo.key_file = key_file;
        }
        Ok(save_now)
    }
}
