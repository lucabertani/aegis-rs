//! The unlock screen: opening a database, creating one, and the file pickers they use.
//!
//! The key derivation (Argon2, 0.2 to 1 s) runs as a background job through the
//! [`Spawner`](crate::services::Spawner): the app marks the screen busy, hands the job off and
//! goes on handling other inputs (a lock, a quit); the result comes back as an
//! [`Event::JobDone`](crate::Event) and is dropped if it is no longer the job the app waits for.

use std::path::{Path, PathBuf};

use aegis_core::vault::{CreateOptions, KeyFile, VaultFile};
use aegis_platform::{PickRequest, Picked};
use aegis_ui_api::{
    CreateForm, CryptoForm, KeyFileChoice, NoticeKind, SecretText, StateUpdate, Surface,
    UnlockAction, UnlockScreen,
};

use crate::App;
use crate::crypto;
use crate::db::{Ctx, Db, file_stem};
use crate::errors::failure_msg;
use crate::event::{CredentialMemo, Event, Failure, JobDone, JobOutcome};
use crate::text::{Msg, Texts};

/// What a file the user picks is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PickPurpose {
    UnlockDatabase,
    UnlockKeyFile,
    CreatePath,
    CreateKeyFileExisting,
    CreateKeyFileNew,
    DbSettingsKeyFile,
    EditorAddAttachment,
    EditorReplaceAttachment(u64),
    EditorSaveAttachment(u64),
    MainSaveAttachment {
        entry: aegis_core::vault::EntryId,
        name: String,
        version: Option<usize>,
    },
    EditorAddIcon,
}

/// The state of the unlock screen.
#[derive(Debug)]
pub(crate) struct UnlockState {
    pub path: String,
    pub key_file: Option<String>,
    pub busy: bool,
    pub error: Option<Msg>,
    pub create: Option<CreateState>,
}

/// The "new database" form.
#[derive(Debug, Clone)]
pub(crate) struct CreateState {
    pub path: String,
    pub key_file: KeyFileChoice,
    pub crypto: CryptoForm,
    pub busy: bool,
    pub error: Option<Msg>,
}

impl UnlockState {
    pub(crate) fn new(path: Option<&Path>, key_file: Option<&Path>) -> Self {
        Self {
            path: path.map(|p| p.display().to_string()).unwrap_or_default(),
            key_file: key_file.map(|p| p.display().to_string()),
            busy: false,
            error: None,
            create: None,
        }
    }

    /// The screen as the GUI draws it; `system_unlock` says whether Windows Hello is offered
    /// (see [`App::system_unlock_available`]).
    pub(crate) fn screen(&self, texts: &Texts, system_unlock: bool) -> UnlockScreen {
        UnlockScreen {
            database_path: self.path.clone(),
            key_file_path: self.key_file.clone(),
            system_unlock_available: system_unlock,
            busy: self.busy,
            error: self.error.as_ref().map(|msg| texts.msg(msg)),
            create: self.create.as_ref().map(|create| {
                Box::new(CreateForm {
                    path: create.path.clone(),
                    key_file: create.key_file.clone(),
                    crypto: create.crypto,
                    crypto_limits: crypto::limits(),
                    busy: create.busy,
                    error: create.error.as_ref().map(|msg| texts.msg(msg)),
                })
            }),
        }
    }

    /// After a lock: the path and key file are remembered, the rest is reset.
    pub(crate) fn after_lock(&mut self) {
        self.busy = false;
        self.error = None;
        self.create = None;
    }
}

fn file_is_read_only(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().readonly())
}

impl App {
    pub(crate) fn push_unlock(&mut self) {
        let system = self.system_unlock_available();
        let screen = Some(Box::new(self.unlock.screen(&self.texts, system)));
        self.push(Surface::Unlock, StateUpdate::Unlock(screen));
    }

    /// Asks the platform for a file; the answer comes back as [`Event::Picked`].
    pub(crate) fn request_pick(&mut self, purpose: PickPurpose, request: PickRequest) {
        let token = self.token();
        self.picks.insert(token, purpose);
        let texts = self.texts.pick_texts(&request);
        self.services.picker.request(token, request, texts);
    }

    pub(crate) fn on_unlock_action(&mut self, action: UnlockAction) {
        if self.is_unlocked() {
            return;
        }
        if matches!(action, UnlockAction::Submit { .. }) {
            // the user goes on with the password while Windows Hello is being asked: the
            // request is abandoned and its answer, whatever it is, never unlocks (conservative
            // reading, question 250)
            self.cancel_hello_request();
        }
        let busy = self.unlock.busy || self.unlock.create.as_ref().is_some_and(|c| c.busy);
        if busy {
            // a password that arrives meanwhile is dropped, and its box emptied all the same
            if matches!(
                action,
                UnlockAction::Submit { .. } | UnlockAction::CreateSubmit { .. }
            ) {
                self.transient(aegis_ui_api::Transient::ClearSecretInputs);
            }
            return;
        }
        match action {
            UnlockAction::SetDatabasePath(path) => {
                self.unlock.path = path;
                self.unlock.error = None;
                self.hello_path_changed();
            }
            UnlockAction::BrowseDatabase => {
                self.request_pick(PickPurpose::UnlockDatabase, PickRequest::OpenDatabase);
                return;
            }
            UnlockAction::SetKeyFilePath(path) => {
                self.unlock.key_file = (!path.is_empty()).then_some(path);
                self.unlock.error = None;
            }
            UnlockAction::BrowseKeyFile => {
                self.request_pick(PickPurpose::UnlockKeyFile, PickRequest::OpenKeyFile);
                return;
            }
            UnlockAction::ClearKeyFile => self.unlock.key_file = None,
            UnlockAction::Submit { password } => {
                self.submit_unlock(password);
                return;
            }
            UnlockAction::UnlockWithSystem => {
                // Windows Hello, only on this request of the user (D76/248)
                self.unlock_with_system();
                return;
            }
            UnlockAction::StartCreate => {
                self.unlock.create = Some(CreateState {
                    path: String::new(),
                    key_file: KeyFileChoice::None,
                    crypto: crypto::default_form(),
                    busy: false,
                    error: None,
                });
            }
            UnlockAction::CancelCreate => self.unlock.create = None,
            UnlockAction::CreateSetPath(path) => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.path = path;
                    create.error = None;
                }
            }
            UnlockAction::CreateBrowsePath => {
                self.request_pick(PickPurpose::CreatePath, PickRequest::SaveNewDatabase);
                return;
            }
            UnlockAction::CreateSetKeyFile(choice) => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.key_file = choice;
                    create.error = None;
                }
            }
            UnlockAction::CreateBrowseKeyFile => {
                let generating = matches!(
                    self.unlock.create.as_ref().map(|c| &c.key_file),
                    Some(KeyFileChoice::Generate(_))
                );
                if generating {
                    self.request_pick(PickPurpose::CreateKeyFileNew, PickRequest::SaveNewKeyFile);
                } else {
                    self.request_pick(PickPurpose::CreateKeyFileExisting, PickRequest::OpenKeyFile);
                }
                return;
            }
            UnlockAction::CreateSetCrypto(form) => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.crypto = form;
                    create.error = None;
                }
            }
            UnlockAction::CreateSubmit {
                password,
                confirmation,
            } => {
                self.submit_create(password, confirmation);
                return;
            }
        }
        self.push_unlock();
    }

    pub(crate) fn on_picked(&mut self, picked: Picked) {
        let Some(purpose) = self.picks.remove(&picked.token) else {
            return;
        };
        let Some(path) = picked.path else {
            return;
        };
        let text = path.display().to_string();
        match purpose {
            PickPurpose::UnlockDatabase => {
                self.unlock.path = text;
                self.unlock.error = None;
                self.hello_path_changed();
                self.push_unlock();
            }
            PickPurpose::UnlockKeyFile => {
                self.unlock.key_file = Some(text);
                self.unlock.error = None;
                self.push_unlock();
            }
            PickPurpose::CreatePath => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.path = text;
                    create.error = None;
                }
                self.push_unlock();
            }
            PickPurpose::CreateKeyFileExisting => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.key_file = KeyFileChoice::Existing(text);
                    create.error = None;
                }
                self.push_unlock();
            }
            PickPurpose::CreateKeyFileNew => {
                if let Some(create) = self.unlock.create.as_mut() {
                    create.key_file = KeyFileChoice::Generate(text);
                    create.error = None;
                }
                self.push_unlock();
            }
            PickPurpose::DbSettingsKeyFile => self.db_settings_picked_key_file(path),
            PickPurpose::EditorAddAttachment
            | PickPurpose::EditorReplaceAttachment(_)
            | PickPurpose::EditorSaveAttachment(_)
            | PickPurpose::MainSaveAttachment { .. }
            | PickPurpose::EditorAddIcon => self.editor_picked(purpose, &path),
        }
    }

    fn submit_unlock(&mut self, password: Option<SecretText>) {
        // the password has left the GUI: its box can be emptied whatever happens next
        self.transient(aegis_ui_api::Transient::ClearSecretInputs);
        // an empty box is no password (question 156)
        let password = password.filter(|p| !p.is_empty());
        if self.unlock.path.trim().is_empty() {
            self.unlock.error = Some(Msg::ChooseDatabase);
            self.push_unlock();
            return;
        }
        if password.is_none() && self.unlock.key_file.is_none() {
            self.unlock.error = Some(Msg::NeedCredentials);
            self.push_unlock();
            return;
        }
        let path = PathBuf::from(&self.unlock.path);
        let memo = CredentialMemo {
            password,
            key_file: self.unlock.key_file.as_deref().map(PathBuf::from),
        };
        let ticket = self.token();
        self.job_ticket = Some(ticket);
        self.unlock.busy = true;
        self.unlock.error = None;
        self.push_unlock();
        self.services.spawner.spawn(Box::new(move || {
            let result = memo
                .credentials()
                .map_err(Failure::KeyFile)
                .and_then(|credentials| VaultFile::open(&path, credentials).map_err(Failure::Core))
                .map(Box::new);
            Event::JobDone(JobDone(JobOutcome::Opened {
                ticket,
                memo,
                result,
            }))
        }));
    }

    fn submit_create(&mut self, password: Option<SecretText>, confirmation: Option<SecretText>) {
        self.transient(aegis_ui_api::Transient::ClearSecretInputs);
        // an empty box is no password (question 156)
        let password = password.filter(|p| !p.is_empty());
        let confirmation = confirmation.filter(|p| !p.is_empty());
        let Some(create) = self.unlock.create.clone() else {
            return;
        };
        let fail = |app: &mut App, msg: Msg| {
            if let Some(form) = app.unlock.create.as_mut() {
                form.error = Some(msg);
            }
            app.push_unlock();
        };
        if create.path.trim().is_empty() {
            fail(self, Msg::ChooseNewDatabasePath);
            return;
        }
        let typed = password.as_ref().map(SecretText::as_str);
        let again = confirmation.as_ref().map(SecretText::as_str);
        if typed.unwrap_or("") != again.unwrap_or("") {
            fail(self, Msg::PasswordsDiffer);
            return;
        }
        if password.is_none() && create.key_file == KeyFileChoice::None {
            fail(self, Msg::NeedCredentials);
            return;
        }
        let settings = crypto::settings_of(&create.crypto, None);
        if let Err(error) = settings.validate() {
            fail(self, Msg::InvalidCrypto(crypto::problem_of(&error)));
            return;
        }
        let path = PathBuf::from(&create.path);
        let (key_path, generate) = match &create.key_file {
            KeyFileChoice::None => (None, false),
            KeyFileChoice::Existing(p) => (Some(PathBuf::from(p)), false),
            KeyFileChoice::Generate(p) => (Some(PathBuf::from(p)), true),
        };
        let options = CreateOptions::new()
            .root_group_name(self.texts.root_group_name())
            .recycle_bin_name(self.texts.recycle_bin_name());
        let name = file_stem(&path);
        let memo = CredentialMemo {
            password,
            key_file: key_path.clone(),
        };
        let ticket = self.token();
        self.job_ticket = Some(ticket);
        if let Some(form) = self.unlock.create.as_mut() {
            form.busy = true;
            form.error = None;
        }
        self.push_unlock();
        self.services.spawner.spawn(Box::new(move || {
            let mut generated = None;
            let result = (|| {
                if generate {
                    let target = key_path.as_deref().ok_or_else(|| {
                        Failure::KeyFileWrite(std::io::Error::other("no key file path"))
                    })?;
                    let key = KeyFile::generate().map_err(Failure::KeyFileWrite)?;
                    key.write_new(target).map_err(Failure::KeyFileWrite)?;
                    generated = Some(target.to_path_buf());
                }
                let credentials = memo.credentials().map_err(Failure::KeyFile)?;
                VaultFile::create(&path, &name, credentials, &settings, &options)
                    .map(Box::new)
                    .map_err(Failure::Core)
            })();
            if result.is_err()
                && let Some(target) = generated.take()
            {
                let _ = std::fs::remove_file(target);
            }
            Event::JobDone(JobDone(JobOutcome::Created {
                ticket,
                memo,
                result,
            }))
        }));
    }

    pub(crate) fn on_job_done(&mut self, done: JobDone) {
        match done.0 {
            JobOutcome::Opened {
                ticket,
                memo,
                result,
            } => {
                if self.job_ticket != Some(ticket) {
                    return;
                }
                self.job_ticket = None;
                self.unlock.busy = false;
                match result {
                    Ok(file) => {
                        self.install_db(*file, memo);
                        // unlocked with the master password: the key for the next start
                        self.store_custody();
                    }
                    Err(failure) => {
                        self.unlock.error = Some(failure_msg(&failure));
                        self.push_unlock();
                    }
                }
            }
            JobOutcome::OpenedFromKey {
                ticket,
                flags,
                origin,
                result,
            } => self.finish_key_open(ticket, flags, origin, result),
            JobOutcome::Reloaded { ticket, result } => self.finish_reload(ticket, result),
            JobOutcome::DiskChecked { ticket, state } => self.finish_disk_check(ticket, state),
            JobOutcome::Created {
                ticket,
                memo,
                result,
            } => {
                if self.job_ticket != Some(ticket) {
                    return;
                }
                self.job_ticket = None;
                match result {
                    Ok(file) => {
                        self.install_db(*file, memo);
                        self.notify(NoticeKind::Success, Msg::DatabaseCreated);
                        // created with the master password: it is now the database of the start
                        self.store_custody();
                    }
                    Err(failure) => {
                        if let Some(form) = self.unlock.create.as_mut() {
                            form.busy = false;
                            form.error = Some(failure_msg(&failure));
                        }
                        self.push_unlock();
                    }
                }
            }
        }
    }

    /// Makes `file` the open database and shows the main window.
    pub(crate) fn install_db(&mut self, mut file: VaultFile, memo: CredentialMemo) {
        // a database is unlocked (this one again, or another, or a new one): the key kept for
        // Windows Hello goes; the next lock keeps the key of the file as it is then
        self.forget_hello_key();
        // the name of a bin the file does not have yet follows the language (D49)
        let _ = file
            .vault_mut()
            .set_recycle_bin_name(self.texts.recycle_bin_name());
        self.unlock.path = file.path().display().to_string();
        self.unlock.key_file = memo.key_file.as_ref().map(|p| p.display().to_string());
        self.unlock.busy = false;
        self.unlock.error = None;
        self.unlock.create = None;
        // the database that opened (or was created) is the one proposed at the next start
        let key_file = self.unlock.key_file.clone();
        self.remember_database(&self.unlock.path.clone(), key_file.as_deref());
        self.read_only = file_is_read_only(file.path());
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        self.db = Some(Db::new(file, memo, &ctx));
        self.draft = None;
        self.reveals.clear();
        self.clear_notice_on_state_change();
        self.park_refused = crate::park::ParkRefused::None;
        self.start_watching();
        // unlocking restarts the count of the inactivity lock
        self.note_activity();
        self.refresh_popup();
        self.resync();
    }

    /// The error shown on the unlock screen after the file could not be read again.
    pub(crate) fn show_unlock_error(&mut self, msg: Msg) {
        self.unlock.error = Some(msg);
        self.resync();
    }
}
