//! The save queue and what a save can report (D7, D43, D46).
//!
//! Saving is requested ([`App::request_save`]) from many places: the Save command, the end of
//! an edit when the app saves after every change, a change of the master key, "save and lock".
//! Requests do not save by themselves: they set a flag, and [`App::pump`] performs **one** save
//! however many were requested, which writes the latest state (coalescing). One save runs at a
//! time because the queue is drained on the app's own thread. A save takes up to a second
//! (two key derivations: write and verify); only the app's thread waits for it, never the GUI.
//!
//! Outcomes:
//!
//! - saved: the header loses its unsaved marker;
//! - the file changed on disk: a dialog (overwrite / reload and lose my changes / cancel);
//! - the file is read-only: refused with an explanation (D43);
//! - the file is held by another program: retried a few times, one second apart, driven by
//!   [`App::tick`], then a dialog (D43);
//! - anything else (disk full, folder not writable, verification failed): an error dialog; the
//!   changes stay in memory and the vault stays unsaved.

use std::path::Path;

use aegis_core::vault::{Check, DiskState, Error, SaveOptions, VaultFile};
use aegis_ui_api::{ChoiceRole, DialogKind, NoticeKind, TextKey};

use crate::dialogs::{Label, Pending};
use crate::errors::error_msg;
use crate::text::{DiskChange, Leaving, Msg};
use crate::App;

/// How many times a save is retried when another program holds the file.
const LOCK_RETRIES: u32 = 3;
/// Milliseconds between those retries.
const LOCK_RETRY_INTERVAL_MS: u64 = 1000;

/// The pending save.
#[derive(Debug, Default)]
pub(crate) struct SaveQueue {
    /// A save was requested and has not run.
    pub requested: bool,
    /// Save even if the file changed on disk.
    pub overwrite: bool,
    /// Lock, close or quit when the save succeeds.
    pub then: Option<Leaving>,
    /// Retries done for the current request.
    pub retries: u32,
    /// When the next retry is due.
    pub retry_at: Option<u64>,
    /// Saves attempted since the start.
    pub attempts: u32,
    /// Saves that succeeded since the start.
    pub successes: u32,
}

impl SaveQueue {
    /// A queue with nothing pending that keeps the counts of `old`.
    pub(crate) fn keep_counts(old: &Self) -> Self {
        Self {
            attempts: old.attempts,
            successes: old.successes,
            ..Self::default()
        }
    }
}

fn is_read_only(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|meta| meta.permissions().readonly())
}

impl App {
    /// The Save command: saves when there is something to save.
    pub(crate) fn explicit_save(&mut self) {
        if self.db.is_none() {
            return;
        }
        if self.has_unsaved_changes() {
            self.request_save(false);
        } else {
            self.notify(NoticeKind::Info, Msg::NothingToSave);
        }
    }

    pub(crate) fn run_save_queue(&mut self) {
        if self.save.requested && self.save.retry_at.is_none() {
            self.save_now();
        }
    }

    pub(crate) fn retry_save_if_due(&mut self, now_ms: u64) {
        if self.save.retry_at.is_some_and(|at| at <= now_ms) {
            self.save.retry_at = None;
            self.save.requested = true;
            self.save_now();
        }
    }

    pub(crate) fn retry_save_now(&mut self) {
        self.save.retries = 0;
        self.request_save(false);
    }

    pub(crate) fn overwrite_save(&mut self) {
        self.save.retries = 0;
        self.request_save(true);
    }

    /// Performs the save now (the queue's one save).
    pub(crate) fn save_now(&mut self) {
        self.save.requested = false;
        let overwrite = std::mem::take(&mut self.save.overwrite);
        let then = self.save.then.take();
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if !overwrite && !db.file.has_unsaved_changes() {
            // nothing to write: what was asked (lock, quit) can go on
            if let Some(leaving) = then {
                self.leave(leaving);
            }
            return;
        }
        let read_only = is_read_only(db.file.path());
        if read_only != self.read_only {
            self.read_only = read_only;
            self.push_header();
        }
        if read_only {
            self.show_read_only();
            return;
        }
        let Some(db) = self.db.as_mut() else {
            return;
        };
        self.save.attempts += 1;
        let options = SaveOptions {
            verify: true,
            overwrite_external_changes: overwrite,
        };
        match db.file.save(options) {
            Ok(()) => {
                self.save.successes += 1;
                self.save.retries = 0;
                self.save.retry_at = None;
                self.push_header();
                self.notify(NoticeKind::Success, Msg::Saved);
                if let Some(leaving) = then {
                    self.leave(leaving);
                }
            }
            Err(error) => self.save_failed(error, overwrite),
        }
    }

    fn show_read_only(&mut self) {
        self.open_dialog(
            DialogKind::ReadOnlyFile,
            Msg::ReadOnlyTitle,
            Msg::ReadOnlyText,
            None,
            vec![(Label::Key(TextKey::Ok), ChoiceRole::Primary, Pending::Nothing)],
            Some(0),
            Some(0),
        );
    }

    fn save_failed(&mut self, error: Error, overwrite: bool) {
        match &error {
            Error::ChangedOnDisk(state) => self.show_changed_on_disk(*state, true),
            Error::Replace(_) => {
                let path_read_only = self
                    .db
                    .as_ref()
                    .is_some_and(|db| is_read_only(db.file.path()));
                if path_read_only {
                    self.read_only = true;
                    self.push_header();
                    self.show_read_only();
                } else {
                    self.file_locked(overwrite);
                }
            }
            other => {
                let detail = match std::error::Error::source(other) {
                    Some(source) => format!("{other}: {source}"),
                    None => other.to_string(),
                };
                self.open_dialog(
                    DialogKind::Error,
                    Msg::SaveFailedTitle,
                    Msg::SaveFailedText,
                    Some(detail),
                    vec![
                        (Label::Key(TextKey::Ok), ChoiceRole::Primary, Pending::Nothing),
                        (
                            Label::Msg(Msg::ButtonRetry),
                            ChoiceRole::Neutral,
                            Pending::RetrySave,
                        ),
                    ],
                    Some(0),
                    Some(0),
                );
            }
        }
    }

    /// Another program holds the file: retry a few times, then say so (D43).
    fn file_locked(&mut self, overwrite: bool) {
        if self.save.retries < LOCK_RETRIES {
            self.save.retries += 1;
            let now = self.services.clock.monotonic_ms();
            self.save.retry_at = Some(now + LOCK_RETRY_INTERVAL_MS);
            self.save.overwrite = overwrite;
            return;
        }
        let tries = self.save.retries + 1;
        self.save.retries = 0;
        self.open_dialog(
            DialogKind::Error,
            Msg::FileLockedTitle,
            Msg::FileLockedText(tries),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonRetry),
                    ChoiceRole::Primary,
                    Pending::RetrySave,
                ),
                (Label::Key(TextKey::Cancel), ChoiceRole::Cancel, Pending::Nothing),
            ],
            Some(0),
            Some(1),
        );
    }

    /// The file on disk is not the one that was read, and there are local changes: ask.
    fn show_changed_on_disk(&mut self, state: DiskState, _from_save: bool) {
        let change = match state {
            DiskState::Missing => DiskChange::Missing,
            DiskState::Unreadable(_) => DiskChange::Unreadable,
            DiskState::Changed | DiskState::Unchanged => DiskChange::Changed,
        };
        self.open_dialog(
            DialogKind::FileChangedOnDisk,
            Msg::FileChangedTitle,
            Msg::FileChangedText(change),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonOverwrite),
                    ChoiceRole::Destructive,
                    Pending::OverwriteSave,
                ),
                (
                    Label::Msg(Msg::ButtonReloadDiscard),
                    ChoiceRole::Neutral,
                    Pending::ReloadDiscard,
                ),
                (Label::Key(TextKey::Cancel), ChoiceRole::Cancel, Pending::Nothing),
            ],
            // Enter does nothing dangerous: the safe answer is the default
            Some(2),
            Some(2),
        );
    }

    // ---- the file changed on disk (D7) ---------------------------------------------------

    /// "Check now": compares the file on disk with the one that was read. No local changes:
    /// the file is read again (D7). Local changes: asks what to do. The timer or watcher that
    /// calls this on its own is step 2.7.
    pub(crate) fn check_file_now(&mut self) {
        let draft_dirty = self.draft.as_ref().is_some_and(|d| d.is_dirty());
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let state = db.file.disk_state(Check::Full);
        let local = db.file.has_unsaved_changes() || draft_dirty;
        match state {
            DiskState::Unchanged => self.notify(NoticeKind::Info, Msg::FileUnchanged),
            _ if local => self.show_changed_on_disk(state, false),
            DiskState::Changed => self.reload_from_disk(),
            DiskState::Missing => self.notify(NoticeKind::Warning, Msg::DatabaseMissing),
            DiskState::Unreadable(kind) => self.notify(
                NoticeKind::Warning,
                Msg::DatabaseUnreadable(kind.to_string()),
            ),
        }
    }

    pub(crate) fn reload_discarding(&mut self) {
        self.reload_from_disk();
    }

    /// Reads the file again with the credentials the user gave, dropping local changes. If the
    /// file cannot be opened any more (the password was changed elsewhere), the database is
    /// locked and the unlock screen says why.
    fn reload_from_disk(&mut self) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let path = db.file.path().to_path_buf();
        let opened = db
            .memo
            .credentials()
            .map_err(|error| Msg::KeyFileUnreadable(error.to_string()))
            .and_then(|credentials| {
                VaultFile::open(&path, credentials).map_err(|error| error_msg(&error))
            });
        match opened {
            Ok(mut file) => {
                let _ = file
                    .vault_mut()
                    .set_recycle_bin_name(self.texts.recycle_bin_name());
                self.read_only = is_read_only(file.path());
                let ctx = self.ctx();
                self.hide_secrets();
                self.draft = None;
                self.db_settings = None;
                self.save = crate::save::SaveQueue::keep_counts(&self.save);
                if let Some(db) = self.db.as_mut() {
                    db.file = file;
                    db.viewing = None;
                    db.rebuild(&ctx);
                }
                self.refresh_popup();
                self.notice = Some((NoticeKind::Success, Msg::Reloaded));
                self.resync();
            }
            Err(msg) => {
                self.do_lock();
                self.show_unlock_error(msg);
            }
        }
    }
}
