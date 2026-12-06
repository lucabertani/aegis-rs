//! The database file changed on disk while the database is unlocked (D7, step 2.7).
//!
//! The app notices a change by itself, without the user saving first:
//!
//! - [`App::tick`] polls the file every [`POLL_INTERVAL_MS`] with a quick check (one metadata
//!   query when nothing happened), driven by the injected clock like every other timer;
//! - a platform layer that has a real file watcher (Phase 3) sends [`Event::FileMaybeChanged`]
//!   when it sees something; that is the one entry point it needs, the app contains no
//!   operating-system code;
//! - [`Event::CheckFileNow`] is the user's own "check now" and always answers.
//!
//! What happens when the file is not the one that was read:
//!
//! | local state                          | file changed                 | file missing / unreadable      |
//! |--------------------------------------|------------------------------|--------------------------------|
//! | nothing unsaved, no editor open      | reload by itself, say so     | say so (once per observation)  |
//! | an editor or settings window open, nothing edited | wait until it is closed ([`EDITOR_OPEN_WAITS`]) | say so |
//! | unsaved changes or an edited draft   | ask (the save path's dialog) | ask (D43: forcible)            |
//!
//! The reload derives the key (about 160 ms), so it runs as a background job through the
//! [`Spawner`](crate::services::Spawner) like an unlock; its result is dropped if the database
//! was locked or replaced meanwhile, and applied only if no local change appeared meanwhile.
//!
//! The question about a given change is asked once: what was observed when the user was asked
//! (or told) is remembered, and the same observation is not reported again until the file
//! changes again or goes back to the state that was read. The app's own save never counts as a
//! change: the core remembers the file it wrote.

use std::io;
use std::path::Path;
use std::time::SystemTime;

use aegis_core::vault::{Check, DiskState, Error, VaultFile};
use aegis_ui_api::{NoticeKind, StateUpdate};

use crate::App;
use crate::db::{Ctx, Db};
use crate::errors::failure_msg;
use crate::event::{CredentialMemo, Event, Failure, JobDone, JobOutcome};
use crate::park::ParkRefused;
use crate::text::Msg;

/// Milliseconds between two polls of the file while a database is unlocked (question 160).
pub(crate) const POLL_INTERVAL_MS: u64 = 5_000;

/// When the file changed and an entry editor or a database-settings window is open with nothing
/// edited in it: wait (true) instead of closing it under the user's hands by reloading
/// (question 162). The change is picked up at a later poll once the window is closed.
pub(crate) const EDITOR_OPEN_WAITS: bool = true;

/// How the app tells the file's states apart, for "not the same question twice". The core's
/// content hash is private, so this is size and modification time (plus the state): two
/// different changes that keep both would count as one (the save still refuses to overwrite).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stamp {
    File {
        len: u64,
        modified: Option<SystemTime>,
    },
    Missing,
    Unreadable(io::ErrorKind),
}

pub(crate) fn stamp_of(path: &Path) -> Stamp {
    match std::fs::metadata(path) {
        Ok(meta) => Stamp::File {
            len: meta.len(),
            modified: meta.modified().ok(),
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => Stamp::Missing,
        Err(error) => Stamp::Unreadable(error.kind()),
    }
}

/// What the app saw on disk when it last asked or told the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Observed {
    state: DiskState,
    stamp: Stamp,
}

/// A reload running in the background.
#[derive(Debug, Clone, Copy)]
struct Reload {
    ticket: u64,
    /// The user chose to lose the local changes: apply the result whatever happened meanwhile.
    forced: bool,
}

/// Where a check comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// The timer: quick, silent when there is nothing to say.
    Poll,
    /// A platform watcher, or the window being shown again: thorough, silent.
    Hint,
    /// The user asked: thorough, always answers, asks again even if asked before.
    User,
}

/// What the app holds about the file of the open database.
#[derive(Debug, Default)]
pub(crate) struct DiskWatch {
    /// When the next poll is due (monotonic ms); `None` while no database is open.
    pub next_poll_at: Option<u64>,
    reload: Option<Reload>,
    /// The change the user was asked about.
    asked: Option<Observed>,
    /// The state of the file the user was told about (missing, unreadable, reload failed).
    reported: Option<Observed>,
    /// A question is due but the window is in the tray: ask when it is shown again.
    deferred: bool,
    /// Ticket of an in-flight background `Check::Full` confirmation; cleared on lock, save,
    /// reload, park, or a newer check so stale results are ignored.
    pub full_check_ticket: Option<u64>,
}

impl DiskWatch {
    /// True while a reload runs in the background.
    pub(crate) fn is_reloading(&self) -> bool {
        self.reload.is_some()
    }
}

/// What is not in the file yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Local {
    /// Nothing: the file can be read again without losing anything.
    Clean,
    /// A window over the database is open but nothing was edited in it.
    EditorOpen,
    /// Unsaved changes in the database or an edited draft.
    Unsaved,
}

impl App {
    /// The poll while the database is parked in the tray (step 4.8): the bytes kept are compared
    /// with the file, quickly.
    ///
    /// - `Unchanged`: nothing (and an old observation is forgotten).
    /// - `Missing` / `Unreadable`: reported once without unparking (the vault stays parked and
    ///   low-memory in the tray).
    /// - `Changed`: reloads directly from disk in the background without decrypting or indexing
    ///   the old parked vault, then parks the reloaded file again.
    pub(crate) fn poll_parked(&mut self, check: Check) {
        if self.watch.reload.is_some() {
            return;
        }
        let Some(parked) = self.parked.as_mut() else {
            return;
        };
        let state = parked.disk_state(check);
        let path = parked.path().to_path_buf();
        if state == DiskState::Unchanged {
            self.watch.asked = None;
            self.watch.reported = None;
            self.watch.deferred = false;
            return;
        }
        let observed = Observed {
            state,
            stamp: stamp_of(&path),
        };
        if self.watch.reported == Some(observed) {
            return;
        }
        match state {
            DiskState::Missing | DiskState::Unreadable(_) => {
                self.report_disk_state(observed, false)
            }
            DiskState::Changed => self.start_reload_parked(),
            DiskState::Unchanged => {}
        }
    }

    /// Starts watching the database that was just opened.
    pub(crate) fn start_watching(&mut self) {
        let now = self.services.clock.monotonic_ms();
        self.watch = DiskWatch {
            next_poll_at: Some(now + POLL_INTERVAL_MS),
            ..DiskWatch::default()
        };
    }

    /// Stops watching (the database was locked or closed). A reload still running is forgotten:
    /// its result will be dropped.
    pub(crate) fn stop_watching(&mut self) {
        self.watch = DiskWatch::default();
    }

    fn local_state(&self) -> Local {
        let Some(db) = self.db.as_ref() else {
            return Local::Clean;
        };
        let dirty = db.file.has_unsaved_changes()
            || self.draft.as_ref().is_some_and(|d| d.is_dirty())
            || self.db_settings.as_ref().is_some_and(|d| d.is_dirty());
        if dirty {
            Local::Unsaved
        } else if self.draft.is_some() || self.db_settings.is_some() {
            Local::EditorOpen
        } else {
            Local::Clean
        }
    }

    /// The poll, called by [`App::tick`].
    pub(crate) fn poll_disk_if_due(&mut self, now_ms: u64) {
        let Some(at) = self.watch.next_poll_at else {
            return;
        };
        if self.db.is_none() && self.parked.is_none() {
            self.watch.next_poll_at = None;
            return;
        }
        if at > now_ms {
            return;
        }
        self.watch.next_poll_at = Some(now_ms + POLL_INTERVAL_MS);
        if self.parked.is_some() {
            self.poll_parked(Check::Quick);
            return;
        }
        // a save is queued or being retried: the save looks at the file itself and asks if it
        // has to; two questions about one change would be one too many
        if self.save.requested || self.save.retry_at.is_some() {
            return;
        }
        self.check_disk(Origin::Poll);
    }

    /// Compares the file on disk with the one that was read and acts on the table of the module
    /// documentation.
    pub(crate) fn check_disk(&mut self, origin: Origin) {
        if self.watch.reload.is_some() {
            return;
        }
        // a save is queued or being retried: the save checks the file itself and asks if needed
        // (the user's "check now" still answers)
        if origin != Origin::User && (self.save.requested || self.save.retry_at.is_some()) {
            return;
        }
        let check = if origin == Origin::Poll {
            Check::Quick
        } else {
            Check::Full
        };
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let state = db.file.disk_state(check);
        let path = db.file.path().to_path_buf();
        self.handle_disk_state(state, &path, origin, check);
    }

    /// Check triggered by `WindowActivated` (D79/262): runs a synchronous `Check::Quick` first;
    /// if a change is detected, handles it immediately; if unchanged, confirms with an
    /// asynchronous `Check::Full` on a background thread so the runner is never blocked hashing a
    /// large database on Alt-Tab, while still catching same-size / same-mtime edits.
    pub(crate) fn check_disk_on_activate(&mut self) {
        if self.watch.reload.is_some() || self.save.requested || self.save.retry_at.is_some() {
            return;
        }
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let expected_hash = db.file.baseline_sha256();
        let state = db.file.disk_state(Check::Quick);
        let path = db.file.path().to_path_buf();
        if state != DiskState::Unchanged {
            self.watch.full_check_ticket = None;
            self.handle_disk_state(state, &path, Origin::Hint, Check::Quick);
            return;
        }
        if let Some(expected_hash) = expected_hash {
            if self.watch.full_check_ticket.is_some() {
                // a confirmation already runs (Alt-Tab again): its answer covers this activation
                return;
            }
            let ticket = self.token();
            self.watch.full_check_ticket = Some(ticket);
            self.services.spawner.spawn(Box::new(move || {
                let state = VaultFile::check_hash_on_disk(&path, expected_hash);
                Event::JobDone(JobDone(JobOutcome::DiskChecked { ticket, state }))
            }));
            return;
        }
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let state = db.file.disk_state(Check::Full);
        self.handle_disk_state(state, &path, Origin::Hint, Check::Full);
    }

    /// Result of an asynchronous `Check::Full` confirmation spawned by
    /// [`check_disk_on_activate`](Self::check_disk_on_activate).
    pub(crate) fn finish_disk_check(&mut self, ticket: u64, state: DiskState) {
        if self.watch.full_check_ticket != Some(ticket) {
            return;
        }
        self.watch.full_check_ticket = None;
        if self.watch.reload.is_some() || self.save.requested || self.save.retry_at.is_some() {
            return;
        }
        let Some(path) = self.db.as_ref().map(|db| db.file.path().to_path_buf()) else {
            return;
        };
        self.handle_disk_state(state, &path, Origin::Hint, Check::Full);
    }

    fn handle_disk_state(&mut self, state: DiskState, path: &Path, origin: Origin, check: Check) {
        let user = origin == Origin::User;
        if state == DiskState::Unchanged {
            self.watch.asked = None;
            self.watch.reported = None;
            self.watch.deferred = false;
            if let ParkRefused::FileChanged(refused_stamp) = self.park_refused
                && (check == Check::Full || stamp_of(path) != refused_stamp)
            {
                self.park_refused = ParkRefused::None;
            }
            if user {
                self.notify(NoticeKind::Info, Msg::FileUnchanged);
            }
            return;
        }
        let observed = Observed {
            state,
            stamp: stamp_of(path),
        };
        let mut local = self.local_state();
        if user && local == Local::EditorOpen {
            // the user asked for it: closing an editor nothing was typed in is what they want
            local = Local::Clean;
        }
        if local == Local::Unsaved {
            self.ask_about_disk_change(observed, user);
            return;
        }
        match state {
            DiskState::Missing | DiskState::Unreadable(_) => self.report_disk_state(observed, user),
            DiskState::Changed | DiskState::Unchanged => {
                if local == Local::EditorOpen && EDITOR_OPEN_WAITS {
                    return;
                }
                if !user && self.watch.reported == Some(observed) {
                    // a reload of exactly this file failed already
                    return;
                }
                self.start_reload(false);
            }
        }
    }

    /// Tells the user the file is missing or cannot be read, once per observation.
    fn report_disk_state(&mut self, observed: Observed, user: bool) {
        if !user && self.watch.reported == Some(observed) {
            return;
        }
        self.watch.reported = Some(observed);
        let msg = match observed.state {
            DiskState::Unreadable(kind) => Msg::DatabaseUnreadable(kind.to_string()),
            _ => Msg::DatabaseMissing,
        };
        self.notify(NoticeKind::Warning, msg);
    }

    /// There are local changes and the file is not the one that was read: ask (the dialog of
    /// the save path), once per observation. In the tray the question waits for the window.
    fn ask_about_disk_change(&mut self, observed: Observed, user: bool) {
        if !user && self.watch.asked == Some(observed) {
            return;
        }
        let already_open = self
            .dialogs
            .iter()
            .any(|d| d.kind == aegis_ui_api::DialogKind::FileChangedOnDisk);
        if already_open {
            self.watch.asked = Some(observed);
            return;
        }
        if !self.shown && !user {
            self.watch.deferred = true;
            return;
        }
        self.watch.asked = Some(observed);
        self.watch.deferred = false;
        self.show_changed_on_disk(observed.state);
    }

    /// The save path found a change and asked: do not ask again about the same one.
    pub(crate) fn remember_asked(&mut self, state: DiskState) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        self.watch.asked = Some(Observed {
            state,
            stamp: stamp_of(db.file.path()),
        });
        self.watch.deferred = false;
    }

    /// The window is shown again: ask what was held back while in the tray.
    pub(crate) fn ask_deferred_disk_question(&mut self) {
        if self.watch.deferred {
            self.watch.deferred = false;
            self.check_disk(Origin::Hint);
        }
    }

    /// Reads the file again in the background. `forced`: the user chose to lose local changes.
    pub(crate) fn start_reload(&mut self, forced: bool) {
        if self.watch.reload.is_some() {
            return;
        }
        if self.db.is_none() {
            return;
        }
        self.watch.full_check_ticket = None;
        let ticket = self.token();
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let path = db.file.path().to_path_buf();
        if db.file.vault().is_file_key_only() {
            // opened from key custody: no password in memory, the file key reads the file again
            // as long as it was rewritten with the same key (by Aegis from the same custody);
            // a file saved by another program needs the master password (`finish_reload`)
            let Some(key) = db.file.file_key() else {
                return;
            };
            self.watch.reload = Some(Reload { ticket, forced });
            self.services.spawner.spawn(Box::new(move || {
                let result = VaultFile::open_with_file_key(&path, key)
                    .map(Box::new)
                    .map_err(Failure::Core);
                Event::JobDone(JobDone(JobOutcome::Reloaded { ticket, result }))
            }));
            return;
        }
        // the job gets its own copy of the credentials, wiped when the job ends
        let memo = CredentialMemo {
            password: db
                .memo
                .password
                .as_ref()
                .map(|p| aegis_ui_api::SecretText::copy_of(p.as_str())),
            key_file: db.memo.key_file.clone(),
        };
        self.watch.reload = Some(Reload { ticket, forced });
        self.services.spawner.spawn(Box::new(move || {
            let result = memo
                .credentials()
                .map_err(Failure::KeyFile)
                .and_then(|credentials| VaultFile::open(&path, credentials).map_err(Failure::Core))
                .map(Box::new);
            Event::JobDone(JobDone(JobOutcome::Reloaded { ticket, result }))
        }));
    }

    /// Reads the changed file again in the background while the database stays parked in the
    /// tray, without decrypting or indexing the old parked vault.
    fn start_reload_parked(&mut self) {
        if self.watch.reload.is_some() {
            return;
        }
        let Some(parked) = self.parked.as_ref() else {
            return;
        };
        let path = parked.path().to_path_buf();
        let file_key_only = parked.file_key_only();
        let key_file = parked.view().key_file.clone();
        let Some((parked_key, password)) = self.unprotect_parked_secrets() else {
            self.lock_keeping(false);
            self.show_unlock_error(Msg::TrayReopenFailed);
            return;
        };
        self.watch.full_check_ticket = None;
        let ticket = self.token();
        if file_key_only {
            let Some(key) = parked_key.file_key() else {
                return;
            };
            drop(parked_key);
            drop(password);
            self.watch.reload = Some(Reload {
                ticket,
                forced: false,
            });
            self.services.spawner.spawn(Box::new(move || {
                let result = VaultFile::open_with_file_key(&path, key)
                    .map(Box::new)
                    .map_err(Failure::Core);
                Event::JobDone(JobDone(JobOutcome::Reloaded { ticket, result }))
            }));
            return;
        }
        drop(parked_key);
        let memo = CredentialMemo { password, key_file };
        self.watch.reload = Some(Reload {
            ticket,
            forced: false,
        });
        self.services.spawner.spawn(Box::new(move || {
            let result = memo
                .credentials()
                .map_err(Failure::KeyFile)
                .and_then(|credentials| VaultFile::open(&path, credentials).map_err(Failure::Core))
                .map(Box::new);
            Event::JobDone(JobDone(JobOutcome::Reloaded { ticket, result }))
        }));
    }

    /// The background reload finished.
    pub(crate) fn finish_reload(&mut self, ticket: u64, result: Result<Box<VaultFile>, Failure>) {
        let Some(reload) = self.watch.reload.take_if(|r| r.ticket == ticket) else {
            // locked or replaced meanwhile: the result is dropped (and wiped)
            return;
        };
        if let Some(db) = self.db.as_ref() {
            let path = db.file.path().to_path_buf();
            let from_custody = db.file.vault().is_file_key_only();
            let file = match result {
                Ok(file) => *file,
                Err(Failure::Core(Error::InvalidCredentials)) => {
                    // the master key was changed elsewhere (or, for a vault opened from key
                    // custody, the file was saved by another program): what is in memory opens
                    // nothing any more, and neither does the kept key
                    // nothing kept for Windows Hello: the key in memory is the one that failed
                    self.lock_keeping(false);
                    self.forget_custody();
                    self.show_unlock_error(if from_custody {
                        Msg::CustodyReloadNeedsPassword
                    } else {
                        Msg::WrongCredentials
                    });
                    return;
                }
                Err(failure) => {
                    // anything else (half-written file, key file moved, I/O): nothing is lost, the
                    // database stays as it is, and the same file is not tried again
                    self.watch.reported = Some(Observed {
                        state: DiskState::Changed,
                        stamp: stamp_of(&path),
                    });
                    let msg = Msg::ReloadFailed(Box::new(failure_msg(&failure)));
                    self.notify(NoticeKind::Warning, msg);
                    return;
                }
            };
            if !reload.forced && self.local_state() != Local::Clean {
                // something was edited while the file was being read: keep it, ask instead
                drop(file);
                self.check_disk(Origin::Hint);
                return;
            }
            self.apply_reloaded(file, reload.forced);
            // read again with the real credentials: the file has a new key (another program saved
            // it); a vault read with its file key keeps the one already kept
            self.store_custody();
            return;
        }
        let Some(parked) = self.parked.as_ref() else {
            return;
        };
        let path = parked.path().to_path_buf();
        let from_custody = parked.file_key_only();
        let file = match result {
            Ok(file) => *file,
            Err(Failure::Core(Error::InvalidCredentials)) => {
                self.lock_keeping(false);
                self.forget_custody();
                self.show_unlock_error(if from_custody {
                    Msg::CustodyReloadNeedsPassword
                } else {
                    Msg::WrongCredentials
                });
                return;
            }
            Err(failure) => {
                self.watch.reported = Some(Observed {
                    state: DiskState::Changed,
                    stamp: stamp_of(&path),
                });
                let msg = Msg::ReloadFailed(Box::new(failure_msg(&failure)));
                self.notify(NoticeKind::Warning, msg);
                return;
            }
        };
        self.apply_reloaded_parked(file);
    }

    fn apply_reloaded(&mut self, mut file: VaultFile, forced: bool) {
        let _ = file
            .vault_mut()
            .set_recycle_bin_name(self.texts.recycle_bin_name());
        self.read_only = crate::save::is_read_only(file.path());
        self.hide_secrets();
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        self.draft = None;
        self.db_settings = None;
        self.save = crate::save::SaveQueue::keep_counts(&self.save);
        self.watch.asked = None;
        self.watch.reported = None;
        self.watch.deferred = false;
        self.watch.full_check_ticket = None;
        self.park_refused = ParkRefused::None;
        // dialogs about the old file's state no longer mean anything
        self.dialogs
            .retain(|d| d.kind != aegis_ui_api::DialogKind::FileChangedOnDisk);
        if let Some(db) = self.db.as_mut() {
            db.file = file;
            db.viewing = None;
            // the selected group and entry, the expansion and the search text stay when they
            // still exist; the index and the row table are rebuilt
            db.rebuild(&ctx);
        }
        self.refresh_popup();
        let msg = if forced {
            Msg::Reloaded
        } else {
            Msg::ReloadedExternal
        };
        self.set_notice(NoticeKind::Success, msg);
        if self.shown {
            self.resync();
        } else {
            // in the tray the GUI has at most the popup: only what it can show
            let notice = self.notice_view();
            self.push_global(StateUpdate::Notice(notice));
        }
    }

    /// Replaces the parked database with a freshly reloaded `file` directly, without decrypting
    /// the old parked vault or building `SearchIndex` / `RowTable`.
    fn apply_reloaded_parked(&mut self, mut file: VaultFile) {
        let Some(old) = self.parked.take() else {
            return;
        };
        let _ = file
            .vault_mut()
            .set_recycle_bin_name(self.texts.recycle_bin_name());
        self.read_only = crate::save::is_read_only(file.path());
        self.hide_secrets();
        self.save = crate::save::SaveQueue::keep_counts(&self.save);
        self.watch.asked = None;
        self.watch.reported = None;
        self.watch.deferred = false;
        self.watch.full_check_ticket = None;
        self.park_refused = ParkRefused::None;
        self.dialogs
            .retain(|d| d.kind != aegis_ui_api::DialogKind::FileChangedOnDisk);
        let password = if old.file_key_only() {
            None
        } else {
            self.unprotect_secrets_of(&old).and_then(|(_, pw)| pw)
        };
        let mut view = old.view().clone();
        view.viewing = None;
        drop(old);
        self.store_custody_for(&file, view.custody_blocked);
        self.set_notice(NoticeKind::Success, Msg::ReloadedExternal);
        if self.gui_built {
            let notice = self.notice_view();
            self.push_global(StateUpdate::Notice(notice));
        }
        match self.park_vault_file(&file, password.as_ref(), view.clone()) {
            Ok(parked) => {
                drop(file);
                self.parked = Some(parked);
                self.services.memory.release_unused();
            }
            Err(refused) => {
                // the file changed again during reload or memory protection refused: keep the
                // reloaded model in memory as a safe fallback
                let memo = CredentialMemo {
                    password,
                    key_file: view.key_file.clone(),
                };
                let ctx = Ctx::new(self.texts, &*self.services.clock);
                self.db = Some(Db::restore(file, memo, view, &ctx));
                self.park_refused = refused;
            }
        }
    }
}
