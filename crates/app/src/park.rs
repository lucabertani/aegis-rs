//! The tray with a database unlocked, at low memory (step 4.8, D94/370, option B).
//!
//! While the app is in the tray with nothing on screen, the open database is **parked**: the
//! vault, the search index, the row table and the attachments (the core's whole model) are
//! dropped, and the app keeps only
//!
//! - the bytes of the database file as it was last read or written (ciphertext), with its
//!   fingerprint ([`ParkedFile`]), and
//! - the key that opens them without the key derivation, the password and key file the vault
//!   held, and the password the user typed (kept to read a changed file again, D7), all in one
//!   buffer encrypted in place by the platform's
//!   [`MemoryProtector`](aegis_platform::MemoryProtector) (same-process scope, as the key kept
//!   for Windows Hello); the plaintext copies are wiped as soon as the buffer is protected.
//!
//! This is an exception to D54 (attachments in memory while unlocked) for the tray only.
//!
//! Right after a park the process gives its unused memory back to the system and trims its
//! working set ([`MemoryProtector::release_unused`](aegis_platform::MemoryProtector), option A
//! of D94/370): without it the bytes of the file alone (2.4 MB with the 499 entries and the
//! attachments of `testdata/medium-*.kdbx`) keep the tray above V2.
//!
//! # When
//!
//! - **Parked** once per turn of the runner, after the inputs ([`App::park_if_idle`], from
//!   [`App::pump`]) while: a database is open, the
//!   main surfaces are not wanted (tray) and the GUI has no window (the quick-search popup
//!   included); nothing is unsaved; no editor draft and no database-settings draft is open
//!   (D96/431: the model stays, but the working set is still trimmed, once per stay in the
//!   tray); no dialog, no file request, no
//!   save, no reload and no background open is pending; nothing is revealed or watched; the file
//!   on disk is still the one read (otherwise the change is handled first, by 2.7). A refusal
//!   (of the core or of the memory protection) keeps the model; one that would repeat the same
//!   cost (a changed file, read and hashed again; a failed memory protection) is remembered and
//!   not tried again until a save, a reload, an unlock or the file found unchanged again.
//! - **Reopened** ([`App::unpark`]) when something needs the database: the main window shown
//!   again, the quick-search popup opened from the shortcut, a browser request, the user's
//!   "check now". The reopen is synchronous (no key
//!   derivation; times in the step's report, question 432) and brings back the same vault, the
//!   same view (group, selection, expansion, search) and the same rules (key custody flags,
//!   master password kept). Right after it the file is checked as the poll checks it.
//! - **Checked while parked** by the poll: a file that changed is read again in the background
//!   with the parked credentials and parked again, without reopening the old model; a missing or
//!   unreadable file is reported once and the database stays parked.
//! - **Held** after a browser request served while parked (D96/433): the model stays in memory
//!   for 30 s after the last request (each one restarts the 30 s), then the next tick parks
//!   again ([`Timer::ParkHold`](crate::Timer)). The passkey requests too (step 7.6, D113/681;
//!   answered at once since D122, with no Windows Hello).
//! - **Wiped** at every lock (the user's, the tray's, the inactivity time, the screen lock, the
//!   suspend) and at quit: the bytes and the protected key go. As at every lock, the file key is
//!   first kept for Windows Hello when its rules allow it (D76/246), straight from the parked key.
//!
//! A reopen that fails (the memory protection refuses, or the bytes no longer open: neither is
//! expected) locks the database with a message on the unlock screen.

use std::collections::HashSet;
use std::path::PathBuf;

use aegis_core::vault::{self as core, ParkRefusal, ParkedFile, ParkedKey};
use aegis_platform::memory_protection_len;
use aegis_ui_api::{Pane, SecretText};
use zeroize::Zeroizing;

use crate::App;
use crate::custody::KeyFlags;
use crate::db::{Ctx, Db};
use crate::event::CredentialMemo;
use crate::text::Msg;
use crate::watch::Origin;

/// How long the model stays in memory after a browser request served while parked (D96/433).
pub(crate) const BROWSER_HOLD_MS: u64 = 30_000;

/// Why [`App::park_if_idle`] refused to park the open database, remembered so subsequent idle
/// ticks do not re-read and SHA-256 the `.kdbx` file in a loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ParkRefused {
    #[default]
    None,
    /// `VaultFile::park` refused because the file on disk has other contents than the handle's
    /// baseline (`DiskState::Changed`, found by reading and hashing it); carries the file's
    /// [`Stamp`](crate::watch::Stamp) at the time of refusal. A missing or unreadable file is not
    /// remembered: that refusal is cheap and parking is tried again at the next turn.
    FileChanged(crate::watch::Stamp),
    /// Another refusal (memory protection failed, credentials required, file not written yet).
    Other,
}

/// The parts of the open database's state that are not the vault and are not secret.
#[derive(Clone)]
pub(crate) struct DbView {
    pub key_file: Option<PathBuf>,
    pub custody_flags: Option<KeyFlags>,
    pub custody_blocked: bool,
    pub revision: u64,
    pub expanded: HashSet<core::GroupId>,
    pub group: core::GroupId,
    pub query: String,
    pub selected: Option<core::EntryId>,
    pub viewing: Option<usize>,
    pub focus: Pane,
}

/// A parked database. No `Debug`, no `Clone`.
pub(crate) struct Parked {
    file: ParkedFile,
    /// The serialized secrets (see [`encode_secrets`]) in a buffer of whole protection blocks,
    /// encrypted in place; wiped when dropped.
    protected: Zeroizing<Vec<u8>>,
    /// How many bytes of the buffer are the secrets (the rest is zero padding).
    len: usize,
    view: DbView,
    /// What the master key is made of, for the key kept for Windows Hello at a lock; `None` when
    /// it cannot be told (a vault opened from a kept key without its flags): nothing is kept then.
    hello_flags: Option<KeyFlags>,
    /// True when the parked vault held only a file key (custody / Windows Hello), not credentials.
    file_key_only: bool,
}

impl Parked {
    /// The bytes of the file kept, for the tests and the measurements.
    pub(crate) fn file_len(&self) -> usize {
        self.file.len()
    }

    /// The path of the database.
    pub(crate) fn path(&self) -> &std::path::Path {
        self.file.path()
    }

    /// The file on disk compared with the bytes kept.
    pub(crate) fn disk_state(&mut self, check: core::Check) -> core::DiskState {
        self.file.disk_state(check)
    }

    /// True when the parked vault was opened from a file key only.
    pub(crate) fn file_key_only(&self) -> bool {
        self.file_key_only
    }

    /// The non-secret view state preserved across parking.
    pub(crate) fn view(&self) -> &DbView {
        &self.view
    }
}

/// `[u32 length][parked key][u8 0|1][u32 length][password]` (little-endian), the password part
/// only after a 1. Built in a buffer of exactly the protected length, so it is never reallocated.
fn encode_secrets(
    key: &ParkedKey,
    password: Option<&SecretText>,
) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    let key = key.expose_bytes();
    let password = password.map(|p| p.as_str().as_bytes());
    let len = 4 + key.len() + 1 + password.map_or(0, |p| 4 + p.len());
    let mut out = Zeroizing::new(Vec::with_capacity(memory_protection_len(len)));
    out.extend_from_slice(&u32::try_from(key.len()).ok()?.to_le_bytes());
    out.extend_from_slice(key);
    match password {
        None => out.push(0),
        Some(password) => {
            out.push(1);
            out.extend_from_slice(&u32::try_from(password.len()).ok()?.to_le_bytes());
            out.extend_from_slice(password);
        }
    }
    out.resize(memory_protection_len(len), 0);
    Some((out, len))
}

/// The parked key and the password in `bytes`; `None` for anything malformed.
fn decode_secrets(bytes: &[u8]) -> Option<(ParkedKey, Option<SecretText>)> {
    let read_len = |bytes: &[u8], at: usize| -> Option<usize> {
        let raw: [u8; 4] = bytes.get(at..at + 4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(raw)).ok()
    };
    let key_len = read_len(bytes, 0)?;
    let key = ParkedKey::from_bytes(bytes.get(4..4 + key_len)?);
    let mut at = 4 + key_len;
    let password = match *bytes.get(at)? {
        0 => {
            at += 1;
            None
        }
        1 => {
            let len = read_len(bytes, at + 1)?;
            let text = std::str::from_utf8(bytes.get(at + 5..at + 5 + len)?).ok()?;
            at += 5 + len;
            Some(SecretText::copy_of(text))
        }
        _ => return None,
    };
    (at == bytes.len()).then_some((key, password))
}

impl App {
    /// True while a database is unlocked, open in memory or parked.
    pub(crate) fn is_unlocked(&self) -> bool {
        self.db.is_some() || self.parked.is_some()
    }

    /// True while the open database is parked (in the tray, model released: see the `park`
    /// module).
    pub fn is_parked(&self) -> bool {
        self.parked.is_some()
    }

    /// How many bytes of the database file the parked state keeps; `None` when not parked.
    pub fn parked_file_bytes(&self) -> Option<usize> {
        self.parked.as_ref().map(Parked::file_len)
    }

    /// How many times parking the open database has been attempted, for the tests and
    /// measurements.
    pub fn park_attempts(&self) -> u32 {
        self.park_attempts
    }

    /// True while the app is in the tray with a database open in memory: no main surface, no
    /// window, no popup (the situation in which the model is parked or, failing that, trimmed).
    fn tray_with_db(&self) -> bool {
        self.db.is_some()
            && !self.shown
            && !self.gui_built
            && !self.quit
            && self.popup.is_none()
            && self.passkey.is_none()
    }

    /// True while something the user is working on keeps the model: an editor or database
    /// settings draft, or changes not saved yet (D96/431).
    fn holds_work(&self) -> bool {
        self.draft.is_some()
            || self.db_settings.is_some()
            || self
                .db
                .as_ref()
                .is_some_and(|db| db.file.has_unsaved_changes())
    }

    /// Everything that must hold for the database to be parked now (see the module
    /// documentation), the file and the protection apart.
    fn parkable(&self) -> bool {
        let Some(db) = self.db.as_ref() else {
            return false;
        };
        self.tray_with_db()
            && !self.holds_work()
            && self.dialogs.is_empty()
            && self.picks.is_empty()
            && self.reveals.is_empty()
            && self.totp_watch.is_empty()
            && !self.save.requested
            && self.save.then.is_none()
            && self.save.retry_at.is_none()
            && self.job_ticket.is_none()
            && self.key_job.is_none()
            && !self.watch.is_reloading()
            && !db.file.has_unsaved_changes()
    }

    /// Parks the open database when nothing needs it (see the module documentation). Called at
    /// most once per runner turn (from [`App::pump`]); cheap when there is nothing to do.
    pub(crate) fn park_if_idle(&mut self) {
        if let Some(until) = self.park_hold_until {
            // the model kept after a browser request (D96/433)
            if self.services.clock.monotonic_ms() < until {
                return;
            }
            self.park_hold_until = None;
        }
        if !self.tray_with_db() {
            self.tray_trimmed = false;
            self.park_refused = ParkRefused::None;
            return;
        }
        if self.park_refused != ParkRefused::None {
            return;
        }
        if !self.parkable() {
            // D96/431: with work open the model stays, but the memory is still reduced (once
            // per stay in the tray)
            if self.holds_work() && !self.tray_trimmed {
                self.tray_trimmed = true;
                self.services.memory.release_unused();
            }
            return;
        }
        let Some(db) = self.db.as_ref() else {
            return;
        };
        self.park_attempts += 1;
        let (file, key) = match db.file.park() {
            Ok(parts) => parts,
            // the file changed on disk: remember the refusal so subsequent idle ticks do not
            // re-read and SHA-256 the whole file in a loop; cleared on save, reload, or disk
            // state returning to matching. A missing or unreadable file (held open by another
            // program) fails fast: tried again at the next turn, so the model does not stay in
            // memory once the file can be read again (D94/370)
            Err(ParkRefusal::FileChanged(state)) => {
                if state == core::DiskState::Changed {
                    self.park_refused =
                        ParkRefused::FileChanged(crate::watch::stamp_of(db.file.path()));
                }
                return;
            }
            Err(_) => {
                self.park_refused = ParkRefused::Other;
                return;
            }
        };
        let Some((mut protected, len)) = encode_secrets(&key, db.memo.password.as_ref()) else {
            self.park_refused = ParkRefused::Other;
            return;
        };
        drop(key);
        if self.services.memory.protect(&mut protected).is_err() {
            // the platform wiped the buffer; the model stays, and we do not retry every tick
            self.park_refused = ParkRefused::Other;
            return;
        }
        let vault = db.file.vault();
        let file_key_only = vault.is_file_key_only();
        let hello_flags = if file_key_only {
            db.custody_flags
        } else {
            Some(KeyFlags {
                has_password: vault.has_password(),
                has_key_file: vault.has_key_file(),
            })
        };
        let view = db.view();
        let Some(db) = self.db.take() else {
            return;
        };
        // the vault, its credentials, the index and the table go (wiped as on a lock)
        drop(db);
        self.watch.full_check_ticket = None;
        self.parked = Some(Parked {
            file,
            protected,
            len,
            view,
            hello_flags,
            file_key_only,
        });
        // option A of D94/370: what the model and the GUI left goes out of the working set
        self.services.memory.release_unused();
    }

    /// Parks a freshly loaded [`VaultFile`] directly without building a `SearchIndex` or
    /// `RowTable` (used when reloading a database that is already parked in the tray).
    pub(crate) fn park_vault_file(
        &mut self,
        vault_file: &core::VaultFile,
        password: Option<&SecretText>,
        view: DbView,
    ) -> Result<Parked, ParkRefused> {
        let (file, key) = match vault_file.park() {
            Ok(parts) => parts,
            Err(ParkRefusal::FileChanged(core::DiskState::Changed)) => {
                return Err(ParkRefused::FileChanged(crate::watch::stamp_of(
                    vault_file.path(),
                )));
            }
            // missing or unreadable right now: nothing is remembered, the next turn tries again
            Err(ParkRefusal::FileChanged(_)) => return Err(ParkRefused::None),
            Err(_) => return Err(ParkRefused::Other),
        };
        let Some((mut protected, len)) = encode_secrets(&key, password) else {
            return Err(ParkRefused::Other);
        };
        drop(key);
        if self.services.memory.protect(&mut protected).is_err() {
            return Err(ParkRefused::Other);
        }
        let vault = vault_file.vault();
        let file_key_only = vault.is_file_key_only();
        let hello_flags = if file_key_only {
            view.custody_flags
        } else {
            Some(KeyFlags {
                has_password: vault.has_password(),
                has_key_file: vault.has_key_file(),
            })
        };
        Ok(Parked {
            file,
            protected,
            len,
            view,
            hello_flags,
            file_key_only,
        })
    }

    /// Unprotects a copy of `self.parked`'s secret buffer without unparking the database.
    pub(crate) fn unprotect_parked_secrets(&mut self) -> Option<(ParkedKey, Option<SecretText>)> {
        let parked = self.parked.as_ref()?;
        let copy = parked.protected.to_vec();
        let len = parked.len;
        self.unprotect_secrets_copy(copy, len)
    }

    /// Unprotects a copy of `parked`'s secret buffer.
    pub(crate) fn unprotect_secrets_of(
        &mut self,
        parked: &Parked,
    ) -> Option<(ParkedKey, Option<SecretText>)> {
        let copy = parked.protected.to_vec();
        let len = parked.len;
        self.unprotect_secrets_copy(copy, len)
    }

    fn unprotect_secrets_copy(
        &mut self,
        bytes: Vec<u8>,
        len: usize,
    ) -> Option<(ParkedKey, Option<SecretText>)> {
        let mut copy = Zeroizing::new(bytes);
        if self.services.memory.unprotect(&mut copy).is_ok() && len <= copy.len() {
            decode_secrets(&copy[..len])
        } else {
            None
        }
    }

    /// Opens the parked database again (nothing to do when it is not parked). See the module
    /// documentation; on failure the database is locked.
    pub(crate) fn unpark(&mut self) {
        let Some(parked) = self.parked.take() else {
            return;
        };
        let Parked {
            file,
            protected,
            len,
            view,
            ..
        } = parked;
        let mut copy = Zeroizing::new(protected.to_vec());
        drop(protected);
        let reopened = if self.services.memory.unprotect(&mut copy).is_ok() && len <= copy.len() {
            decode_secrets(&copy[..len])
        } else {
            None
        };
        // the plaintext copy goes now; what it held lives on in `reopened` (wiped buffers)
        drop(copy);
        let opened = reopened.and_then(|(key, password)| {
            file.reopen(key)
                .ok()
                .map(|vault_file| (vault_file, password))
        });
        drop(file);
        let Some((mut vault_file, password)) = opened else {
            self.lock_keeping(false);
            self.show_unlock_error(Msg::TrayReopenFailed);
            return;
        };
        // the name of a bin the file does not have yet follows the language (D49)
        let _ = vault_file
            .vault_mut()
            .set_recycle_bin_name(self.texts.recycle_bin_name());
        let memo = CredentialMemo {
            password,
            key_file: view.key_file.clone(),
        };
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        self.db = Some(Db::restore(vault_file, memo, view, &ctx));
        if self.watch.next_poll_at.is_none() {
            let now = self.services.clock.monotonic_ms();
            self.watch.next_poll_at = Some(now + crate::watch::POLL_INTERVAL_MS);
        }
        // a file changed while in the tray: as the poll would have seen it (step 2.7)
        self.check_disk(Origin::Poll);
    }

    /// At a lock or a quit: the parked bytes and key go. With `keep_for_hello`, the file key is
    /// first kept for Windows Hello as from an open database (D76/246).
    pub(crate) fn drop_parked(&mut self, keep_for_hello: bool) {
        let Some(parked) = self.parked.take() else {
            return;
        };
        // as for an open database: the lock keeps the key of the file as it is now, or none
        self.forget_hello_key();
        if !keep_for_hello {
            return;
        }
        let Some(flags) = parked.hello_flags else {
            return;
        };
        if !self.hello_key_wanted() {
            return;
        }
        let path = parked.file.path().display().to_string();
        let mut copy = Zeroizing::new(parked.protected.to_vec());
        let len = parked.len;
        drop(parked);
        if self.services.memory.unprotect(&mut copy).is_err() || len > copy.len() {
            return;
        }
        let key = decode_secrets(&copy[..len]).and_then(|(key, _)| key.file_key());
        drop(copy);
        if let Some(key) = key {
            self.keep_file_key_for_hello(path, flags, &key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_secrets_round_trip_and_anything_else_is_refused() {
        let key = ParkedKey::from_bytes(b"parked key bytes");
        for password in [None, Some(SecretText::copy_of("pässword"))] {
            let (buffer, len) = encode_secrets(&key, password.as_ref()).unwrap();
            assert_eq!(buffer.len(), memory_protection_len(len));
            assert!(buffer[len..].iter().all(|b| *b == 0));
            let (back, back_password) = decode_secrets(&buffer[..len]).unwrap();
            assert_eq!(back.expose_bytes(), key.expose_bytes());
            assert_eq!(
                back_password.as_ref().map(SecretText::as_str),
                password.as_ref().map(SecretText::as_str)
            );
            for cut in 0..len {
                assert!(decode_secrets(&buffer[..cut]).is_none(), "{cut}");
            }
            let mut longer = buffer[..len].to_vec();
            longer.push(0);
            assert!(decode_secrets(&longer).is_none());
        }
    }
}
