//! Unlock with Windows Hello after a lock (step 3.6; D11, D76/246-249).
//!
//! While a database is locked its **file key** (the output of the file's key derivation,
//! [`FileKey`]: never the master password, never the key file) stays in the program's memory,
//! encrypted in place by the platform's [`MemoryProtector`](aegis_platform::MemoryProtector)
//! (same-process scope), and Windows Hello is the confirmation that opens the database from it.
//! Nothing is ever written to disk; quitting the program loses it (D76/246).
//!
//! # The kept key
//!
//! - **Taken** at every lock ([`App::do_lock`]: the lock button and the tray's, "save and lock",
//!   the inactivity time, the screen lock, the suspend), after the save the lock may do, while
//!   the setting is on (default, D76/247) and the platform says Windows Hello is available: the
//!   vault's current [`file_key`](aegis_core::vault::VaultFile::file_key), with the path of the
//!   database and what the master key is made of ([`KeyFlags`]: from the vault, or the flags kept
//!   with a vault that was itself opened from a key). At most one is kept.
//! - **Not taken** when the master password or key file was changed since the unlock and that
//!   change is not on disk yet (the key would not match the file the change is meant for), when
//!   the vault needs credentials to be saved, when the file has no key yet, when the protection
//!   fails, and when the lock happens because the key no longer opens the file (`watch`).
//! - **Forgotten** (its buffer wiped) when a database is unlocked or created
//!   ([`App::install_db`]: the next lock takes the key as the file then is, so a key changed by a
//!   save or by a change of the master key, D38, never survives), when the setting is turned off,
//!   when the unlock screen is pointed at another path, when an open from it fails (a file
//!   changed by another program gives the dedicated message), when Windows Hello says it can no
//!   longer be used, and at quit.
//!
//! # The request
//!
//! Only when the user presses "Unlock with Windows Hello" (D76/248): the platform shows the
//! prompt and answers later with [`Event::SystemVerification`](crate::Event) and the token of the
//! request. Only an answer with the token the app waits for counts, and only `Verified` opens:
//! the protected key is copied, the copy unprotected, and the database is opened from it in the
//! background by the same job as key custody's (`custody::open_from_file_key`); the vault is then
//! a "file key only" vault, with the refusals of D75/240, the reload and the save of custody's.
//! A lock event while the request or the open is pending abandons them (their late answer is
//! dropped); a password submitted while the request is pending abandons the request.

use std::path::PathBuf;

use aegis_core::vault::{Error, FileKey, VaultFile};
use aegis_platform::{Verification, VerificationOutcome, memory_protection_len};
use zeroize::Zeroizing;

use crate::App;
use crate::custody::{KeyFlags, KeyOrigin};
use crate::errors::failure_msg;
use crate::event::Failure;
use crate::text::Msg;

/// The file key kept for Windows Hello while the database is locked. No `Debug`, no `Clone`: the
/// buffer is protected, but there is no reason to print or copy it either.
pub(crate) struct KeptKey {
    /// The database it opens, as the unlock screen names it.
    path: String,
    flags: KeyFlags,
    /// The key in a buffer of whole protection blocks, encrypted in place by the platform; wiped
    /// when dropped.
    protected: Zeroizing<Vec<u8>>,
    /// How many bytes of the buffer are the key (the rest is zero padding).
    len: usize,
}

/// Windows Hello's part of the app state.
#[derive(Default)]
pub(crate) struct HelloState {
    /// The key kept while locked.
    pub kept: Option<KeptKey>,
    /// The token of the verification being asked.
    pub asking: Option<u64>,
    /// The window the prompt is attached to (Phase 4: the main window); `None` lets the platform
    /// use the foreground window.
    pub window: Option<isize>,
}

impl App {
    /// The window Windows Hello's prompt belongs to (an `HWND` as an integer on Windows), given
    /// by the executable once its window exists; `None` (the default) lets the platform use the
    /// window in the foreground.
    pub fn set_verification_window(&mut self, window: Option<isize>) {
        self.hello.window = window;
    }

    /// The unlock screen offers Windows Hello: the setting is on, and a key is kept (which the
    /// platform said was usable when it was kept) for exactly the database the screen shows.
    pub(crate) fn system_unlock_available(&self) -> bool {
        self.settings.values.hello_unlock
            && !self.is_unlocked()
            && self
                .hello
                .kept
                .as_ref()
                .is_some_and(|kept| kept.path == self.unlock.path)
    }

    /// At a lock, before the vault is dropped: keeps its file key for Windows Hello when the
    /// rules allow it (see the module documentation). Without an open database (a lock asked
    /// on the unlock screen) the key already kept stays.
    pub(crate) fn keep_key_for_hello(&mut self) {
        if self.db.is_none() {
            return;
        }
        self.forget_hello_key();
        if !self.settings.values.hello_unlock {
            return;
        }
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let vault = db.file.vault();
        if vault.needs_credentials() {
            return;
        }
        if db.custody_blocked && db.file.has_unsaved_changes() {
            // the master key was changed and the change is not in the file (D38): when in
            // doubt, nothing is kept
            return;
        }
        let flags = if vault.is_file_key_only() {
            match db.custody_flags {
                Some(flags) => flags,
                None => return,
            }
        } else {
            KeyFlags {
                has_password: vault.has_password(),
                has_key_file: vault.has_key_file(),
            }
        };
        let path = db.file.path().display().to_string();
        if db.file.file_key().is_none() {
            return;
        }
        // asked before the key is copied out, so that no copy waits for the system's answer
        if !self.services.verifier.availability().is_available() {
            return;
        }
        let Some(key) = self.db.as_ref().and_then(|db| db.file.file_key()) else {
            return;
        };
        self.keep_file_key_for_hello(path, flags, &key);
    }

    /// True when a lock may keep a key for Windows Hello now: the setting is on and the platform
    /// says Windows Hello is available. Asked before any key is copied out, so that no copy
    /// waits for the system's answer.
    pub(crate) fn hello_key_wanted(&mut self) -> bool {
        self.settings.values.hello_unlock && self.services.verifier.availability().is_available()
    }

    /// Keeps `key` (the file key of the database at `path`) for Windows Hello, protected in
    /// memory; the caller has checked the rules. Nothing is kept when the protection fails.
    pub(crate) fn keep_file_key_for_hello(
        &mut self,
        path: String,
        flags: KeyFlags,
        key: &aegis_core::vault::FileKey,
    ) {
        self.forget_hello_key();
        let bytes = key.expose_bytes();
        let len = bytes.len();
        if len == 0 {
            return;
        }
        let mut protected = Zeroizing::new(vec![0u8; memory_protection_len(len)]);
        protected[..len].copy_from_slice(bytes);
        if self.services.memory.protect(&mut protected).is_err() {
            // the platform wiped the buffer; dropping it wipes it again
            return;
        }
        self.hello.kept = Some(KeptKey {
            path,
            flags,
            protected,
            len,
        });
    }

    /// Forgets the kept key (its buffer is wiped).
    pub(crate) fn forget_hello_key(&mut self) {
        self.hello.kept = None;
    }

    /// The unlock screen now shows `self.unlock.path`: a key kept for another database goes.
    pub(crate) fn hello_path_changed(&mut self) {
        if self
            .hello
            .kept
            .as_ref()
            .is_some_and(|kept| kept.path != self.unlock.path)
        {
            self.forget_hello_key();
        }
    }

    /// The setting was just changed by the user. Off: the kept key goes at once, and a request
    /// being asked is abandoned. On: a key is kept from the next lock.
    pub(crate) fn hello_unlock_changed(&mut self, on: bool) {
        if !on {
            self.forget_hello_key();
            self.cancel_hello_request();
        }
        if !self.is_unlocked() {
            self.push_unlock();
        }
    }

    /// "Unlock with Windows Hello" was pressed on the unlock screen (nothing else is in
    /// progress: the caller checked).
    pub(crate) fn unlock_with_system(&mut self) {
        if !self.system_unlock_available() {
            self.unlock.error = Some(Msg::SystemUnlockUnavailable);
            self.push_unlock();
            return;
        }
        let token = self.token();
        let message = self.texts.msg(&Msg::HelloPrompt);
        let window = self.hello.window;
        match self.services.verifier.request(token, &message, window) {
            Ok(()) => {
                self.hello.asking = Some(token);
                self.unlock.busy = true;
                self.unlock.error = None;
            }
            Err(_) => self.unlock.error = Some(Msg::HelloFailed),
        }
        self.push_unlock();
    }

    /// Forgets the request being asked, if any: its answer will be ignored (the prompt may stay
    /// on screen until the user answers it; the platform refuses a new request meanwhile). True
    /// when there was one. Sends nothing.
    pub(crate) fn cancel_hello_request(&mut self) -> bool {
        if self.hello.asking.take().is_some() {
            self.unlock.busy = false;
            true
        } else {
            false
        }
    }

    /// Windows Hello answered.
    pub(crate) fn on_verification(&mut self, answer: Verification) {
        if self.passkey_verification(&answer) {
            return;
        }
        if self.hello.asking != Some(answer.token) {
            // not the request the app waits for (abandoned, or never asked): ignored
            return;
        }
        self.hello.asking = None;
        self.unlock.busy = false;
        if self.is_unlocked() {
            return;
        }
        match answer.outcome {
            VerificationOutcome::Verified => self.open_from_kept_key(),
            VerificationOutcome::Cancelled => {
                // no message: the user can try again or type the password
                self.push_unlock();
            }
            VerificationOutcome::Unavailable(_) => {
                self.forget_hello_key();
                self.unlock.error = Some(Msg::HelloUnavailable);
                self.push_unlock();
            }
            VerificationOutcome::Failed(_) => {
                self.unlock.error = Some(Msg::HelloFailed);
                self.push_unlock();
            }
        }
    }

    /// The user was verified: opens the database from a copy of the kept key, in the background.
    fn open_from_kept_key(&mut self) {
        let usable = self.system_unlock_available();
        let Some(kept) = self.hello.kept.as_ref().filter(|_| usable) else {
            // turned off or pointed elsewhere meanwhile: nothing to open
            self.unlock.error = Some(Msg::SystemUnlockUnavailable);
            self.push_unlock();
            return;
        };
        let mut copy = Zeroizing::new(kept.protected.to_vec());
        let len = kept.len;
        let flags = kept.flags;
        let path = PathBuf::from(&kept.path);
        if self.services.memory.unprotect(&mut copy).is_err() || len > copy.len() {
            self.forget_hello_key();
            self.unlock.error = Some(Msg::HelloFailed);
            self.push_unlock();
            return;
        }
        let key = FileKey::from_bytes(&copy[..len]);
        // the plaintext copy is wiped here; `key` is wiped when the job drops it
        drop(copy);
        self.open_from_file_key(path, key, flags, KeyOrigin::Hello);
        self.push_unlock();
    }

    /// The open from the kept key finished (and is still the job the app waits for).
    pub(crate) fn finish_hello_open(
        &mut self,
        flags: KeyFlags,
        result: Result<Box<VaultFile>, Failure>,
    ) {
        let failure = match result {
            Ok(file) => {
                if self.install_from_file_key(*file, flags) {
                    return;
                }
                Msg::HelloFailed
            }
            // the file was saved by another program (or the master key changed elsewhere): the
            // kept key opens nothing any more
            Err(Failure::Core(Error::InvalidCredentials)) => Msg::CustodyReloadNeedsPassword,
            Err(other) => failure_msg(&other),
        };
        // whatever went wrong, the key is not tried again (conservative, question 252)
        self.forget_hello_key();
        self.unlock.error = Some(failure);
        self.push_unlock();
    }
}
