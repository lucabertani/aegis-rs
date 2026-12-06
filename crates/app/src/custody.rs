//! Key custody: the start already unlocked (D10, D38, D74, D75).
//!
//! With the setting on, the **file key** of the database Aegis opens at start (the output of the
//! file's key derivation, [`FileKey`]; never the master password, never the key file) is kept
//! in a file of its own next to the settings file, protected by the Windows account through the
//! platform's [`KeyProtector`](aegis_platform::KeyProtector) (DPAPI). At the next program start
//! that key opens the database with no prompt. Nothing else uses it: after any lock the master
//! password is asked (D74/235), and the key is never shown, logged or put in an error.
//!
//! # The file
//!
//! `key-custody.bin` in the settings folder ([`SettingsStore`](crate::SettingsStore) keeps the
//! bytes, written atomically). Binary, little-endian, nothing before or after:
//!
//! | bytes | content |
//! |-------|---------|
//! | 8 | magic `AEGIS-KC` |
//! | 2 | format version, 1 |
//! | 1 | flags: bit 0 the master key has a password, bit 1 it has a key file; other bits 0 |
//! | 4 | length of the path, 1 to [`MAX_PATH_BYTES`] |
//! | n | the path of the database, UTF-8, exactly as the app names it |
//! | 4 | length of the protected key, 1 to [`MAX_BLOB_BYTES`] |
//! | m | the protected key, as the platform returned it |
//!
//! The flags are not secret: a vault opened from the key alone cannot tell what its master key
//! is made of, and the database settings show them. Anything else (a wrong magic, another
//! version, a length out of bounds, bytes left over, flags not defined) makes the file count as
//! absent, and it is deleted.
//!
//! # Life cycle
//!
//! - **Written** (only while the setting is on, and only from a vault that holds the real
//!   password/key file): after an unlock or a creation with the master password, after a reload
//!   of the file with them, after every successful save (the key changes at each save,
//!   D75/241), and when the setting is turned on with such a vault unlocked. Not after a change
//!   of the master password or key file until the next unlock with the master password (D38). A
//!   failed write is silent and removes the old file (D75/241).
//! - **Used** once, when the program starts: setting on, a database proposed at start and a
//!   custody file for exactly that path. The key is unprotected and the database is opened from
//!   it in the background, like an unlock. Success: unlocked, no prompt, no notice. Any failure:
//!   the ordinary unlock screen, no message, and the file is deleted (D74/237).
//! - **Deleted**: when the setting is turned off (and at start while it is off), when the master
//!   password or key file change (D38), when it belongs to another path than the database
//!   proposed at start (another database was remembered since: the only way a database "leaves"
//!   Aegis today, D74/238), when it fails to open or cannot be read, and when the database
//!   changed on disk in a way the kept key cannot open. Never at "Quit".

use std::path::PathBuf;

use aegis_core::vault::{FileKey, VaultFile};
use aegis_ui_api::NoticeKind;

use crate::App;
use crate::event::{CredentialMemo, Event, Failure, JobDone};
use crate::text::Msg;

/// The first bytes of a custody file.
const MAGIC: &[u8; 8] = b"AEGIS-KC";
/// The version this code writes and reads; any other is treated as no file.
const VERSION: u16 = 1;
/// Longest path accepted (bytes of UTF-8).
pub(crate) const MAX_PATH_BYTES: usize = 32 * 1024;
/// Longest protected key accepted (a DPAPI blob of 32 bytes is a few hundred).
pub(crate) const MAX_BLOB_BYTES: usize = 16 * 1024;

const FLAG_PASSWORD: u8 = 0b01;
const FLAG_KEY_FILE: u8 = 0b10;

/// Where a kept file key comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyOrigin {
    /// The custody file, at the program start.
    Custody,
    /// The memory of the program, after a lock (Windows Hello, see the `hello` module).
    Hello,
}

/// What a master key is made of, as far as the custody file says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyFlags {
    /// The master key includes a password.
    pub has_password: bool,
    /// The master key includes a key file.
    pub has_key_file: bool,
}

/// The content of a custody file. No `Debug`: the blob is protected, but there is no reason to
/// print it either.
pub(crate) struct Record {
    /// The database the key belongs to.
    pub path: String,
    pub flags: KeyFlags,
    /// The file key, as the platform protected it.
    pub blob: Vec<u8>,
}

/// The bytes of a custody file; `None` when a part is out of bounds (nothing is written then).
pub(crate) fn encode(path: &str, flags: KeyFlags, blob: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || blob.is_empty()
        || blob.len() > MAX_BLOB_BYTES
    {
        return None;
    }
    let path_len = u32::try_from(path.len()).ok()?;
    let blob_len = u32::try_from(blob.len()).ok()?;
    let mut out = Vec::with_capacity(MAGIC.len() + 2 + 1 + 4 + path.len() + 4 + blob.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    let mut bits = 0;
    if flags.has_password {
        bits |= FLAG_PASSWORD;
    }
    if flags.has_key_file {
        bits |= FLAG_KEY_FILE;
    }
    out.push(bits);
    out.extend_from_slice(&path_len.to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&blob_len.to_le_bytes());
    out.extend_from_slice(blob);
    Some(out)
}

/// Reads `len` bytes from the front of `rest`.
fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    if rest.len() < len {
        return None;
    }
    let (head, tail) = rest.split_at(len);
    *rest = tail;
    Some(head)
}

fn take_len(rest: &mut &[u8], max: usize) -> Option<usize> {
    let bytes: [u8; 4] = take(rest, 4)?.try_into().ok()?;
    let len = usize::try_from(u32::from_le_bytes(bytes)).ok()?;
    (1..=max).contains(&len).then_some(len)
}

/// The record in `data`; `None` for anything but a well-formed file of this version.
pub(crate) fn decode(data: &[u8]) -> Option<Record> {
    let mut rest = data;
    if take(&mut rest, MAGIC.len())? != MAGIC {
        return None;
    }
    let version: [u8; 2] = take(&mut rest, 2)?.try_into().ok()?;
    if u16::from_le_bytes(version) != VERSION {
        return None;
    }
    let bits = *take(&mut rest, 1)?.first()?;
    if bits & !(FLAG_PASSWORD | FLAG_KEY_FILE) != 0 {
        return None;
    }
    let path_len = take_len(&mut rest, MAX_PATH_BYTES)?;
    let path = std::str::from_utf8(take(&mut rest, path_len)?)
        .ok()?
        .to_owned();
    let blob_len = take_len(&mut rest, MAX_BLOB_BYTES)?;
    let blob = take(&mut rest, blob_len)?.to_vec();
    if !rest.is_empty() {
        return None;
    }
    Some(Record {
        path,
        flags: KeyFlags {
            has_password: bits & FLAG_PASSWORD != 0,
            has_key_file: bits & FLAG_KEY_FILE != 0,
        },
        blob,
    })
}

impl App {
    /// At the program start ([`App::new`]): opens the database proposed at start from the kept
    /// key when everything is in place (see the module documentation); otherwise leaves the
    /// unlock screen as it is, silently, and deletes a file that cannot serve.
    pub(crate) fn start_from_custody(&mut self) {
        if !self.settings.values.key_custody {
            // off: nothing may stay on disk (a deletion that failed in an earlier run)
            self.forget_custody();
            return;
        }
        let data = match self.services.settings.load_custody() {
            Ok(Some(data)) => data,
            Ok(None) => return,
            Err(_) => {
                self.forget_custody();
                return;
            }
        };
        let Some(record) = decode(&data) else {
            self.forget_custody();
            return;
        };
        if self.unlock.path.is_empty() || record.path != self.unlock.path {
            // the key of another database: never tried on this one
            self.forget_custody();
            return;
        }
        let key = match self.services.protector.unprotect(&record.blob) {
            Ok(secret) => FileKey::from_bytes(secret.expose()),
            Err(_) => {
                self.forget_custody();
                return;
            }
        };
        // the platform's copy of the key was wiped when `secret` was dropped above; `key` is
        // wiped when the job drops it (the open consumes it), or when the job is dropped unrun
        let path = PathBuf::from(&record.path);
        self.open_from_file_key(path, key, record.flags, KeyOrigin::Custody);
    }

    /// Opens the database at `path` from `key` in the background, as an unlock does: the unlock
    /// screen is busy until [`Event::JobDone`] brings the result to [`Self::finish_key_open`].
    /// Shared by key custody (start) and Windows Hello (after a lock).
    pub(crate) fn open_from_file_key(
        &mut self,
        path: PathBuf,
        key: FileKey,
        flags: KeyFlags,
        origin: KeyOrigin,
    ) {
        let ticket = self.token();
        self.job_ticket = Some(ticket);
        self.key_job = Some(ticket);
        self.unlock.busy = true;
        self.unlock.error = None;
        self.services.spawner.spawn(Box::new(move || {
            let result = VaultFile::open_with_file_key(&path, key)
                .map(Box::new)
                .map_err(Failure::Core);
            Event::JobDone(JobDone(crate::event::JobOutcome::OpenedFromKey {
                ticket,
                flags,
                origin,
                result,
            }))
        }));
    }

    /// An open from a kept file key finished: dropped when it is no longer the job the app waits
    /// for (a lock event cancelled it), otherwise handed to the rules of its origin.
    pub(crate) fn finish_key_open(
        &mut self,
        ticket: u64,
        flags: KeyFlags,
        origin: KeyOrigin,
        result: Result<Box<VaultFile>, Failure>,
    ) {
        if self.job_ticket != Some(ticket) {
            // cancelled (a lock event arrived meanwhile): the vault is dropped and wiped
            return;
        }
        self.job_ticket = None;
        self.key_job = None;
        self.unlock.busy = false;
        match origin {
            KeyOrigin::Custody => self.finish_custody_open(flags, result),
            KeyOrigin::Hello => self.finish_hello_open(flags, result),
        }
    }

    /// Installs a vault opened from a kept file key, with the flags kept with the key (the vault
    /// itself cannot tell what its master key is made of). False when `file` is not such a
    /// vault (nothing is installed then).
    pub(crate) fn install_from_file_key(&mut self, file: VaultFile, flags: KeyFlags) -> bool {
        if !file.vault().is_file_key_only() {
            return false;
        }
        let memo = CredentialMemo {
            password: None,
            key_file: self.unlock.key_file.as_deref().map(PathBuf::from),
        };
        self.install_db(file, memo);
        if let Some(db) = self.db.as_mut() {
            db.custody_flags = Some(flags);
        }
        true
    }

    /// The open from the key in custody finished. A failure of any kind (stale key, file missing
    /// or replaced, KDBX 3, damaged file) shows the ordinary unlock screen without a message.
    fn finish_custody_open(&mut self, flags: KeyFlags, result: Result<Box<VaultFile>, Failure>) {
        let installed = match result {
            Ok(file) => self.install_from_file_key(*file, flags),
            Err(_) => false,
        };
        if !installed {
            self.forget_custody();
            self.push_unlock();
        }
    }

    /// Something that locks arrived while a database was being opened from a kept key (custody at
    /// the start, Windows Hello after a lock) or while Windows Hello was being asked: the request
    /// or the open is abandoned (its late result is dropped) and the unlock screen waits. The
    /// kept keys stay: the custody file is still good for the next start, and the key kept for
    /// Windows Hello for the next attempt.
    pub(crate) fn cancel_key_open(&mut self) {
        let mut cancelled = self.cancel_hello_request();
        if let Some(ticket) = self.key_job.take()
            && self.job_ticket == Some(ticket)
        {
            self.job_ticket = None;
            self.unlock.busy = false;
            cancelled = true;
        }
        if cancelled {
            self.push_unlock();
        }
    }

    /// Writes the custody file for the open database when the rules allow it: the setting is
    /// on, the vault holds the real password/key file (not opened from the kept key), and the
    /// master key has not been changed since the unlock (D38). Silent: a failure removes the old
    /// file and the next start asks for the master password (D75/241).
    pub(crate) fn store_custody(&mut self) {
        if !self.settings.values.key_custody {
            return;
        }
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let vault = db.file.vault();
        if db.custody_blocked || vault.is_file_key_only() {
            return;
        }
        let Some(key) = db.file.file_key() else {
            return;
        };
        let flags = KeyFlags {
            has_password: vault.has_password(),
            has_key_file: vault.has_key_file(),
        };
        let path = db.file.path().display().to_string();
        self.write_custody_key(path, flags, key);
    }

    /// Like [`store_custody`](Self::store_custody) for a [`VaultFile`] that is not installed in
    /// `self.db` (a parked database reloaded in the tray).
    pub(crate) fn store_custody_for(&mut self, file: &VaultFile, custody_blocked: bool) {
        if !self.settings.values.key_custody {
            return;
        }
        let vault = file.vault();
        if custody_blocked || vault.is_file_key_only() {
            return;
        }
        let Some(key) = file.file_key() else {
            return;
        };
        let flags = KeyFlags {
            has_password: vault.has_password(),
            has_key_file: vault.has_key_file(),
        };
        let path = file.path().display().to_string();
        self.write_custody_key(path, flags, key);
    }

    fn write_custody_key(&mut self, path: String, flags: KeyFlags, key: FileKey) {
        let protected = self.services.protector.protect(key.expose_bytes());
        drop(key);
        let written = protected
            .ok()
            .and_then(|blob| encode(&path, flags, &blob))
            .is_some_and(|data| self.services.settings.save_custody(&data).is_ok());
        if !written {
            self.forget_custody();
            return;
        }
        let warn = self.persist.custody_warning_due && flags.has_key_file;
        // due once: whatever the database, the next key written settles it
        self.set_custody_warning_due(false);
        if warn {
            self.notify(NoticeKind::Warning, Msg::CustodyKeyFileWarning);
        }
    }

    /// Deletes the custody file, silently.
    pub(crate) fn forget_custody(&mut self) {
        // a file that cannot be deleted now is tried again at the next start while the setting
        // is off, and is useless anyway once its key is stale
        let _ = self.services.settings.remove_custody();
    }

    /// The setting was just changed by the user (D75/242).
    pub(crate) fn key_custody_changed(&mut self, on: bool) {
        if on {
            // shown with the first key written from now on, if that database has a key file
            self.set_custody_warning_due(true);
            self.store_custody();
        } else {
            self.set_custody_warning_due(false);
            if let Err(error) = self.services.settings.remove_custody() {
                self.notify(
                    NoticeKind::Warning,
                    Msg::CustodyNotDeleted(error.to_string()),
                );
            }
        }
    }

    /// The master password or the key file of the open database are being changed (D38): the
    /// kept key goes, and none is written again until the next unlock with the master password.
    pub(crate) fn custody_master_key_changing(&mut self) {
        if let Some(db) = self.db.as_mut() {
            db.custody_blocked = true;
        }
        self.forget_custody();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FLAGS: KeyFlags = KeyFlags {
        has_password: true,
        has_key_file: false,
    };

    #[test]
    fn a_record_round_trips() {
        for flags in [
            FLAGS,
            KeyFlags {
                has_password: false,
                has_key_file: true,
            },
            KeyFlags {
                has_password: true,
                has_key_file: true,
            },
        ] {
            let data = encode(r"D:\dir with spaces\db é.kdbx", flags, b"blob").unwrap();
            let back = decode(&data).unwrap();
            assert_eq!(back.path, r"D:\dir with spaces\db é.kdbx");
            assert_eq!(back.flags, flags);
            assert_eq!(back.blob, b"blob");
        }
    }

    #[test]
    fn the_layout_is_the_documented_one() {
        let data = encode("p", FLAGS, &[7, 8]).unwrap();
        assert_eq!(
            data,
            [
                b'A', b'E', b'G', b'I', b'S', b'-', b'K', b'C', 1, 0, 1, 1, 0, 0, 0, b'p', 2, 0, 0,
                0, 7, 8
            ]
        );
    }

    #[test]
    fn anything_malformed_is_no_record() {
        let good = encode("path", FLAGS, b"blob").unwrap();
        // every truncation
        for len in 0..good.len() {
            assert!(decode(&good[..len]).is_none(), "{len}");
        }
        // bytes left over
        let mut longer = good.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
        // wrong magic, other versions, undefined flags
        let mut bad = good.clone();
        bad[0] = b'X';
        assert!(decode(&bad).is_none());
        for version in [0u16, 2, 0xFFFF] {
            let mut other = good.clone();
            other[8..10].copy_from_slice(&version.to_le_bytes());
            assert!(decode(&other).is_none(), "{version}");
        }
        let mut flags = good.clone();
        flags[10] = 0b100;
        assert!(decode(&flags).is_none());
        // lengths of zero or beyond the bounds or the data
        let mut zero = good.clone();
        zero[11..15].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode(&zero).is_none());
        let mut huge = good.clone();
        huge[11..15].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&huge).is_none());
        // a path that is not UTF-8
        let mut latin = good;
        latin[15] = 0xFF;
        assert!(decode(&latin).is_none());
        assert!(decode(b"").is_none());
    }

    #[test]
    fn out_of_bounds_parts_are_not_written() {
        assert!(encode("", FLAGS, b"blob").is_none());
        assert!(encode("p", FLAGS, b"").is_none());
        assert!(encode(&"p".repeat(MAX_PATH_BYTES + 1), FLAGS, b"blob").is_none());
        assert!(encode("p", FLAGS, &vec![1; MAX_BLOB_BYTES + 1]).is_none());
        let longest = encode(&"p".repeat(MAX_PATH_BYTES), FLAGS, &vec![1; MAX_BLOB_BYTES]);
        assert!(decode(&longest.unwrap()).is_some());
    }
}
