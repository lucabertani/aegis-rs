//! Putting an open database away while nobody looks at it, and bringing it back without the key
//! derivation (step 4.8, D94/370: the tray keeps only the encrypted file and the protected key).
//!
//! [`VaultFile::park`] splits an unlocked database with nothing unsaved into two halves:
//!
//! - a [`ParkedFile`]: the bytes of the file exactly as the handle last read or wrote them
//!   (ciphertext: nothing in it needs wiping), with the path and the fingerprint the handle uses
//!   to tell a change made by another program;
//! - a [`ParkedKey`]: the file's derived key ([`FileKey`]) and, for a vault that holds them, the
//!   password and the contents of the key file, serialized into one buffer that is wiped when
//!   dropped. The core has no operating-system code: the caller protects these bytes in memory
//!   (the app does it with the platform's memory protection) and drops the vault.
//!
//! [`ParkedFile::reopen`] decrypts the bytes again with the derived key, so without running the
//! key derivation (the slow part of an unlock), and gives back a vault in the same state as the
//! one that was parked: the same model, the same master key (password and key file included, so
//! saves draw a new KDF salt as before, and the change of master key and encryption settings is
//! available as before), nothing unsaved, and the same fingerprint of the file, so that
//! [`VaultFile::disk_state`] and the save's check for a change on disk see what they would have
//! seen. Settings that the caller gives to a vault and that are not in the file (the name of a
//! recycle bin that does not exist yet) must be given again.

use std::{
    fmt,
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    Credentials, DiskState, FileKey, MasterKey, Vault, VaultFile,
    atomic::{Fs, StdFs},
    file::{Fingerprint, disk_state},
};
use crate::vault::{Check, Error};

/// Why [`VaultFile::park`] refused: the vault stays as it is and nothing was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ParkRefusal {
    /// The vault holds changes that are not in its file: the file's bytes would not bring them
    /// back.
    UnsavedChanges,
    /// The vault has never read or written its file (a new database not saved yet), so there are
    /// no bytes and no derived key.
    NotWritten,
    /// The vault cannot be saved until it is given its full master key
    /// ([`Vault::needs_credentials`]).
    CredentialsRequired,
    /// The file at the path is not the one the handle last read or wrote (another program changed
    /// it, it is missing, or it cannot be read now): its bytes are not the vault's.
    FileChanged(DiskState),
}

impl fmt::Display for ParkRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsavedChanges => f.write_str("the database has unsaved changes"),
            Self::NotWritten => f.write_str("the database was never written to its file"),
            Self::CredentialsRequired => f.write_str("the database needs its master key"),
            Self::FileChanged(state) => write!(f, "the database file is not as read ({state:?})"),
        }
    }
}

impl std::error::Error for ParkRefusal {}

/// The encrypted half of a parked database: the bytes of its file as last read or written. See
/// the [module documentation](self).
pub struct ParkedFile {
    path: PathBuf,
    /// Ciphertext: no need to wipe it.
    data: Vec<u8>,
    baseline: Fingerprint,
}

/// The secret half of a parked database: the file's derived key and, when the vault held them,
/// the password and the key file, in one buffer wiped when dropped. `Debug` does not show it and
/// it is not `Clone`.
///
/// The layout of [`expose_bytes`](Self::expose_bytes) is private to the core: it is only meant
/// to be protected by the caller and given back to [`ParkedKey::from_bytes`] unchanged.
pub struct ParkedKey(Zeroizing<Vec<u8>>);

/// First byte of a parked key: the vault held only the file key.
const KIND_FILE_KEY_ONLY: u8 = 0;
/// First byte of a parked key: the vault held its password and/or key file.
const KIND_CREDENTIALS: u8 = 1;
const HAS_PASSWORD: u8 = 0b01;
const HAS_KEY_FILE: u8 = 0b10;

impl ParkedKey {
    /// The serialized key, to be protected (or copied into a protected buffer) by the caller.
    /// Whoever holds these bytes can open the parked file.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// A parked key from bytes [`expose_bytes`](Self::expose_bytes) gave (copied into a
    /// wiped-on-drop buffer; the caller wipes its own copy). Nothing is checked here: bytes that
    /// are not a parked key make [`ParkedFile::reopen`] fail.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut owned = Vec::with_capacity(bytes.len());
        owned.extend_from_slice(bytes);
        Self(Zeroizing::new(owned))
    }

    /// The file key in the parked key (what [`VaultFile::file_key`] gave when the vault was
    /// parked), as a new copy; `None` for bytes that are not a parked key. For whoever keeps the
    /// file key at a lock (Windows Hello) without reopening the file.
    pub fn file_key(&self) -> Option<FileKey> {
        self.parts().map(|(key, _)| key)
    }

    /// The key of `vault`, or `None` when it has no file key.
    fn of(vault: &Vault) -> Option<Self> {
        let key = vault.file_key()?;
        let key = key.expose_bytes();
        let credentials = match &vault.key {
            MasterKey::Credentials(credentials) => Some(credentials),
            MasterKey::FileKeyOnly => None,
            MasterKey::Incomplete => return None,
        };
        let password = credentials.and_then(Credentials::password_text);
        let key_file = credentials.and_then(Credentials::key_file_bytes);
        // the exact length first, so that the buffer is never reallocated (no copy left behind)
        let len = 1
            + 4
            + key.len()
            + credentials.map_or(0, |_| 1)
            + password.map_or(0, |p| 4 + p.len())
            + key_file.map_or(0, |k| 4 + k.len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        let put = |out: &mut Vec<u8>, bytes: &[u8]| -> Option<()> {
            out.extend_from_slice(&u32::try_from(bytes.len()).ok()?.to_le_bytes());
            out.extend_from_slice(bytes);
            Some(())
        };
        match credentials {
            None => {
                out.push(KIND_FILE_KEY_ONLY);
                put(&mut out, key)?;
            }
            Some(_) => {
                out.push(KIND_CREDENTIALS);
                put(&mut out, key)?;
                let mut flags = 0;
                if password.is_some() {
                    flags |= HAS_PASSWORD;
                }
                if key_file.is_some() {
                    flags |= HAS_KEY_FILE;
                }
                out.push(flags);
                if let Some(password) = password {
                    put(&mut out, password.as_bytes())?;
                }
                if let Some(key_file) = key_file {
                    put(&mut out, key_file)?;
                }
            }
        }
        debug_assert_eq!(out.len(), len);
        Some(Self(out))
    }

    /// The file key and the credentials (if any) in the bytes; `None` for anything malformed.
    fn parts(&self) -> Option<(FileKey, Option<Credentials>)> {
        let mut rest: &[u8] = &self.0;
        let take = |rest: &mut &[u8], len: usize| -> Option<Vec<u8>> {
            if rest.len() < len {
                return None;
            }
            let (head, tail) = rest.split_at(len);
            *rest = tail;
            Some(head.to_vec())
        };
        let take_part = |rest: &mut &[u8]| -> Option<Zeroizing<Vec<u8>>> {
            let len: [u8; 4] = take(rest, 4)?.try_into().ok()?;
            let len = usize::try_from(u32::from_le_bytes(len)).ok()?;
            take(rest, len).map(Zeroizing::new)
        };
        let kind = *take(&mut rest, 1)?.first()?;
        let key = take_part(&mut rest)?;
        let key = FileKey::from_bytes(&key);
        let credentials = match kind {
            KIND_FILE_KEY_ONLY => None,
            KIND_CREDENTIALS => {
                let flags = *take(&mut rest, 1)?.first()?;
                if flags & !(HAS_PASSWORD | HAS_KEY_FILE) != 0 || flags == 0 {
                    return None;
                }
                let mut credentials = Credentials::new();
                if flags & HAS_PASSWORD != 0 {
                    let password = take_part(&mut rest)?;
                    let text = std::str::from_utf8(&password).ok()?;
                    credentials = credentials.with_password(text);
                }
                if flags & HAS_KEY_FILE != 0 {
                    let key_file = take_part(&mut rest)?;
                    credentials = credentials.with_key_file(&key_file);
                }
                Some(credentials)
            }
            _ => return None,
        };
        rest.is_empty().then_some((key, credentials))
    }
}

impl fmt::Debug for ParkedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ParkedKey(<redacted>)")
    }
}

impl VaultFile {
    /// Splits the handle into the bytes of its file and its key, so that the caller can drop it
    /// and bring it back later with [`ParkedFile::reopen`] (see the [module
    /// documentation](super::park)). The file is read once more and must be, byte for byte, the
    /// one the handle last read or wrote. The handle itself is not changed: drop it (or
    /// [`lock`](Self::lock) it) once the key is protected.
    ///
    /// # Errors
    ///
    /// [`ParkRefusal`]: unsaved changes, a file never written, a vault that needs its master key,
    /// or a file on disk that is not the one the handle knows.
    pub fn park(&self) -> Result<(ParkedFile, ParkedKey), ParkRefusal> {
        self.park_with(&StdFs)
    }

    pub(crate) fn park_with(&self, fs: &dyn Fs) -> Result<(ParkedFile, ParkedKey), ParkRefusal> {
        if self.vault.has_unsaved_changes() {
            return Err(ParkRefusal::UnsavedChanges);
        }
        if self.vault.needs_credentials() {
            return Err(ParkRefusal::CredentialsRequired);
        }
        let Some(baseline) = self.baseline else {
            return Err(ParkRefusal::NotWritten);
        };
        let (data, stat) = fs.read_with_stat(&self.path).map_err(|err| {
            ParkRefusal::FileChanged(match err.kind() {
                std::io::ErrorKind::NotFound => DiskState::Missing,
                kind => DiskState::Unreadable(kind),
            })
        })?;
        let sha256: [u8; 32] = Sha256::digest(&data).into();
        if !stat.is_file || data.len() as u64 != baseline.len || sha256 != baseline.sha256 {
            return Err(ParkRefusal::FileChanged(DiskState::Changed));
        }
        let key = ParkedKey::of(&self.vault).ok_or(ParkRefusal::NotWritten)?;
        let parked = ParkedFile {
            path: self.path.clone(),
            data,
            // the same content: the time it has now saves a hash at the next quick check
            baseline: Fingerprint {
                modified: stat.modified,
                ..baseline
            },
        };
        Ok((parked, key))
    }
}

impl ParkedFile {
    /// The path of the database.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// How many bytes of the file are kept.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// True when the file kept is empty (never: a KDBX file has a header). For the lint.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Compares the file on disk with the bytes kept, as [`VaultFile::disk_state`] does for an
    /// open handle.
    pub fn disk_state(&mut self, check: Check) -> DiskState {
        disk_state(&StdFs, &self.path, Some(&mut self.baseline), check)
    }

    /// Opens the bytes kept again with `key` (the one [`VaultFile::park`] gave with them), without
    /// the key derivation: the vault comes back as it was parked (see the [module
    /// documentation](super::park)). The bytes stay here, so a failed attempt can be repeated.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidCredentials`] for a key that is not this file's (or bytes that are not a
    /// parked key); otherwise as [`Vault::open_with_file_key`].
    pub fn reopen(&self, key: ParkedKey) -> Result<VaultFile, Error> {
        let (file_key, credentials) = key.parts().ok_or(Error::InvalidCredentials)?;
        drop(key);
        let mut vault = Vault::open_with_file_key(&self.data, file_key)?;
        if let Some(credentials) = credentials {
            // the credentials that made this very file key: the vault is again the one that was
            // parked, so this is no change of the master key (nothing is marked)
            vault.key = MasterKey::Credentials(credentials);
        }
        Ok(VaultFile {
            vault,
            path: self.path.clone(),
            baseline: Some(self.baseline),
        })
    }
}

impl fmt::Debug for ParkedFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParkedFile")
            .field("path", &self.path)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}
