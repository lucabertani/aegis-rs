//! A vault bound to a file: atomic save and detection of changes made by other programs.

use std::{
    fmt, io,
    path::{Path, PathBuf},
    time::SystemTime,
};

use sha2::{Digest, Sha256};

use super::{
    CreateOptions, Credentials, CryptoSettings, Error, FileKey, Vault,
    atomic::{Fs, Stat, StdFs, TempFile, resolve_link},
};

/// The state of the database file on disk compared with the file as this handle last read or
/// wrote it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiskState {
    /// The file is the one this handle last read or wrote.
    Unchanged,
    /// Something else is at the path: different content, another database, a directory, or (for
    /// a handle that has not written its path yet) any file at all.
    Changed,
    /// Nothing is at the path any more (deleted, moved or renamed away).
    Missing,
    /// The file exists but could not be examined (no permission, or another program holds it
    /// open exclusively). Checking again later may give a different answer.
    Unreadable(io::ErrorKind),
}

/// How thoroughly [`VaultFile::disk_state`] looks at the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Check {
    /// Size and modification time first; the content is hashed only when the size is the same
    /// but the time differs. Costs one metadata query when nothing happened. Cannot see a change
    /// that keeps the size and the modification time (a same-size write within the timestamp
    /// granularity of the file system, or a tool that restores the time).
    Quick,
    /// Always hashes the content (SHA-256 of the whole file, a few milliseconds for a
    /// database of a few MB). Sees every change of content.
    Full,
}

/// Options of [`VaultFile::save`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SaveOptions {
    /// Before the new file replaces the old one, decrypt it again with the vault's credentials
    /// and compare it with the database in memory. Doubles the save time (one more key
    /// derivation, about as long as opening the database). On by default; with it off the file
    /// is still read back and compared byte for byte with what was written.
    pub verify: bool,
    /// Save even when the file on disk changed since this handle last read or wrote it (or
    /// cannot be checked, or, for a path this handle has not written yet, already exists). Off
    /// by default: the save fails with [`Error::ChangedOnDisk`].
    pub overwrite_external_changes: bool,
}

impl Default for SaveOptions {
    fn default() -> Self {
        Self {
            verify: true,
            overwrite_external_changes: false,
        }
    }
}

/// What this handle knows about the file it last read or wrote.
#[derive(Clone, Copy)]
pub(super) struct Fingerprint {
    pub(super) len: u64,
    pub(super) modified: Option<SystemTime>,
    pub(super) sha256: [u8; 32],
}

impl Fingerprint {
    pub(super) fn new(stat: Stat, data: &[u8]) -> Self {
        Self::from_hash(stat, Sha256::digest(data).into())
    }

    pub(super) fn from_hash(stat: Stat, sha256: [u8; 32]) -> Self {
        Self {
            len: stat.len,
            modified: stat.modified,
            sha256,
        }
    }
}

/// A [`Vault`] together with the file it is saved to.
///
/// The handle remembers the file as it last read or wrote it (size, modification time and a
/// SHA-256 hash of the content), so that it can tell when another program changed it
/// ([`disk_state`](Self::disk_state)) and refuse to overwrite such a change
/// ([`save`](Self::save)). It never watches the file by itself, never reloads and never merges:
/// the caller decides (decision D7).
///
/// Dropping the handle, or calling [`lock`](Self::lock), releases the vault as [`Vault::lock`]
/// does.
pub struct VaultFile {
    pub(super) vault: Vault,
    pub(super) path: PathBuf,
    /// `None` until the handle has read or written `path`.
    pub(super) baseline: Option<Fingerprint>,
}

impl VaultFile {
    /// Reads and opens the database at `path`, as [`Vault::open`] does, and remembers the file.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be read, otherwise as [`Vault::open`].
    pub fn open(path: &Path, credentials: Credentials) -> Result<Self, Error> {
        Self::open_with(&StdFs, path, credentials)
    }

    /// Reads and opens the database at `path` with its [`FileKey`], as
    /// [`Vault::open_with_file_key`] does (no password or key file in memory; see there for
    /// what such a vault can and cannot do), and remembers the file.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be read, otherwise as [`Vault::open_with_file_key`].
    pub fn open_with_file_key(path: &Path, key: FileKey) -> Result<Self, Error> {
        let (data, stat) = StdFs.read_with_stat(path)?;
        let vault = Vault::open_with_file_key(&data, key)?;
        Ok(Self {
            vault,
            path: path.to_path_buf(),
            baseline: Some(Fingerprint::new(stat, &data)),
        })
    }

    /// The key of the file at [`path`](Self::path) as this handle last read or wrote it
    /// ([`Vault::file_key`]); `None` before the first save of a new database. Changes at every
    /// successful save of a vault that holds the password/key file.
    pub fn file_key(&self) -> Option<FileKey> {
        self.vault.file_key()
    }

    /// Creates a new database ([`Vault::create`]) and writes it to a new file at `path` with
    /// the atomic save of [`save`](Self::save), verification included. Never replaces anything:
    /// if a file (or anything else, a symbolic link included) is already at `path`, nothing is
    /// written.
    ///
    /// # Errors
    ///
    /// As [`Vault::create`]; [`Error::AlreadyExists`] when something is already at `path`;
    /// [`Error::ChangedOnDisk`] (with [`DiskState::Unreadable`]) when that cannot be checked;
    /// otherwise as [`save`](Self::save). On error no file is left at `path` and the new vault
    /// is dropped (credentials wiped).
    pub fn create(
        path: &Path,
        name: &str,
        credentials: Credentials,
        settings: &CryptoSettings,
        options: &CreateOptions,
    ) -> Result<Self, Error> {
        Self::create_with(&StdFs, path, name, credentials, settings, options)
    }

    pub(crate) fn create_with(
        fs: &dyn Fs,
        path: &Path,
        name: &str,
        credentials: Credentials,
        settings: &CryptoSettings,
        options: &CreateOptions,
    ) -> Result<Self, Error> {
        let vault = Vault::create(name, credentials, settings, options)?;
        match fs.exists_no_follow(path) {
            Ok(false) => {}
            Ok(true) => return Err(Error::AlreadyExists),
            Err(err) => return Err(Error::ChangedOnDisk(DiskState::Unreadable(err.kind()))),
        }
        let mut file = Self::new(vault, path);
        // `overwrite_external_changes` off: a handle that has not written its path refuses any
        // existing file; one that appears between the check above and the save is reported the
        // same way
        file.save_with(fs, SaveOptions::default())
            .map_err(|err| match err {
                Error::ChangedOnDisk(DiskState::Changed) => Error::AlreadyExists,
                other => other,
            })?;
        Ok(file)
    }

    /// Binds an in-memory vault (a new database, or one to "save as") to `path`, which this
    /// handle has not read or written yet. The first [`save`](Self::save) creates the file; if a
    /// file already exists there, it is only replaced with
    /// [`SaveOptions::overwrite_external_changes`].
    pub fn new(vault: Vault, path: &Path) -> Self {
        Self {
            vault,
            path: path.to_path_buf(),
            baseline: None,
        }
    }

    /// The path the vault is saved to.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The vault.
    pub fn vault(&self) -> &Vault {
        &self.vault
    }

    /// The vault, for changes (entries, groups, recycle bin, history, credentials and
    /// encryption settings). Changes reach the file with the next [`save`](Self::save).
    pub fn vault_mut(&mut self) -> &mut Vault {
        &mut self.vault
    }

    /// True when the vault holds changes that were not saved to the file: see
    /// [`Vault::has_unsaved_changes`]. Cleared by a successful [`save`](Self::save) or
    /// [`save_as`](Self::save_as); a failed save leaves it set.
    pub fn has_unsaved_changes(&self) -> bool {
        self.vault.has_unsaved_changes()
    }

    /// Gives up the binding to the file and returns the vault.
    pub fn into_vault(self) -> Vault {
        self.vault
    }

    /// Releases the vault and its credentials. Same as dropping the handle.
    pub fn lock(self) {
        drop(self);
    }

    /// Compares the file on disk with the file as this handle last read or wrote it. Cheap with
    /// [`Check::Quick`] when nothing happened (see [`Check`]); never [`DiskState::Changed`]
    /// right after this handle's own successful open or save.
    ///
    /// A handle made with [`VaultFile::new`] that has not saved yet reports
    /// [`DiskState::Missing`] when nothing is at its path and [`DiskState::Changed`] when
    /// something is.
    ///
    /// Takes `&mut self` because, when the content turns out unchanged although the
    /// modification time moved (a sync tool touching the file), the new time is remembered so
    /// that the next quick check is cheap again.
    pub fn disk_state(&mut self, check: Check) -> DiskState {
        disk_state(&StdFs, &self.path, self.baseline.as_mut(), check)
    }

    /// SHA-256 digest of the file as this handle last read or wrote it (`None` before the first
    /// save on a handle created with [`VaultFile::new`]).
    pub fn baseline_sha256(&self) -> Option<[u8; 32]> {
        self.baseline.as_ref().map(|fp| fp.sha256)
    }

    /// Streams the file at `path` and compares its SHA-256 digest against `expected_sha256`,
    /// returning the corresponding [`DiskState`]. Useful for confirming [`Check::Full`] on a
    /// background thread without blocking the caller or allocating the whole file in RAM.
    pub fn check_hash_on_disk(path: &Path, expected_sha256: [u8; 32]) -> DiskState {
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => return state_of_error(&err),
        };
        if !meta.is_file() {
            return DiskState::Changed;
        }
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(err) => return state_of_error(&err),
        };
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            match std::io::Read::read(&mut file, &mut buf) {
                Ok(0) => break,
                Ok(n) => hasher.update(&buf[..n]),
                Err(err) => return state_of_error(&err),
            }
        }
        let hash: [u8; 32] = hasher.finalize().into();
        if hash == expected_sha256 {
            DiskState::Unchanged
        } else {
            DiskState::Changed
        }
    }

    /// Saves the vault to its file atomically: the file on disk is either the old one or the
    /// complete, verified new one, never anything in between (see [`SaveOptions`] and the
    /// module documentation). If the path is a symbolic link, the file it points to is
    /// replaced and the link stays as it is; the generator in the metadata becomes `Aegis`.
    ///
    /// Steps: unless overwriting is forced, check that the file is unchanged on disk (a quick
    /// [`Check::Quick`] before the key derivation, then [`Check::Full`] right before replacing);
    /// refuse a read-only target; create a temporary file in the same
    /// directory (removing leftovers of earlier crashed saves); encrypt the vault into it; flush
    /// and `sync_all`; read it back and compare; optionally decrypt and compare
    /// ([`SaveOptions::verify`]); check the file on disk again ([`Check::Full`]); rename
    /// the temporary file over the target.
    ///
    /// On success the handle remembers the new file (so [`disk_state`](Self::disk_state) says
    /// [`DiskState::Unchanged`]) and the vault reports KDBX 4.1. On error the target file is
    /// byte for byte what it was, the temporary file is removed, and the handle is unchanged.
    ///
    /// Window not covered: another program writing the file between the last check and the
    /// rename (a few milliseconds) is overwritten. Avoiding it needs file locking that other
    /// KeePass clients do not honour.
    ///
    /// # Errors
    ///
    /// - [`Error::ChangedOnDisk`]: the file changed since it was last read or written, or
    ///   cannot be checked (not with `overwrite_external_changes`);
    /// - [`Error::Replace`]: the target is read-only or held open by another program, or the
    ///   rename was refused;
    /// - [`Error::Write`]: the temporary file could not be created, written, synced or read
    ///   back (directory not writable, disk full, ...);
    /// - [`Error::Verify`]: the written file does not read back as the vault;
    /// - [`Error::Serialize`]: the vault could not be encoded;
    /// - [`Error::CorruptKeyFile`]: the key file of the credentials is a damaged version 2.0 XML
    ///   key file;
    /// - [`Error::Write`] also when the path is a loop of symbolic links.
    pub fn save(&mut self, options: SaveOptions) -> Result<(), Error> {
        self.save_with(&StdFs, options)
    }

    /// [`save`](Self::save), returning the [`FileKey`] of the file just written (what
    /// [`file_key`](Self::file_key) returns afterwards). A vault that holds the password/key file
    /// writes a new KDF salt at every save, so a file key stored before the save no longer opens
    /// the file: whoever keeps the key must replace it with this one. A vault opened with a file
    /// key returns the same key again.
    ///
    /// # Errors
    ///
    /// As [`save`](Self::save); on error the file and the file key are unchanged.
    pub fn save_returning_key(&mut self, options: SaveOptions) -> Result<FileKey, Error> {
        self.save(options)?;
        Ok(self.saved_key())
    }

    /// [`save_as`](Self::save_as), returning the [`FileKey`] of the file just written, as
    /// [`save_returning_key`](Self::save_returning_key) does.
    ///
    /// # Errors
    ///
    /// As [`save_as`](Self::save_as).
    pub fn save_as_returning_key(
        &mut self,
        path: &Path,
        options: SaveOptions,
    ) -> Result<FileKey, Error> {
        self.save_as(path, options)?;
        Ok(self.saved_key())
    }

    fn saved_key(&self) -> FileKey {
        match self.vault.file_key() {
            Some(key) => key,
            None => unreachable!("a successful save records the key of the file written"),
        }
    }

    /// Saves the vault to `path` as [`save`](Self::save) does and, on success, binds the handle
    /// to `path`. On error the handle keeps its old path. A `path` other than the current one
    /// counts as not yet written: an existing file there is only replaced with
    /// [`SaveOptions::overwrite_external_changes`] (the caller has asked the user).
    ///
    /// # Errors
    ///
    /// As [`save`](Self::save).
    pub fn save_as(&mut self, path: &Path, options: SaveOptions) -> Result<(), Error> {
        self.save_as_with(&StdFs, path, options)
    }

    pub(crate) fn open_with(
        fs: &dyn Fs,
        path: &Path,
        credentials: Credentials,
    ) -> Result<Self, Error> {
        let (data, stat) = fs.read_with_stat(path)?;
        let vault = Vault::open(&data, credentials)?;
        Ok(Self {
            vault,
            path: path.to_path_buf(),
            baseline: Some(Fingerprint::new(stat, &data)),
        })
    }

    pub(crate) fn save_with(&mut self, fs: &dyn Fs, options: SaveOptions) -> Result<(), Error> {
        let path = self.path.clone();
        let mut baseline = self.baseline;
        // the generator is part of what is written and verified; a failed save puts it back
        let previous = self.vault.begin_save();
        let written = match write_file(fs, &self.vault, &path, baseline.as_mut(), options) {
            Ok(written) => written,
            Err(err) => {
                self.vault.abort_save(previous);
                return Err(err);
            }
        };
        self.commit(path, written);
        Ok(())
    }

    pub(crate) fn save_as_with(
        &mut self,
        fs: &dyn Fs,
        path: &Path,
        options: SaveOptions,
    ) -> Result<(), Error> {
        if path == self.path {
            return self.save_with(fs, options);
        }
        let previous = self.vault.begin_save();
        let written = match write_file(fs, &self.vault, path, None, options) {
            Ok(written) => written,
            Err(err) => {
                self.vault.abort_save(previous);
                return Err(err);
            }
        };
        self.commit(path.to_path_buf(), written);
        Ok(())
    }

    fn commit(&mut self, path: PathBuf, (written, key): (Fingerprint, keepass::DerivedKey)) {
        self.path = path;
        self.baseline = Some(written);
        // the file at `path` now opens with this key (new at every save with credentials)
        self.vault.set_file_key(key);
        self.vault.mark_written();
        // the only place that clears the unsaved-changes flag: a save to an arbitrary writer
        // with `Vault::save_to` is not a save of the file
        self.vault.mark_saved();
    }
}

impl fmt::Debug for VaultFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultFile")
            .field("path", &self.path)
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// See [`VaultFile::disk_state`]. With `baseline` `None` (nothing read or written yet): missing
/// is expected, anything at the path is a change.
pub(super) fn disk_state(
    fs: &dyn Fs,
    path: &Path,
    baseline: Option<&mut Fingerprint>,
    check: Check,
) -> DiskState {
    let stat = match fs.stat(path) {
        Ok(stat) => stat,
        Err(err) => return state_of_error(&err),
    };
    let Some(baseline) = baseline else {
        return DiskState::Changed;
    };
    if !stat.is_file || stat.len != baseline.len {
        return DiskState::Changed;
    }
    if check == Check::Quick && stat.modified.is_some() && stat.modified == baseline.modified {
        return DiskState::Unchanged;
    }
    let data = match fs.read(path) {
        Ok(data) => data,
        Err(err) => return state_of_error(&err),
    };
    let sha256: [u8; 32] = Sha256::digest(&data).into();
    if sha256 != baseline.sha256 {
        return DiskState::Changed;
    }
    // same content; remember the time it has now (`stat` was taken before the read, so if the
    // file changed in between, the next check sees a time that differs and hashes again)
    if data.len() as u64 == stat.len {
        baseline.modified = stat.modified;
    }
    DiskState::Unchanged
}

fn state_of_error(err: &io::Error) -> DiskState {
    match err.kind() {
        io::ErrorKind::NotFound => DiskState::Missing,
        kind => DiskState::Unreadable(kind),
    }
}

/// Fails with [`Error::ChangedOnDisk`] unless the target is as `baseline` says (or, without a
/// baseline, absent).
fn ensure_unchanged(
    fs: &dyn Fs,
    target: &Path,
    baseline: Option<&mut Fingerprint>,
    check: Check,
) -> Result<(), Error> {
    let expected_missing = baseline.is_none();
    match disk_state(fs, target, baseline, check) {
        DiskState::Unchanged => Ok(()),
        DiskState::Missing if expected_missing => Ok(()),
        state => Err(Error::ChangedOnDisk(state)),
    }
}

/// The save procedure of [`VaultFile::save`]; returns the fingerprint and the derived key of the
/// new file.
fn write_file(
    fs: &dyn Fs,
    vault: &Vault,
    path: &Path,
    mut baseline: Option<&mut Fingerprint>,
    options: SaveOptions,
) -> Result<(Fingerprint, keepass::DerivedKey), Error> {
    // a vault that cannot save fails before anything is touched
    vault.ensure_saveable()?;
    // a symbolic link stays a link: the file it points to is the one replaced
    let target = resolve_link(fs, path).map_err(Error::Write)?;
    let target = target.as_path();
    let check = !options.overwrite_external_changes;
    // fail fast before the key derivation using a metadata check; the full SHA-256 check runs
    // once right before commit so we do not read and hash the target file twice on every save
    if check {
        ensure_unchanged(fs, target, baseline.as_deref_mut(), Check::Quick)?;
    }
    if matches!(fs.stat(target), Ok(stat) if stat.readonly) {
        return Err(Error::Replace(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the database file is read-only",
        )));
    }

    let mut temp = TempFile::create(fs, target).map_err(Error::Write)?;
    // ciphertext only: no need to wipe this buffer
    let mut data = Vec::new();
    let key = vault.write_to(&mut data)?;
    temp.write_synced(&data).map_err(Error::Write)?;

    let back = temp.read_back().map_err(Error::Write)?;
    if back != data {
        return Err(Error::Verify(super::Detail::new(
            "the temporary file does not read back as written",
        )));
    }
    // compute the new fingerprint hash and free `data` before verification decrypts `back`
    let sha256: [u8; 32] = Sha256::digest(&data).into();
    drop(data);
    if options.verify {
        vault.verify_written_with(&back, Some(&key))?;
    }
    drop(back);
    let stat = temp.stat().map_err(Error::Write)?;

    // narrow the window for a change made while encrypting and verifying (full SHA-256 check)
    if check {
        ensure_unchanged(fs, target, baseline, Check::Full)?;
    }
    temp.commit(target).map_err(Error::Replace)?;
    Ok((Fingerprint::from_hash(stat, sha256), key))
}

#[cfg(test)]
#[path = "file_tests.rs"]
pub(super) mod tests;
