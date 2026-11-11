//! Opening a KeePass database and reading it.
//!
//! [`Vault::open`] decrypts a KDBX 4 database with [`Credentials`] and returns an unlocked
//! handle. The handle keeps the decrypted database in memory (the backend's own model, about
//! 2 KiB per entry) together with the credentials, so that a later save does not have to ask
//! for them again. Everything is read through borrowed views ([`GroupView`], [`EntryView`],
//! [`Metadata`]); secrets are only copied out by the explicit accessors, as [`SecretString`].
//!
//! Dropping the handle, or calling [`Vault::lock`], releases the whole model and the
//! credentials. Protected values, the credentials and the backend's intermediate key material
//! are wiped; unprotected values (titles, user names, URLs, notes) are freed without wiping
//! (accepted residue, see `vendor/keepass/VENDORED.md`).
//!
//! Only KDBX 4.0 and 4.1 files are opened (decision D8). KeePass 1, KDBX 2/3 and newer KDBX 4.x
//! files are refused with [`Error::UnsupportedVersion`] before any key derivation.
//!
//! Saving: [`Vault::save_to`] encrypts the database into any writer, with the credentials it
//! was opened with; files are always written as KDBX 4.1. A `Vault` has no notion of a file, so
//! it works purely in memory. [`VaultFile`] binds a vault to a path: it saves atomically
//! (temporary file in the same directory, flushed to disk, read back and verified, then renamed
//! over the target) and remembers a fingerprint of the file as it last read or wrote it, to tell
//! when another program changed it ([`VaultFile::disk_state`]) and to refuse overwriting such a
//! change unless asked to.
//!
//! No type of the KDBX backend appears in this API.

mod atomic;
mod credentials;
mod error;
mod file;
mod model;
mod secret;
mod settings;

use std::{
    fmt,
    fs::File,
    io::{Read, Write},
    path::Path,
};

use keepass::config::DatabaseVersion;

pub use credentials::Credentials;
pub use error::{Detail, Error};
pub use file::{Check, DiskState, SaveOptions, VaultFile};
pub use model::{
    AttachmentInfo, CustomIconId, EntryId, EntryTimes, EntryView, FieldInfo, GroupId, GroupView,
    IconRef, Metadata, Timestamp,
};
pub use secret::SecretString;
pub use settings::{Argon2Params, Cipher, Compression, CryptoSettings, InnerStream, Kdf};

/// The KeePass file signature: the first four bytes of every KDB/KDBX file.
const KEEPASS_SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
/// Second signature of KDBX 2.x+ files (KDB and the KeePass 2 pre-release have their own).
const KDBX_SIGNATURE_2: u32 = 0xb54b_fb67;
/// Length of the signatures plus the version field.
const VERSION_HEADER_LEN: usize = 12;

/// A KDBX format version, `major.minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KdbxVersion {
    /// Major version (3 or 4 for existing files).
    pub major: u16,
    /// Minor version.
    pub minor: u16,
}

impl KdbxVersion {
    /// KDBX 4.0, the version KeePassXC writes unless 4.1 features are used.
    pub const V4_0: Self = Self { major: 4, minor: 0 };
    /// KDBX 4.1, the only version Aegis writes.
    pub const V4_1: Self = Self { major: 4, minor: 1 };
}

impl fmt::Display for KdbxVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KDBX {}.{}", self.major, self.minor)
    }
}

/// The format of a KeePass file, as its header declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileFormat {
    /// KeePass 1.x (`.kdb`).
    Kdb,
    /// The KeePass 2 pre-release format ("KDBX 2").
    KdbxPreRelease,
    /// KDBX with the given version.
    Kdbx(KdbxVersion),
}

impl fmt::Display for FileFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kdb => f.write_str("KeePass 1 (KDB)"),
            Self::KdbxPreRelease => f.write_str("KeePass 2 pre-release (KDBX 2)"),
            Self::Kdbx(version) => fmt::Display::fmt(version, f),
        }
    }
}

/// Reads the format a KeePass file declares, without decrypting anything.
///
/// # Errors
///
/// [`Error::NotKeePass`] when the file does not start with KeePass's signature;
/// [`Error::Corrupt`] when it is too short to hold a version.
pub fn detect_format(data: &[u8]) -> Result<FileFormat, Error> {
    let prefix = data.len().min(KEEPASS_SIGNATURE.len());
    if data[..prefix] != KEEPASS_SIGNATURE[..prefix] {
        return Err(Error::NotKeePass);
    }
    if data.len() < VERSION_HEADER_LEN {
        return Err(Error::Corrupt(Detail::new(format!(
            "file too short for a KeePass header ({} bytes)",
            data.len()
        ))));
    }
    match DatabaseVersion::parse(data) {
        Ok(DatabaseVersion::KDB(_)) => Ok(FileFormat::Kdb),
        Ok(DatabaseVersion::KDB2(_)) => Ok(FileFormat::KdbxPreRelease),
        Ok(DatabaseVersion::KDB3(minor)) => Ok(FileFormat::Kdbx(KdbxVersion { major: 3, minor })),
        Ok(DatabaseVersion::KDB4(minor)) => Ok(FileFormat::Kdbx(KdbxVersion { major: 4, minor })),
        Err(keepass::error::DatabaseVersionParseError::InvalidKDBXVersion {
            version,
            file_major_version,
            file_minor_version,
        }) if version == KDBX_SIGNATURE_2 => Ok(FileFormat::Kdbx(KdbxVersion {
            major: u16::try_from(file_major_version).unwrap_or(u16::MAX),
            minor: u16::try_from(file_minor_version).unwrap_or(u16::MAX),
        })),
        Err(_) => Err(Error::NotKeePass),
    }
}

/// An unlocked database.
///
/// Holds the decrypted database and the credentials that opened it, all released (secrets
/// wiped) when the value is dropped or [locked](Vault::lock). `Debug` shows only counts.
pub struct Vault {
    db: keepass::Database,
    credentials: Credentials,
    version: KdbxVersion,
    crypto: CryptoSettings,
}

impl Vault {
    /// Decrypts the KDBX 4 database in `data` with `credentials`. The handle keeps the
    /// credentials for later saves; on error they are dropped (wiped).
    ///
    /// # Errors
    ///
    /// - [`Error::NotKeePass`], [`Error::UnsupportedVersion`]: checked first, from the header,
    ///   before any key derivation;
    /// - [`Error::NoCredentials`]: `credentials` is empty;
    /// - [`Error::InvalidCredentials`]: wrong password and/or key file;
    /// - [`Error::Corrupt`]: truncated or damaged file;
    /// - [`Error::UnsupportedContent`]: content Aegis could not keep intact on save.
    pub fn open(data: &[u8], credentials: Credentials) -> Result<Self, Error> {
        let version = match detect_format(data)? {
            FileFormat::Kdbx(version @ (KdbxVersion::V4_0 | KdbxVersion::V4_1)) => version,
            other => return Err(Error::UnsupportedVersion(other)),
        };
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        let key = credentials.database_key()?;
        let db = keepass::Database::parse(data, key).map_err(error::from_open_error)?;
        let crypto = CryptoSettings::from_config(&db.config).ok_or_else(|| {
            Error::UnsupportedContent(Detail::new("unknown encryption or compression setting"))
        })?;
        Ok(Self {
            db,
            credentials,
            version,
            crypto,
        })
    }

    /// Reads `source` to the end and opens it as [`Vault::open`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if reading fails, otherwise as [`Vault::open`].
    pub fn open_reader(source: &mut dyn Read, credentials: Credentials) -> Result<Self, Error> {
        // the file is ciphertext: no need to wipe this buffer
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;
        Self::open(&data, credentials)
    }

    /// Reads the file at `path` and opens it as [`Vault::open`] does. The returned vault does
    /// not remember the path; use [`VaultFile::open`] to save back to the file and to notice
    /// changes made to it by other programs.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be read, otherwise as [`Vault::open`].
    pub fn open_path(path: &Path, credentials: Credentials) -> Result<Self, Error> {
        Self::open_reader(&mut File::open(path)?, credentials)
    }

    /// Releases the database and the credentials. Same as dropping the handle; spelled out for
    /// call sites where locking is the intent.
    pub fn lock(self) {
        drop(self);
    }

    /// The KDBX version of the file that was opened, or [`KdbxVersion::V4_1`] once the vault
    /// has been saved successfully.
    pub fn format_version(&self) -> KdbxVersion {
        self.version
    }

    /// True when saving would write a newer format than the file has (today: a KDBX 4.0 file is
    /// written as 4.1, the only version Aegis writes). False after a successful save.
    pub fn save_upgrades_format(&self) -> bool {
        self.db.save_upgrades_format()
    }

    /// Encrypts the database with the credentials it was opened with and writes it to `out` as
    /// a KDBX 4.1 file, then flushes `out`. New random seeds and IVs are drawn for every save, so
    /// two saves of the same content differ byte for byte; the key derivation runs once (about
    /// as long as opening).
    ///
    /// On success the vault reports [`KdbxVersion::V4_1`] and
    /// [`save_upgrades_format`](Self::save_upgrades_format) is false. On error nothing about the
    /// vault changes, but `out` may hold part of a file: this method is not atomic. To save to a
    /// file, use [`VaultFile::save`], which never leaves a partial file in place of the target.
    ///
    /// Only ciphertext is written to `out`; plaintext and key material stay in wiped buffers.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] when `out` fails; [`Error::Serialize`] when the KDBX backend cannot
    /// encode the database.
    pub fn save_to(&mut self, out: &mut dyn Write) -> Result<(), Error> {
        self.write_to(out)?;
        out.flush().map_err(Error::Write)?;
        self.mark_written();
        Ok(())
    }

    /// The encryption, compression and key-derivation settings of the file.
    pub fn crypto_settings(&self) -> &CryptoSettings {
        &self.crypto
    }

    /// Database name, recycle bin and other metadata.
    pub fn metadata(&self) -> Metadata<'_> {
        Metadata::new(&self.db)
    }

    /// The root group.
    pub fn root(&self) -> GroupView<'_> {
        GroupView::new(&self.db, self.root_group())
    }

    /// The group with the given identifier, if it exists.
    pub fn group(&self, id: GroupId) -> Option<GroupView<'_>> {
        self.db
            .get_group(id.to_kp())
            .map(|group| GroupView::new(&self.db, group))
    }

    /// The entry with the given identifier, if it exists.
    pub fn entry(&self, id: EntryId) -> Option<EntryView<'_>> {
        self.db
            .get_entry(id.to_kp())
            .map(|entry| EntryView::new(&self.db, entry))
    }

    /// Every group, root included, in tree order: a group, then each child's subtree in file
    /// order.
    pub fn groups(&self) -> impl Iterator<Item = GroupView<'_>> + '_ {
        model::GroupWalk::new(&self.db, self.root_group())
    }

    /// Every entry (current versions only), in tree order: the entries of each group of
    /// [`groups`](Self::groups), in file order. Includes the recycle bin's entries.
    pub fn entries(&self) -> impl Iterator<Item = EntryView<'_>> + '_ {
        self.groups().flat_map(|group| group.entries())
    }

    /// Number of groups, root and recycle bin included.
    pub fn group_count(&self) -> usize {
        self.db.num_groups()
    }

    /// Number of entries (current versions only).
    pub fn entry_count(&self) -> usize {
        self.db.num_entries()
    }

    /// Writes the encrypted database to `out` without changing the vault.
    pub(crate) fn write_to(&self, out: &mut dyn Write) -> Result<(), Error> {
        let key = self.credentials.database_key().map_err(Error::Write)?;
        self.db.save(out, key).map_err(error::from_save_error)
    }

    /// Records that the database is now stored in the format the backend writes (KDBX 4.1).
    pub(crate) fn mark_written(&mut self) {
        if let Ok(version) = self.db.save_version() {
            self.db.config.version = version;
            self.version = KdbxVersion::V4_1;
        }
    }

    /// Checks that `data` (a file this vault just wrote) is a KDBX 4.1 file that opens with
    /// this vault's credentials and holds exactly this vault's database. Runs the key derivation
    /// once.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] with the reason.
    pub(crate) fn verify_written(&self, data: &[u8]) -> Result<(), Error> {
        let verify = |what: &str| Error::Verify(Detail::new(what));
        match detect_format(data) {
            Ok(FileFormat::Kdbx(KdbxVersion::V4_1)) => {}
            Ok(other) => return Err(verify(&format!("written as {other}, expected KDBX 4.1"))),
            Err(err) => return Err(verify(&format!("unrecognised header: {err}"))),
        }
        let key = self.credentials.database_key().map_err(Error::Write)?;
        let mut reopened = keepass::Database::parse(data, key)
            .map_err(|err| Error::Verify(Detail::from_source(err)))?;
        // the file is 4.1; the vault may still say 4.0 until the save is committed
        reopened.config.version = self.db.config.version.clone();
        if reopened != self.db {
            return Err(verify(
                "the file does not read back as the database that was saved",
            ));
        }
        Ok(())
    }

    fn root_group(&self) -> &keepass::db::Group {
        let id = self.db.root().id();
        match self.db.get_group(id) {
            Some(group) => group,
            None => unreachable!("the root group of a database always exists"),
        }
    }
}

impl fmt::Debug for Vault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vault")
            .field("version", &self.version)
            .field("groups", &self.group_count())
            .field("entries", &self.entry_count())
            .field("credentials", &self.credentials)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
