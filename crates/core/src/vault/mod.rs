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
//! was opened with; files are always written as KDBX 4.1, and every save records `Aegis` as the
//! generator in the metadata (a save that fails leaves the previous value in place). A `Vault` has no notion of a file, so
//! it works purely in memory. [`VaultFile`] binds a vault to a path: it saves atomically
//! (temporary file in the same directory, flushed to disk, read back and verified, then renamed
//! over the target) and remembers a fingerprint of the file as it last read or wrote it, to tell
//! when another program changed it ([`VaultFile::disk_state`]) and to refuse overwriting such a
//! change unless asked to.
//!
//! Creating and re-keying: [`Vault::create`] makes a new, empty database in memory
//! ([`VaultFile::create`] also writes it to a new file); [`CreateOptions`] chooses what a new
//! database has beyond its name, credentials and encryption settings (today the name of the
//! root group). On an open vault,
//! [`set_password`](Vault::set_password), [`remove_password`](Vault::remove_password),
//! [`set_key_file`](Vault::set_key_file), [`remove_key_file`](Vault::remove_key_file) and
//! [`set_credentials`](Vault::set_credentials) change the master key, and
//! [`set_crypto_settings`](Vault::set_crypto_settings) the encryption settings. These change the
//! vault in memory only; the file keeps its old key and settings until the next save. Every save
//! draws a new master seed, KDF salt, IV and inner stream key, whatever changed (except the KDF
//! salt of a vault opened with a [`FileKey`], below).
//!
//! File keys (key custody, decision D38): [`Vault::file_key`] hands out the [`FileKey`] of the
//! file as the vault last read or wrote it, and [`Vault::open_with_file_key`] (and its `_path`,
//! `_reader` and [`VaultFile::open_with_file_key`] siblings) opens a file with it, without the
//! password or key file and without the key derivation. A vault opened that way holds no password
//! or key file: it saves with the same KDF salt and file key (new master seed, IV and inner stream
//! key), and refuses what needs the real master key (a new key derivation setting, a partial
//! change of the master key) until [`Vault::set_credentials`] gives it one. See
//! [`Vault::open_with_file_key`] for the states.
//!
//! Editing: entries and groups are created, changed, moved and deleted with the methods of
//! [`Vault`] (`create_entry`, `update_entry`, `move_entry`, `delete_entry`, `create_group`,
//! `rename_group`, `move_group`, `delete_group`; see `edit.rs`). Deleting uses the recycle bin
//! when it is enabled, as KeePassXC does; [`Vault::restore_entry`], [`Vault::restore_group`] and
//! [`Vault::empty_recycle_bin`] complete it. Every change of an entry keeps its previous state
//! in the entry's history ([`EntryView::history`]), within the database's limits; a version can
//! be restored or deleted ([`Vault::restore_history_version`],
//! [`Vault::delete_history_version`], [`Vault::clear_history`]). All of it happens in memory:
//! [`Vault::has_unsaved_changes`] (and [`VaultFile::has_unsaved_changes`]) tell whether the file
//! is behind, and only a successful [`VaultFile::save`] / [`VaultFile::save_as`] clears it.
//! Operations that cannot be done return [`EditError`] and change nothing. Passwords that leave
//! the vault (replaced ones kept in the history until it is cleared, deleted entries, deleted
//! versions) are wiped when freed.
//!
//! Beyond the five standard fields (see `custom.rs`, `icons.rs`, `dbsettings.rs`): custom fields
//! ([`Vault::add_custom_field`], [`Vault::set_custom_field_value`],
//! [`Vault::rename_custom_field`], [`Vault::delete_custom_field`],
//! [`Vault::set_custom_field_protected`]; [`FieldInfo::is_totp`] marks the TOTP ones, which are
//! ordinary fields in the file), tags ([`Vault::set_tags`], [`Vault::add_tag`],
//! [`Vault::remove_tag`], [`Vault::all_tags`]; as KeePassXC 2.8.0 keeps them), the expiry date
//! ([`Vault::set_expiry`], [`EntryView::is_expired_at`]: the caller supplies the instant), standard
//! and custom icons ([`Vault::set_entry_icon`], [`Vault::set_group_icon`],
//! [`Vault::add_custom_icon`], [`Vault::delete_custom_icon`], [`Vault::custom_icons`]) and the
//! settings of the database ([`Vault::set_name`], [`Vault::set_description`],
//! [`Vault::set_default_username`], [`Vault::set_recycle_bin_enabled`],
//! [`Vault::set_history_max_items`], [`Vault::set_history_max_size`]). They follow the rules of
//! the editing operations above: a real change marks the vault as modified (a change of an entry
//! also goes to its history), a call that would change nothing returns `false`, a refused one
//! changes nothing.
//!
//! TOTP (see `otp.rs`): [`EntryView::has_totp`], [`EntryView::totp`] (a
//! [`TotpConfig`](crate::totp::TotpConfig), whose secret is wiped when dropped) and
//! [`EntryView::totp_code_at`] (the instant is supplied by the caller) read it, also for history
//! versions ([`VersionView`]), in the fields and with the precedence KeePassXC 2.8.0 uses (`otp`,
//! `TOTP Settings` + `TOTP Seed`, the KeePass 2 plug-in's fields); [`Vault::set_totp`],
//! [`Vault::set_totp_from_text`] and [`Vault::remove_totp`] change it, writing the form KeePassXC
//! writes. They follow the rules of the editing operations; errors are [`TotpError`].
//!
//! Attachments (see `attachments.rs`): the names, sizes and protection flags are listed with
//! [`EntryView::attachments`] and [`VersionView::attachments`] without copying any content; the
//! content is copied out on request, into a buffer wiped when dropped
//! ([`Vault::read_attachment`], [`Vault::read_history_attachment`], [`SecretBytes`]); and
//! [`Vault::add_attachment`], [`Vault::rename_attachment`], [`Vault::replace_attachment`] and
//! [`Vault::delete_attachment`] change them. Identical content is stored once, as KeePassXC
//! does, and deleting or replacing an attachment never takes it from another entry or from a
//! history version. The content stays in memory while the vault is unlocked (protected, wiped
//! when freed). Not loading the content on demand from the file is a decision left to the user
//! (step 1.6 report): the API above does not depend on where the content lives.
//!
//! What the vault writes is in a stable order: saving a database again without changing it writes
//! the same XML (the keys, salts and IVs apart), because the parts that were unordered in the
//! backend (custom data, custom icons, deleted objects) keep the order they have.
//!
//! No type of the KDBX backend appears in this API.

mod atomic;
mod attachments;
mod credentials;
mod custom;
mod dbsettings;
mod edit;
mod error;
mod file;
mod filekey;
mod history;
mod icons;
mod model;
mod options;
mod otp;
mod park;
mod passkey;
mod secret;
mod settings;

use std::{
    fmt,
    fs::File,
    io::{Read, Write},
    path::Path,
};

use keepass::config::DatabaseVersion;

pub use credentials::{Credentials, KeyFile};
pub use edit::{Deletion, EditError, EntryFields, Removed};
pub use error::{Detail, Error};
pub use file::{Check, DiskState, SaveOptions, VaultFile};
pub use filekey::FileKey;
pub use icons::{CustomIconView, IconUsage, MAX_CUSTOM_ICON_BYTES, STANDARD_ICON_COUNT};
pub use model::{
    AttachmentInfo, CustomIconId, EntryId, EntryTimes, EntryView, FieldInfo, GroupId, GroupView,
    IconRef, Metadata, Timestamp, VersionView,
};
pub use options::CreateOptions;
pub use otp::{TotpCode, TotpError};
pub use park::{ParkRefusal, ParkedFile, ParkedKey};
pub use passkey::{
    DEFAULT_PASSKEY_TAG, NewPasskey, PASSKEY_FIELD_PREFIX, PASSKEY_ICON, PasskeyError, PasskeyInfo,
};
pub use secret::{SecretBytes, SecretString};
pub use settings::{
    Argon2Params, Cipher, Compression, CryptoSettings, InnerStream, Kdf, SettingError,
};

/// The KeePass file signature: the first four bytes of every KDB/KDBX file.
const KEEPASS_SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];
/// Second signature of KDBX 2.x+ files (KDB and the KeePass 2 pre-release have their own).
const KDBX_SIGNATURE_2: u32 = 0xb54b_fb67;
/// Length of the signatures plus the version field.
const VERSION_HEADER_LEN: usize = 12;
/// Standard icon of the root group of a new database (KeePass's open folder, KeePassXC's
/// default group icon).
const NEW_ROOT_GROUP_ICON: usize = 48;
/// `Generator` written into the metadata at every save and into a database Aegis creates.
const GENERATOR: &str = "Aegis";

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

/// The version of `data` if Aegis opens it (KDBX 4.0 or 4.1), else the error of [`Vault::open`].
fn supported_version(data: &[u8]) -> Result<KdbxVersion, Error> {
    match detect_format(data)? {
        FileFormat::Kdbx(version @ (KdbxVersion::V4_0 | KdbxVersion::V4_1)) => Ok(version),
        other => Err(Error::UnsupportedVersion(other)),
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
/// Holds the decrypted database and the credentials that opened it (or, opened with a
/// [`FileKey`], only that key), all released (secrets wiped) when the value is dropped or
/// [locked](Vault::lock). `Debug` shows only counts.
pub struct Vault {
    db: keepass::Database,
    key: MasterKey,
    /// The derived key (KDF output, seed and KDF parameters) of the file as this vault last read
    /// it ([`Vault::open`] and friends) or wrote it to its file ([`VaultFile`] saves); `None` for
    /// a new database not yet saved to a file. Wiped on drop. While `key` is not
    /// [`MasterKey::Credentials`] it is always `Some` and is also the key saves use.
    file_key: Option<keepass::DerivedKey>,
    version: KdbxVersion,
    crypto: CryptoSettings,
    /// True when the vault holds changes that were not saved to its file (see
    /// [`Vault::has_unsaved_changes`]).
    unsaved: bool,
    /// Name given to the recycle bin group when a deletion has to create it (never applied to a
    /// bin the file already has). See [`Vault::set_recycle_bin_name`].
    recycle_bin_name: String,
}

/// What a [`Vault`] knows of its master key.
enum MasterKey {
    /// The password and/or key file (opened or created with them, or given by
    /// [`Vault::set_credentials`]). Every save draws a new KDF salt.
    Credentials(Credentials),
    /// Opened with a [`FileKey`]: only the file's derived key (in `Vault::file_key`) is known.
    /// Saves keep the KDF salt and parameters.
    FileKeyOnly,
    /// Opened with a [`FileKey`], then part of the master key was replaced
    /// ([`Vault::set_password`] / [`Vault::set_key_file`]): the new master key is not known in
    /// full (the other part is not in memory), so nothing can be saved until
    /// [`Vault::set_credentials`].
    Incomplete,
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
    /// - [`Error::CorruptKeyFile`]: the key file is a KeePass XML key file (version 2.0) whose
    ///   check code does not match its key, so it is damaged (or whose key data is
    ///   malformed, decision D53) (checked before the key
    ///   derivation, as KeePassXC does);
    /// - [`Error::Corrupt`]: truncated or damaged file;
    /// - [`Error::UnsupportedContent`]: content Aegis could not keep intact on save.
    pub fn open(data: &[u8], credentials: Credentials) -> Result<Self, Error> {
        let version = supported_version(data)?;
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        let key = credentials.database_key()?;
        // the derived key is computed by the open anyway; kept for `file_key`
        let (db, derived) = keepass::Database::parse_keeping_derived_key(data, key)
            .map_err(error::from_open_error)?;
        Self::opened(db, derived, MasterKey::Credentials(credentials), version)
    }

    /// Decrypts the KDBX 4 database in `data` with its [`FileKey`] (got earlier from
    /// [`file_key`](Self::file_key) for this file), without the password or key file and without
    /// running the key derivation. The key is wiped when the call returns, whatever the result.
    ///
    /// The vault holds no password or key file, only the file key, so:
    ///
    /// - [`has_password`](Self::has_password) and [`has_key_file`](Self::has_key_file) are false
    ///   (unknown), [`is_file_key_only`](Self::is_file_key_only) is true;
    /// - saving works: the file is written with the same key derivation settings and **the same
    ///   KDF salt**, so the same file key (and the real password/key file) open it; the master
    ///   seed, the IV and the inner stream key are new, so the file is encrypted under new keys.
    ///   [`file_key`](Self::file_key) stays the same across these saves;
    /// - encryption and compression settings can change, the key derivation settings cannot:
    ///   [`set_crypto_settings`](Self::set_crypto_settings) with another KDF or other KDF
    ///   parameters fails with [`Error::CredentialsRequired`];
    /// - [`set_credentials`](Self::set_credentials) gives the vault a full master key: from then
    ///   on it is an ordinary vault (the next save draws a new KDF salt; the old file key no
    ///   longer opens the file written);
    /// - [`remove_password`](Self::remove_password) and [`remove_key_file`](Self::remove_key_file)
    ///   fail with [`Error::CredentialsRequired`] and change nothing;
    ///   [`set_password`](Self::set_password) and [`set_key_file`](Self::set_key_file) cannot
    ///   know the other part of the master key: the vault then refuses every save with
    ///   [`Error::CredentialsRequired`] ([`needs_credentials`](Self::needs_credentials) is true)
    ///   until [`set_credentials`](Self::set_credentials) is called.
    ///
    /// # Errors
    ///
    /// As [`Vault::open`]; a key that does not belong to the file (another file's, an old one,
    /// any bytes, any length) is [`Error::InvalidCredentials`], after the header was checked
    /// intact, as a wrong password is. KDBX 3 files are refused with
    /// [`Error::UnsupportedVersion`], as by [`Vault::open`].
    pub fn open_with_file_key(data: &[u8], key: FileKey) -> Result<Self, Error> {
        let version = supported_version(data)?;
        let (db, derived) = keepass::Database::parse_with_derived_key(data, key.expose_bytes())
            .map_err(error::from_open_error)?;
        drop(key);
        Self::opened(db, derived, MasterKey::FileKeyOnly, version)
    }

    /// Reads `source` to the end and opens it as [`Vault::open_with_file_key`] does.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if reading fails, otherwise as [`Vault::open_with_file_key`].
    pub fn open_reader_with_file_key(source: &mut dyn Read, key: FileKey) -> Result<Self, Error> {
        // the file is ciphertext: no need to wipe this buffer
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;
        Self::open_with_file_key(&data, key)
    }

    /// Reads the file at `path` and opens it as [`Vault::open_with_file_key`] does (use
    /// [`VaultFile::open_with_file_key`] to save back to the file).
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the file cannot be read, otherwise as [`Vault::open_with_file_key`].
    pub fn open_path_with_file_key(path: &Path, key: FileKey) -> Result<Self, Error> {
        Self::open_reader_with_file_key(&mut File::open(path)?, key)
    }

    fn opened(
        db: keepass::Database,
        derived: keepass::DerivedKey,
        key: MasterKey,
        version: KdbxVersion,
    ) -> Result<Self, Error> {
        let crypto = CryptoSettings::from_config(&db.config).ok_or_else(|| {
            Error::UnsupportedContent(Detail::new("unknown encryption or compression setting"))
        })?;
        Ok(Self {
            db,
            key,
            file_key: Some(derived),
            version,
            crypto,
            unsaved: false,
            recycle_bin_name: options::DEFAULT_RECYCLE_BIN_NAME.to_owned(),
        })
    }

    /// The key of the file as this vault last read it (open) or wrote it to its file
    /// ([`VaultFile::save`] / [`VaultFile::save_as`]), as a new copy; `None` for a new database
    /// not yet saved to a file. [`Vault::save_to`] (any writer, not the file) does not change it.
    ///
    /// It opens that file with [`Vault::open_with_file_key`] as long as the file is not rewritten
    /// (by another program, or by a save of this vault). A vault holding the password/key file
    /// writes a new KDF salt at every save, so the value changes at every successful
    /// [`VaultFile`] save: fetch it again after each (or use
    /// [`VaultFile::save_returning_key`]). Changes of the master key or of the encryption
    /// settings made in memory do not change it until they are saved.
    pub fn file_key(&self) -> Option<FileKey> {
        self.file_key.as_ref().map(FileKey::from_derived)
    }

    /// True when the vault was opened with a [`FileKey`] and has not been given the password/key
    /// file since ([`set_credentials`](Self::set_credentials)). See
    /// [`Vault::open_with_file_key`].
    pub fn is_file_key_only(&self) -> bool {
        !matches!(self.key, MasterKey::Credentials(_))
    }

    /// True when the vault refuses to save until [`set_credentials`](Self::set_credentials) is
    /// called: it was opened with a [`FileKey`] and then [`set_password`](Self::set_password) or
    /// [`set_key_file`](Self::set_key_file) changed only part of a master key it does not know.
    pub fn needs_credentials(&self) -> bool {
        matches!(self.key, MasterKey::Incomplete)
    }

    /// A new, empty KDBX 4.1 database named `name`, protected by `credentials` and encrypted
    /// with `settings` ([`CryptoSettings::default`] for KeePassXC's defaults). It exists in
    /// memory only: save it with [`Vault::save_to`], or use [`VaultFile::create`] /
    /// [`VaultFile::new`] to write it to a file.
    ///
    /// The database is set up as KeePassXC 2.8 sets up a new one: a root group (standard icon 48,
    /// named `Root` unless [`CreateOptions::root_group_name`] says otherwise) and nothing else; recycle bin enabled but not created (KeePass and KeePassXC
    /// create the group on the first deletion); metadata with KeePassXC's defaults (history of
    /// 10 items / 6 MiB per entry, maintenance 365 days, no forced key change, only passwords
    /// protected in memory) and every "changed" time, the master key's included, set to now.
    /// The generator is recorded as `Aegis` (and again at every save).
    ///
    /// # Errors
    ///
    /// [`Error::NoCredentials`] when `credentials` is empty, [`Error::InvalidSettings`] when
    /// `settings` does not [validate](CryptoSettings::validate), [`Error::InvalidText`] when the
    /// root group name or the recycle bin name holds a character a KeePass file cannot carry. The credentials are
    /// dropped (wiped) on error.
    pub fn create(
        name: &str,
        credentials: Credentials,
        settings: &CryptoSettings,
        options: &CreateOptions,
    ) -> Result<Self, Error> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        edit::check_required_name("root group name", &options.root_group_name).map_err(|_| {
            Error::InvalidText {
                field: "root group name",
            }
        })?;
        edit::check_required_name("recycle bin name", &options.recycle_bin_name).map_err(|_| {
            Error::InvalidText {
                field: "recycle bin name",
            }
        })?;
        let config = settings
            .to_config(&keepass::config::DatabaseConfig::default(), None)
            .map_err(Error::InvalidSettings)?;
        let crypto = CryptoSettings::from_config(&config)
            .ok_or_else(|| Error::Serialize(Detail::new("unknown encryption setting")))?;
        let mut db = keepass::Database::with_config(config);
        let now = keepass::db::Times::now();
        let meta = &mut db.meta;
        meta.generator = Some(GENERATOR.to_owned());
        meta.database_name = Some(name.to_owned());
        meta.database_name_changed = Some(now);
        meta.database_description_changed = Some(now);
        meta.default_username_changed = Some(now);
        meta.maintenance_history_days = Some(365);
        meta.master_key_changed = Some(now);
        meta.master_key_change_rec = Some(-1);
        meta.master_key_change_force = Some(-1);
        meta.memory_protection = Some(keepass::db::MemoryProtection::default());
        meta.recyclebin_enabled = Some(true);
        meta.recyclebin_changed = Some(now);
        meta.entry_templates_group_changed = Some(now);
        meta.history_max_items = Some(10);
        meta.history_max_size = Some(6 * 1024 * 1024);
        meta.settings_changed = Some(now);
        db.root_mut().edit(|root| {
            root.name.clone_from(&options.root_group_name);
            root.set_icon_builtin(NEW_ROOT_GROUP_ICON);
        });
        Ok(Self {
            db,
            key: MasterKey::Credentials(credentials),
            file_key: None,
            version: KdbxVersion::V4_1,
            crypto,
            // it exists only in memory until it is saved
            unsaved: true,
            recycle_bin_name: options.recycle_bin_name.clone(),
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
    /// A vault opened with a [`FileKey`] writes the KDF salt and parameters of its file again
    /// and runs no key derivation (see [`Vault::open_with_file_key`]). [`file_key`](Self::file_key)
    /// is not changed by this method, even when the file written has a new key.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] when `out` fails; [`Error::Serialize`] when the KDBX backend cannot
    /// encode the database; [`Error::CorruptKeyFile`] when the key file of the credentials is a
    /// damaged version 2.0 XML key file; [`Error::CredentialsRequired`] when
    /// [`needs_credentials`](Self::needs_credentials) (in the last two cases nothing is written).
    pub fn save_to(&mut self, out: &mut dyn Write) -> Result<(), Error> {
        self.ensure_saveable()?;
        let previous = self.begin_save();
        let written = self
            .write_to(out)
            .and_then(|_| out.flush().map_err(Error::Write));
        if let Err(err) = written {
            self.abort_save(previous);
            return Err(err);
        }
        self.mark_written();
        Ok(())
    }

    /// The encryption, compression and key-derivation settings of the file.
    pub fn crypto_settings(&self) -> &CryptoSettings {
        &self.crypto
    }

    /// Replaces the encryption, compression and key-derivation settings used by the next
    /// saves. Records the time in the metadata (`SettingsChanged`) when something changed;
    /// setting the current settings again changes nothing.
    ///
    /// The file on disk keeps the old settings until the vault is saved.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidSettings`] when `settings` does not [validate](CryptoSettings::validate),
    /// except that an Argon2 memory above the ceiling is accepted when it is the one the file
    /// already has ([`CryptoSettings::validate_replacing`], decision D53); the vault is then
    /// unchanged. [`Error::CredentialsRequired`] when the vault holds no password/key file
    /// ([`is_file_key_only`](Self::is_file_key_only)) and `settings` change the key derivation
    /// (function or parameters): the new derivation needs the master key. The vault is then
    /// unchanged.
    pub fn set_crypto_settings(&mut self, settings: &CryptoSettings) -> Result<(), Error> {
        let config = settings
            .to_config(&self.db.config, Some(&self.crypto))
            .map_err(Error::InvalidSettings)?;
        if self.is_file_key_only() && config.kdf_config != self.db.config.kdf_config {
            return Err(Error::CredentialsRequired);
        }
        if config != self.db.config {
            self.db.config = config;
            self.crypto = settings.clone();
            self.db.meta.settings_changed = Some(keepass::db::Times::now());
            self.unsaved = true;
        }
        Ok(())
    }

    /// True when the master key includes a password. False when the vault was opened with a
    /// [`FileKey`] and holds no credentials ([`is_file_key_only`](Self::is_file_key_only)): it
    /// does not know.
    pub fn has_password(&self) -> bool {
        match &self.key {
            MasterKey::Credentials(credentials) => credentials.has_password(),
            MasterKey::FileKeyOnly | MasterKey::Incomplete => false,
        }
    }

    /// True when the master key includes a key file. False when the vault was opened with a
    /// [`FileKey`] and holds no credentials ([`is_file_key_only`](Self::is_file_key_only)): it
    /// does not know.
    pub fn has_key_file(&self) -> bool {
        match &self.key {
            MasterKey::Credentials(credentials) => credentials.has_key_file(),
            MasterKey::FileKeyOnly | MasterKey::Incomplete => false,
        }
    }

    /// Adds a password to the master key, or replaces the current one (wiped). Takes effect
    /// with the next save; see [`set_credentials`](Self::set_credentials).
    ///
    /// On a vault opened with a [`FileKey`] ([`is_file_key_only`](Self::is_file_key_only)) the
    /// rest of the master key (is there a key file, which one?) is not known, so the new master
    /// key cannot be built: the password is not kept, and the vault refuses every save with
    /// [`Error::CredentialsRequired`] until [`set_credentials`](Self::set_credentials) gives the
    /// whole new master key ([`needs_credentials`](Self::needs_credentials) tells).
    pub fn set_password(&mut self, password: &str) {
        match &mut self.key {
            MasterKey::Credentials(credentials) => credentials.replace_password(Some(password)),
            key @ (MasterKey::FileKeyOnly | MasterKey::Incomplete) => *key = MasterKey::Incomplete,
        }
        self.master_key_changed();
    }

    /// Removes the password from the master key (wiped), leaving the key file alone.
    ///
    /// # Errors
    ///
    /// [`Error::NoCredentials`] when there is no key file (the master key would be empty);
    /// [`Error::CredentialsRequired`] on a vault opened with a [`FileKey`] (it does not know the
    /// master key). Nothing is changed.
    pub fn remove_password(&mut self) -> Result<(), Error> {
        let MasterKey::Credentials(credentials) = &mut self.key else {
            return Err(Error::CredentialsRequired);
        };
        if !credentials.has_key_file() {
            return Err(Error::NoCredentials);
        }
        if credentials.has_password() {
            credentials.replace_password(None);
            self.master_key_changed();
        }
        Ok(())
    }

    /// Adds a key file to the master key, or replaces the current one (wiped). Takes effect
    /// with the next save. Any contents are accepted here: KeePass turns any file into a key (see
    /// [`Credentials`]). The one exception is found only when the key is used, by the next save
    /// (or an open): a version 2.0 XML key file whose check code does not match its key is
    /// refused with [`Error::CorruptKeyFile`], and the save does not happen.
    ///
    /// On a vault opened with a [`FileKey`], as [`set_password`](Self::set_password): the key
    /// file is not kept and saves are refused until [`set_credentials`](Self::set_credentials).
    pub fn set_key_file(&mut self, key_file: KeyFile) {
        match &mut self.key {
            MasterKey::Credentials(credentials) => credentials.replace_key_file(Some(key_file)),
            key @ (MasterKey::FileKeyOnly | MasterKey::Incomplete) => {
                drop(key_file);
                *key = MasterKey::Incomplete;
            }
        }
        self.master_key_changed();
    }

    /// Removes the key file from the master key (wiped), leaving the password alone.
    ///
    /// # Errors
    ///
    /// [`Error::NoCredentials`] when there is no password; [`Error::CredentialsRequired`] on a
    /// vault opened with a [`FileKey`]. Nothing is changed.
    pub fn remove_key_file(&mut self) -> Result<(), Error> {
        let MasterKey::Credentials(credentials) = &mut self.key else {
            return Err(Error::CredentialsRequired);
        };
        if !credentials.has_password() {
            return Err(Error::NoCredentials);
        }
        if credentials.has_key_file() {
            credentials.replace_key_file(None);
            self.master_key_changed();
        }
        Ok(())
    }

    /// Replaces the whole master key with `credentials`; the old credentials are wiped.
    ///
    /// Like the other credential changes, this records the time in the metadata
    /// (`MasterKeyChanged`, as KeePassXC does) and only affects the vault in memory: the next
    /// save encrypts with the new key (and verifies with it), while the file on disk still
    /// opens with the old key until then. If that save fails, the vault keeps the new key.
    ///
    /// On a vault opened with a [`FileKey`] this is the way back to an ordinary vault: from now
    /// on it holds these credentials, the next save draws a new KDF salt and the old file key no
    /// longer opens the file written. (The vault cannot check that `credentials` are the old
    /// master key: they simply become the new one.)
    ///
    /// # Errors
    ///
    /// [`Error::NoCredentials`] when `credentials` is empty; the vault keeps its key.
    pub fn set_credentials(&mut self, credentials: Credentials) -> Result<(), Error> {
        if credentials.is_empty() {
            return Err(Error::NoCredentials);
        }
        self.key = MasterKey::Credentials(credentials);
        self.master_key_changed();
        Ok(())
    }

    fn master_key_changed(&mut self) {
        self.db.meta.master_key_changed = Some(keepass::db::Times::now());
        self.unsaved = true;
    }

    /// True when the vault holds changes that are not in its file: since it was opened or last
    /// saved with [`VaultFile::save`] / [`VaultFile::save_as`], an entry, group, recycle bin or
    /// history operation, a change of the master key or of the encryption settings changed
    /// something. An operation that changes nothing (the same text again, the same settings)
    /// does not count; neither does one that fails. A vault made with [`Vault::create`] has
    /// unsaved changes until it is saved to a file.
    ///
    /// Only a successful save through [`VaultFile`] clears it: [`Vault::save_to`] writes to an
    /// arbitrary writer, which is not a save of the file, and a failed save leaves it set.
    pub fn has_unsaved_changes(&self) -> bool {
        self.unsaved
    }

    /// Starts a save: records `Aegis` as the generator in the metadata (KeePassXC does the same
    /// with its own name), so that the file written and the vault in memory agree. Returns the
    /// previous value for [`abort_save`](Self::abort_save).
    ///
    /// Also numbers the attachments from 0 again: removing one leaves a gap, a file has none, and
    /// the verification of a save compares the vault with the file read back.
    pub(crate) fn begin_save(&mut self) -> Option<String> {
        self.db.compact_attachment_ids();
        self.db.meta.generator.replace(GENERATOR.to_owned())
    }

    /// A save failed: puts the generator back, as if the save had not been tried.
    pub(crate) fn abort_save(&mut self, previous: Option<String>) {
        self.db.meta.generator = previous;
    }

    /// Records that the vault's content is now in its file.
    pub(crate) fn mark_saved(&mut self) {
        self.unsaved = false;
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

    /// Every group outside the recycle bin, in tree order, skipping the recycle bin subtree at
    /// traversal time rather than checking parents per entry.
    pub(crate) fn groups_excluding_recycle_bin(&self) -> impl Iterator<Item = GroupView<'_>> + '_ {
        let bin = self.db.recycle_bin().map(|bin| bin.id());
        model::GroupWalk::new_excluding(&self.db, self.root_group(), bin)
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

    /// Fails with [`Error::CredentialsRequired`] when the vault cannot save (see
    /// [`needs_credentials`](Self::needs_credentials)); called before anything is written.
    pub(crate) fn ensure_saveable(&self) -> Result<(), Error> {
        match (&self.key, &self.file_key) {
            (MasterKey::Credentials(_), _) | (MasterKey::FileKeyOnly, Some(_)) => Ok(()),
            (MasterKey::FileKeyOnly, None) | (MasterKey::Incomplete, _) => {
                Err(Error::CredentialsRequired)
            }
        }
    }

    /// Writes the encrypted database to `out` without changing the vault. Returns the derived
    /// key of what was written: a new one when the vault holds credentials (new KDF salt), a copy
    /// of [`file_key`](Self::file_key) when it was opened with a file key.
    pub(crate) fn write_to(&self, out: &mut dyn Write) -> Result<keepass::DerivedKey, Error> {
        match (&self.key, &self.file_key) {
            (MasterKey::Credentials(credentials), _) => {
                let key = credentials.database_key().map_err(Error::Write)?;
                self.db
                    .save_keeping_derived_key(out, key)
                    .map_err(error::from_save_error)
            }
            (MasterKey::FileKeyOnly, Some(derived)) => self
                .db
                .save_with_derived_key(out, derived)
                .map_err(error::from_save_error),
            (MasterKey::FileKeyOnly, None) | (MasterKey::Incomplete, _) => {
                Err(Error::CredentialsRequired)
            }
        }
    }

    /// Records the derived key of the file the vault was just saved to.
    pub(crate) fn set_file_key(&mut self, key: keepass::DerivedKey) {
        self.file_key = Some(key);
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
    /// once. A vault opened with a file key opens `data` with [`file_key`](Self::file_key) (the
    /// key its saves write with), without key derivation.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] with the reason.
    #[cfg(test)]
    pub(crate) fn verify_written(&self, data: &[u8]) -> Result<(), Error> {
        self.verify_written_with(data, self.file_key.as_ref())
    }

    /// [`verify_written`](Self::verify_written) of a file written with the derived key
    /// `written`, which a vault opened with a file key opens it with.
    ///
    /// # Errors
    ///
    /// [`Error::Verify`] with the reason.
    pub(crate) fn verify_written_with(
        &self,
        data: &[u8],
        written: Option<&keepass::DerivedKey>,
    ) -> Result<(), Error> {
        let verify = |what: &str| Error::Verify(Detail::new(what));
        match detect_format(data) {
            Ok(FileFormat::Kdbx(KdbxVersion::V4_1)) => {}
            Ok(other) => return Err(verify(&format!("written as {other}, expected KDBX 4.1"))),
            Err(err) => return Err(verify(&format!("unrecognised header: {err}"))),
        }
        let reopened = match &self.key {
            MasterKey::Credentials(credentials) => {
                let key = credentials.database_key().map_err(Error::Write)?;
                keepass::Database::parse(data, key)
            }
            MasterKey::FileKeyOnly | MasterKey::Incomplete => match written {
                Some(written) => {
                    keepass::Database::parse_with_derived_key(data, written.transformed_key())
                        .map(|(db, _)| db)
                }
                None => return Err(verify("no key to open the written file with")),
            },
        };
        let mut reopened = reopened.map_err(|err| Error::Verify(Detail::from_source(err)))?;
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
            .field("unsaved", &self.unsaved)
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Credentials(credentials) => fmt::Debug::fmt(credentials, f),
            Self::FileKeyOnly => f.write_str("FileKey(<redacted>)"),
            Self::Incomplete => f.write_str("FileKey(<redacted>, master key change pending)"),
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "filekey_tests.rs"]
mod filekey_tests;

#[cfg(test)]
#[path = "edit_tests.rs"]
mod edit_tests;

#[cfg(test)]
#[path = "history_tests.rs"]
mod history_tests;

#[cfg(test)]
#[path = "interop_tests.rs"]
mod interop_tests;

#[cfg(test)]
#[path = "create_tests.rs"]
mod create_tests;

#[cfg(test)]
#[path = "step11_tests.rs"]
mod step11_tests;

#[cfg(test)]
#[path = "step15_tests.rs"]
mod step15_tests;

#[cfg(test)]
#[path = "step15_interop_tests.rs"]
mod step15_interop_tests;

#[cfg(test)]
#[path = "step16_tests.rs"]
mod step16_tests;

#[cfg(test)]
#[path = "step16_interop_tests.rs"]
mod step16_interop_tests;

#[cfg(test)]
#[path = "otp_tests.rs"]
mod otp_tests;

#[cfg(test)]
#[path = "otp_interop_tests.rs"]
mod otp_interop_tests;
#[cfg(test)]
#[path = "passkey_interop_tests.rs"]
mod passkey_interop_tests;
#[cfg(test)]
#[path = "passkey_tests.rs"]
mod passkey_tests;

#[cfg(test)]
#[path = "step12_tests.rs"]
mod step12_tests;

#[cfg(test)]
#[path = "step13_tests.rs"]
mod step13_tests;

#[cfg(test)]
#[path = "park_tests.rs"]
mod park_tests;
