use thiserror::Error;

use crate::{config::DatabaseVersion, db::Database, format::KDBX4_CURRENT_MINOR_VERSION, DatabaseKey, DerivedKey};

impl Database {
    /// Saves the database to the given destination, using the provided key for encryption.
    ///
    /// Aegis: the file is always written as **KDBX 4.1**, the only version this crate can write.
    /// A database read from a **KDBX 4.0** file is therefore upgraded to 4.1 when saved (upstream
    /// refused to save it at all). The upgrade is silent at this level: `self.config.version`
    /// still says 4.0 after the call, because `save` takes `&self`. Call
    /// [Database::save_version] or [Database::save_upgrades_format] *before* saving to find out,
    /// and set `config.version` to [DatabaseVersion::KDB4]`(1)` afterwards if the database stays
    /// open. KDB, KDBX 2/3 and unknown 4.x versions are refused with
    /// [DatabaseSaveError::UnsupportedVersion], as upstream; set `config.version` to 4.1 by hand to
    /// convert a KDBX 3 database deliberately.
    ///
    /// Aegis: intermediate buffers holding key material or plaintext are zeroized, and the stack
    /// used by the save is overwritten before returning.
    pub fn save(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<(), DatabaseSaveError> {
        use crate::format::kdbx4::dump_kdbx4;

        // Aegis: `key` moves into the closure and is dropped (zeroized) inside the scrubbed frame
        crate::secure::scrubbed(move || dump_kdbx4(self, &key, destination))
    }

    /// Aegis: [Database::save], and returns the [DerivedKey] of the file written. Writes exactly
    /// what `save` writes (a new KDF seed is drawn, so the derived key is new at every save and the
    /// one of the previous file does not open this one).
    pub fn save_keeping_derived_key(
        &self,
        destination: &mut dyn std::io::Write,
        key: DatabaseKey,
    ) -> Result<DerivedKey, DatabaseSaveError> {
        use crate::format::kdbx4::{dump_kdbx4_with, SaveKey};

        crate::secure::scrubbed(move || dump_kdbx4_with(self, SaveKey::Composite(&key), destination))
    }

    /// Aegis: saves with a [DerivedKey] instead of the password/key file: the file gets the KDF
    /// parameters and **KDF seed** of `key` again, so `key` (and the composite key it came from)
    /// opens it; the master seed, the IV and the inner stream key are drawn anew, as by
    /// [Database::save], so the encryption and HMAC keys (hashes of the master seed and the
    /// derived key) are new. The key derivation does not run. Returns a copy of the derived key.
    ///
    /// Refused with [DatabaseSaveError::DerivedKeyMismatch], before anything is written, when the
    /// database's KDF parameters (`config.kdf_config`) are not those of `key`: a new KDF setting
    /// needs the composite key. Otherwise as [Database::save].
    pub fn save_with_derived_key(
        &self,
        destination: &mut dyn std::io::Write,
        key: &DerivedKey,
    ) -> Result<DerivedKey, DatabaseSaveError> {
        use crate::format::kdbx4::{dump_kdbx4_with, SaveKey};

        crate::secure::scrubbed(move || dump_kdbx4_with(self, SaveKey::Derived(key), destination))
    }

    /// Aegis: the format version [Database::save] writes for this database: KDBX 4.1 when
    /// `config.version` is 4.0 or 4.1, otherwise [DatabaseSaveError::UnsupportedVersion].
    pub fn save_version(&self) -> Result<DatabaseVersion, DatabaseSaveError> {
        match self.config.version {
            DatabaseVersion::KDB4(0) | DatabaseVersion::KDB4(KDBX4_CURRENT_MINOR_VERSION) => {
                Ok(DatabaseVersion::KDB4(KDBX4_CURRENT_MINOR_VERSION))
            }
            _ => Err(DatabaseSaveError::UnsupportedVersion),
        }
    }

    /// Aegis: true when [Database::save] would write a newer format version than the one in
    /// `config.version` (today: a database read from a KDBX 4.0 file, written as 4.1).
    pub fn save_upgrades_format(&self) -> bool {
        matches!(self.save_version(), Ok(version) if version != self.config.version)
    }
}

/// Errors that can occur during saving of the database to a KDBX file
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseSaveError {
    /// I/O errors that can occur while writing the database to the destination, such as file system errors
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// Errors related to XML serialization of the database
    #[error(transparent)]
    Serialization(#[from] quick_xml::SeError),

    /// Errors related to database key operations
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to encryption operations
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to random number generation
    #[error(transparent)]
    Random(#[from] getrandom::Error),

    /// Attempted to save a database with an unsupported version (KDB, KDBX2, KDBX3 or a KDBX 4.x
    /// newer than 4.1)
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Aegis: [Database::save_with_derived_key] was given a derived key computed with other KDF
    /// parameters than the database's; saving with new KDF parameters needs the composite key.
    #[error("The derived key does not belong to the database's key derivation settings")]
    DerivedKeyMismatch,
}
