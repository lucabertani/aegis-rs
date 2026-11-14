use thiserror::Error;

use crate::{
    config::DatabaseVersion,
    db::Database,
    format::{
        kdb::parse_kdb,
        kdbx3::{decrypt_kdbx3, parse_kdbx3},
        kdbx4::{decrypt_kdbx4, parse_kdbx4, parse_kdbx4_with, OpenKey},
        DatabaseVersionParseError,
    },
    DatabaseKey, DerivedKey,
};

impl Database {
    /// Parse a database from a std::io::Read
    pub fn open(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        Database::parse(data.as_ref(), key)
    }

    /// Parse a database from a byte slice
    ///
    /// Aegis: intermediate buffers holding key material or plaintext are zeroized, and the stack
    /// used by the parse is overwritten before returning. Attachment back-references are rebuilt,
    /// and XML elements and KDBX 4 header fields this crate does not know are kept for saving.
    pub fn parse(data: &[u8], key: DatabaseKey) -> Result<Database, DatabaseOpenError> {
        // Aegis: `key` moves into the closure and is dropped (zeroized) inside the scrubbed frame
        crate::secure::scrubbed(move || {
            let database_version = DatabaseVersion::parse(data)?;

            match database_version {
                DatabaseVersion::KDB(_) => parse_kdb(data, &key),
                DatabaseVersion::KDB2(_) => Err(DatabaseOpenError::UnsupportedVersion),
                DatabaseVersion::KDB3(_) => parse_kdbx3(data, &key),
                DatabaseVersion::KDB4(_) => parse_kdbx4(data, &key),
            }
        })
    }

    /// Aegis: [Database::parse] for a **KDBX 4** file that also returns the file's [DerivedKey]
    /// (the KDF output computed while opening), so that the file can be opened again without the
    /// key derivation ([Database::parse_with_derived_key]). Same errors as [Database::parse];
    /// other versions are refused with [DatabaseOpenError::UnsupportedVersion].
    pub fn parse_keeping_derived_key(
        data: &[u8],
        key: DatabaseKey,
    ) -> Result<(Database, DerivedKey), DatabaseOpenError> {
        // `key` moves into the closure and is dropped (zeroized) inside the scrubbed frame
        crate::secure::scrubbed(move || match DatabaseVersion::parse(data)? {
            DatabaseVersion::KDB4(_) => parse_kdbx4_with(data, OpenKey::Composite(&key)),
            _ => Err(DatabaseOpenError::UnsupportedVersion),
        })
    }

    /// Aegis: opens a **KDBX 4** file with its transformed key (the bytes of a [DerivedKey] got
    /// from this file, or from a file with the same KDF parameters, seed and composite key),
    /// without running the key derivation. Returns the database and the derived key (the given
    /// bytes, with the file's KDF parameters and seed).
    ///
    /// A key that does not belong to the file, of any length, fails as a wrong password does
    /// ([DatabaseKeyError::IncorrectKey](crate::error::DatabaseKeyError::IncorrectKey), after
    /// the header hash check). Other versions are refused with
    /// [DatabaseOpenError::UnsupportedVersion]: KDBX 3 derives its keys the same way, but this
    /// crate never writes it, and nothing here needs it.
    pub fn parse_with_derived_key(
        data: &[u8],
        transformed_key: &[u8],
    ) -> Result<(Database, DerivedKey), DatabaseOpenError> {
        crate::secure::scrubbed(move || match DatabaseVersion::parse(data)? {
            DatabaseVersion::KDB4(_) => parse_kdbx4_with(data, OpenKey::Transformed(transformed_key)),
            _ => Err(DatabaseOpenError::UnsupportedVersion),
        })
    }

    /// Helper function to load a database into its internal XML chunks
    pub fn get_xml(source: &mut dyn std::io::Read, key: DatabaseKey) -> Result<Vec<u8>, DatabaseOpenError> {
        let mut data = Vec::new();
        source.read_to_end(&mut data)?;

        crate::secure::scrubbed(move || {
            let database_version = DatabaseVersion::parse(data.as_ref())?;

            let mut xml = match database_version {
                DatabaseVersion::KDB(_) => return Err(DatabaseOpenError::UnsupportedVersion),
                DatabaseVersion::KDB2(_) => return Err(DatabaseOpenError::UnsupportedVersion),
                DatabaseVersion::KDB3(_) => decrypt_kdbx3(data.as_ref(), &key)?.2,
                DatabaseVersion::KDB4(_) => decrypt_kdbx4(data.as_ref(), &key)?.xml,
            };

            // the caller asked for the plaintext and owns it from here (moved out, not copied)
            Ok(std::mem::take(&mut *xml))
        })
    }

    /// Get the version of a database without decrypting it
    pub fn get_version(source: &mut dyn std::io::Read) -> Result<DatabaseVersion, DatabaseOpenError> {
        let mut data = vec![0; DatabaseVersion::get_version_header_size()];
        source.read_exact(&mut data)?;
        let version = DatabaseVersion::parse(data.as_ref())?;
        Ok(version)
    }
}

/// Errors that can occur when opening a database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseOpenError {
    /// I/O errors that can occur while reading the database from the source
    #[error(transparent)]
    Io(#[from] std::io::Error),

    /// An unexpected end of file was encountered while reading the database
    #[error("Unexpected end of file")]
    UnexpectedEof,

    /// Errors related to parsing the database version from the file header
    #[error(transparent)]
    VersionParse(#[from] DatabaseVersionParseError),

    /// Attempted to open a database with an unsupported version
    #[error("Unsupported database version")]
    UnsupportedVersion,

    /// Errors related to the database key, such as incorrect keys
    #[error(transparent)]
    Key(#[from] crate::key::DatabaseKeyError),

    /// Errors related to decryption
    #[error(transparent)]
    Cryptography(#[from] crate::crypt::CryptographyError),

    /// Errors related to parsing the database format
    #[error(transparent)]
    Format(#[from] DatabaseFormatError),
}

/// Format-specific database parsing errors
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseFormatError {
    /// Errors related to parsing KDB files
    #[error(transparent)]
    Kdb(#[from] crate::format::kdb::KdbOpenError),

    /// Errors related to parsing KDBX3 files
    #[error(transparent)]
    Kdbx3(#[from] crate::format::kdbx3::Kdbx3OpenError),

    /// Errors related to parsing KDBX4 files
    #[error(transparent)]
    Kdbx4(#[from] crate::format::kdbx4::Kdbx4OpenError),
}
