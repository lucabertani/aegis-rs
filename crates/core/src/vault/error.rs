//! Errors of the vault module.

use std::{fmt, io};

use keepass::{
    db::DatabaseSaveError,
    error::{
        DatabaseFormatError, DatabaseKeyError, DatabaseOpenError, Kdbx4OpenError, ParseXmlError,
        UnknownXmlError,
    },
};

use super::{DiskState, FileFormat, SettingError};

/// Reasons a database cannot be opened or saved.
///
/// Every save error leaves the file on disk as it was: the save variants
/// ([`Serialize`](Self::Serialize), [`Write`](Self::Write), [`Verify`](Self::Verify),
/// [`Replace`](Self::Replace), [`ChangedOnDisk`](Self::ChangedOnDisk)) are only returned before
/// the target file is replaced.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading the database or the key file failed.
    Io(io::Error),
    /// The credentials contain neither a password nor a key file, or a change would leave the
    /// master key with neither.
    NoCredentials,
    /// The password and/or key file do not match the database. The file header was verified
    /// intact first, so this is not a damaged file.
    InvalidCredentials,
    /// The file is not a KeePass database (its signature is not KeePass's).
    NotKeePass,
    /// The file is a KeePass database in a format Aegis does not open: KeePass 1 (`.kdb`), the
    /// KeePass 2 pre-release format, KDBX 3.x, or a KDBX version newer than 4.1. Only KDBX 4.0
    /// and 4.1 are supported (decision D8); the file is not converted.
    UnsupportedVersion(FileFormat),
    /// The database decrypts, but contains something Aegis refuses to load because it could not
    /// keep it intact (today: an XML element unknown to Aegis that holds a protected value) or
    /// uses an encryption setting Aegis does not know.
    UnsupportedContent(Detail),
    /// The file is damaged or incomplete (truncated, corrupted header or payload, malformed
    /// content).
    Corrupt(Detail),
    /// Saving: the database could not be turned into a KDBX file (encryption, serialization or
    /// random-number failure in the KDBX backend). Nothing was written.
    Serialize(Detail),
    /// Saving: writing, flushing or reading back the new file failed (disk full, directory not
    /// writable, device error). The target file is untouched and the temporary file removed
    /// (if removing it failed too, the next save to the same path removes it).
    Write(io::Error),
    /// Saving: the new file was written but could not be read back as the same database, so it
    /// did not replace the target. Points at a bug or at faulty storage, never at the
    /// credentials.
    Verify(Detail),
    /// Saving: the new file was written and verified, but could not take the place of the
    /// target: the target is read-only, or another program holds it open without allowing it to
    /// be replaced (a sync client, another password manager), or the directory forbids it. The
    /// target is untouched; retrying later may work.
    Replace(io::Error),
    /// Saving: the file on disk is not the one this handle last read or wrote (or its state
    /// could not be checked), so it was not overwritten. The caller decides whether to reload or
    /// to save again with
    /// [`SaveOptions::overwrite_external_changes`](super::SaveOptions::overwrite_external_changes).
    ChangedOnDisk(DiskState),
    /// Creating a database or changing its encryption settings: a setting is out of the range
    /// Aegis writes (see [`CryptoSettings::validate`](super::CryptoSettings::validate)). Nothing
    /// was changed.
    InvalidSettings(SettingError),
    /// The key file is damaged: a KeePass XML key file (version 2.0) whose check code (the
    /// `Hash` attribute, the first 4 bytes of the key's SHA-256) is missing or does not match
    /// its key, or whose key data is malformed (empty, not hex digits only, cut by an XML
    /// error, an element inside it, the version given after the key), which KeePassXC refuses
    /// too (decisions D43 and D53). Returned instead of
    /// [`InvalidCredentials`](Self::InvalidCredentials) when opening, and when saving with such
    /// a key file; nothing else about the file or the credentials is wrong. Other key files
    /// (any format, any contents) are accepted as they always were.
    CorruptKeyFile,
    /// Creating a database file: something already exists at the path (a file, a directory, a
    /// link). Nothing was written and nothing was changed.
    AlreadyExists,
    /// Creating a database: a text holds a character that XML 1.0 cannot carry (a control
    /// character other than tab, line feed and carriage return, or U+FFFE / U+FFFF), so a KeePass
    /// file could not store it. `field` names the text (`root group name`).
    InvalidText {
        /// Which text.
        field: &'static str,
    },
    /// The vault was opened with a [`FileKey`](super::FileKey), so it does not hold the
    /// password or key file, and the operation needs them: a change of the key derivation
    /// settings, the removal of a part of the master key, or a save after
    /// [`Vault::set_password`](super::Vault::set_password) /
    /// [`Vault::set_key_file`](super::Vault::set_key_file) changed only part of it. Nothing was
    /// changed or written; [`Vault::set_credentials`](super::Vault::set_credentials) gives the
    /// vault a full master key.
    CredentialsRequired,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(_) => f.write_str("the database or key file could not be read"),
            Self::NoCredentials => f.write_str("no password or key file was given"),
            Self::InvalidCredentials => f.write_str("the password or key file is wrong"),
            Self::NotKeePass => f.write_str("the file is not a KeePass database"),
            Self::UnsupportedVersion(format) => {
                write!(
                    f,
                    "the database format {format} is not supported (only KDBX 4)"
                )
            }
            Self::UnsupportedContent(_) => {
                f.write_str("the database contains data this version cannot keep intact")
            }
            Self::Corrupt(_) => f.write_str("the database file is damaged or incomplete"),
            Self::Serialize(_) => f.write_str("the database could not be encoded for saving"),
            Self::Write(_) => f.write_str("the database file could not be written"),
            Self::Verify(_) => {
                f.write_str("the saved database could not be read back, so it was not kept")
            }
            Self::Replace(_) => {
                f.write_str("the database file could not be replaced (read-only or in use)")
            }
            Self::ChangedOnDisk(state) => match state {
                DiskState::Unchanged => f.write_str("the database file was not overwritten"),
                DiskState::Changed => {
                    f.write_str("the database file was changed by another program")
                }
                DiskState::Missing => f.write_str("the database file was deleted or moved"),
                DiskState::Unreadable(_) => f.write_str("the database file cannot be checked"),
            },
            Self::InvalidSettings(err) => write!(f, "invalid encryption setting: {err}"),
            Self::CorruptKeyFile => {
                f.write_str(
                    "the key file is damaged (its check code does not match its key, or its key data is malformed)",
                )
            }
            Self::AlreadyExists => {
                f.write_str("a file already exists at this path, so no database was created")
            }
            Self::InvalidText { field } => {
                write!(
                    f,
                    "the {field} contains a character a KeePass file cannot hold"
                )
            }
            Self::CredentialsRequired => f.write_str(
                "the database was unlocked with a stored key; this needs the master password and/or key file",
            ),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(inner) | Self::Write(inner) | Self::Replace(inner) => Some(inner),
            Self::UnsupportedContent(detail)
            | Self::Corrupt(detail)
            | Self::Serialize(detail)
            | Self::Verify(detail) => Some(detail),
            Self::InvalidSettings(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Technical detail of an [`Error::Corrupt`] or [`Error::UnsupportedContent`], for logs. Its
/// text comes from the KDBX backend and may quote unprotected content of the file (an element
/// name, say), never a protected value.
pub struct Detail {
    message: String,
    source: Option<Box<dyn std::error::Error + Send + Sync + 'static>>,
}

impl Detail {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    pub(crate) fn from_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self {
            message: source.to_string(),
            source: Some(Box::new(source)),
        }
    }
}

impl fmt::Debug for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Detail").field(&self.message).finish()
    }
}

impl fmt::Display for Detail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Detail {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|s| s as &(dyn std::error::Error + 'static))
    }
}

/// Maps an error of the KDBX backend's open path. The file version has already been checked
/// (only KDBX 4.0/4.1 get here), so a version error from the backend means a damaged file.
pub(crate) fn from_open_error(err: DatabaseOpenError) -> Error {
    match err {
        DatabaseOpenError::Io(inner) => Error::Io(inner),
        DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey) => Error::InvalidCredentials,
        DatabaseOpenError::Key(DatabaseKeyError::EmptyKey) => Error::NoCredentials,
        DatabaseOpenError::Key(DatabaseKeyError::Io(inner)) => Error::Io(inner),
        DatabaseOpenError::Key(
            DatabaseKeyError::KeyFileChecksum | DatabaseKeyError::KeyFileMalformed,
        ) => Error::CorruptKeyFile,
        // the backend falls back to hashing any key file it cannot parse, so these do not occur
        // today; a key file that cannot be used is a wrong key file
        DatabaseOpenError::Key(_) => Error::InvalidCredentials,
        DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(
            ParseXmlError::UnknownElement(inner @ UnknownXmlError::Protected(_)),
        ))) => Error::UnsupportedContent(Detail::from_source(inner)),
        other => Error::Corrupt(Detail::from_source(other)),
    }
}

/// Maps an error of the KDBX backend's save path. I/O errors come from the destination writer.
pub(crate) fn from_save_error(err: DatabaseSaveError) -> Error {
    match err {
        DatabaseSaveError::Io(inner) => Error::Write(inner),
        DatabaseSaveError::Key(
            DatabaseKeyError::KeyFileChecksum | DatabaseKeyError::KeyFileMalformed,
        ) => Error::CorruptKeyFile,
        // the vault refuses a new key derivation setting before this can happen
        DatabaseSaveError::DerivedKeyMismatch => Error::CredentialsRequired,
        other => Error::Serialize(Detail::from_source(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::KdbxVersion;

    #[test]
    fn messages_and_sources() {
        let v3 = Error::UnsupportedVersion(FileFormat::Kdbx(KdbxVersion { major: 3, minor: 1 }));
        assert!(v3.to_string().contains("KDBX 3.1"), "{v3}");
        assert!(Error::InvalidCredentials.to_string().contains("wrong"));
        let io = Error::from(io::Error::other("disk"));
        assert!(std::error::Error::source(&io).is_some());
        let corrupt = Error::Corrupt(Detail::new("bad block"));
        assert_eq!(
            std::error::Error::source(&corrupt).map(ToString::to_string),
            Some("bad block".to_owned())
        );
        for state in [
            DiskState::Unchanged,
            DiskState::Changed,
            DiskState::Missing,
            DiskState::Unreadable(io::ErrorKind::PermissionDenied),
        ] {
            assert!(!Error::ChangedOnDisk(state).to_string().is_empty());
        }
        let invalid = Error::InvalidSettings(SettingError::AesRounds(0));
        assert!(invalid.to_string().contains("AES-KDF rounds"), "{invalid}");
        assert!(std::error::Error::source(&invalid).is_some());
        let replace = Error::Replace(io::Error::from(io::ErrorKind::PermissionDenied));
        assert!(replace.to_string().contains("replaced"));
        assert!(std::error::Error::source(&replace).is_some());
        assert!(Error::CorruptKeyFile.to_string().contains("key file"));
        assert!(Error::AlreadyExists.to_string().contains("already exists"));
        let text = Error::InvalidText {
            field: "root group name",
        };
        assert!(text.to_string().contains("root group name"));
        assert!(matches!(
            from_open_error(DatabaseOpenError::Key(DatabaseKeyError::KeyFileChecksum)),
            Error::CorruptKeyFile
        ));
        assert!(matches!(
            from_save_error(DatabaseSaveError::Key(DatabaseKeyError::KeyFileChecksum)),
            Error::CorruptKeyFile
        ));
        assert!(matches!(
            from_save_error(DatabaseSaveError::Io(io::Error::other("full"))),
            Error::Write(_)
        ));
        assert!(matches!(
            from_save_error(DatabaseSaveError::UnsupportedVersion),
            Error::Serialize(_)
        ));
    }
}
