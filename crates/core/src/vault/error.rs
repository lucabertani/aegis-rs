//! Errors of the vault module.

use std::{fmt, io};

use keepass::error::{
    DatabaseFormatError, DatabaseKeyError, DatabaseOpenError, Kdbx4OpenError, ParseXmlError,
    UnknownXmlError,
};

use super::FileFormat;

/// Reasons a database cannot be opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Reading the database or the key file failed.
    Io(io::Error),
    /// The credentials contain neither a password nor a key file.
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
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(inner) => Some(inner),
            Self::UnsupportedContent(detail) | Self::Corrupt(detail) => Some(detail),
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

    fn from_source(source: impl std::error::Error + Send + Sync + 'static) -> Self {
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
        // the backend falls back to hashing any key file it cannot parse, so these do not occur
        // today; a key file that cannot be used is a wrong key file
        DatabaseOpenError::Key(_) => Error::InvalidCredentials,
        DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(
            ParseXmlError::UnknownElement(inner @ UnknownXmlError::Protected(_)),
        ))) => Error::UnsupportedContent(Detail::from_source(inner)),
        other => Error::Corrupt(Detail::from_source(other)),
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
    }
}
