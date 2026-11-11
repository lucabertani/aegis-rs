//! Error types that this crate can return

pub use crate::{
    config::{CompressionConfigError, InnerCipherConfigError, KdfConfigError, OuterCipherConfigError},
    crypt::CryptographyError,
    db::{
        CustomIconNotFoundError, DatabaseFormatError, DatabaseOpenError, DestinationGroupNotFoundError,
        DuplicateEntryIdError, DuplicateGroupIdError, MoveGroupError, ParseColorError,
    },
    format::{
        hmac_block_stream::BlockStreamError,
        kdb::KdbOpenError,
        kdbx3::{Kdbx3OpenError, Kdbx3OuterHeaderError},
        kdbx4::{Kdbx4InnerHeaderError, Kdbx4OpenError, Kdbx4OuterHeaderError},
        variant_dictionary::VariantDictionaryError,
        // Aegis: `UnknownXmlError` re-exported so callers can tell its `Protected` case (a file
        // this crate refuses on purpose) from a malformed file
        xml_db::{unknown::UnknownXmlError, ParseXmlError},
        DatabaseVersionParseError,
    },
    key::{DatabaseKeyError, ParseXmlKeyFileError},
};

#[cfg(feature = "save_kdbx4")]
pub use crate::db::DatabaseSaveError;
