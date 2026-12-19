//! Core errors turned into messages for the user.

use std::io;

use aegis_core::totp;
use aegis_core::vault::{EditError, Error, TotpError};
use aegis_platform::{PlatformError, PlatformErrorKind};
use aegis_ui_api::EditorPart;

use crate::crypto::problem_of;
use crate::event::Failure;
use crate::text::Msg;

/// The message for a failed open or create.
pub(crate) fn failure_msg(failure: &Failure) -> Msg {
    match failure {
        Failure::Core(error) => error_msg(error),
        Failure::KeyFile(error) => key_file_read_msg(error),
        Failure::KeyFileWrite(error) => Msg::KeyFileWriteFailed(error.to_string()),
    }
}

/// The message for a key file that could not be read: dedicated texts for a file that is not
/// there and for a refused access, the generic one (with the system reason) for the rest.
pub(crate) fn key_file_read_msg(error: &io::Error) -> Msg {
    match error.kind() {
        io::ErrorKind::NotFound => Msg::KeyFileMissing,
        io::ErrorKind::PermissionDenied => Msg::KeyFileAccessDenied,
        _ => Msg::KeyFileUnreadable(error.to_string()),
    }
}

/// The message for a core error of opening, creating or changing the master key.
pub(crate) fn error_msg(error: &Error) -> Msg {
    match error {
        Error::Io(inner) => io_msg(inner, Msg::DatabaseUnreadable),
        Error::NoCredentials => Msg::NeedCredentials,
        Error::InvalidCredentials => Msg::WrongCredentials,
        Error::NotKeePass => Msg::NotKeePass,
        Error::UnsupportedVersion(format) => Msg::UnsupportedVersion(format.to_string()),
        Error::UnsupportedContent(_) => Msg::UnsupportedContent,
        Error::Corrupt(_) => Msg::CorruptDatabase,
        Error::CorruptKeyFile => Msg::CorruptKeyFile,
        Error::AlreadyExists => Msg::AlreadyExists,
        Error::InvalidSettings(setting) => Msg::InvalidCrypto(problem_of(setting)),
        Error::InvalidText { field } => Msg::InvalidCharacters((*field).to_owned()),
        other => Msg::Internal(other.to_string()),
    }
}

/// The message for a refused edit, shown next to the part of the editor it is about, or as a
/// notice for the main window.
pub(crate) fn edit_msg(error: &EditError) -> Msg {
    match error {
        EditError::InvalidText { field } => Msg::InvalidCharacters((*field).to_owned()),
        EditError::EmptyFieldName => Msg::FieldNameEmpty,
        EditError::DuplicateFieldName => Msg::FieldNameDuplicate,
        EditError::StandardFieldName => Msg::FieldNameStandard,
        EditError::TotpFieldName => Msg::FieldNameTotp,
        EditError::EmptyTag => Msg::TagEmpty,
        EditError::TagWithSeparator => Msg::TagSeparator,
        EditError::InvalidTimestamp => Msg::ExpiryInvalid,
        EditError::InvalidIconData => Msg::IconNotPng,
        EditError::IconTooLarge => Msg::IconTooLarge,
        EditError::EmptyAttachmentName => Msg::AttachmentNameEmpty,
        EditError::InvalidAttachmentName => Msg::AttachmentNameInvalid,
        EditError::DuplicateAttachmentName => Msg::AttachmentNameDuplicate,
        EditError::AttachmentTooLarge => Msg::AttachmentTooLarge,
        EditError::CannotMoveRoot | EditError::CannotDeleteRoot => Msg::RootGroupFixed,
        EditError::MoveIntoItself => Msg::MoveIntoItself,
        EditError::NotInRecycleBin => Msg::NotInRecycleBin,
        EditError::EntryNotFound(_) | EditError::GroupNotFound(_) => Msg::Gone,
        EditError::ValueOutOfRange { .. } => Msg::HistoryLimitOutOfRange,
        other => Msg::Refused(other.to_string()),
    }
}

/// The part of the editor a refused edit belongs to.
pub(crate) fn edit_part(error: &EditError) -> EditorPart {
    match error {
        EditError::InvalidText { field } => match *field {
            "Title" => EditorPart::Title,
            "UserName" => EditorPart::Username,
            "Password" => EditorPart::Password,
            "URL" => EditorPart::Url,
            "Notes" => EditorPart::Notes,
            "tag" => EditorPart::Tags,
            "TOTP" => EditorPart::Totp,
            _ => EditorPart::General,
        },
        EditError::EmptyTag | EditError::TagWithSeparator => EditorPart::Tags,
        EditError::InvalidTimestamp => EditorPart::Expiry,
        EditError::InvalidIconData
        | EditError::IconTooLarge
        | EditError::InvalidStandardIcon(_) => EditorPart::Icon,
        _ => EditorPart::General,
    }
}

/// The message for a TOTP that cannot be set.
pub(crate) fn totp_error_msg(error: &TotpError) -> Msg {
    match error {
        TotpError::Edit(edit) => edit_msg(edit),
        TotpError::Invalid(inner) => totp_msg(inner),
        _ => Msg::NoTotp,
    }
}

/// The message for a TOTP configuration error.
pub(crate) fn totp_msg(error: &totp::Error) -> Msg {
    Msg::TotpInvalid(error.to_string())
}

/// The message for a platform service that failed.
pub(crate) fn platform_msg(error: &PlatformError) -> Msg {
    match error.kind {
        PlatformErrorKind::NoTarget => Msg::TypeNoTarget,
        PlatformErrorKind::KeysHeld => Msg::TypeKeysHeld,
        PlatformErrorKind::TargetElevated | PlatformErrorKind::PermissionNeeded => {
            Msg::TypeTargetElevated
        }
        PlatformErrorKind::Unavailable
        | PlatformErrorKind::Failed
        | PlatformErrorKind::AlreadyInUse => Msg::DeliverFailed(error.detail.clone()),
    }
}

fn io_msg(error: &io::Error, other: fn(String) -> Msg) -> Msg {
    if error.kind() == io::ErrorKind::NotFound {
        Msg::DatabaseMissing
    } else {
        other(error.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_key_file_has_its_own_message() {
        let error = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(key_file_read_msg(&error), Msg::KeyFileMissing);
    }

    #[test]
    fn a_refused_key_file_has_its_own_message() {
        let error = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(key_file_read_msg(&error), Msg::KeyFileAccessDenied);
    }

    #[test]
    fn any_other_key_file_error_keeps_the_generic_message_with_the_reason() {
        let error = io::Error::other("disk on fire");
        assert_eq!(
            key_file_read_msg(&error),
            Msg::KeyFileUnreadable(error.to_string())
        );
    }
}
