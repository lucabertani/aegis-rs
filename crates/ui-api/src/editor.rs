//! Entry editor, with its TOTP section and the password generator.
//!
//! The draft lives in the app, not in the GUI: every change the user makes is sent as an
//! [`EditorAction`](crate::EditorAction) and the app sends the updated editor back. So a GUI
//! torn down while the editor is open (V2) shows the same draft when rebuilt, and the app
//! knows at any time whether there are unsaved changes.

use std::sync::Arc;

use crate::{
    AttachmentId, AttachmentRow, Bounds, CivilDateTime, EntryId, FieldId, GroupId, HistoryRow,
    IconRef, PasskeyRow, SecretState, Strength, TotpStatus, UrlRow, VersionId,
};

/// What the editor is editing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EditorTarget {
    /// A new entry, to be created in this group.
    New {
        /// The group of the new entry.
        group: GroupId,
    },
    /// An existing entry.
    Existing(EntryId),
}

/// The entry editor.
#[derive(Debug, Clone, PartialEq)]
pub struct EntryEditor {
    /// What is being edited.
    pub target: EditorTarget,
    /// Path of the entry's group, for display.
    pub group_path: String,
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// URL.
    pub url: String,
    /// The other URLs of the entry (the "additional URLs" KeePassXC keeps in `KP2A_URL*`
    /// fields), in order; none is empty text the user has not typed yet, except the one just
    /// added.
    pub other_urls: Vec<UrlRow>,
    /// Notes.
    pub notes: String,
    /// The password, without its value (revealed on request, typed by the user, or set by the
    /// generator).
    pub password: SecretState,
    /// Strength of the password in the draft.
    pub password_strength: Option<Strength>,
    /// Tags of the draft, sorted.
    pub tags: Vec<String>,
    /// Every tag of the database, for completion.
    pub known_tags: Arc<[String]>,
    /// Expiry; `None` when the entry does not expire.
    pub expiry: Option<CivilDateTime>,
    /// Icon (`None`: the default icon).
    pub icon: Option<IconRef>,
    /// Custom fields, TOTP fields, passkey fields and the other URLs excluded (D37).
    pub fields: Vec<EditorField>,
    /// Attachments.
    pub attachments: Vec<AttachmentRow>,
    /// History versions, oldest first (empty for a new entry).
    pub history: Vec<HistoryRow>,
    /// TOTP section.
    pub totp: TotpEditor,
    /// Passkeys (Phase 7; empty until then).
    pub passkeys: Vec<PasskeyRow>,
    /// The password generator, when open.
    pub generator: Option<GeneratorPanel>,
    /// Problems to show next to the fields, translated (e.g. a duplicate field name).
    pub errors: Vec<FieldError>,
    /// The draft differs from the saved entry.
    pub dirty: bool,
}

/// A custom field in the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditorField {
    /// The field.
    pub id: FieldId,
    /// Name.
    pub name: String,
    /// The value is protected.
    pub protected: bool,
    /// The value when not protected; `None` when protected (see `secret`).
    pub value: Option<String>,
    /// State of a protected value; meaningless when not protected.
    pub secret: SecretState,
}

/// The TOTP section of the editor (D37: TOTP fields are edited only here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TotpEditor {
    /// Current state of the draft's TOTP.
    pub status: TotpStatus,
    /// Settings of the draft's TOTP, when configured.
    pub params: Option<TotpParams>,
    /// The secret, without its value.
    pub secret: SecretState,
    /// Accepted number of digits.
    pub digits: Bounds,
    /// Accepted period in seconds.
    pub period: Bounds,
}

/// TOTP settings other than the secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TotpParams {
    /// HMAC algorithm.
    pub algorithm: TotpAlgorithm,
    /// Number of digits (characters, for Steam).
    pub digits: u8,
    /// Period in seconds.
    pub period: u32,
    /// Steam Guard codes instead of digits.
    pub steam: bool,
}

/// TOTP HMAC algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpAlgorithm {
    /// SHA-1 (default).
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// The password generator panel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratorPanel {
    /// Current options.
    pub options: GeneratorOptions,
    /// Accepted length.
    pub length: Bounds,
    /// Strength of the generated password.
    pub strength: Option<Strength>,
    /// A generated password is ready; its text arrives as
    /// [`Transient::Reveal`](crate::Transient::Reveal) for
    /// [`RevealTarget::GeneratorPreview`](crate::RevealTarget::GeneratorPreview).
    pub has_preview: bool,
    /// Why no password can be generated with these options, translated.
    pub error: Option<String>,
}

/// Options of the password generator (those of the core's `pwgen`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GeneratorOptions {
    /// Number of characters.
    pub length: u32,
    /// Lowercase letters.
    pub lowercase: bool,
    /// Uppercase letters.
    pub uppercase: bool,
    /// Digits.
    pub digits: bool,
    /// Punctuation.
    pub symbols: bool,
    /// Leave out characters that look alike.
    pub exclude_ambiguous: bool,
    /// At least one character of each chosen class.
    pub require_each_class: bool,
}

/// A part of the editor a message refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EditorPart {
    /// Title.
    Title,
    /// User name.
    Username,
    /// Password.
    Password,
    /// URL.
    Url,
    /// Notes.
    Notes,
    /// Tags.
    Tags,
    /// Expiry.
    Expiry,
    /// Icon.
    Icon,
    /// A custom field.
    Field(FieldId),
    /// An attachment.
    Attachment(AttachmentId),
    /// The TOTP section.
    Totp,
    /// A history version.
    Version(VersionId),
    /// The editor as a whole.
    General,
}

/// A problem shown next to a part of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Where to show it.
    pub part: EditorPart,
    /// Translated message.
    pub message: String,
}
