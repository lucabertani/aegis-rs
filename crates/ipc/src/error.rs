//! Errors of the protocol layer and the error codes carried on the wire.

use std::fmt;

/// An error code sent to the peer, in an `error` envelope or in an `error` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// The bytes are not a valid message (bad JSON, missing or ill-typed field, bad base64...).
    Malformed,
    /// The frame or the message is larger than the protocol allows.
    TooLarge,
    /// No protocol version in common, or a message tagged with a version other than the
    /// negotiated one.
    UnsupportedVersion,
    /// The message type is unknown (or reserved and not implemented yet, see `NotImplemented`).
    UnknownType,
    /// The message is valid but not allowed at this point of the handshake.
    UnexpectedMessage,
    /// The pairing is unknown: the browser must ask for association again.
    NotAssociated,
    /// A proof or an authentication tag did not verify.
    AuthFailed,
    /// A sealed message arrived out of order or twice.
    BadSequence,
    /// The user refused: the association, or a passkey registration or use.
    Denied,
    /// The database is locked; the extension may send `unlock` (D23).
    Locked,
    /// The entry does not exist (or is in the recycle bin).
    NotFound,
    /// The entry exists but does not match the page URL (D20): the app never hands out
    /// credentials for another site. For a passkey: the page's origin cannot use this relying
    /// party ID (or is not a secure origin).
    UrlMismatch,
    /// The entry has no TOTP.
    NoTotp,
    /// Known but not implemented in this version.
    NotImplemented,
    /// The app cannot answer now (another association dialog is open, for example).
    Busy,
    /// Anything else on the app side.
    Internal,
    /// Passkey: the operation is not allowed (WebAuthn `NotAllowedError`), for example user
    /// verification is required and was not performed.
    NotAllowed,
    /// Passkey: the app has no passkey for this relying party that the page accepts.
    NoCredentials,
    /// Passkey: none of the algorithms the page accepts is supported (only ES256 is).
    NotSupported,
    /// Passkey: the account already has a passkey listed in `exclude` (WebAuthn
    /// `InvalidStateError`).
    Excluded,
    /// The app is not running (or its pipe does not answer). Sent by `nm-host`, never by the
    /// app: the bridge answers each browser message with it until the app is reachable (D94/390).
    AppUnavailable,
}

impl ErrorCode {
    /// Every code, for tests and documentation.
    pub const ALL: [ErrorCode; 21] = [
        Self::Malformed,
        Self::TooLarge,
        Self::UnsupportedVersion,
        Self::UnknownType,
        Self::UnexpectedMessage,
        Self::NotAssociated,
        Self::AuthFailed,
        Self::BadSequence,
        Self::Denied,
        Self::Locked,
        Self::NotFound,
        Self::UrlMismatch,
        Self::NoTotp,
        Self::NotImplemented,
        Self::Busy,
        Self::Internal,
        Self::NotAllowed,
        Self::NoCredentials,
        Self::NotSupported,
        Self::Excluded,
        Self::AppUnavailable,
    ];

    /// The name on the wire.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::UnsupportedVersion => "unsupported_version",
            Self::UnknownType => "unknown_type",
            Self::UnexpectedMessage => "unexpected_message",
            Self::NotAssociated => "not_associated",
            Self::AuthFailed => "auth_failed",
            Self::BadSequence => "bad_sequence",
            Self::Denied => "denied",
            Self::Locked => "locked",
            Self::NotFound => "not_found",
            Self::UrlMismatch => "url_mismatch",
            Self::NoTotp => "no_totp",
            Self::NotImplemented => "not_implemented",
            Self::Busy => "busy",
            Self::Internal => "internal",
            Self::NotAllowed => "not_allowed",
            Self::NoCredentials => "no_credentials",
            Self::NotSupported => "not_supported",
            Self::Excluded => "excluded",
            Self::AppUnavailable => "app_unavailable",
        }
    }

    /// Reads a wire name. A code this build does not know becomes [`ErrorCode::Internal`], so a
    /// newer peer cannot make an older one fail to decode an error.
    pub fn from_wire(name: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|code| code.as_str() == name)
            .unwrap_or(Self::Internal)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An error of this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Something to report to the peer with this code; the detail is for logs only and never
    /// contains message content.
    Protocol(ErrorCode, &'static str),
    /// The peer sent an `error` envelope or response with this code.
    Remote(ErrorCode),
    /// The operating system's random generator failed.
    Random,
    /// The session is closed (after an error, or before the handshake ended).
    Closed,
}

impl Error {
    /// Shorthand for a [`ErrorCode::Malformed`] protocol error.
    pub(crate) fn malformed(detail: &'static str) -> Self {
        Self::Protocol(ErrorCode::Malformed, detail)
    }

    /// The code to send to the peer for this error.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Protocol(code, _) | Self::Remote(code) => *code,
            Self::Random | Self::Closed => ErrorCode::Internal,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(code, detail) => write!(f, "{code}: {detail}"),
            Self::Remote(code) => write!(f, "the peer answered {code}"),
            Self::Random => f.write_str("the random number generator failed"),
            Self::Closed => f.write_str("the session is closed"),
        }
    }
}

impl std::error::Error for Error {}

/// Result of this crate.
pub type Result<T> = std::result::Result<T, Error>;
