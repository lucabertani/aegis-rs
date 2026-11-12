//! The TOTP of an entry: reading it, setting it, replacing it, removing it.
//!
//! The format on file and the rules for reading it are KeePassXC 2.8.0's (`Entry::updateTotp`,
//! `Entry::setTotp`, `Totp::parseSettings` and `Totp::writeSettings`, read from its sources;
//! the codes are compared with `keepassxc-cli show -t` by the tests):
//!
//! - **Reading**, in this order, the first field that exists decides: `TOTP Settings` (read
//!   together with `TOTP Seed`: an `otpauth://` URI, the `key=...&step=...&size=...` text of the
//!   KeeOtp plug-in, or the legacy `step;digits` next to the secret in `TOTP Seed`), then `otp`
//!   (an `otpauth://` URI or the KeeOtp text), then the KeePass 2 plug-in's `TimeOtp-Secret-Base32`
//!   with `TimeOtp-Algorithm`, `TimeOtp-Length` and `TimeOtp-Period`. A `TOTP Seed` without
//!   `TOTP Settings` is not read. Names are compared exactly.
//! - **Writing** (KeePassXC's setup dialog on an entry without TOTP): one field `otp`, protected,
//!   holding an `otpauth://totp/Title:UserName?secret=...&period=...&digits=...&issuer=Title` URI
//!   ([`TotpConfig::to_stored_uri`]); the three fields `otp`, `TOTP Seed` and `TOTP Settings` are
//!   removed first. A URI that is set unchanged is kept byte for byte (surrounding white space
//!   apart: KeePassXC does not read a value that starts with white space).
//!
//! Differences from KeePassXC, all of them on purpose and reported to the user: Aegis always
//! writes the `otp` form (KeePassXC keeps a legacy or KeeOtp entry in its old form when its
//! settings are replaced with the default ones); setting or removing the TOTP also removes the
//! KeePass 2 plug-in's four `TimeOtp-*` fields (KeePassXC leaves them, so a TOTP it "removed" can
//! come back from them); a field with something in it that KeePassXC would ignore is an
//! [`TotpError::Invalid`] here, not "no TOTP".
//!
//! Like every change of an entry, a real change stores the previous state in the history, sets
//! the modification and access times and marks the vault as modified; a call that would change
//! nothing returns `false`; a refused one changes nothing. The secret that is replaced or removed
//! is wiped from the live entry (the history keeps the entry as it was, until it is cleared).

use std::fmt;

use keepass::db::{self as kp, Value, fields};
use zeroize::Zeroize;

use super::{
    EntryId, Timestamp, Vault,
    edit::{EditError, check_text, value},
};
use crate::totp::{self, TotpConfig};

/// The legacy field with the secret (protected, written by old KeePassXC).
const SEED: &str = "TOTP Seed";
/// The legacy field with `step;digits` (or the KeeOtp text).
const SETTINGS: &str = "TOTP Settings";
/// The KeePass 2 plug-in's fields.
const KP2_SECRET: &str = "TimeOtp-Secret-Base32";
const KP2_ALGORITHM: &str = "TimeOtp-Algorithm";
const KP2_LENGTH: &str = "TimeOtp-Length";
const KP2_PERIOD: &str = "TimeOtp-Period";
/// Every field that can hold a TOTP; setting or removing the TOTP clears them all.
const TOTP_FIELDS: [&str; 7] = [
    fields::OTP,
    SEED,
    SETTINGS,
    KP2_SECRET,
    KP2_ALGORITHM,
    KP2_LENGTH,
    KP2_PERIOD,
];

/// Why the TOTP of an entry cannot be read or set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpError {
    /// The entry has no TOTP: none of the fields that hold one exists, or they are empty.
    NotSet,
    /// A TOTP field is there but cannot be used (reading), or the TOTP given is refused
    /// (setting). The interface shows "invalid TOTP" instead of a code.
    Invalid(totp::Error),
    /// The change of the entry itself was refused (no such entry, text the file cannot hold).
    Edit(EditError),
}

impl fmt::Display for TotpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSet => f.write_str("the entry has no TOTP"),
            Self::Invalid(error) => write!(f, "invalid TOTP: {error}"),
            Self::Edit(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TotpError {}

impl From<totp::Error> for TotpError {
    fn from(error: totp::Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<EditError> for TotpError {
    fn from(error: EditError) -> Self {
        Self::Edit(error)
    }
}

/// The code of an entry's TOTP at one instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    /// The code for the period that contains the instant.
    pub code: String,
    /// The code for the period after it.
    pub next_code: String,
    /// Seconds until `code` expires, from 1 to `period`.
    pub seconds_remaining: u32,
    /// The length of a period in seconds.
    pub period: u32,
}

/// The text of the field `name`, empty when absent.
fn text<'e>(entry: &'e kp::Entry, name: &str) -> &'e str {
    entry
        .fields
        .get(name)
        .map_or("", |value| value.get().as_str())
}

/// The TOTP of an entry (or of a history version), by KeePassXC's rules.
pub(super) fn read(entry: &kp::Entry) -> Result<TotpConfig, TotpError> {
    let found = if entry.fields.contains_key(SETTINGS) {
        TotpConfig::parse_keepassxc_settings(text(entry, SETTINGS), text(entry, SEED))
    } else if entry.fields.contains_key(fields::OTP) {
        TotpConfig::parse_keepassxc_settings(text(entry, fields::OTP), "")
    } else if entry.fields.contains_key(KP2_SECRET) {
        TotpConfig::from_keepass2_fields(
            text(entry, KP2_SECRET),
            text(entry, KP2_ALGORITHM),
            text(entry, KP2_LENGTH),
            text(entry, KP2_PERIOD),
        )
    } else {
        Ok(None)
    };
    found?.ok_or(TotpError::NotSet)
}

/// The code of `config` at `now`; a time before the epoch is [`totp::Error::Clock`].
pub(super) fn code_at(config: &TotpConfig, now: Timestamp) -> Result<TotpCode, TotpError> {
    let seconds = u64::try_from(now.unix_seconds()).map_err(|_| totp::Error::Clock)?;
    Ok(TotpCode {
        code: config.code_at(seconds),
        next_code: config.next_code_at(seconds),
        seconds_remaining: config.seconds_remaining(seconds),
        period: config.period(),
    })
}

/// Removes `name` from the entry, wiping its text when the file holds it unprotected (a
/// protected value is wiped when dropped).
fn wipe_field(entry: &mut kp::EntryTrack<'_>, name: &str) {
    if let Some(Value::Unprotected(mut old)) = entry.fields.shift_remove(name) {
        old.zeroize();
    }
}

impl Vault {
    /// Sets the TOTP of an entry from `config`, replacing the one it has (in any of the forms
    /// the file can hold, see the notes at the top of this module). A configuration that was parsed
    /// from a URI and not modified is stored as that URI; otherwise the entry's title and user
    /// name are used for the label and issuer that the configuration lacks. Returns whether
    /// anything changed (the same TOTP, stored the same way, changes nothing).
    ///
    /// # Errors
    ///
    /// [`TotpError::Edit`] with [`EditError::EntryNotFound`], or [`EditError::InvalidText`] for a
    /// URI or a title the file cannot hold.
    pub fn set_totp(&mut self, entry: EntryId, config: &TotpConfig) -> Result<bool, TotpError> {
        let view = self.entry_of(entry)?;
        let stored = config.to_stored_uri(text(view, fields::TITLE), text(view, fields::USERNAME));
        // KeePassXC does not read a value that starts with white space
        let stored = stored.trim();
        check_text("TOTP", stored)?;
        let only_otp_with_this_value = view
            .fields
            .get(fields::OTP)
            .is_some_and(|field| field.is_protected() && field.get().as_str() == stored)
            && TOTP_FIELDS[1..]
                .iter()
                .all(|name| !view.fields.contains_key(*name));
        if only_otp_with_this_value {
            return Ok(false);
        }
        let new_value = value(stored, true);
        self.change_entry(entry, |tracked| {
            for name in &TOTP_FIELDS[1..] {
                wipe_field(tracked, name);
            }
            match tracked.fields.get_mut(fields::OTP) {
                Some(slot) => {
                    // an unprotected value that is replaced is wiped, a protected one by its drop
                    if let Value::Unprotected(mut old) = std::mem::replace(slot, new_value) {
                        old.zeroize();
                    }
                }
                None => {
                    tracked.fields.insert(fields::OTP.to_owned(), new_value);
                }
            }
        })?;
        Ok(true)
    }

    /// Sets the TOTP of an entry from text: an `otpauth://totp/...` URI, or a bare base32
    /// secret (see [`TotpConfig::parse`]); see [`set_totp`](Self::set_totp).
    ///
    /// # Errors
    ///
    /// [`TotpError::Invalid`] when the text is not a usable TOTP, then as
    /// [`set_totp`](Self::set_totp).
    pub fn set_totp_from_text(&mut self, entry: EntryId, input: &str) -> Result<bool, TotpError> {
        self.entry_of(entry)?;
        let config = TotpConfig::parse(input)?;
        self.set_totp(entry, &config)
    }

    /// Removes the TOTP of an entry: every field that can hold one (`otp`, `TOTP Seed`,
    /// `TOTP Settings` and the KeePass 2 plug-in's `TimeOtp-*` fields). Returns whether the entry
    /// had any of them.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`].
    pub fn remove_totp(&mut self, entry: EntryId) -> Result<bool, EditError> {
        let view = self.entry_of(entry)?;
        if !TOTP_FIELDS
            .iter()
            .any(|name| view.fields.contains_key(*name))
        {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| {
            for name in &TOTP_FIELDS {
                wipe_field(tracked, name);
            }
        })?;
        Ok(true)
    }
}
