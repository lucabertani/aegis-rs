//! The passkey of an entry: the fields KeePassXC 2.8.0 stores it in, read and written so that
//! the two programs use each other's passkeys.
//!
//! The format, read in KeePassXC's sources (tag 2.8.0, identical on `develop` as of 2026-11:
//! `src/core/EntryAttributes.cpp`, `BrowserService::addPasskeyToEntry` /
//! `addPasskeyToGroup` / `showPasskeysAuthenticationPrompt`, `PasskeyUtils::getCredentialIdFromEntry`
//! / `getUsernameFromEntry`, `BrowserMessageBuilder::getBase64FromArray`,
//! `BrowserPasskeys::buildCredentialPrivateKey` / `buildSignature`):
//!
//! | Field | Protected | Content |
//! |---|---|---|
//! | `KPEX_PASSKEY_USERNAME` | no | `user.name` of the registration |
//! | `KPEX_PASSKEY_CREDENTIAL_ID` | yes | the credential ID, base64url without padding |
//! | `KPEX_PASSKEY_PRIVATE_KEY_PEM` | yes | the private key, PKCS#8 in PEM (`-----BEGIN PRIVATE KEY-----`) |
//! | `KPEX_PASSKEY_RELYING_PARTY` | no | the relying party ID (`rp.id`, e.g. `example.com`) |
//! | `KPEX_PASSKEY_USER_HANDLE` | yes | `user.id`, base64url without padding |
//! | `KPEX_PASSKEY_FLAG_BE` | no | `1` (backup eligible) |
//! | `KPEX_PASSKEY_FLAG_BS` | no | `1` (backup state) |
//!
//! plus the tag `Passkey` (KeePassXC translates it into the language of its interface: the
//! caller passes the text). A new passkey entry made by KeePassXC also has the title
//! "`<rp name> (Passkey)`", the user name, the page's origin as URL, standard icon 13 and no
//! history; [`Vault::create_passkey_entry`] does the same with the title the caller gives.
//!
//! Reading, as KeePassXC reads: an entry has a passkey when any field name starts with
//! `KPEX_PASSKEY`; the credential ID is `KPEX_PASSKEY_GENERATED_USER_ID` when that field exists
//! (older KeePassXC versions), `KPEX_PASSKEY_CREDENTIAL_ID` otherwise; the user name is
//! `KPXC_PASSKEY_USERNAME` when it exists, `KPEX_PASSKEY_USERNAME` otherwise; BE and BS are true
//! when their field is `1` or `true`, and false when the field is missing (older KeePassXC
//! versions registered passkeys with BE=0 and BS=0 and did not write these fields; strict relying
//! parties like GitHub reject assertions where BE changes from registration).
//!
//! Writing a passkey on an entry that has one replaces it whole: every `KPEX_PASSKEY*` field
//! and `KPXC_PASSKEY_USERNAME` are removed first (KeePassXC overwrites the seven fields above and
//! leaves the older ones, which then win when reading: a difference on purpose). Like every
//! change of an entry, it goes to the history; the PEM that is replaced is wiped from the live
//! entry (the history keeps it until it is cleared, protected as in the file).

use keepass::db::{self as kp, Value};
use zeroize::Zeroize;

use super::{
    EntryFields, EntryId, GroupId, Vault,
    custom::{clean_tag, utf16_cmp},
    edit::{EditError, check_text, value},
};
use crate::passkey::{self, AuthenticatorOptions, PasskeyKey};

/// What every passkey field name starts with (KeePassXC's `EntryAttributes::PasskeyAttribute`).
pub const PASSKEY_FIELD_PREFIX: &str = "KPEX_PASSKEY";
const USERNAME: &str = "KPEX_PASSKEY_USERNAME";
const CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
const USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const FLAG_BE: &str = "KPEX_PASSKEY_FLAG_BE";
const FLAG_BS: &str = "KPEX_PASSKEY_FLAG_BS";
/// The credential ID of passkeys written by older KeePassXC versions; wins over `CREDENTIAL_ID`.
const GENERATED_USER_ID: &str = "KPEX_PASSKEY_GENERATED_USER_ID";
/// The user name of passkeys written by older KeePassXC versions; wins over `USERNAME`.
const LEGACY_USERNAME: &str = "KPXC_PASSKEY_USERNAME";

/// The standard icon KeePassXC gives a new passkey entry.
pub const PASSKEY_ICON: usize = 13;
/// The tag KeePassXC adds, in English (its interface translates it).
pub const DEFAULT_PASSKEY_TAG: &str = "Passkey";

/// Why the passkey of an entry cannot be read or set.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyError {
    /// The entry has no passkey field.
    NotSet,
    /// The entry has passkey fields, but not this one (or it is empty).
    Missing(&'static str),
    /// A field cannot be used (a private key that is not a P-256 PKCS#8 PEM, a credential ID
    /// that is not base64url), or a value given is refused.
    Invalid(passkey::Error),
    /// The change of the entry itself was refused.
    Edit(EditError),
}

impl std::fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotSet => f.write_str("the entry has no passkey"),
            Self::Missing(field) => write!(f, "the passkey has no {field}"),
            Self::Invalid(error) => write!(f, "invalid passkey: {error}"),
            Self::Edit(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for PasskeyError {}

impl From<passkey::Error> for PasskeyError {
    fn from(error: passkey::Error) -> Self {
        Self::Invalid(error)
    }
}

impl From<EditError> for PasskeyError {
    fn from(error: EditError) -> Self {
        Self::Edit(error)
    }
}

/// What a stored passkey says, without its private key ([`EntryView::passkey_key`](super::EntryView::passkey_key)
/// reads that). The credential ID and the user handle are protected in the file because
/// KeePassXC marks them so, but they are not secret (the relying party has both).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyInfo {
    /// The relying party ID.
    pub relying_party: String,
    /// The user name of the account (`user.name`); empty when the entry has none.
    pub username: String,
    /// The credential ID as stored: base64url.
    pub credential_id: String,
    /// The user handle (`user.id`) as stored, base64url; `None` when the entry has none.
    pub user_handle: Option<String>,
    /// The BE flag to send.
    pub backup_eligible: bool,
    /// The BS flag to send.
    pub backup_state: bool,
}

impl PasskeyInfo {
    /// The credential ID's bytes.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Invalid`] when it is not base64url.
    pub fn credential_id_bytes(&self) -> Result<Vec<u8>, PasskeyError> {
        Ok(passkey::base64url_decode(&self.credential_id)?)
    }

    /// The options of an assertion with this passkey: its BE and BS flags, user verified,
    /// counter 0 (as KeePassXC).
    pub fn assertion_options(&self) -> AuthenticatorOptions {
        AuthenticatorOptions {
            backup_eligible: self.backup_eligible,
            backup_state: self.backup_state,
            ..AuthenticatorOptions::default()
        }
    }
}

/// A passkey to store (the result of a registration plus what the page said of the user).
#[derive(Debug, Clone, Copy)]
pub struct NewPasskey<'a> {
    /// The relying party ID.
    pub relying_party: &'a str,
    /// `user.name`.
    pub username: &'a str,
    /// The credential ID.
    pub credential_id: &'a [u8],
    /// `user.id`.
    pub user_handle: &'a [u8],
    /// The private key.
    pub key: &'a PasskeyKey,
}

/// The text of the field `name`, `None` when absent.
fn text<'e>(entry: &'e kp::Entry, name: &str) -> Option<&'e str> {
    entry.fields.get(name).map(|value| value.get().as_str())
}

/// True when the entry has any passkey field (KeePassXC's `EntryAttributes::hasPasskey`).
pub(super) fn has(entry: &kp::Entry) -> bool {
    entry
        .fields
        .keys()
        .any(|name| name.starts_with(PASSKEY_FIELD_PREFIX))
}

/// A flag field: true when `1` or `true`, false otherwise (including when missing, for passkeys
/// registered by older KeePassXC versions with BE=0 and BS=0).
fn flag(entry: &kp::Entry, name: &str) -> bool {
    text(entry, name).is_some_and(|value| value == "1" || value == "true")
}

/// The passkey of an entry (or of a history version), by KeePassXC's rules.
pub(super) fn read(entry: &kp::Entry) -> Result<PasskeyInfo, PasskeyError> {
    if !has(entry) {
        return Err(PasskeyError::NotSet);
    }
    let required = |name: &'static str| {
        text(entry, name)
            .filter(|value| !value.is_empty())
            .ok_or(PasskeyError::Missing(name))
    };
    let relying_party = required(RELYING_PARTY)?.to_owned();
    let credential_id = if entry.fields.contains_key(GENERATED_USER_ID) {
        required(GENERATED_USER_ID)?
    } else {
        required(CREDENTIAL_ID)?
    }
    .to_owned();
    required(PRIVATE_KEY_PEM)?;
    let username = text(entry, LEGACY_USERNAME)
        .or_else(|| text(entry, USERNAME))
        .unwrap_or("")
        .to_owned();
    Ok(PasskeyInfo {
        relying_party,
        username,
        credential_id,
        user_handle: text(entry, USER_HANDLE).map(str::to_owned),
        backup_eligible: flag(entry, FLAG_BE),
        backup_state: flag(entry, FLAG_BS),
    })
}

/// The private key of an entry's passkey.
pub(super) fn read_key(entry: &kp::Entry) -> Result<PasskeyKey, PasskeyError> {
    if !has(entry) {
        return Err(PasskeyError::NotSet);
    }
    let pem = text(entry, PRIVATE_KEY_PEM)
        .filter(|value| !value.is_empty())
        .ok_or(PasskeyError::Missing(PRIVATE_KEY_PEM))?;
    Ok(PasskeyKey::from_pkcs8_pem(pem)?)
}

/// True for the fields a passkey is made of, including the older ones.
pub(super) fn is_passkey_field(name: &str) -> bool {
    name.starts_with(PASSKEY_FIELD_PREFIX) || name == LEGACY_USERNAME
}

/// Removes every passkey field of the entry, wiping the unprotected texts (a protected value is
/// wiped when dropped).
fn remove_fields(entry: &mut kp::Entry) {
    let names: Vec<String> = entry
        .fields
        .keys()
        .filter(|name| is_passkey_field(name))
        .map(str::to_owned)
        .collect();
    for name in names {
        if let Some(Value::Unprotected(mut old)) = entry.fields.shift_remove(&name) {
            old.zeroize();
        }
    }
}

/// The seven fields of a passkey, in the order KeePassXC sets them, checked.
struct Fields {
    values: [(&'static str, String, bool); 7],
    pem: zeroize::Zeroizing<String>,
}

impl Fields {
    fn new(passkey: &NewPasskey<'_>) -> Result<Self, PasskeyError> {
        if passkey.relying_party.is_empty() {
            return Err(passkey::Error::InvalidRpId.into());
        }
        if passkey.credential_id.is_empty()
            || passkey.credential_id.len() > passkey::MAX_CREDENTIAL_ID_LEN
        {
            return Err(passkey::Error::InvalidCredentialId.into());
        }
        check_text("passkey relying party", passkey.relying_party)?;
        check_text("passkey user name", passkey.username)?;
        Ok(Self {
            values: [
                (USERNAME, passkey.username.to_owned(), false),
                (
                    CREDENTIAL_ID,
                    passkey::base64url_encode(passkey.credential_id),
                    true,
                ),
                // the PEM goes in below, from the wiped buffer
                (PRIVATE_KEY_PEM, String::new(), true),
                (RELYING_PARTY, passkey.relying_party.to_owned(), false),
                (
                    USER_HANDLE,
                    passkey::base64url_encode(passkey.user_handle),
                    true,
                ),
                (FLAG_BE, "1".to_owned(), false),
                (FLAG_BS, "1".to_owned(), false),
            ],
            pem: passkey.key.to_pkcs8_pem(),
        })
    }

    /// Writes the fields into the entry (after removing the passkey it had) and adds the tag.
    fn apply(&self, entry: &mut kp::Entry, tags: Option<Vec<String>>) {
        remove_fields(entry);
        for (name, text, protected) in &self.values {
            let stored = if *name == PRIVATE_KEY_PEM {
                value(self.pem.as_str(), *protected)
            } else {
                value(text, *protected)
            };
            entry.fields.insert((*name).to_owned(), stored);
        }
        if let Some(tags) = tags {
            entry.tags = tags.into();
        }
    }
}

/// The tags of `entry` with `tag` added (sorted as the tag functions keep them); `None` when it
/// has it already.
fn with_tag(entry: &kp::Entry, tag: &str) -> Result<Option<Vec<String>>, EditError> {
    let tag = clean_tag(tag)?;
    if entry.tags.contains(&tag) {
        return Ok(None);
    }
    let mut tags = entry.tags.to_vec();
    tags.push(tag);
    tags.sort_by(|a, b| utf16_cmp(a, b));
    Ok(Some(tags))
}

impl Vault {
    /// Stores a passkey in an entry, in KeePassXC's fields (see the notes at the top of this
    /// module), replacing the one it has, and adds `tag` to its tags (KeePassXC adds "Passkey" in
    /// the language of its interface, [`DEFAULT_PASSKEY_TAG`] in English). The other fields of the
    /// entry do not change. A change of the entry: it goes to the history.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::Invalid`] for an empty relying party or a credential ID that is empty or
    /// longer than 1023 bytes; [`PasskeyError::Edit`] with [`EditError::EntryNotFound`], a text the
    /// file cannot hold, or a tag that is refused.
    pub fn set_passkey(
        &mut self,
        entry: EntryId,
        passkey: &NewPasskey<'_>,
        tag: &str,
    ) -> Result<(), PasskeyError> {
        let fields = Fields::new(passkey)?;
        let tags = with_tag(self.entry_of(entry)?, tag)?;
        self.change_entry(entry, |tracked| fields.apply(tracked, tags))?;
        Ok(())
    }

    /// Creates an entry for a new passkey in `group`, as KeePassXC does: `title` (KeePassXC
    /// writes "`<rp name> (Passkey)`"), the passkey's user name as user name, `url` (KeePassXC: the
    /// origin of the page), no password, standard icon [`PASSKEY_ICON`], the passkey fields, `tag`,
    /// and no history version.
    ///
    /// # Errors
    ///
    /// As [`set_passkey`](Self::set_passkey), and [`EditError::GroupNotFound`].
    pub fn create_passkey_entry(
        &mut self,
        group: GroupId,
        title: &str,
        url: &str,
        passkey: &NewPasskey<'_>,
        tag: &str,
    ) -> Result<EntryId, PasskeyError> {
        let fields = Fields::new(passkey)?;
        let tag = clean_tag(tag)?;
        check_text("title", title)?;
        check_text("url", url)?;
        let id = self.create_entry(
            group,
            &EntryFields::new()
                .title(title)
                .username(passkey.username)
                .url(url),
        )?;
        let key = self.entry_key(id)?;
        if let Some(mut created) = self.db.entry_mut(key) {
            created.set_icon_builtin(PASSKEY_ICON);
            fields.apply(&mut created, Some(vec![tag]));
        }
        Ok(id)
    }

    /// Removes the passkey of an entry: every `KPEX_PASSKEY*` field and `KPXC_PASSKEY_USERNAME`
    /// (KeePassXC's "remove passkey" removes the `KPEX_PASSKEY*` ones), and the
    /// [`DEFAULT_PASSKEY_TAG`] tag Aegis adds on creation (the other tags and the title stay), all
    /// in one change of the entry. Returns whether the entry had any passkey field.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`].
    pub fn remove_passkey(&mut self, entry: EntryId) -> Result<bool, EditError> {
        if !self.entry_of(entry)?.fields.keys().any(is_passkey_field) {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| {
            remove_fields(tracked);
            if tracked.tags.iter().any(|tag| tag == DEFAULT_PASSKEY_TAG) {
                let kept: Vec<String> = tracked
                    .tags
                    .iter()
                    .filter(|tag| *tag != DEFAULT_PASSKEY_TAG)
                    .map(str::to_owned)
                    .collect();
                tracked.tags = kept.into();
            }
        })?;
        Ok(true)
    }

    /// The entries outside the recycle bin with a passkey for `rp_id` (the relying party field
    /// equal to it, as KeePassXC compares it), in the order of the database.
    pub fn passkey_entries(&self, rp_id: &str) -> Vec<EntryId> {
        self.entries()
            .filter(|entry| !entry.in_recycle_bin())
            .filter(|entry| {
                entry
                    .passkey()
                    .is_ok_and(|found| found.relying_party == rp_id)
            })
            .map(|entry| entry.id())
            .collect()
    }
}
