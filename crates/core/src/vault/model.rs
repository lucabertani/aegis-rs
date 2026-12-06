//! Read-only views of an unlocked database: identifiers, groups, entries, metadata.
//!
//! Views borrow from the [`Vault`](super::Vault) and copy nothing but small plain values
//! (identifiers, timestamps, counts, flags). Text is returned as `&str` borrowed from the
//! in-memory database. Secret values are only reachable through the explicit accessors that
//! return a [`SecretString`].

use std::fmt;

use chrono::Datelike;
use keepass::{
    Database,
    db::{self as kp, fields},
};

use super::{PasskeyError, PasskeyInfo, SecretString, TotpCode, TotpError, otp, passkey};
use crate::passkey::PasskeyKey;
use crate::totp::TotpConfig;

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Builds the identifier from the 16 bytes of its UUID (RFC 4122 byte order, as
            /// KeePass stores it).
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The 16 bytes of the UUID.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }

            fn uuid(self) -> uuid::Uuid {
                uuid::Uuid::from_bytes(self.0)
            }
        }

        impl fmt::Display for $name {
            /// The hyphenated lowercase UUID, e.g. `00000000-0000-0000-0000-000000000001`.
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.uuid().hyphenated(), f)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self)
            }
        }
    };
}

uuid_id!(
    /// Stable identifier of a group: its UUID in the file.
    GroupId
);
uuid_id!(
    /// Stable identifier of an entry: its UUID in the file. History versions share the
    /// identifier of their entry.
    EntryId
);
uuid_id!(
    /// Identifier of a custom icon stored in the database: its UUID in the file.
    CustomIconId
);

impl GroupId {
    pub(crate) fn from_kp(id: kp::GroupId) -> Self {
        Self(id.uuid().into_bytes())
    }

    pub(crate) fn to_kp(self) -> kp::GroupId {
        kp::GroupId::from_uuid(self.uuid())
    }
}

impl EntryId {
    pub(crate) fn from_kp(id: kp::EntryId) -> Self {
        Self(id.uuid().into_bytes())
    }

    pub(crate) fn to_kp(self) -> kp::EntryId {
        kp::EntryId::from_uuid(self.uuid())
    }
}

/// The icon of a group or entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconRef {
    /// One of the standard KeePass icons, by index.
    Standard(usize),
    /// A custom icon stored in the database.
    Custom(CustomIconId),
}

impl IconRef {
    fn from_kp(icon: Option<&kp::Icon>) -> Option<Self> {
        Some(match icon? {
            kp::Icon::BuiltIn(index) => Self::Standard(*index),
            kp::Icon::Custom(id) => Self::Custom(CustomIconId(id.uuid().into_bytes())),
        })
    }
}

/// A point in time, in whole seconds since the Unix epoch, UTC (KDBX stores UTC with second
/// precision).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The time `seconds` after 1970-01-01T00:00:00Z.
    pub const fn from_unix_seconds(seconds: i64) -> Self {
        Self(seconds)
    }

    /// Seconds since 1970-01-01T00:00:00Z.
    pub const fn unix_seconds(self) -> i64 {
        self.0
    }

    fn from_kp(time: chrono::NaiveDateTime) -> Self {
        Self(time.and_utc().timestamp())
    }

    /// The backend's time for this instant; `None` outside the years 1 to 9999, which a KDBX
    /// file (and KeePassXC) can hold.
    pub(crate) fn to_kp(self) -> Option<chrono::NaiveDateTime> {
        let time = chrono::DateTime::from_timestamp(self.0, 0)?.naive_utc();
        (1..=9999).contains(&time.year()).then_some(time)
    }
}

/// Timestamps of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryTimes {
    /// Creation time.
    pub created: Option<Timestamp>,
    /// Last modification time.
    pub modified: Option<Timestamp>,
    /// Last access time.
    pub accessed: Option<Timestamp>,
    /// Last time the entry was moved to another group.
    pub location_changed: Option<Timestamp>,
    /// Expiry time; `None` when the entry does not expire (the file's `Expires` flag is off).
    pub expiry: Option<Timestamp>,
    /// How many times the entry has been used, as recorded in the file.
    pub usage_count: Option<usize>,
}

impl EntryTimes {
    fn from_kp(times: &kp::Times) -> Self {
        Self {
            created: times.creation.map(Timestamp::from_kp),
            modified: times.last_modification.map(Timestamp::from_kp),
            accessed: times.last_access.map(Timestamp::from_kp),
            location_changed: times.location_changed.map(Timestamp::from_kp),
            expiry: (times.expires == Some(true)).then(|| Timestamp::from_kp(times.expiry)),
            usage_count: times.usage_count,
        }
    }

    /// True when the entry expires and its expiry time is before `now` (KeePassXC's
    /// `Entry::isExpired`: strictly before). The caller supplies the instant: nothing here reads
    /// a clock. An entry that does not expire is never expired.
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.expiry.is_some_and(|expiry| expiry < now)
    }
}

/// A group of the database tree.
#[derive(Clone, Copy)]
pub struct GroupView<'a> {
    db: &'a Database,
    group: &'a kp::Group,
}

impl<'a> GroupView<'a> {
    pub(crate) fn new(db: &'a Database, group: &'a kp::Group) -> Self {
        Self { db, group }
    }

    /// The group's identifier.
    pub fn id(&self) -> GroupId {
        GroupId::from_kp(self.group.id())
    }

    /// The group's name.
    pub fn name(&self) -> &'a str {
        &self.group.name
    }

    /// The group's notes, if any.
    pub fn notes(&self) -> Option<&'a str> {
        self.group.notes.as_deref()
    }

    /// The parent group; `None` for the root group.
    pub fn parent(&self) -> Option<GroupId> {
        self.group.parent_id().map(GroupId::from_kp)
    }

    /// The group's icon; `None` when the file sets none (KeePass then shows the default folder).
    pub fn icon(&self) -> Option<IconRef> {
        IconRef::from_kp(self.group.icon())
    }

    /// The child groups, in file order.
    pub fn children(&self) -> impl Iterator<Item = GroupView<'a>> + use<'a> {
        let db = self.db;
        self.group
            .group_ids()
            .filter_map(move |id| db.get_group(id).map(|group| GroupView::new(db, group)))
    }

    /// The entries directly in this group, in file order.
    pub fn entries(&self) -> impl Iterator<Item = EntryView<'a>> + use<'a> {
        let db = self.db;
        self.group
            .entry_ids()
            .filter_map(move |id| db.get_entry(id).map(|entry| EntryView::new(db, entry)))
    }

    /// True when this group is the recycle bin or lies inside it.
    pub fn in_recycle_bin(&self) -> bool {
        in_recycle_bin(self.db, self.group.id())
    }

    /// The group this one was in before it was last moved, if that group still exists. KeePassXC
    /// records it (`PreviousParentGroup`, KDBX 4.1) whenever a group is moved; Aegis uses it to
    /// restore a group out of the recycle bin.
    pub fn previous_parent(&self) -> Option<GroupId> {
        self.db.group(self.group.id()).and_then(|group| {
            group
                .previous_parent()
                .map(|prev| GroupId::from_kp(prev.id()))
        })
    }

    /// Whether searching includes this group's entries, as KeePassXC resolves it
    /// (`Group::resolveSearchingEnabled`): the group's own `EnableSearching` setting when the
    /// file has one, otherwise the parent's effective value, and `true` at the root. The recycle
    /// bin that Aegis and KeePassXC create has it switched off.
    pub fn searching_enabled(&self) -> bool {
        let mut group = self.group;
        // the walk ends at the root; the bound only guards against a corrupt parent loop
        for _ in 0..=self.db.num_groups() {
            if let Some(setting) = group.enable_searching {
                return setting;
            }
            match group
                .parent_id()
                .and_then(|parent| self.db.get_group(parent))
            {
                Some(parent) => group = parent,
                None => return true,
            }
        }
        true
    }

    /// Number of child groups.
    pub fn child_count(&self) -> usize {
        self.group.group_ids().count()
    }

    /// Number of entries directly in this group.
    pub fn entry_count(&self) -> usize {
        self.group.entry_ids().count()
    }
}

impl fmt::Debug for GroupView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupView")
            .field("id", &self.id())
            .field("name", &self.name())
            .finish_non_exhaustive()
    }
}

/// Name and protection flag of a custom field (any field but the five standard ones).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldInfo<'a> {
    /// The field name.
    pub name: &'a str,
    /// True when the file marks the value as protected (hidden in KeePass).
    pub protected: bool,
}

impl FieldInfo<'_> {
    /// True when the field belongs to the entry's TOTP: `otp`, which KeePassXC writes, the
    /// older `TOTP Seed` / `TOTP Settings` pair, or the KeePass 2 plug-in's `TimeOtp-*` fields
    /// (all of which KeePassXC reads). These are ordinary custom fields in the file
    /// and are listed here like any other; an interface that edits TOTP in its own section
    /// (decision D37) hides them from the list of custom fields with this.
    pub fn is_totp(&self) -> bool {
        is_totp_field(self.name)
    }

    /// True when the field is part of the entry's passkey: any `KPEX_PASSKEY*` field and the
    /// older `KPXC_PASSKEY_USERNAME` (see `vault/passkey.rs`). An interface shows the passkey in
    /// its own section and hides these from the list of custom fields, as it does for TOTP.
    pub fn is_passkey(&self) -> bool {
        passkey::is_passkey_field(self.name)
    }

    /// True when the field is one of the entry's additional URLs, as KeePassXC 2.8 keeps them
    /// (see `urlmatch`): not protected, with a name starting with `KP2A_URL`. An interface
    /// edits them next to the URL and hides these from the list of custom fields.
    pub fn is_additional_url(&self) -> bool {
        !self.protected
            && self
                .name
                .starts_with(crate::urlmatch::ADDITIONAL_URL_FIELD_PREFIX)
    }
}

/// Fields that hold TOTP settings or seeds: `otp` (KeePassXC; the match ignores case, to be
/// prudent), the legacy `TOTP Seed` / `TOTP Settings` and the KeePass 2 plug-in's `TimeOtp-*`.
pub(super) fn is_totp_field(name: &str) -> bool {
    [
        fields::OTP,
        "totp seed",
        "totp settings",
        "timeotp-secret-base32",
        "timeotp-algorithm",
        "timeotp-length",
        "timeotp-period",
    ]
    .iter()
    .any(|totp| name.eq_ignore_ascii_case(totp))
}

/// Name and size of an entry attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentInfo<'a> {
    /// The attachment's file name.
    pub name: &'a str,
    /// Size of the content in bytes; 0 if the file refers to a binary it does not contain.
    pub size: usize,
    /// True when the file marks the content as protected. Attachments added by Aegis are
    /// protected, as KeePassXC writes them. The content is only read with
    /// [`Vault::read_attachment`](super::Vault::read_attachment) /
    /// [`Vault::read_history_attachment`](super::Vault::read_history_attachment).
    pub protected: bool,
}

/// An entry (its current version).
#[derive(Clone, Copy)]
pub struct EntryView<'a> {
    db: &'a Database,
    entry: &'a kp::Entry,
}

impl<'a> EntryView<'a> {
    pub(crate) fn new(db: &'a Database, entry: &'a kp::Entry) -> Self {
        Self { db, entry }
    }

    /// The entry's identifier.
    pub fn id(&self) -> EntryId {
        EntryId::from_kp(self.entry.id())
    }

    /// The group that contains the entry.
    pub fn group(&self) -> GroupId {
        GroupId::from_kp(self.entry.parent_id())
    }

    /// The `Title` field; empty when absent.
    ///
    /// Like [`username`](Self::username), [`url`](Self::url) and [`notes`](Self::notes) this is
    /// display data and is returned even when the database marks it protected.
    pub fn title(&self) -> &'a str {
        self.standard_field(fields::TITLE)
    }

    /// The `UserName` field; empty when absent.
    pub fn username(&self) -> &'a str {
        self.standard_field(fields::USERNAME)
    }

    /// The `URL` field; empty when absent.
    pub fn url(&self) -> &'a str {
        self.standard_field(fields::URL)
    }

    /// The `Notes` field; empty when absent.
    pub fn notes(&self) -> &'a str {
        self.standard_field(fields::NOTES)
    }

    /// True when the database marks the `Title` field as protected. The text is returned by
    /// [`title`](Self::title) all the same (decision D40); this tells a consumer that wants to
    /// treat protected text as secret, like the search index, which does not index it.
    pub fn title_protected(&self) -> bool {
        self.field_protected(fields::TITLE)
    }

    /// True when the database marks the `UserName` field as protected (see
    /// [`title_protected`](Self::title_protected)).
    pub fn username_protected(&self) -> bool {
        self.field_protected(fields::USERNAME)
    }

    /// True when the database marks the `URL` field as protected (see
    /// [`title_protected`](Self::title_protected)).
    pub fn url_protected(&self) -> bool {
        self.field_protected(fields::URL)
    }

    /// True when the database marks the `Notes` field as protected (see
    /// [`title_protected`](Self::title_protected)).
    pub fn notes_protected(&self) -> bool {
        self.field_protected(fields::NOTES)
    }

    /// The tags, in file order. Tags written by Aegis are sorted and free of duplicates, as
    /// KeePassXC keeps them; a file from another program may hold them in another order.
    pub fn tags(&self) -> Vec<&'a str> {
        self.entry.tags.iter().collect()
    }

    /// The tags as a borrowing iterator, in file order (no temporary `Vec`).
    pub(crate) fn tags_iter(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.entry.tags.iter()
    }

    /// True when the entry expires and its expiry time is before `now`. Same as
    /// [`EntryTimes::is_expired_at`] on [`times`](Self::times).
    pub fn is_expired_at(&self, now: Timestamp) -> bool {
        self.times().is_expired_at(now)
    }

    /// The entry's timestamps and expiry.
    pub fn times(&self) -> EntryTimes {
        EntryTimes::from_kp(&self.entry.times)
    }

    /// The entry's icon; `None` when the file sets none (KeePass then shows the default key).
    pub fn icon(&self) -> Option<IconRef> {
        IconRef::from_kp(self.entry.icon())
    }

    /// The custom fields (every field but `Title`, `UserName`, `Password`, `URL`, `Notes`), in
    /// file order. The TOTP field `otp` is a custom field too.
    pub fn custom_fields(&self) -> impl Iterator<Item = FieldInfo<'a>> + use<'a> {
        self.entry
            .fields
            .iter()
            .filter(|(name, _)| !fields::KNOWN_FIELDS.contains(name))
            .map(|(name, value)| FieldInfo {
                name,
                protected: value.is_protected(),
            })
    }

    /// Custom fields paired with their unprotected value (if not protected), in a single pass
    /// over the entry's fields without repeated lookups.
    pub(crate) fn custom_fields_with_unprotected(
        &self,
    ) -> impl Iterator<Item = (FieldInfo<'a>, Option<&'a str>)> + use<'a> {
        self.entry
            .fields
            .iter()
            .filter(|(name, _)| !fields::KNOWN_FIELDS.contains(name))
            .map(|(name, value)| {
                let unprotected = match value {
                    kp::Value::Unprotected(text) => Some(text.as_str()),
                    kp::Value::Protected(_) => None,
                };
                (
                    FieldInfo {
                        name,
                        protected: value.is_protected(),
                    },
                    unprotected,
                )
            })
    }

    /// Every URL candidate of the entry (`URL` field and non-empty unprotected `KP2A_URL*`
    /// fields) in a single pass over the entry's fields without repeated linear lookups.
    pub(crate) fn url_candidates(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.entry.fields.iter().filter_map(|(name, value)| {
            if name == fields::URL {
                let text = value.get().as_str();
                (!text.is_empty()).then_some(text)
            } else if name.starts_with(crate::urlmatch::ADDITIONAL_URL_FIELD_PREFIX) {
                match value {
                    kp::Value::Unprotected(text) if !text.is_empty() => Some(text.as_str()),
                    _ => None,
                }
            } else {
                None
            }
        })
    }

    /// The value of the field `name` if it exists and is **not** protected. A protected value is
    /// only available through [`field_secret`](Self::field_secret).
    pub fn unprotected_field(&self, name: &str) -> Option<&'a str> {
        match self.entry.fields.get(name)? {
            kp::Value::Unprotected(text) => Some(text.as_str()),
            kp::Value::Protected(_) => None,
        }
    }

    /// A wiped-on-drop copy of the `Password` field, if present.
    pub fn password(&self) -> Option<SecretString> {
        self.field_secret(fields::PASSWORD)
    }

    /// A wiped-on-drop copy of the field `name` (protected or not), if present.
    pub fn field_secret(&self, name: &str) -> Option<SecretString> {
        self.entry
            .fields
            .get(name)
            .map(|value| SecretString::copy_of(value.get()))
    }

    /// The attachments, in file order.
    pub fn attachments(&self) -> impl Iterator<Item = AttachmentInfo<'a>> + use<'a> {
        let db = self.db;
        self.entry.attachment_ids().map(move |(name, id)| {
            let attachment = db.get_attachment(id);
            AttachmentInfo {
                name,
                size: attachment.map_or(0, |attachment| attachment.data.get().len()),
                protected: attachment.is_none_or(|attachment| attachment.data.is_protected()),
            }
        })
    }

    /// True when the entry has a TOTP, valid or not: some field that KeePassXC reads as one
    /// (`otp`, `TOTP Settings` with `TOTP Seed`, the KeePass 2 plug-in's fields) holds something.
    /// [`totp`](Self::totp) says whether it can be used.
    pub fn has_totp(&self) -> bool {
        !matches!(self.totp(), Err(TotpError::NotSet))
    }

    /// The entry's TOTP configuration, read as KeePassXC 2.8.0 reads it (see the notes of
    /// [`Vault::set_totp`](super::Vault::set_totp)). The secret lives in the [`TotpConfig`], wiped
    /// when dropped.
    ///
    /// # Errors
    ///
    /// [`TotpError::NotSet`] when the entry has none; [`TotpError::Invalid`] when a TOTP field
    /// is there but cannot be used (the interface shows "invalid TOTP" instead of a code).
    pub fn totp(&self) -> Result<TotpConfig, TotpError> {
        otp::read(self.entry)
    }

    /// The TOTP code at `now` (supplied by the caller, nothing here reads a clock), the one
    /// after it and the seconds left; errors as [`totp`](Self::totp), and
    /// [`totp::Error::Clock`](crate::totp::Error::Clock) for an instant before 1970.
    pub fn totp_code_at(&self, now: Timestamp) -> Result<TotpCode, TotpError> {
        otp::code_at(&self.totp()?, now)
    }

    /// True when the entry has a passkey, usable or not: a field whose name starts with
    /// `KPEX_PASSKEY`, as KeePassXC decides it (see `vault/passkey.rs`).
    pub fn has_passkey(&self) -> bool {
        passkey::has(self.entry)
    }

    /// The entry's passkey without its private key, read as KeePassXC 2.8.0 reads it.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::NotSet`]; [`PasskeyError::Missing`] when the relying party, the credential
    /// ID or the private key is missing.
    pub fn passkey(&self) -> Result<PasskeyInfo, PasskeyError> {
        passkey::read(self.entry)
    }

    /// The private key of the entry's passkey (wiped when dropped), to sign an assertion.
    ///
    /// # Errors
    ///
    /// [`PasskeyError::NotSet`]; [`PasskeyError::Missing`]; [`PasskeyError::Invalid`] when the PEM
    /// is not a P-256 PKCS#8 key.
    pub fn passkey_key(&self) -> Result<PasskeyKey, PasskeyError> {
        passkey::read_key(self.entry)
    }

    /// Number of history versions kept for the entry.
    pub fn history_count(&self) -> usize {
        self.entry
            .history
            .as_ref()
            .map_or(0, |history| history.get_entries().len())
    }

    /// The history versions, oldest first (the order of the file; KeePass and KeePassXC append
    /// each new version). Each is the state the entry had before a change.
    pub fn history(&self) -> impl Iterator<Item = VersionView<'a>> + use<'a> {
        let db = self.db;
        let entry: &'a kp::Entry = self.entry;
        entry
            .history
            .iter()
            .flat_map(|history| history.get_entries().iter())
            .enumerate()
            .map(move |(index, version)| VersionView {
                db,
                entry: version,
                index,
            })
    }

    /// The history version at `index` (0 is the oldest), if there is one.
    pub fn history_version(&self, index: usize) -> Option<VersionView<'a>> {
        let version = self.entry.history.as_ref()?.get_entries().get(index)?;
        Some(VersionView {
            db: self.db,
            entry: version,
            index,
        })
    }

    /// True when the entry is in the recycle bin (in the bin group or any group inside it).
    pub fn in_recycle_bin(&self) -> bool {
        in_recycle_bin(self.db, self.entry.parent_id())
    }

    /// The group the entry was in before it was last moved, if that group still exists.
    /// KeePassXC records it (`PreviousParentGroup`, KDBX 4.1) at every move; Aegis uses it to
    /// restore an entry out of the recycle bin.
    pub fn previous_group(&self) -> Option<GroupId> {
        self.db.entry(self.entry.id()).and_then(|entry| {
            entry
                .previous_parent()
                .map(|prev| GroupId::from_kp(prev.id()))
        })
    }

    fn field_protected(&self, name: &str) -> bool {
        self.entry
            .fields
            .get(name)
            .is_some_and(kp::Value::is_protected)
    }

    fn standard_field(&self, name: &str) -> &'a str {
        self.entry
            .fields
            .get(name)
            .map_or("", |value| value.get().as_str())
    }
}

impl fmt::Debug for EntryView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryView")
            .field("id", &self.id())
            .field("title", &self.title())
            .finish_non_exhaustive()
    }
}

/// One version of an entry from its history: the state the entry had before a change. Read-only;
/// the secrets are only reachable through [`password`](Self::password) and
/// [`field_secret`](Self::field_secret), like on [`EntryView`].
#[derive(Clone, Copy)]
pub struct VersionView<'a> {
    db: &'a Database,
    entry: &'a kp::Entry,
    index: usize,
}

impl<'a> VersionView<'a> {
    fn view(&self) -> EntryView<'a> {
        EntryView::new(self.db, self.entry)
    }

    /// Position in the entry's history: 0 is the oldest version. Deleting a version moves the
    /// later ones down by one.
    pub fn index(&self) -> usize {
        self.index
    }

    /// The `Title` field of this version; empty when absent.
    pub fn title(&self) -> &'a str {
        self.view().title()
    }

    /// The `UserName` field of this version; empty when absent.
    pub fn username(&self) -> &'a str {
        self.view().username()
    }

    /// The `URL` field of this version; empty when absent.
    pub fn url(&self) -> &'a str {
        self.view().url()
    }

    /// The `Notes` field of this version; empty when absent.
    pub fn notes(&self) -> &'a str {
        self.view().notes()
    }

    /// The tags of this version.
    pub fn tags(&self) -> Vec<&'a str> {
        self.entry.tags.iter().collect()
    }

    /// The timestamps of this version. `modified` is when the state it records was reached.
    pub fn times(&self) -> EntryTimes {
        EntryTimes::from_kp(&self.entry.times)
    }

    /// The icon of this version.
    pub fn icon(&self) -> Option<IconRef> {
        IconRef::from_kp(self.entry.icon())
    }

    /// The custom fields of this version.
    pub fn custom_fields(&self) -> impl Iterator<Item = FieldInfo<'a>> + use<'a> {
        self.view().custom_fields()
    }

    /// The value of the field `name` in this version if it exists and is **not** protected.
    pub fn unprotected_field(&self, name: &str) -> Option<&'a str> {
        self.view().unprotected_field(name)
    }

    /// A wiped-on-drop copy of the `Password` field of this version, if present.
    pub fn password(&self) -> Option<SecretString> {
        self.view().password()
    }

    /// A wiped-on-drop copy of the field `name` (protected or not) of this version, if present.
    pub fn field_secret(&self, name: &str) -> Option<SecretString> {
        self.view().field_secret(name)
    }

    /// The attachments of this version.
    pub fn attachments(&self) -> impl Iterator<Item = AttachmentInfo<'a>> + use<'a> {
        self.view().attachments()
    }

    /// True when this version has a TOTP, valid or not; see [`EntryView::has_totp`].
    pub fn has_totp(&self) -> bool {
        self.view().has_totp()
    }

    /// The TOTP configuration of this version; see [`EntryView::totp`].
    pub fn totp(&self) -> Result<TotpConfig, TotpError> {
        self.view().totp()
    }

    /// The TOTP code of this version at `now`; see [`EntryView::totp_code_at`].
    pub fn totp_code_at(&self, now: Timestamp) -> Result<TotpCode, TotpError> {
        self.view().totp_code_at(now)
    }
}

impl fmt::Debug for VersionView<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionView")
            .field("index", &self.index)
            .field("title", &self.title())
            .finish_non_exhaustive()
    }
}

/// True when `group` is the recycle bin or lies inside it.
pub(crate) fn in_recycle_bin(db: &Database, group: kp::GroupId) -> bool {
    let Some(bin) = db.recycle_bin().map(|bin| bin.id()) else {
        return false;
    };
    let mut current = Some(group);
    // the walk ends at the root; the bound only guards against a corrupt parent loop
    for _ in 0..=db.num_groups() {
        match current {
            Some(id) if id == bin => return true,
            Some(id) => current = db.get_group(id).and_then(kp::Group::parent_id),
            None => return false,
        }
    }
    false
}

/// A history limit as the file stores it: absent means `default`, negative means no limit.
pub(crate) fn history_limit(stored: Option<isize>, default: usize) -> Option<usize> {
    match stored {
        None => Some(default),
        Some(value) => usize::try_from(value).ok(),
    }
}

/// Database metadata.
#[derive(Clone, Copy)]
pub struct Metadata<'a> {
    db: &'a Database,
}

impl<'a> Metadata<'a> {
    pub(crate) fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// The database name, if set.
    pub fn name(&self) -> Option<&'a str> {
        self.db.meta.database_name.as_deref()
    }

    /// The database description, if set.
    pub fn description(&self) -> Option<&'a str> {
        self.db.meta.database_description.as_deref()
    }

    /// The program that last wrote the file, as it recorded itself.
    pub fn generator(&self) -> Option<&'a str> {
        self.db.meta.generator.as_deref()
    }

    /// The user name proposed for new entries, if set.
    pub fn default_username(&self) -> Option<&'a str> {
        self.db.meta.default_username.as_deref()
    }

    /// Whether deleting moves entries to the recycle bin. A file that does not say is treated
    /// as enabled, KeePass's default.
    pub fn recycle_bin_enabled(&self) -> bool {
        self.db.meta.recyclebin_enabled.unwrap_or(true)
    }

    /// How many history versions KeePass keeps per entry; `None` for no limit. A file that does
    /// not say gets KeePassXC's default, 10.
    pub fn history_max_items(&self) -> Option<usize> {
        history_limit(self.db.meta.history_max_items, 10)
    }

    /// How many bytes of history KeePass keeps per entry (sizes of the versions' fields, custom
    /// data and attachments); `None` for no limit. A file that does not say gets KeePassXC's
    /// default, 6 MiB.
    pub fn history_max_size(&self) -> Option<usize> {
        history_limit(self.db.meta.history_max_size, 6 * 1024 * 1024)
    }

    /// The text of the database's custom data item `key` (`Meta/CustomData` of the file), if
    /// there is one and it holds text. KeePassXC and other programs keep their own items there;
    /// they are read and written back untouched.
    pub fn custom_data(&self, key: &str) -> Option<&'a str> {
        match self.db.meta.custom_data.get(key)?.value.as_ref()? {
            kp::CustomDataValue::String(text) => Some(text),
            kp::CustomDataValue::Binary(_) => None,
        }
    }

    /// The recycle bin group, if the file names one and it exists.
    pub fn recycle_bin(&self) -> Option<GroupId> {
        self.db
            .recycle_bin()
            .map(|group| GroupId::from_kp(group.id()))
    }
}

impl fmt::Debug for Metadata<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metadata")
            .field("name", &self.name())
            .field("recycle_bin", &self.recycle_bin())
            .finish_non_exhaustive()
    }
}

/// Pre-order walk of the group tree: a group, then its children's subtrees in file order.
pub(crate) struct GroupWalk<'a> {
    db: &'a Database,
    stack: Vec<&'a kp::Group>,
    /// Optional group whose entire subtree is skipped (e.g. the recycle bin).
    skip: Option<kp::GroupId>,
}

impl<'a> GroupWalk<'a> {
    pub(crate) fn new(db: &'a Database, root: &'a kp::Group) -> Self {
        Self::new_excluding(db, root, None)
    }

    pub(crate) fn new_excluding(
        db: &'a Database,
        root: &'a kp::Group,
        skip: Option<kp::GroupId>,
    ) -> Self {
        let stack = if skip == Some(root.id()) {
            Vec::new()
        } else {
            vec![root]
        };
        Self { db, stack, skip }
    }
}

impl<'a> Iterator for GroupWalk<'a> {
    type Item = GroupView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let group = self.stack.pop()?;
        let db = self.db;
        let skip = self.skip;
        let first = self.stack.len();
        self.stack.extend(
            group
                .group_ids()
                .filter(|&id| skip != Some(id))
                .filter_map(|id| db.get_group(id)),
        );
        // pushed in file order; reverse so the first child is popped first
        self.stack[first..].reverse();
        Some(GroupView::new(db, group))
    }
}
