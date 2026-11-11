//! Read-only views of an unlocked database: identifiers, groups, entries, metadata.
//!
//! Views borrow from the [`Vault`](super::Vault) and copy nothing but small plain values
//! (identifiers, timestamps, counts, flags). Text is returned as `&str` borrowed from the
//! in-memory database. Secret values are only reachable through the explicit accessors that
//! return a [`SecretString`].

use std::fmt;

use keepass::{
    Database,
    db::{self as kp, fields},
};

use super::SecretString;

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

/// Name and size of an entry attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentInfo<'a> {
    /// The attachment's file name.
    pub name: &'a str,
    /// Size of the content in bytes; 0 if the file refers to a binary it does not contain.
    pub size: usize,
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

    /// The tags, in file order.
    pub fn tags(&self) -> &'a [String] {
        &self.entry.tags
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
            .filter(|(name, _)| !fields::KNOWN_FIELDS.contains(&name.as_str()))
            .map(|(name, value)| FieldInfo {
                name: name.as_str(),
                protected: value.is_protected(),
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
        self.entry
            .attachment_ids()
            .map(move |(name, id)| AttachmentInfo {
                name,
                size: db
                    .get_attachment(id)
                    .map_or(0, |attachment| attachment.data.get().len()),
            })
    }

    /// True when the entry has an `otp` field (TOTP settings as KeePassXC stores them).
    pub fn has_totp(&self) -> bool {
        self.entry.fields.contains_key(fields::OTP)
    }

    /// Number of history versions kept for the entry.
    pub fn history_count(&self) -> usize {
        self.entry
            .history
            .as_ref()
            .map_or(0, |history| history.get_entries().len())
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
}

impl<'a> GroupWalk<'a> {
    pub(crate) fn new(db: &'a Database, root: &'a kp::Group) -> Self {
        Self {
            db,
            stack: vec![root],
        }
    }
}

impl<'a> Iterator for GroupWalk<'a> {
    type Item = GroupView<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let group = self.stack.pop()?;
        let db = self.db;
        let first = self.stack.len();
        self.stack
            .extend(group.group_ids().filter_map(|id| db.get_group(id)));
        // pushed in file order; reverse so the first child is popped first
        self.stack[first..].reverse();
        Some(GroupView::new(db, group))
    }
}
