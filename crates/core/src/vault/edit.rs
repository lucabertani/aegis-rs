//! Changing the content of an unlocked database: entries, groups, the recycle bin.
//!
//! Every operation works on the vault in memory and marks it as having
//! [unsaved changes](Vault::has_unsaved_changes); nothing reaches the file until
//! [`VaultFile::save`](super::VaultFile::save). An operation that fails changes nothing (it
//! checks everything before it touches the database), and one that would not change anything
//! (the same text, the same group) leaves the vault, its times and its history alone.
//!
//! Behaviour follows KeePassXC 2.8.0, checked against what `keepassxc-cli` writes:
//!
//! - editing an entry stores its previous state in the history (see [`history`](super::history)),
//!   sets `LastModificationTime` and `LastAccessTime` to now, and touches nothing else;
//! - moving an entry or a group sets `LocationChanged` (and, as KeePassXC does, the modification
//!   and access times of the moved item) and records `PreviousParentGroup`; an entry's content
//!   history is not touched by a move. Moving an entry also updates the modification time of the
//!   group it leaves and the one it enters; creating an entry updates its group's, creating a
//!   group does not touch its parent's;
//! - deleting with the recycle bin enabled moves the item into the bin, which is created by the
//!   first deletion (named as [`Vault::set_recycle_bin_name`] says, `Recycle Bin` by default, standard icon 43, searching and auto-type off, recorded in
//!   `RecycleBinUUID` / `RecycleBinChanged`); deleting something already in the bin, the bin
//!   itself, a group that holds the bin, or anything with the bin disabled is permanent and
//!   records a `DeletedObject` for every entry and group removed.

use std::fmt;

use keepass::db::{self as kp, AutoType, Times, Value, fields};

use super::{CustomIconId, EntryId, GroupId, Vault, model::in_recycle_bin};

/// Standard icon of the recycle bin group (KeePass's recycle bin icon).
const RECYCLE_BIN_ICON: usize = 43;
/// Standard icon of a new group (KeePass's folder icon, as KeePassXC's `mkdir` sets).
const NEW_GROUP_ICON: usize = 48;
/// Standard icon of a new entry (KeePass's key icon).
const NEW_ENTRY_ICON: usize = 0;

/// Why a change of the database was refused. Nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EditError {
    /// There is no entry with this identifier.
    EntryNotFound(EntryId),
    /// There is no group with this identifier.
    GroupNotFound(GroupId),
    /// The entry has no history version at this position.
    VersionNotFound {
        /// The entry.
        entry: EntryId,
        /// The position asked for (0 is the oldest version).
        index: usize,
    },
    /// The root group cannot be moved.
    CannotMoveRoot,
    /// The root group cannot be deleted.
    CannotDeleteRoot,
    /// A group cannot be moved into itself or into one of its own subgroups.
    MoveIntoItself,
    /// Restoring was asked for something that is not in the recycle bin.
    NotInRecycleBin,
    /// A text holds a character that XML 1.0 cannot carry (a control character other than tab,
    /// line feed and carriage return, or U+FFFE / U+FFFF). It would make the saved file
    /// unreadable for KeePassXC, so it is refused instead of being stored or silently changed.
    InvalidText {
        /// Which text: a field name (`Title`, `UserName`, `Password`, `URL`, `Notes`),
        /// `group name`, `field name`, `custom field value`, `attachment name`, `tag`, `TOTP`, `database name`,
        /// `database description`, `default user name` or `recycle bin name`.
        field: &'static str,
    },
    /// The entry has no custom field with this name.
    FieldNotFound(EntryId),
    /// A custom field name that is empty or only white space.
    EmptyFieldName,
    /// The name is one of the five standard fields (`Title`, `UserName`, `Password`, `URL`,
    /// `Notes`), which are not custom fields: they are changed with
    /// [`Vault::update_entry`].
    StandardFieldName,
    /// The entry already has a field with this name.
    DuplicateFieldName,
    /// A tag that is empty or only white space.
    EmptyTag,
    /// A tag holding `,`, `;` or a tab, which separate tags in the file.
    TagWithSeparator,
    /// An instant outside the years 1 to 9999.
    InvalidTimestamp,
    /// There is no custom icon with this identifier.
    IconNotFound(CustomIconId),
    /// A standard icon number that does not exist (the standard icons are numbered from 0 to
    /// [`STANDARD_ICON_COUNT`](super::STANDARD_ICON_COUNT) - 1).
    InvalidStandardIcon(usize),
    /// Custom icon data that is empty or is not a PNG image (no PNG signature).
    InvalidIconData,
    /// Custom icon data larger than [`MAX_CUSTOM_ICON_BYTES`](super::MAX_CUSTOM_ICON_BYTES)
    /// (256 KB, decision D55). Only adding an icon is refused for this reason: icons already in
    /// a file are kept, however large.
    IconTooLarge,
    /// The name is one of a TOTP field (`otp`, `TOTP Seed`, `TOTP Settings` or one of
    /// `TimeOtp-*`, whatever the case): the custom field functions leave them alone, the TOTP is
    /// edited with the TOTP functions ([`Vault::set_totp`] and the others, decision D56).
    TotpFieldName,
    /// The entry (or the history version of it) has no attachment with this name.
    AttachmentNotFound(EntryId),
    /// An attachment name that is empty or only white space.
    EmptyAttachmentName,
    /// An attachment name with a control character or a path separator (`/` or `\`): used as
    /// a file name when the attachment is saved, it could point outside the folder chosen.
    InvalidAttachmentName,
    /// The entry already has an attachment with this name.
    DuplicateAttachmentName,
    /// The content is larger than a KDBX file can hold for one attachment (4 GiB minus 2 bytes).
    AttachmentTooLarge,
    /// A number outside what KeePassXC can store for this setting.
    ValueOutOfRange {
        /// Which setting.
        what: &'static str,
    },
}

impl fmt::Display for EditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EntryNotFound(id) => write!(f, "there is no entry {id}"),
            Self::GroupNotFound(id) => write!(f, "there is no group {id}"),
            Self::VersionNotFound { entry, index } => {
                write!(f, "entry {entry} has no history version {index}")
            }
            Self::CannotMoveRoot => f.write_str("the root group cannot be moved"),
            Self::CannotDeleteRoot => f.write_str("the root group cannot be deleted"),
            Self::MoveIntoItself => {
                f.write_str("a group cannot be moved into itself or one of its subgroups")
            }
            Self::NotInRecycleBin => f.write_str("the item is not in the recycle bin"),
            Self::InvalidText { field } => {
                write!(
                    f,
                    "the {field} contains a character a KeePass file cannot hold"
                )
            }
            Self::FieldNotFound(id) => write!(f, "entry {id} has no custom field with this name"),
            Self::EmptyFieldName => f.write_str("a custom field needs a name"),
            Self::StandardFieldName => f.write_str(
                "Title, UserName, Password, URL and Notes are standard fields, not custom fields",
            ),
            Self::DuplicateFieldName => f.write_str("the entry already has a field with this name"),
            Self::EmptyTag => f.write_str("a tag cannot be empty"),
            Self::TagWithSeparator => {
                f.write_str("a tag cannot contain a comma, a semicolon or a tab")
            }
            Self::InvalidTimestamp => f.write_str("the time is outside the years 1 to 9999"),
            Self::IconNotFound(id) => write!(f, "there is no custom icon {id}"),
            Self::InvalidStandardIcon(number) => {
                write!(f, "there is no standard icon number {number}")
            }
            Self::InvalidIconData => f.write_str("the icon is empty or is not a PNG image"),
            Self::IconTooLarge => f.write_str("the icon is larger than 256 KB"),
            Self::TotpFieldName => f.write_str(
                "otp, TOTP Seed, TOTP Settings and TimeOtp-* hold the TOTP and are edited with the TOTP functions",
            ),
            Self::AttachmentNotFound(id) => {
                write!(f, "entry {id} has no attachment with this name")
            }
            Self::EmptyAttachmentName => f.write_str("an attachment needs a name"),
            Self::InvalidAttachmentName => {
                f.write_str("an attachment name cannot contain control characters, / or \\")
            }
            Self::DuplicateAttachmentName => {
                f.write_str("the entry already has an attachment with this name")
            }
            Self::AttachmentTooLarge => f.write_str("the attachment is too large for a KDBX file"),
            Self::ValueOutOfRange { what } => write!(f, "the {what} is out of range"),
        }
    }
}

impl std::error::Error for EditError {}

/// What deleting an entry or a group did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Deletion {
    /// Moved into the recycle bin (created if it did not exist). Can be undone with
    /// [`Vault::restore_entry`] / [`Vault::restore_group`].
    Recycled,
    /// Gone for good, with everything inside it, and recorded as deleted.
    Permanent,
}

/// What [`Vault::empty_recycle_bin`] removed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Removed {
    /// Entries removed, including those inside removed groups.
    pub entries: usize,
    /// Groups removed, including those inside removed groups.
    pub groups: usize,
}

/// The five standard fields of an entry, for creating it ([`Vault::create_entry`]; a field left
/// `None` is empty) or changing it ([`Vault::update_entry`]; a field left `None` is not changed).
///
/// Text is stored as given. `Debug` never shows the password. Build it with the methods, so that
/// fields added later (custom fields, tags, expiry) do not break callers:
///
/// ```
/// # use aegis_core::vault::EntryFields;
/// let fields = EntryFields::new().title("Mail").username("me").password("s3cret");
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct EntryFields<'a> {
    /// The `Title` field.
    pub title: Option<&'a str>,
    /// The `UserName` field.
    pub username: Option<&'a str>,
    /// The `Password` field (stored protected unless the entry already holds it unprotected).
    pub password: Option<&'a str>,
    /// The `URL` field.
    pub url: Option<&'a str>,
    /// The `Notes` field.
    pub notes: Option<&'a str>,
}

impl<'a> EntryFields<'a> {
    /// No field set.
    pub const fn new() -> Self {
        Self {
            title: None,
            username: None,
            password: None,
            url: None,
            notes: None,
        }
    }

    /// Sets the title.
    #[must_use]
    pub const fn title(mut self, title: &'a str) -> Self {
        self.title = Some(title);
        self
    }

    /// Sets the user name.
    #[must_use]
    pub const fn username(mut self, username: &'a str) -> Self {
        self.username = Some(username);
        self
    }

    /// Sets the password.
    #[must_use]
    pub const fn password(mut self, password: &'a str) -> Self {
        self.password = Some(password);
        self
    }

    /// Sets the URL.
    #[must_use]
    pub const fn url(mut self, url: &'a str) -> Self {
        self.url = Some(url);
        self
    }

    /// Sets the notes.
    #[must_use]
    pub const fn notes(mut self, notes: &'a str) -> Self {
        self.notes = Some(notes);
        self
    }

    /// The five fields with their names in the file.
    fn each(&self) -> [(&'static str, Option<&'a str>); 5] {
        [
            (fields::TITLE, self.title),
            (fields::USERNAME, self.username),
            (fields::PASSWORD, self.password),
            (fields::URL, self.url),
            (fields::NOTES, self.notes),
        ]
    }
}

impl fmt::Debug for EntryFields<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EntryFields")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &self.password.map(|_| "<redacted>"))
            .field("url", &self.url)
            .field("notes", &self.notes)
            .finish()
    }
}

/// True when `ch` can be written in an XML 1.0 document.
fn is_xml_char(ch: char) -> bool {
    matches!(
        ch,
        '\t' | '\n' | '\r' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}' | '\u{10000}'..
    )
}

/// Refuses a text KeePass could not store.
pub(super) fn check_text(field: &'static str, text: &str) -> Result<(), EditError> {
    if text.chars().all(is_xml_char) {
        Ok(())
    } else {
        Err(EditError::InvalidText { field })
    }
}

/// Refuses a name that is empty or made only of white space, and a text KeePass could not store
/// (the name of the root group and of the recycle bin).
pub(super) fn check_required_name(field: &'static str, name: &str) -> Result<(), EditError> {
    if name.chars().all(char::is_whitespace) {
        return Err(EditError::InvalidText { field });
    }
    check_text(field, name)
}

/// The current text of a standard field; empty when the entry has none.
fn current<'e>(entry: &'e kp::Entry, name: &str) -> &'e str {
    entry
        .fields
        .get(name)
        .map_or("", |value| value.get().as_str())
}

/// The text a field holds when `text` is stored: as given, except that an unprotected value made
/// only of spaces, tabs and line breaks is stored empty. The KDBX reader drops such a value
/// (an XML parser ignores whitespace-only text), so keeping it in memory would make the saved
/// file read back differently from the vault and the verification of the save would refuse it.
/// A protected value is stored encrypted and keeps every character.
pub(super) fn stored_text(text: &str, protected: bool) -> &str {
    if !protected
        && text
            .chars()
            .all(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r'))
    {
        ""
    } else {
        text
    }
}

/// A field value holding what [`stored_text`] says for `text`. A copy of exactly the right size,
/// so that a protected value is never reallocated and no stray copy is left in the heap.
pub(super) fn value(text: &str, protected: bool) -> Value<String> {
    let text = stored_text(text, protected);
    let mut owned = String::with_capacity(text.len());
    owned.push_str(text);
    if protected {
        Value::protected(owned)
    } else {
        Value::Unprotected(owned)
    }
}

impl Vault {
    // ---- helpers ---------------------------------------------------------------------------

    /// Marks the vault as holding changes that are not in the file.
    pub(crate) fn mark_modified(&mut self) {
        self.unsaved = true;
    }

    pub(super) fn entry_key(&self, id: EntryId) -> Result<kp::EntryId, EditError> {
        let key = id.to_kp();
        self.db
            .get_entry(key)
            .map(|_| key)
            .ok_or(EditError::EntryNotFound(id))
    }

    pub(super) fn group_key(&self, id: GroupId) -> Result<kp::GroupId, EditError> {
        let key = id.to_kp();
        self.db
            .get_group(key)
            .map(|_| key)
            .ok_or(EditError::GroupNotFound(id))
    }

    /// Whether a new field of the entry is stored protected, by the database's setting.
    pub(super) fn protect_new(&self, name: &str) -> bool {
        let protection = self.db.meta.memory_protection.clone().unwrap_or_default();
        match name {
            fields::TITLE => protection.protect_title,
            fields::USERNAME => protection.protect_username,
            fields::PASSWORD => protection.protect_password,
            fields::URL => protection.protect_url,
            fields::NOTES => protection.protect_notes,
            _ => false,
        }
    }

    /// The name a recycle bin created by a deletion will get (`Recycle Bin` unless set).
    pub fn recycle_bin_name(&self) -> &str {
        &self.recycle_bin_name
    }

    /// Sets the name the recycle bin group gets when a deletion has to create it, so that the
    /// app can pass it translated according to the language (it is not stored in the file by
    /// itself, so call it after every open; for a new database
    /// [`CreateOptions::recycle_bin_name`](super::CreateOptions::recycle_bin_name) does it).
    /// A bin that the file already has is never renamed. Does not mark the vault as modified.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidText`] (`recycle bin name`) for a character XML cannot carry, an
    /// empty name or one made only of white space; the previous name is kept.
    pub fn set_recycle_bin_name(&mut self, name: &str) -> Result<(), EditError> {
        check_required_name("recycle bin name", name)?;
        name.clone_into(&mut self.recycle_bin_name);
        Ok(())
    }

    pub(super) fn recycle_bin_enabled(&self) -> bool {
        self.db.meta.recyclebin_enabled.unwrap_or(true)
    }

    /// Sets the modification and access times of a group to `now` (KeePassXC does it whenever
    /// something about the group changes).
    pub(super) fn touch_group(&mut self, id: kp::GroupId, now: chrono::NaiveDateTime) {
        if let Some(mut group) = self.db.group_mut(id) {
            group.times.last_modification = Some(now);
            group.times.last_access = Some(now);
        }
    }

    /// True when `group` is `ancestor` or lies inside it.
    fn is_within(&self, group: kp::GroupId, ancestor: kp::GroupId) -> bool {
        let mut current = Some(group);
        for _ in 0..=self.db.num_groups() {
            match current {
                Some(id) if id == ancestor => return true,
                Some(id) => current = self.db.get_group(id).and_then(kp::Group::parent_id),
                None => return false,
            }
        }
        false
    }

    /// The recycle bin group, created (under the root) if the database has none yet.
    fn ensure_recycle_bin(&mut self, now: chrono::NaiveDateTime) -> kp::GroupId {
        if let Some(bin) = self.db.recycle_bin() {
            return bin.id();
        }
        let mut root = self.db.root_mut();
        let mut bin = root.add_group();
        let id = bin.id();
        bin.name.clone_from(&self.recycle_bin_name);
        bin.set_icon_builtin(RECYCLE_BIN_ICON);
        bin.enable_autotype = Some(false);
        bin.enable_searching = Some(false);
        let meta = &mut self.db.meta;
        meta.recyclebin_uuid = Some(id.uuid());
        meta.recyclebin_changed = Some(now);
        id
    }

    // ---- entries ---------------------------------------------------------------------------

    /// Creates an entry in `group` and returns its identifier. Fields not given are empty; the
    /// entry gets all five standard fields, the key icon and auto-type enabled, as KeePassXC
    /// creates one. A new field is protected as the database's memory-protection setting says
    /// (by default the password only). The group's modification time is updated.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::InvalidText`] for a text XML cannot carry.
    pub fn create_entry(
        &mut self,
        group: GroupId,
        fields: &EntryFields<'_>,
    ) -> Result<EntryId, EditError> {
        let group_key = self.group_key(group)?;
        for (name, text) in fields.each() {
            check_text(name, text.unwrap_or(""))?;
        }
        let protect: Vec<bool> = fields
            .each()
            .iter()
            .map(|(name, _)| self.protect_new(name))
            .collect();
        let now = Times::now();
        let Some(mut parent) = self.db.group_mut(group_key) else {
            return Err(EditError::GroupNotFound(group));
        };
        let mut entry = parent.add_entry();
        let id = EntryId::from_kp(entry.id());
        entry.set_icon_builtin(NEW_ENTRY_ICON);
        entry.autotype = Some(AutoType {
            enabled: true,
            ..AutoType::default()
        });
        for ((name, text), protected) in fields.each().into_iter().zip(protect) {
            entry
                .fields
                .insert(name.to_owned(), value(text.unwrap_or(""), protected));
        }
        entry.times.creation = Some(now);
        entry.times.last_modification = Some(now);
        entry.times.last_access = Some(now);
        entry.times.location_changed = Some(now);
        self.touch_group(group_key, now);
        self.mark_modified();
        Ok(id)
    }

    /// Changes the standard fields given in `changes` (a field that is `None` stays as it is).
    /// Returns whether anything changed.
    ///
    /// When something changes, the state before the change is added to the entry's history
    /// (oldest version first; versions beyond the database's limits are dropped, oldest first)
    /// and the modification and access times are set to now. A call that sets every field to
    /// the value it already has changes nothing, adds no history version and returns `false`.
    /// A field that exists keeps its protection; a field that does not exist yet is created as
    /// [`create_entry`](Self::create_entry) would.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::InvalidText`].
    pub fn update_entry(
        &mut self,
        entry: EntryId,
        changes: &EntryFields<'_>,
    ) -> Result<bool, EditError> {
        let key = self.entry_key(entry)?;
        for (name, text) in changes.each() {
            check_text(name, text.unwrap_or(""))?;
        }
        let Some(existing) = self.db.get_entry(key) else {
            return Err(EditError::EntryNotFound(entry));
        };
        // (name, text, protected) of the fields that would change
        let wanted: Vec<(&'static str, &str, bool)> = changes
            .each()
            .into_iter()
            .filter_map(|(name, text)| text.map(|text| (name, text)))
            .map(|(name, text)| {
                let protected = existing
                    .fields
                    .get(name)
                    .map_or_else(|| self.protect_new(name), kp::Value::is_protected);
                (name, text, protected)
            })
            .filter(|(name, text, protected)| {
                current(existing, name) != stored_text(text, *protected)
            })
            .collect();
        if wanted.is_empty() {
            return Ok(false);
        }
        let now = Times::now();
        {
            let Some(mut entry_mut) = self.db.entry_mut(key) else {
                return Err(EditError::EntryNotFound(entry));
            };
            // dropping `tracked` stores the state it was created with in the history
            let mut tracked = entry_mut.track_changes();
            for (name, text, protected) in wanted {
                tracked
                    .fields
                    .insert(name.to_owned(), value(text, protected));
            }
            tracked.times.last_modification = Some(now);
            tracked.times.last_access = Some(now);
        }
        self.trim_history(key);
        self.mark_modified();
        Ok(true)
    }

    /// Moves an entry into `group`, as the last entry of it. Sets the entry's location,
    /// modification and access times to now, records the group it left as its previous group,
    /// and updates the modification time of both groups. The entry's history is not touched.
    /// Moving an entry to the group it is already in does nothing.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`], [`EditError::GroupNotFound`].
    pub fn move_entry(&mut self, entry: EntryId, group: GroupId) -> Result<(), EditError> {
        let key = self.entry_key(entry)?;
        let group_key = self.group_key(group)?;
        if self.relocate_entry(key, group_key, Times::now()) {
            self.mark_modified();
        }
        Ok(())
    }

    /// Moves the entry (both identifiers checked by the caller); false when it is there already.
    fn relocate_entry(
        &mut self,
        entry: kp::EntryId,
        group: kp::GroupId,
        now: chrono::NaiveDateTime,
    ) -> bool {
        let Some(from) = self.db.get_entry(entry).map(kp::Entry::parent_id) else {
            return false;
        };
        if from == group {
            return false;
        }
        let Some(mut moved) = self.db.entry_mut(entry) else {
            return false;
        };
        if moved.move_to(group).is_err() {
            return false;
        }
        moved.times.location_changed = Some(now);
        moved.times.last_modification = Some(now);
        moved.times.last_access = Some(now);
        self.touch_group(from, now);
        self.touch_group(group, now);
        true
    }

    /// Deletes an entry: into the recycle bin when the bin is enabled and the entry is not in
    /// it already, otherwise for good (with its history, whose passwords are wiped from memory,
    /// and a `DeletedObject` record).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`].
    pub fn delete_entry(&mut self, entry: EntryId) -> Result<Deletion, EditError> {
        let key = self.entry_key(entry)?;
        let Some(parent) = self.db.get_entry(key).map(kp::Entry::parent_id) else {
            return Err(EditError::EntryNotFound(entry));
        };
        let now = Times::now();
        let outcome = if self.recycle_bin_enabled() && !in_recycle_bin(&self.db, parent) {
            let bin = self.ensure_recycle_bin(now);
            self.relocate_entry(key, bin, now);
            Deletion::Recycled
        } else {
            self.remove_entry_for_good(key, now);
            self.touch_group(parent, now);
            Deletion::Permanent
        };
        self.mark_modified();
        Ok(outcome)
    }

    /// Removes the entry and records it as deleted.
    fn remove_entry_for_good(&mut self, entry: kp::EntryId, now: chrono::NaiveDateTime) {
        self.db.deleted_objects.insert(entry.uuid(), Some(now));
        if let Some(removed) = self.db.entry_mut(entry) {
            removed.remove();
        }
    }

    /// Moves an entry out of the recycle bin, back to the group it was in before (as KeePassXC
    /// records it in `PreviousParentGroup`), or to the root group when that group is gone or is
    /// itself in the recycle bin. Returns the group the entry is in now.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::NotInRecycleBin`] when the entry is not in
    /// the bin.
    pub fn restore_entry(&mut self, entry: EntryId) -> Result<GroupId, EditError> {
        let key = self.entry_key(entry)?;
        let Some(view) = self.entry(entry) else {
            return Err(EditError::EntryNotFound(entry));
        };
        if !view.in_recycle_bin() {
            return Err(EditError::NotInRecycleBin);
        }
        let target = view
            .previous_group()
            .map(GroupId::to_kp)
            .filter(|group| !in_recycle_bin(&self.db, *group))
            .unwrap_or_else(|| self.db.root().id());
        self.relocate_entry(key, target, Times::now());
        self.mark_modified();
        Ok(GroupId::from_kp(target))
    }

    // ---- groups ----------------------------------------------------------------------------

    /// Creates an empty group named `name` inside `parent` and returns its identifier. It gets
    /// the folder icon, as KeePassXC's `mkdir` does. The parent's times are not touched.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::InvalidText`].
    pub fn create_group(&mut self, parent: GroupId, name: &str) -> Result<GroupId, EditError> {
        let parent_key = self.group_key(parent)?;
        check_text("group name", name)?;
        let Some(mut parent_mut) = self.db.group_mut(parent_key) else {
            return Err(EditError::GroupNotFound(parent));
        };
        let mut group = parent_mut.add_group();
        let id = GroupId::from_kp(group.id());
        group.name = name.to_owned();
        group.set_icon_builtin(NEW_GROUP_ICON);
        self.mark_modified();
        Ok(id)
    }

    /// Renames a group (the root group included). Returns whether the name changed; the group's
    /// modification time is updated when it did.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::InvalidText`].
    pub fn rename_group(&mut self, group: GroupId, name: &str) -> Result<bool, EditError> {
        let key = self.group_key(group)?;
        check_text("group name", name)?;
        let Some(mut target) = self.db.group_mut(key) else {
            return Err(EditError::GroupNotFound(group));
        };
        if target.name == name {
            return Ok(false);
        }
        target.name = name.to_owned();
        self.touch_group(key, Times::now());
        self.mark_modified();
        Ok(true)
    }

    /// Moves a group, with everything in it, inside `new_parent` (as its last child). Sets the
    /// group's location, modification and access times to now and records the old parent as
    /// its previous parent. Moving a group to the parent it has does nothing.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::CannotMoveRoot`];
    /// [`EditError::MoveIntoItself`] when `new_parent` is the group or one of its descendants
    /// (this includes moving the recycle bin into itself).
    pub fn move_group(&mut self, group: GroupId, new_parent: GroupId) -> Result<(), EditError> {
        let key = self.group_key(group)?;
        let parent_key = self.group_key(new_parent)?;
        self.check_group_move(key, parent_key)?;
        if self.relocate_group(key, parent_key, Times::now()) {
            self.mark_modified();
        }
        Ok(())
    }

    fn check_group_move(
        &self,
        group: kp::GroupId,
        new_parent: kp::GroupId,
    ) -> Result<(), EditError> {
        if self
            .db
            .get_group(group)
            .is_some_and(|g| g.parent_id().is_none())
        {
            return Err(EditError::CannotMoveRoot);
        }
        if self.is_within(new_parent, group) {
            return Err(EditError::MoveIntoItself);
        }
        Ok(())
    }

    /// Moves the group (checked by the caller); false when it is there already.
    fn relocate_group(
        &mut self,
        group: kp::GroupId,
        new_parent: kp::GroupId,
        now: chrono::NaiveDateTime,
    ) -> bool {
        let Some(mut moved) = self.db.group_mut(group) else {
            return false;
        };
        if moved.parent_id() == Some(new_parent) || moved.move_to(new_parent).is_err() {
            return false;
        }
        moved.times.location_changed = Some(now);
        moved.times.last_modification = Some(now);
        moved.times.last_access = Some(now);
        true
    }

    /// Deletes a group with everything in it: into the recycle bin when the bin is enabled and
    /// the group is not in the bin, is not the bin and does not hold the bin; otherwise for good
    /// (entries and subgroups included, each recorded as deleted, passwords wiped from memory).
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::CannotDeleteRoot`].
    pub fn delete_group(&mut self, group: GroupId) -> Result<Deletion, EditError> {
        let key = self.group_key(group)?;
        if self
            .db
            .get_group(key)
            .is_some_and(|g| g.parent_id().is_none())
        {
            return Err(EditError::CannotDeleteRoot);
        }
        let now = Times::now();
        let bin = self.db.recycle_bin().map(|bin| bin.id());
        // a group that is in the bin, is the bin, or holds the bin is not recycled again
        let in_bin = in_recycle_bin(&self.db, key);
        let holds_bin = bin.is_some_and(|bin| self.is_within(bin, key));
        let outcome = if self.recycle_bin_enabled() && !in_bin && !holds_bin {
            let bin = self.ensure_recycle_bin(now);
            self.relocate_group(key, bin, now);
            Deletion::Recycled
        } else {
            self.remove_group_for_good(key, now);
            Deletion::Permanent
        };
        self.mark_modified();
        Ok(outcome)
    }

    /// Removes a group, its subgroups and all their entries, recording each as deleted;
    /// returns how many entries and groups went.
    fn remove_group_for_good(&mut self, group: kp::GroupId, now: chrono::NaiveDateTime) -> Removed {
        let mut removed = Removed::default();
        let mut pending = vec![group];
        while let Some(id) = pending.pop() {
            let Some(found) = self.db.get_group(id) else {
                continue;
            };
            pending.extend(found.group_ids());
            let entries: Vec<kp::EntryId> = found.entry_ids().collect();
            for entry in entries {
                self.db.deleted_objects.insert(entry.uuid(), Some(now));
                removed.entries += 1;
            }
            self.db.deleted_objects.insert(id.uuid(), Some(now));
            removed.groups += 1;
        }
        if let Some(target) = self.db.group_mut(group) {
            // removes the subgroups and entries too, wipes their secrets, and forgets the group
            // in the metadata (recycle bin, templates, last selected)
            target.remove();
        }
        removed
    }

    /// Moves a group out of the recycle bin, back inside the group it was in before (as
    /// KeePassXC records it in `PreviousParentGroup`), or inside the root group when that group
    /// is gone, is in the recycle bin, or is inside the group being restored. Returns the
    /// group's new parent.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::NotInRecycleBin`] when the group is not in the
    /// bin or is the bin itself.
    pub fn restore_group(&mut self, group: GroupId) -> Result<GroupId, EditError> {
        let key = self.group_key(group)?;
        let Some(view) = self.group(group) else {
            return Err(EditError::GroupNotFound(group));
        };
        let is_bin = self.db.recycle_bin().is_some_and(|bin| bin.id() == key);
        if is_bin || !view.in_recycle_bin() {
            return Err(EditError::NotInRecycleBin);
        }
        let target = view
            .previous_parent()
            .map(GroupId::to_kp)
            .filter(|parent| !in_recycle_bin(&self.db, *parent) && !self.is_within(*parent, key))
            .unwrap_or_else(|| self.db.root().id());
        self.relocate_group(key, target, Times::now());
        self.mark_modified();
        Ok(GroupId::from_kp(target))
    }

    // ---- recycle bin -----------------------------------------------------------------------

    /// Permanently deletes everything in the recycle bin (the bin group stays), recording each
    /// entry and group as deleted. Does nothing, like KeePassXC, when the recycle bin is
    /// disabled or does not exist yet.
    ///
    /// # Errors
    ///
    /// None today; the result type leaves room for refusals.
    pub fn empty_recycle_bin(&mut self) -> Result<Removed, EditError> {
        let mut removed = Removed::default();
        if !self.recycle_bin_enabled() {
            return Ok(removed);
        }
        let Some(bin) = self.db.recycle_bin() else {
            return Ok(removed);
        };
        let bin_id = bin.id();
        let entries: Vec<kp::EntryId> = bin.entry_ids().collect();
        let groups: Vec<kp::GroupId> = bin.group_ids().collect();
        let now = Times::now();
        for entry in entries {
            self.db.deleted_objects.insert(entry.uuid(), Some(now));
            removed.entries += 1;
        }
        for group in groups {
            let mut pending = vec![group];
            while let Some(id) = pending.pop() {
                let Some(found) = self.db.get_group(id) else {
                    continue;
                };
                pending.extend(found.group_ids());
                let group_entries: Vec<kp::EntryId> = found.entry_ids().collect();
                for entry in group_entries {
                    self.db.deleted_objects.insert(entry.uuid(), Some(now));
                    removed.entries += 1;
                }
                self.db.deleted_objects.insert(id.uuid(), Some(now));
                removed.groups += 1;
            }
        }
        if removed != Removed::default() {
            if let Some(mut bin) = self.db.group_mut(bin_id) {
                bin.clear_contents();
            }
            self.touch_group(bin_id, now);
            self.mark_modified();
        }
        Ok(removed)
    }

    /// True when the group is the recycle bin or lies inside it.
    pub fn is_in_recycle_bin(&self, group: GroupId) -> bool {
        in_recycle_bin(&self.db, group.to_kp())
    }
}
