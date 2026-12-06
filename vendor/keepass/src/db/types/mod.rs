pub(crate) mod attachment;
pub(crate) mod autotype;
pub(crate) mod color;
pub(crate) mod custom_data;
pub(crate) mod entry;
pub(crate) mod group;
pub(crate) mod history;
pub(crate) mod icon;
pub(crate) mod meta;
pub(crate) mod ordered_map;
pub(crate) mod tags;
pub(crate) mod times;
pub(crate) mod value;

use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

pub use attachment::{Attachment, AttachmentId, AttachmentMut, AttachmentRef};
pub use autotype::{AutoType, AutoTypeAssociation, DataTransferObfuscation};
pub use color::{Color, ParseColorError};
pub use custom_data::{CustomDataItem, CustomDataValue};
pub use entry::{DestinationGroupNotFoundError, Entry, EntryId, EntryMut, EntryRef, EntryTrack};
pub use group::{
    DuplicateEntryIdError, DuplicateGroupIdError, Group, GroupId, GroupMut, GroupRef, GroupTrack,
    MoveGroupError,
};
pub use history::History;
pub use icon::{CustomIcon, CustomIconId, CustomIconMut, CustomIconNotFoundError, CustomIconRef, Icon};
pub use meta::{MemoryProtection, Meta};
pub(crate) use ordered_map::KeyInterner;
pub use ordered_map::OrderedMap;
pub use tags::Tags;
pub use times::Times;
pub use value::Value;

use crate::config::DatabaseConfig;

use chrono::NaiveDateTime;
use uuid::Uuid;

/// A decrypted KeePass database
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct Database {
    /// Configuration settings of the database such as encryption and compression algorithms
    pub config: DatabaseConfig,

    /// Metadata of the KeePass database
    pub meta: Meta,

    /// Root node of the KeePass database
    pub(crate) root: GroupId,

    /// All attachments in the database, stored in a flat HashMap
    pub(crate) attachments: HashMap<AttachmentId, Attachment>,

    /// All custom icons in the database, stored in a flat HashMap
    pub(crate) custom_icons: IndexMap<CustomIconId, CustomIcon>,

    /// All entries in the database, stored in a flat HashMap
    ///
    /// Aegis: boxed (upstream: `Entry` inline). The map keeps up to two slots per entry and an
    /// [Entry] is several hundred bytes, so inline entries paid for the empty slots too (step 4.13).
    pub(crate) entries: HashMap<EntryId, Box<Entry>>,

    /// All groups in the database, stored in a flat HashMap
    pub(crate) groups: HashMap<GroupId, Group>,

    /// References to previously-deleted objects and their deletion times.
    pub deleted_objects: IndexMap<Uuid, Option<NaiveDateTime>>,

    /// Aegis: elements under `KeePassFile`, `Meta` and `Root` this crate does not model, as raw
    /// XML, written back on save (see `format::xml_db::unknown`)
    #[cfg_attr(feature = "serialization", serde(skip))]
    pub(crate) unknown_xml: crate::format::xml_db::unknown::UnknownXml,

    /// Aegis: KDBX 4 header fields with ids this crate does not know, written back on save
    #[cfg_attr(feature = "serialization", serde(skip))]
    pub(crate) unknown_header_fields: UnknownHeaderFields,
}

/// Aegis: KDBX 4 outer and inner header fields with an id this crate does not interpret (the
/// outer comment field included), as (id, data) in file order. Inner header data comes from the
/// encrypted payload, so it is zeroized on drop.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct UnknownHeaderFields {
    pub(crate) outer: Vec<(u8, Vec<u8>)>,
    pub(crate) inner: Vec<(u8, zeroize::Zeroizing<Vec<u8>>)>,
}

/// Aegis: every (history position, attachment) use of an entry: `None` is the current version.
fn attachment_uses(entry: &Entry) -> impl Iterator<Item = (Option<usize>, AttachmentId)> + '_ {
    let versions = entry.history.iter().flat_map(|h| h.entries.iter().enumerate());
    std::iter::once((None, entry))
        .chain(versions.map(|(i, version)| (Some(i), version)))
        .flat_map(|(index, version)| version.attachments.values().map(move |id| (index, *id)))
}

impl Database {
    /// Create a new database with a single root group and no entries, groups, or attachments.
    ///
    /// The root group will be assigned a new random UUID.
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self::new_with_root_id(GroupId::new())
    }

    /// Create a new database with the given configuration and a single root group.
    ///
    /// The root group will be assigned a new random UUID.
    pub fn with_config(config: DatabaseConfig) -> Self {
        Self::with_data(config, GroupId::new())
    }

    /// Create a new database with the given group UUID
    pub fn new_with_root_id(root_id: GroupId) -> Self {
        let root = Group::with_id(root_id, None);

        let mut groups = HashMap::new();
        groups.insert(root_id, root);

        Database {
            config: DatabaseConfig::default(),
            meta: Meta::default(),
            root: root_id,
            attachments: HashMap::new(),
            custom_icons: IndexMap::new(),
            entries: HashMap::new(),
            groups,
            deleted_objects: IndexMap::new(),
            unknown_xml: Default::default(),
            unknown_header_fields: Default::default(),
        }
    }

    pub(crate) fn with_data(config: DatabaseConfig, root_id: GroupId) -> Self {
        let root = Group::with_id(root_id, None);

        let mut groups = HashMap::new();
        groups.insert(root_id, root);

        Database {
            config,
            meta: Meta::default(),
            root: root_id,
            attachments: HashMap::new(),
            custom_icons: IndexMap::new(),
            entries: HashMap::new(),
            groups,
            deleted_objects: IndexMap::new(),
            unknown_xml: Default::default(),
            unknown_header_fields: Default::default(),
        }
    }

    /// Get an immutable reference to the root group of the database.
    pub fn root(&self) -> GroupRef<'_> {
        GroupRef::new(self, self.root)
    }

    /// Get a mutable reference to the root group of the database.
    pub fn root_mut(&mut self) -> GroupMut<'_> {
        GroupMut::new(self, self.root)
    }

    /// Get an immutable reference to the recycle bin group, if it exists
    pub fn recycle_bin(&self) -> Option<GroupRef<'_>> {
        let recyclebin_id = self.meta.recyclebin_uuid.map(GroupId::from_uuid)?;
        self.group(recyclebin_id)
    }

    /// Get a mutable reference to the recycle bin group, if it exists
    pub fn recycle_bin_mut(&mut self) -> Option<GroupMut<'_>> {
        let recyclebin_id = self.meta.recyclebin_uuid.map(GroupId::from_uuid)?;
        self.group_mut(recyclebin_id)
    }

    /// True when the attachment IDs are exactly 0..n, as a file stores them.
    #[cfg(feature = "save_kdbx4")]
    pub(crate) fn has_dense_attachment_ids(&self) -> bool {
        (0..self.attachments.len()).all(|i| self.attachments.contains_key(&AttachmentId::new(i)))
    }

    /// A copy of the database whose attachment IDs run 0..n in their current
    /// order, with every reference to them (entries and their history)
    /// updated. Removing an attachment leaves a gap in the IDs, while a file
    /// refers to attachments by their position in the inner header: without
    /// this, every attachment after the gap would be read back as the next
    /// one's data.
    #[cfg(feature = "save_kdbx4")]
    pub(crate) fn with_dense_attachment_ids(&self) -> Database {
        let mut ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        ids.sort_by_key(|id| id.id());
        let renumbered: HashMap<AttachmentId, AttachmentId> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, AttachmentId::new(i)))
            .collect();
        let new_id = |id: &AttachmentId| renumbered.get(id).copied().unwrap_or(*id);

        let mut db = self.clone();
        db.attachments = self
            .attachments
            .values()
            .map(|attachment| {
                let mut attachment = attachment.clone();
                attachment.id = new_id(&attachment.id);
                (attachment.id, attachment)
            })
            .collect();
        for entry in db.entries.values_mut() {
            for id in entry.attachments.values_mut() {
                *id = new_id(id);
            }
            if let Some(history) = entry.history.as_mut() {
                for version in history.entries.iter_mut() {
                    for id in version.attachments.values_mut() {
                        *id = new_id(id);
                    }
                }
            }
        }
        db
    }

    /// Aegis: renumbers the attachments in place so that their IDs run 0..n in their current
    /// order, as they do after reading a file, and updates every reference to them (entries and
    /// their history). Removing an attachment leaves a gap in the IDs; a file refers to
    /// attachments by position, so a database with a gap is not equal to the same database
    /// written and read again. Does nothing when the IDs are already dense. Moves the data, never
    /// copies it.
    pub fn compact_attachment_ids(&mut self) {
        if (0..self.attachments.len()).all(|i| self.attachments.contains_key(&AttachmentId::new(i))) {
            return;
        }
        let mut ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        ids.sort_by_key(|id| id.id());
        let renumbered: HashMap<AttachmentId, AttachmentId> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, AttachmentId::new(i)))
            .collect();
        let new_id = |id: &AttachmentId| renumbered.get(id).copied().unwrap_or(*id);

        let old = std::mem::take(&mut self.attachments);
        self.attachments = old
            .into_values()
            .map(|mut attachment| {
                attachment.id = new_id(&attachment.id);
                (attachment.id, attachment)
            })
            .collect();
        for entry in self.entries.values_mut() {
            for id in entry.attachments.values_mut() {
                *id = new_id(id);
            }
            if let Some(history) = entry.history.as_mut() {
                for version in history.entries.iter_mut() {
                    for id in version.attachments.values_mut() {
                        *id = new_id(id);
                    }
                }
            }
        }
    }

    /// Rebuilds each attachment's references from the entries and their
    /// history as they are now, and removes the attachments that nothing
    /// refers to any more. Returns how many were removed.
    ///
    /// Replacing an entry's history directly (to trim it, say) leaves the
    /// attachments only the dropped versions used in the database, where
    /// saving would still write them, and leaves references to history
    /// positions that no longer hold the same version. This puts both right.
    pub fn remove_unused_attachments(&mut self) -> usize {
        self.rebuild_attachment_refs();
        let before = self.attachments.len();
        self.attachments
            .retain(|_, attachment| !attachment.entries.is_empty());
        before - self.attachments.len()
    }

    /// Aegis: rebuilds every attachment's back-references from the entries and their history
    /// as they are now, without removing anything. Called after reading a file (upstream left
    /// the sets empty, see `EntryMut::remove`).
    pub(crate) fn rebuild_attachment_refs(&mut self) {
        for attachment in self.attachments.values_mut() {
            attachment.entries.clear();
        }
        for entry in self.entries.values() {
            for (index, id) in attachment_uses(entry) {
                if let Some(attachment) = self.attachments.get_mut(&id) {
                    attachment.entries.insert((entry.id, index));
                }
            }
        }
    }

    /// Aegis: recomputes the back-references of one attachment from the entries and their
    /// history, and removes the attachment when nothing uses it any more.
    pub(crate) fn refresh_attachment_refs(&mut self, id: AttachmentId) {
        let uses: HashSet<(EntryId, Option<usize>)> = self
            .entries
            .values()
            .flat_map(|entry| {
                attachment_uses(entry)
                    .filter(move |(_, used)| *used == id)
                    .map(move |(index, _)| (entry.id, index))
            })
            .collect();
        if uses.is_empty() {
            self.attachments.remove(&id);
        } else if let Some(attachment) = self.attachments.get_mut(&id) {
            attachment.entries = uses;
        }
    }

    /// Aegis: recomputes the back-references of a batch of attachments in a single pass over all
    /// remaining entries and removes any attachment in `ids` that is no longer referenced.
    /// Equivalent to calling [Database::refresh_attachment_refs] for each id in `ids`, without
    /// scanning the database once per attachment.
    pub(crate) fn refresh_attachment_refs_batch(&mut self, ids: &HashSet<AttachmentId>) {
        if ids.is_empty() {
            return;
        }
        for id in ids {
            if let Some(attachment) = self.attachments.get_mut(id) {
                attachment.entries.clear();
            }
        }
        for entry in self.entries.values() {
            for (index, used) in attachment_uses(entry) {
                if ids.contains(&used) {
                    if let Some(attachment) = self.attachments.get_mut(&used) {
                        attachment.entries.insert((entry.id, index));
                    }
                }
            }
        }
        for id in ids {
            if self
                .attachments
                .get(id)
                .is_some_and(|attachment| attachment.entries.is_empty())
            {
                self.attachments.remove(id);
            }
        }
    }

    /// Aegis: bulk-removes `removed_entries` and `removed_groups` from the database in O(N),
    /// clearing custom icon back-references, `last_top_visible_entry`, stale `meta` group UUIDs,
    /// and refreshing only the attachments those entries referenced in a single pass.
    pub(crate) fn remove_entries_and_groups_bulk(
        &mut self,
        removed_entries: &[EntryId],
        removed_groups: &[GroupId],
    ) {
        let mut touched_attachments: HashSet<AttachmentId> = HashSet::new();
        let mut removed_entry_set: HashSet<EntryId> = HashSet::with_capacity(removed_entries.len());

        for &entry_id in removed_entries {
            if let Some(entry) = self.entries.remove(&entry_id) {
                removed_entry_set.insert(entry_id);
                if let Some(Icon::Custom(icon_id)) = entry.icon {
                    if let Some(icon) = self.custom_icons.get_mut(&icon_id) {
                        icon.entries.remove(&(entry_id, None));
                    }
                }
                touched_attachments.extend(entry.attachments.values().copied());
                if let Some(history) = &entry.history {
                    for (idx, version) in history.entries.iter().enumerate() {
                        if let Some(Icon::Custom(icon_id)) = version.icon {
                            if let Some(icon) = self.custom_icons.get_mut(&icon_id) {
                                icon.entries.remove(&(entry_id, Some(idx)));
                            }
                        }
                        touched_attachments.extend(version.attachments.values().copied());
                    }
                }
            }
        }

        for &group_id in removed_groups {
            if let Some(group) = self.groups.remove(&group_id) {
                if let Some(Icon::Custom(icon_id)) = group.icon {
                    if let Some(icon) = self.custom_icons.get_mut(&icon_id) {
                        icon.groups.remove(&group_id);
                    }
                }
            }
            let uuid = group_id.uuid();
            if self.meta.recyclebin_uuid == Some(uuid) {
                self.meta.recyclebin_uuid = None;
            }
            if self.meta.entry_templates_group == Some(uuid) {
                self.meta.entry_templates_group = None;
            }
            if self.meta.last_selected_group == Some(uuid) {
                self.meta.last_selected_group = None;
            }
            if self.meta.last_top_visible_group == Some(uuid) {
                self.meta.last_top_visible_group = None;
            }
        }

        if !removed_entry_set.is_empty() {
            for group in self.groups.values_mut() {
                if group
                    .last_top_visible_entry
                    .is_some_and(|eid| removed_entry_set.contains(&eid))
                {
                    group.last_top_visible_entry = None;
                }
            }
        }

        self.refresh_attachment_refs_batch(&touched_attachments);
    }

    /// Aegis: rebuilds every custom icon's back-references (the entries, history versions
    /// included, and groups that use it) from the entries and groups as they are now. The
    /// custom icon counterpart of the attachment recount in
    /// [Database::remove_unused_attachments]; needed after history versions were removed or
    /// replaced through [History::entries_mut], since the sets name history positions.
    pub fn rebuild_custom_icon_refs(&mut self) {
        for icon in self.custom_icons.values_mut() {
            icon.entries.clear();
            icon.groups.clear();
        }
        for entry in self.entries.values() {
            if let Some(Icon::Custom(icon_id)) = &entry.icon {
                if let Some(icon) = self.custom_icons.get_mut(icon_id) {
                    icon.entries.insert((entry.id, None));
                }
            }
            for (index, version) in entry.history.iter().flat_map(|h| h.entries.iter().enumerate()) {
                if let Some(Icon::Custom(icon_id)) = &version.icon {
                    if let Some(icon) = self.custom_icons.get_mut(icon_id) {
                        icon.entries.insert((entry.id, Some(index)));
                    }
                }
            }
        }
        for group in self.groups.values() {
            if let Some(Icon::Custom(icon_id)) = &group.icon {
                if let Some(icon) = self.custom_icons.get_mut(icon_id) {
                    icon.groups.insert(group.id);
                }
            }
        }
    }

    /// Get the number of attachments in the database
    pub fn num_attachments(&self) -> usize {
        self.attachments.len()
    }

    /// Get the number of custom icons in the database
    pub fn num_custom_icons(&self) -> usize {
        self.custom_icons.len()
    }

    /// Get the number of entries in the database
    pub fn num_entries(&self) -> usize {
        self.entries.len()
    }

    /// Get the number of groups in the database, including the root group and the recycle bin (if it exists)
    pub fn num_groups(&self) -> usize {
        self.groups.len()
    }

    /// Iterate over all attachments with immutable access.
    pub fn iter_all_attachments(&self) -> impl Iterator<Item = AttachmentRef<'_>> + '_ {
        self.attachments
            .keys()
            .map(move |id| AttachmentRef::new(self, *id))
    }

    /// Iterate over all attachments with mutable access. The provided closure is
    /// called for each `AttachmentMut` and borrows are limited to the closure body.
    pub fn foreach_attachment_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(AttachmentMut<'_>),
    {
        let ids: Vec<AttachmentId> = self.attachments.keys().copied().collect();
        for id in ids {
            f(AttachmentMut::new(self, id));
        }
    }

    /// Iterate over all entries with immutable access.
    pub fn iter_all_entries(&self) -> impl Iterator<Item = EntryRef<'_>> + '_ {
        self.entries.keys().map(move |id| EntryRef::new(self, *id))
    }

    /// Iterate over all entries with mutable access. The provided closure is
    /// called for each `EntryMut` and borrows are limited to the closure body.
    pub fn foreach_entry_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(EntryMut<'_>),
    {
        let ids: Vec<EntryId> = self.entries.keys().copied().collect();
        for id in ids {
            f(EntryMut::new(self, id));
        }
    }

    /// Iterate over all custom icons with immutable access.
    pub fn iter_all_custom_icons(&self) -> impl Iterator<Item = CustomIconRef<'_>> + '_ {
        self.custom_icons
            .keys()
            .map(move |id| CustomIconRef::new(self, *id))
    }

    /// Iterate over all custom icons with mutable access. The provided closure is
    /// called for each `CustomIconMut` and borrows are limited to the closure body.
    pub fn foreach_custom_icon_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(CustomIconMut<'_>),
    {
        let ids: Vec<CustomIconId> = self.custom_icons.keys().copied().collect();
        for id in ids {
            f(CustomIconMut::new(self, id));
        }
    }

    /// Iterate over all groups with immutable access. This includes the root group and the recycle
    /// bin (if it exists).
    pub fn iter_all_groups(&self) -> impl Iterator<Item = GroupRef<'_>> + '_ {
        self.groups.keys().map(move |id| GroupRef::new(self, *id))
    }

    /// Iterate over all groups with mutable access. The provided closure is
    /// called for each `GroupMut` and borrows are limited to the closure body.
    pub fn foreach_group_mut<F>(&mut self, mut f: F)
    where
        F: FnMut(GroupMut<'_>),
    {
        let ids: Vec<GroupId> = self.groups.keys().copied().collect();
        for id in ids {
            f(GroupMut::new(self, id));
        }
    }

    /// Get an immutable reference to the attachment with the given ID, if it exists
    pub fn attachment(&self, id: AttachmentId) -> Option<AttachmentRef<'_>> {
        self.attachments
            .contains_key(&id)
            .then(move || AttachmentRef::new(self, id))
    }

    /// Get a mutable reference to the attachment with the given ID, if it exists
    pub fn attachment_mut(&mut self, id: AttachmentId) -> Option<AttachmentMut<'_>> {
        self.attachments
            .contains_key(&id)
            .then(move || AttachmentMut::new(self, id))
    }

    /// Get an immutable reference to the custom icon with the given ID, if it exists
    pub fn custom_icon(&self, id: CustomIconId) -> Option<CustomIconRef<'_>> {
        self.custom_icons
            .contains_key(&id)
            .then(move || CustomIconRef::new(self, id))
    }

    /// Get a mutable reference to the custom icon with the given ID, if it exists
    pub fn custom_icon_mut(&mut self, id: CustomIconId) -> Option<CustomIconMut<'_>> {
        self.custom_icons
            .contains_key(&id)
            .then(move || CustomIconMut::new(self, id))
    }

    /// Get an immutable reference to the entry with the given ID, if it exists
    pub fn entry(&self, id: EntryId) -> Option<EntryRef<'_>> {
        self.entries
            .contains_key(&id)
            .then(move || EntryRef::new(self, id))
    }

    /// Get a mutable reference to the entry with the given ID, if it exists
    pub fn entry_mut(&mut self, id: EntryId) -> Option<EntryMut<'_>> {
        self.entries
            .contains_key(&id)
            .then(move || EntryMut::new(self, id))
    }

    /// Get an immutable reference to the group with the given ID, if it exists
    pub fn group(&self, id: GroupId) -> Option<GroupRef<'_>> {
        self.groups
            .contains_key(&id)
            .then(move || GroupRef::new(self, id))
    }

    /// Get a mutable reference to the group with the given ID, if it exists
    pub fn group_mut(&mut self, id: GroupId) -> Option<GroupMut<'_>> {
        self.groups
            .contains_key(&id)
            .then(move || GroupMut::new(self, id))
    }

    /// Aegis: the entry with the given ID, borrowed for as long as the database. Unlike
    /// [Database::entry], whose [EntryRef] only lends the entry for its own lifetime, this lets
    /// a caller keep `&str` views of the entry's fields without copying them.
    pub fn get_entry(&self, id: EntryId) -> Option<&Entry> {
        self.entries.get(&id).map(|entry| &**entry)
    }

    /// Aegis: the group with the given ID, borrowed for as long as the database (see
    /// [Database::get_entry]).
    pub fn get_group(&self, id: GroupId) -> Option<&Group> {
        self.groups.get(&id)
    }

    /// Aegis: the attachment with the given ID, borrowed for as long as the database (see
    /// [Database::get_entry]).
    pub fn get_attachment(&self, id: AttachmentId) -> Option<&Attachment> {
        self.attachments.get(&id)
    }

    /// Aegis: the custom icon with the given ID, borrowed for as long as the database (see
    /// [Database::get_entry]).
    pub fn get_custom_icon(&self, id: CustomIconId) -> Option<&CustomIcon> {
        self.custom_icons.get(&id)
    }

    /// Aegis: every custom icon, in file order (the order of `Meta/CustomIcons`; a new icon goes
    /// last). [Database::iter_all_custom_icons] gives the same order, but its items only lend
    /// the icon for their own lifetime.
    pub fn custom_icons_ordered(&self) -> impl Iterator<Item = &CustomIcon> + '_ {
        self.custom_icons.values()
    }

    /// Aegis: adds a custom icon to the database, used by nothing yet, as the last one, and
    /// returns its ID. Nothing is checked about `data` (it is stored as given). If an icon
    /// with the same `data` exists, nothing is added and its ID is returned instead, as
    /// KeePassXC does (`Metadata::findCustomIcon`).
    pub fn add_custom_icon(
        &mut self,
        data: Vec<u8>,
        name: Option<String>,
        modified: Option<NaiveDateTime>,
    ) -> CustomIconId {
        if let Some(existing) = self.custom_icons.values().find(|icon| icon.data == data) {
            return existing.id;
        }
        let id = CustomIconId::new();
        self.custom_icons.insert(
            id,
            CustomIcon {
                id,
                entries: HashSet::new(),
                groups: HashSet::new(),
                name,
                last_modification_time: modified,
                data,
            },
        );
        id
    }
}
