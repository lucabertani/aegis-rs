//! Standard and custom icons of entries and groups.
//!
//! Every entry and group has an icon: one of the [`STANDARD_ICON_COUNT`] standard icons, by
//! number, or a custom image stored in the database ([`CustomIconView`]). Custom images are kept
//! exactly as given (a PNG, never decoded, resized or checked beyond its signature); an image
//! that is already in the database is not stored twice.
//!
//! Behaviour follows KeePassXC 2.8.0, read from its sources (`Entry::setIcon`, `Group::setIcon`,
//! `EditWidgetIcons::addCustomIcon`, `Metadata::removeCustomIcon` and
//! `DatabaseSettingsWidgetMaintenance::removeSingleCustomIcon`):
//!
//! - choosing an icon for an entry is a change of the entry (history version, times); for a
//!   group it only updates the group's times;
//! - adding an image identical to one the database has returns the existing icon;
//! - deleting an icon puts the standard icon 0 on the entries that used it and 48 (the folder)
//!   on the groups, updating their times but adding no history version; history versions that
//!   used it get icon 0 without any change of times; the deletion is recorded as a deleted
//!   object, as KeePassXC does for an icon.

use keepass::db::{self as kp, Icon, Times};

use super::{
    CustomIconId, EntryId, GroupId, IconRef, Timestamp, Vault,
    edit::{EditError, check_text},
};

/// How many standard icons there are: numbers 0 to 68 (KeePass's set, which KeePassXC ships as
/// `C00_*` to `C68_*`; KeePassXC shows icon 0 for a number outside it).
pub const STANDARD_ICON_COUNT: usize = 69;
/// The standard icon KeePassXC gives a new entry, and puts back on an entry whose custom icon is
/// deleted.
const DEFAULT_ENTRY_ICON: usize = 0;
/// The standard icon of a new group (the folder), likewise.
const DEFAULT_GROUP_ICON: usize = 48;
/// The first bytes of every PNG file.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
/// Largest image [`Vault::add_custom_icon`] accepts: 256 KB (256 * 1024 bytes, decision D55).
/// Icons that a file already holds are never checked against it.
pub const MAX_CUSTOM_ICON_BYTES: usize = 256 * 1024;

/// A custom icon stored in the database: its image, as it was added.
#[derive(Clone, Copy)]
pub struct CustomIconView<'a> {
    icon: &'a kp::CustomIcon,
}

impl<'a> CustomIconView<'a> {
    /// The icon's identifier.
    pub fn id(&self) -> CustomIconId {
        CustomIconId::from_bytes(self.icon.id().uuid().into_bytes())
    }

    /// The icon's name (KeePassXC uses the name of the file it came from), if it has one.
    pub fn name(&self) -> Option<&'a str> {
        self.icon.name.as_deref()
    }

    /// The image, byte for byte as it was added (normally a PNG).
    pub fn data(&self) -> &'a [u8] {
        &self.icon.data
    }

    /// When the icon was added or last changed, if the file says.
    pub fn modified(&self) -> Option<Timestamp> {
        self.icon
            .last_modification_time
            .map(|time| Timestamp::from_unix_seconds(time.and_utc().timestamp()))
    }
}

impl std::fmt::Debug for CustomIconView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CustomIconView")
            .field("id", &self.id())
            .field("name", &self.name())
            .field("bytes", &self.data().len())
            .finish()
    }
}

/// How many entries and groups use a custom icon (entries counted by their current version).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct IconUsage {
    /// Entries whose current version has the icon.
    pub entries: usize,
    /// Groups that have the icon.
    pub groups: usize,
}

fn uses_icon(icon: Option<&Icon>, wanted: &Icon) -> bool {
    icon == Some(wanted)
}

impl Vault {
    /// Every custom icon of the database, in file order (a new one goes last).
    pub fn custom_icons(&self) -> impl Iterator<Item = CustomIconView<'_>> + '_ {
        self.db
            .custom_icons_ordered()
            .map(|icon| CustomIconView { icon })
    }

    /// The custom icon with this identifier, if the database has it.
    pub fn custom_icon(&self, id: CustomIconId) -> Option<CustomIconView<'_>> {
        self.custom_icons().find(|icon| icon.id() == id)
    }

    /// How many entries and groups use the custom icon; `None` when there is no such icon.
    pub fn custom_icon_usage(&self, id: CustomIconId) -> Option<IconUsage> {
        let key = self.icon_key(id)?;
        let wanted = Icon::Custom(key);
        Some(IconUsage {
            entries: self
                .db
                .iter_all_entries()
                .filter(|entry| uses_icon(entry.icon(), &wanted))
                .count(),
            groups: self
                .db
                .iter_all_groups()
                .filter(|group| uses_icon(group.icon(), &wanted))
                .count(),
        })
    }

    /// The backend's identifier of the custom icon `id` (its UUID is not constructible from
    /// outside the backend, so it is looked up).
    fn icon_key(&self, id: CustomIconId) -> Option<kp::CustomIconId> {
        self.db
            .custom_icons_ordered()
            .map(kp::CustomIcon::id)
            .find(|key| key.uuid().into_bytes() == *id.as_bytes())
    }

    /// The backend's icon for `icon`, after checking that it exists.
    fn backend_icon(&self, icon: IconRef) -> Result<Icon, EditError> {
        match icon {
            IconRef::Standard(number) if number < STANDARD_ICON_COUNT => Ok(Icon::BuiltIn(number)),
            IconRef::Standard(number) => Err(EditError::InvalidStandardIcon(number)),
            IconRef::Custom(id) => self
                .icon_key(id)
                .map(Icon::Custom)
                .ok_or(EditError::IconNotFound(id)),
        }
    }

    /// Adds an image to the database as a custom icon and returns its identifier. `png` is
    /// stored as given: nothing is decoded or resized. When an icon with exactly the same bytes
    /// exists already, nothing is added and that icon's identifier is returned (its name is not
    /// changed). A new icon records the current time. Adding it marks the vault as modified
    /// only when it is new.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidIconData`] for empty data or data that does not start with the PNG
    /// signature; [`EditError::IconTooLarge`] for more than
    /// [`MAX_CUSTOM_ICON_BYTES`] (256 KB); [`EditError::InvalidText`] for a name XML cannot carry.
    pub fn add_custom_icon(
        &mut self,
        png: &[u8],
        name: Option<&str>,
    ) -> Result<CustomIconId, EditError> {
        if !png.starts_with(&PNG_SIGNATURE) {
            return Err(EditError::InvalidIconData);
        }
        if png.len() > MAX_CUSTOM_ICON_BYTES {
            return Err(EditError::IconTooLarge);
        }
        if let Some(name) = name {
            check_text("icon name", name)?;
        }
        let before = self.db.num_custom_icons();
        let key =
            self.db
                .add_custom_icon(png.to_vec(), name.map(str::to_owned), Some(Times::now()));
        if self.db.num_custom_icons() != before {
            self.mark_modified();
        }
        Ok(CustomIconId::from_bytes(key.uuid().into_bytes()))
    }

    /// Gives an entry an icon. Returns whether it changed (an entry with no icon set counts as
    /// having standard icon 0, as KeePassXC reads it). A change is a change of the entry: it
    /// goes to the history and the modification and access times are set to now.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::InvalidStandardIcon`];
    /// [`EditError::IconNotFound`].
    pub fn set_entry_icon(&mut self, entry: EntryId, icon: IconRef) -> Result<bool, EditError> {
        let wanted = self.backend_icon(icon)?;
        let current = self
            .db
            .get_entry(entry.to_kp())
            .ok_or(EditError::EntryNotFound(entry))?
            .icon()
            .cloned()
            .unwrap_or(Icon::BuiltIn(DEFAULT_ENTRY_ICON));
        if current == wanted {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| match wanted {
            Icon::BuiltIn(number) => tracked.set_icon_builtin(number),
            // the identifier was found just above
            Icon::Custom(id) => {
                let _ = tracked.set_icon_custom(id);
            }
        })?;
        self.db.rebuild_custom_icon_refs();
        Ok(true)
    }

    /// Gives a group an icon. Returns whether it changed (a group with no icon set counts as
    /// having standard icon 48, the folder). The group's modification and access times are set
    /// to now when it did.
    ///
    /// # Errors
    ///
    /// [`EditError::GroupNotFound`]; [`EditError::InvalidStandardIcon`];
    /// [`EditError::IconNotFound`].
    pub fn set_group_icon(&mut self, group: GroupId, icon: IconRef) -> Result<bool, EditError> {
        let key = self.group_key(group)?;
        let wanted = self.backend_icon(icon)?;
        let current = self
            .db
            .get_group(key)
            .ok_or(EditError::GroupNotFound(group))?
            .icon()
            .cloned()
            .unwrap_or(Icon::BuiltIn(DEFAULT_GROUP_ICON));
        if current == wanted {
            return Ok(false);
        }
        if let Some(mut target) = self.db.group_mut(key) {
            match wanted {
                Icon::BuiltIn(number) => target.set_icon_builtin(number),
                Icon::Custom(id) => {
                    let _ = target.set_icon_custom(id);
                }
            }
        }
        self.touch_group(key, Times::now());
        self.db.rebuild_custom_icon_refs();
        self.mark_modified();
        Ok(true)
    }

    /// Deletes a custom icon from the database. Entries that used it get standard icon 0 and
    /// groups standard icon 48, with their modification and access times set to now (no history
    /// version is added); history versions that used it get icon 0 and keep their times. The
    /// deletion is recorded as a deleted object.
    ///
    /// # Errors
    ///
    /// [`EditError::IconNotFound`].
    pub fn delete_custom_icon(&mut self, id: CustomIconId) -> Result<(), EditError> {
        let key = self.icon_key(id).ok_or(EditError::IconNotFound(id))?;
        let used = Icon::Custom(key);
        let now = Times::now();
        let entries: Vec<kp::EntryId> =
            self.db.iter_all_entries().map(|entry| entry.id()).collect();
        for entry in entries {
            let Some(mut entry) = self.db.entry_mut(entry) else {
                continue;
            };
            if uses_icon(entry.icon(), &used) {
                entry.set_icon_builtin(DEFAULT_ENTRY_ICON);
                entry.times.last_modification = Some(now);
                entry.times.last_access = Some(now);
            }
            let versions = entry.history.as_ref().map_or(0, |h| h.get_entries().len());
            for index in 0..versions {
                if let Some(mut version) = entry.historical(index)
                    && uses_icon(version.icon(), &used)
                {
                    version.set_icon_builtin(DEFAULT_ENTRY_ICON);
                }
            }
        }
        let groups: Vec<kp::GroupId> = self.db.iter_all_groups().map(|group| group.id()).collect();
        for group in groups {
            let Some(mut target) = self.db.group_mut(group) else {
                continue;
            };
            if uses_icon(target.icon(), &used) {
                target.set_icon_builtin(DEFAULT_GROUP_ICON);
                target.times.last_modification = Some(now);
                target.times.last_access = Some(now);
            }
        }
        if let Some(icon) = self.db.custom_icon_mut(key) {
            icon.remove();
        }
        self.db.deleted_objects.insert(key.uuid(), Some(now));
        self.db.rebuild_custom_icon_refs();
        self.mark_modified();
        Ok(())
    }
}
