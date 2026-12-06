//! Settings of the database itself: name, description, default user name, recycle bin on or
//! off, history limits.
//!
//! Behaviour follows KeePassXC 2.8.0, read from its sources (`Metadata::set*`,
//! `DatabaseSettingsWidgetGeneral::saveSettings`):
//!
//! - setting the name, the description or the default user name to a new text records it and
//!   the matching `DatabaseNameChanged` / `DatabaseDescriptionChanged` / `DefaultUserNameChanged`
//!   time; any real change of these settings also sets `SettingsChanged`;
//! - "no limit" for the history is stored as `-1` in `HistoryMaxItems` / `HistoryMaxSize`;
//!   KeePassXC stores both as 32-bit integers, so the largest value is `i32::MAX`;
//! - changing a history limit applies the new limit to every entry at once (the oldest versions
//!   that no longer fit are dropped);
//! - the texts are checked for characters a KeePass file cannot hold, like every other text.
//!
//! Setting something to the value it has changes nothing and returns `false`.

use keepass::db::{CustomDataValue, Times};

use super::{
    Vault,
    edit::{EditError, check_text},
};

/// The largest history limit KeePassXC can store (it keeps the number in an `int`).
const MAX_LIMIT: usize = i32::MAX as usize;

/// What a text setting holds in the file: nothing for the empty text, and for a text of only
/// the four XML white space characters (which the file reader cannot tell from an empty
/// element; see `VENDORED.md` §9 and `edit.rs`).
fn stored(text: &str) -> Option<String> {
    let blank = text
        .chars()
        .all(|ch| matches!(ch, ' ' | '\t' | '\n' | '\r'));
    (!blank).then(|| text.to_owned())
}

/// Sets `field` to `text` when it is not that already (a missing text counts as empty). Returns
/// whether it changed.
fn replace_text(field: &mut Option<String>, text: &str) -> bool {
    let wanted = stored(text);
    if *field == wanted {
        return false;
    }
    *field = wanted;
    true
}

impl Vault {
    /// Sets the database name and records `DatabaseNameChanged` and `SettingsChanged`. Returns
    /// whether the name changed.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidText`] for a name with a character a KeePass file cannot hold.
    pub fn set_name(&mut self, name: &str) -> Result<bool, EditError> {
        check_text("database name", name)?;
        let meta = &mut self.db.meta;
        if !replace_text(&mut meta.database_name, name) {
            return Ok(false);
        }
        let now = Times::now();
        meta.database_name_changed = Some(now);
        meta.settings_changed = Some(now);
        self.mark_modified();
        Ok(true)
    }

    /// Sets the database description and records `DatabaseDescriptionChanged` and
    /// `SettingsChanged`. Returns whether it changed.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidText`].
    pub fn set_description(&mut self, description: &str) -> Result<bool, EditError> {
        check_text("database description", description)?;
        let meta = &mut self.db.meta;
        if !replace_text(&mut meta.database_description, description) {
            return Ok(false);
        }
        let now = Times::now();
        meta.database_description_changed = Some(now);
        meta.settings_changed = Some(now);
        self.mark_modified();
        Ok(true)
    }

    /// Sets the user name proposed for new entries and records `DefaultUserNameChanged` and
    /// `SettingsChanged`. Returns whether it changed.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidText`].
    pub fn set_default_username(&mut self, username: &str) -> Result<bool, EditError> {
        check_text("default user name", username)?;
        let meta = &mut self.db.meta;
        if !replace_text(&mut meta.default_username, username) {
            return Ok(false);
        }
        let now = Times::now();
        meta.default_username_changed = Some(now);
        meta.settings_changed = Some(now);
        self.mark_modified();
        Ok(true)
    }

    /// Sets the database's custom data item `key` to `value` (`Meta/CustomData` of the file,
    /// where KeePassXC keeps its own settings), or removes it with `None`. The other items stay
    /// as they are, in their order. A new or changed item records its `LastModificationTime`.
    /// Returns whether anything changed.
    ///
    /// # Errors
    ///
    /// [`EditError::InvalidText`] for an empty key, or a key or value with a character a KeePass
    /// file cannot hold.
    pub fn set_custom_data(&mut self, key: &str, value: Option<&str>) -> Result<bool, EditError> {
        check_text("custom data key", key)?;
        if key.is_empty() {
            return Err(EditError::InvalidText {
                field: "custom data key",
            });
        }
        let items = &mut self.db.meta.custom_data;
        match value {
            None => {
                if items.shift_remove(key).is_none() {
                    return Ok(false);
                }
            }
            Some(value) => {
                check_text("custom data value", value)?;
                let wanted = Some(CustomDataValue::String(value.to_owned()));
                if items.get(key).is_some_and(|item| item.value == wanted) {
                    return Ok(false);
                }
                let item = items.entry(key.to_owned()).or_default();
                item.value = wanted;
                item.last_modification_time = Some(Times::now());
            }
        }
        self.mark_modified();
        Ok(true)
    }

    /// Turns the recycle bin on or off for later deletions and records `SettingsChanged`.
    /// Returns whether the setting changed (a file that does not say counts as on).
    ///
    /// Only the setting changes. A recycle bin group that exists stays where it is, with what is
    /// in it, and is used again if the bin is turned back on; while it is off, deleting is
    /// permanent and [`Vault::empty_recycle_bin`] does nothing.
    pub fn set_recycle_bin_enabled(&mut self, enabled: bool) -> bool {
        if self.recycle_bin_enabled() == enabled {
            return false;
        }
        let meta = &mut self.db.meta;
        meta.recyclebin_enabled = Some(enabled);
        meta.settings_changed = Some(Times::now());
        self.mark_modified();
        true
    }

    /// Sets how many history versions an entry keeps (`None`: no limit) and records
    /// `SettingsChanged`, then drops the versions that no longer fit from every entry. Returns
    /// whether the limit changed. 0 keeps no history.
    ///
    /// # Errors
    ///
    /// [`EditError::ValueOutOfRange`] above `i32::MAX`, the largest number KeePassXC stores.
    pub fn set_history_max_items(&mut self, limit: Option<usize>) -> Result<bool, EditError> {
        let wanted = Self::limit_to_stored(limit, "history item limit")?;
        if self.metadata().history_max_items() == limit {
            return Ok(false);
        }
        self.db.meta.history_max_items = Some(wanted);
        self.limits_changed();
        Ok(true)
    }

    /// Sets how many bytes of history an entry keeps (`None`: no limit; see
    /// [`Metadata::history_max_size`](super::Metadata::history_max_size) for what is counted)
    /// and records `SettingsChanged`, then drops the versions that no longer fit from every
    /// entry. Returns whether the limit changed.
    ///
    /// # Errors
    ///
    /// [`EditError::ValueOutOfRange`] above `i32::MAX` bytes (2 GiB less one), the largest
    /// number KeePassXC stores.
    pub fn set_history_max_size(&mut self, limit: Option<usize>) -> Result<bool, EditError> {
        let wanted = Self::limit_to_stored(limit, "history size limit")?;
        if self.metadata().history_max_size() == limit {
            return Ok(false);
        }
        self.db.meta.history_max_size = Some(wanted);
        self.limits_changed();
        Ok(true)
    }

    /// The number as the file stores a limit: `-1` for no limit.
    fn limit_to_stored(limit: Option<usize>, what: &'static str) -> Result<isize, EditError> {
        match limit {
            None => Ok(-1),
            Some(value) if value <= MAX_LIMIT => {
                isize::try_from(value).map_err(|_| EditError::ValueOutOfRange { what })
            }
            Some(_) => Err(EditError::ValueOutOfRange { what }),
        }
    }

    /// After a change of a history limit: records the time and applies the limits to all entries.
    fn limits_changed(&mut self) {
        self.db.meta.settings_changed = Some(Times::now());
        let entries: Vec<_> = self.db.iter_all_entries().map(|entry| entry.id()).collect();
        let mut removed_any = false;
        for entry in entries {
            if self.trim_history_only(entry) > 0 {
                removed_any = true;
            }
        }
        if removed_any {
            self.db.remove_unused_attachments();
            self.db.rebuild_custom_icon_refs();
        }
        self.mark_modified();
    }
}
