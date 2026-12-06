//! The history of an entry: limits, restoring a version, deleting versions.
//!
//! Every edit of an entry ([`Vault::update_entry`]) stores the state it had before the edit as
//! a history version. Versions are ordered oldest first, as KeePass and KeePassXC write them, and
//! are read through [`EntryView::history`](super::EntryView::history). The number and size of the
//! versions an entry keeps are limited by the database's `HistoryMaxItems` and `HistoryMaxSize`
//! ([`Metadata::history_max_items`](super::Metadata::history_max_items),
//! [`history_max_size`](super::Metadata::history_max_size)), applied the way KeePassXC 2.8.0
//! applies them after each change (`Entry::truncateHistory`): first the oldest versions beyond
//! the count are dropped; then the versions are added up from the newest (the sizes of their
//! fields, auto-type associations, custom data and attachments the newer versions and the entry
//! do not already hold), and the first version that takes the total over the limit is dropped
//! together with every older one.
//!
//! Passwords of versions that are dropped, deleted or replaced are wiped when they are freed.

use std::collections::HashSet;

use keepass::db::{self as kp, CustomDataValue, Times};

use super::{EntryId, Vault, edit::EditError, model::history_limit};

/// The history limits of the database, as `(max versions, max bytes)`; `None` is no limit.
fn history_limits(meta: &kp::Meta) -> (Option<usize>, Option<usize>) {
    (
        history_limit(meta.history_max_items, 10),
        history_limit(meta.history_max_size, 6 * 1024 * 1024),
    )
}

/// Size of a version for the `HistoryMaxSize` limit, as KeePassXC counts it. `seen` holds the
/// attachments already counted (the entry's own and those of newer versions); the new ones the
/// version holds are added to it.
fn version_size(db: &kp::Database, version: &kp::Entry, seen: &mut HashSet<usize>) -> usize {
    let mut size = 0;
    for (key, value) in &version.fields {
        size += key.len() + value.get().len();
    }
    if let Some(autotype) = &version.autotype {
        for association in &autotype.associations {
            size += association.window.len() + association.sequence.len();
        }
    }
    for (key, item) in &version.custom_data {
        size += key.len();
        size += match &item.value {
            Some(CustomDataValue::String(text)) => text.len(),
            Some(CustomDataValue::Binary(bytes)) => bytes.len(),
            None => 0,
        };
    }
    for (_, id) in version.attachment_ids() {
        if seen.insert(id.id()) {
            size += db.get_attachment(id).map_or(0, |a| a.data.get().len());
        }
    }
    size
}

/// True when `a` and `b` have the same content, as far as [`kp::Entry::copy_content_from`]
/// copies it. Keep the two in step.
fn same_content(a: &kp::Entry, b: &kp::Entry) -> bool {
    a.fields == b.fields
        && a.autotype == b.autotype
        && a.tags == b.tags
        && a.custom_data == b.custom_data
        && a.icon() == b.icon()
        && a.foreground_color == b.foreground_color
        && a.background_color == b.background_color
        && a.override_url == b.override_url
        && a.quality_check == b.quality_check
        && a.attachment_ids().eq(b.attachment_ids())
        && a.times.expires == b.times.expires
        && a.times.expiry == b.times.expiry
}

impl Vault {
    /// Drops the oldest history versions of an entry that the database's limits do not allow,
    /// then updates attachment and custom icon back-references if any version was removed.
    pub(super) fn trim_history(&mut self, id: kp::EntryId) {
        if self.trim_history_only(id) > 0 {
            self.db.remove_unused_attachments();
            self.db.rebuild_custom_icon_refs();
        }
    }

    /// Drops the oldest history versions of `id` that exceed the database's limits without
    /// running database-wide attachment/icon cleanup. Returns how many versions were removed.
    /// Callers that trim several entries in a batch must call
    /// `remove_unused_attachments` and `rebuild_custom_icon_refs` once afterwards if any entry
    /// had versions removed.
    pub(super) fn trim_history_only(&mut self, id: kp::EntryId) -> usize {
        let (max_items, max_size) = history_limits(&self.db.meta);
        let Some(entry) = self.db.get_entry(id) else {
            return 0;
        };
        let Some(history) = entry.history.as_ref() else {
            return 0;
        };
        let versions = history.get_entries();
        let mut drop_count = max_items.map_or(0, |max| versions.len().saturating_sub(max));
        if let Some(max) = max_size {
            let mut seen: HashSet<usize> = entry.attachment_ids().map(|(_, id)| id.id()).collect();
            let mut size = 0usize;
            for index in (drop_count..versions.len()).rev() {
                if let Some(version) = versions.get(index).filter(|_| size <= max) {
                    size += version_size(&self.db, version, &mut seen);
                }
                if size > max {
                    drop_count = index + 1;
                    break;
                }
            }
        }
        if drop_count > 0 {
            self.remove_versions_only(id, |index| index < drop_count)
        } else {
            0
        }
    }

    /// Removes the history versions of the entry for which `remove(index)` is true, without
    /// running database-wide attachment/icon cleanup. Returns how many were removed.
    fn remove_versions_only(&mut self, id: kp::EntryId, remove: impl Fn(usize) -> bool) -> usize {
        let Some(mut entry) = self.db.entry_mut(id) else {
            return 0;
        };
        let Some(history) = entry.history.as_mut() else {
            return 0;
        };
        let versions = history.entries_mut();
        let before = versions.len();
        let mut index = 0;
        versions.retain(|_| {
            let keep = !remove(index);
            index += 1;
            keep
        });
        before - versions.len()
    }

    /// Removes the history versions of the entry for which `remove(index)` is true, then puts
    /// the attachments and custom icons right (see `History::entries_mut`). Returns how many
    /// were removed.
    fn remove_versions(&mut self, id: kp::EntryId, remove: impl Fn(usize) -> bool) -> usize {
        let removed = self.remove_versions_only(id, remove);
        if removed > 0 {
            self.db.remove_unused_attachments();
            self.db.rebuild_custom_icon_refs();
        }
        removed
    }

    /// Makes the entry's current content the content of its history version `index` (0 is the
    /// oldest): fields, tags, icon, colours, URL override, auto-type, custom data, attachments
    /// and expiry. Returns whether anything changed.
    ///
    /// Like any edit it first stores the current state as a new history version (so a restore
    /// can be undone), sets the modification and access times to now, and applies the history
    /// limits; the restored version itself stays in the history. When the entry already has
    /// that content, nothing happens and `false` is returned.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::VersionNotFound`].
    pub fn restore_history_version(
        &mut self,
        entry: EntryId,
        index: usize,
    ) -> Result<bool, EditError> {
        let key = entry.to_kp();
        let Some(current) = self.db.get_entry(key) else {
            return Err(EditError::EntryNotFound(entry));
        };
        let Some(version) = current
            .history
            .as_ref()
            .and_then(|history| history.get_entries().get(index))
        else {
            return Err(EditError::VersionNotFound { entry, index });
        };
        if same_content(current, version) {
            return Ok(false);
        }
        // a copy, because the history grows (and may be trimmed) while the content is copied
        let version = version.clone();
        let now = Times::now();
        {
            let Some(mut entry_mut) = self.db.entry_mut(key) else {
                return Err(EditError::EntryNotFound(entry));
            };
            let mut tracked = entry_mut.track_changes();
            tracked.copy_content_from(&version);
            tracked.times.last_modification = Some(now);
            tracked.times.last_access = Some(now);
        }
        drop(version);
        self.trim_history_only(key);
        self.db.remove_unused_attachments();
        self.db.rebuild_custom_icon_refs();
        self.mark_modified();
        Ok(true)
    }

    /// Deletes the history version at `index` (0 is the oldest); the later versions move down by
    /// one. The entry itself and its times are not changed. The version's password is wiped
    /// from memory.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::VersionNotFound`].
    pub fn delete_history_version(
        &mut self,
        entry: EntryId,
        index: usize,
    ) -> Result<(), EditError> {
        let key = entry.to_kp();
        let Some(current) = self.db.get_entry(key) else {
            return Err(EditError::EntryNotFound(entry));
        };
        let count = current
            .history
            .as_ref()
            .map_or(0, |history| history.get_entries().len());
        if index >= count {
            return Err(EditError::VersionNotFound { entry, index });
        }
        self.remove_versions(key, |position| position == index);
        self.mark_modified();
        Ok(())
    }

    /// Deletes the whole history of an entry; returns how many versions there were. The entry
    /// itself and its times are not changed; the passwords of the versions are wiped from
    /// memory. An entry without history is left alone.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`].
    pub fn clear_history(&mut self, entry: EntryId) -> Result<usize, EditError> {
        let key = entry.to_kp();
        if self.db.get_entry(key).is_none() {
            return Err(EditError::EntryNotFound(entry));
        }
        let removed = self.remove_versions(key, |_| true);
        if removed > 0 {
            self.mark_modified();
        }
        Ok(removed)
    }
}
