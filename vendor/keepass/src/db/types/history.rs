use crate::db::Entry;

/// An entry's history
#[derive(Debug, Default, Eq, PartialEq, Clone)]
#[cfg_attr(feature = "serialization", derive(serde::Serialize))]
pub struct History {
    pub(crate) entries: Vec<Entry>,
}

impl History {
    /// Add a new entry to the history
    ///
    /// Aegis: the entry is appended, so the history stays ordered oldest first as KeePass and
    /// KeePassXC write it. Upstream inserted it at the head, which put the newest version first
    /// after an edit (upstream issue #389: KeePassXC trims history by position, so it could then
    /// drop the newest versions and keep the oldest).
    pub fn add_entry(&mut self, mut entry: Entry) {
        // DISCUSS: should we make sure that the last modification time is not the same
        // or older than the entry at the top of the history?

        // Remove the history from the new history entry to avoid having
        // an exponential number of history entries.
        entry.history.take();

        self.entries.push(entry);
    }

    /// Get the history entries
    pub fn get_entries(&self) -> &Vec<Entry> {
        &self.entries
    }

    /// Aegis: the history entries, oldest first, for trimming or deleting versions.
    ///
    /// Removing versions leaves the attachment and custom icon back-references of the owning
    /// database stale (they name history positions): call
    /// [Database::remove_unused_attachments][crate::db::Database::remove_unused_attachments] and
    /// [Database::rebuild_custom_icon_refs][crate::db::Database::rebuild_custom_icon_refs] afterwards.
    pub fn entries_mut(&mut self) -> &mut Vec<Entry> {
        &mut self.entries
    }
}
