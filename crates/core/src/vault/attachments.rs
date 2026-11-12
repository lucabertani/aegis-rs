//! Attachments of an entry: listing, reading on request, adding, renaming, replacing, deleting.
//!
//! The names and sizes of the attachments are listed by [`EntryView::attachments`] and
//! [`VersionView::attachments`](super::VersionView::attachments) without copying any content. The
//! content is copied out only by [`Vault::read_attachment`] / [`Vault::read_history_attachment`],
//! into a [`SecretBytes`] that is wiped when dropped. The content is a secret: it is stored
//! protected (a `SecretBox`, wiped when freed), and a replaced or deleted attachment is wiped
//! as soon as nothing uses it any more.
//!
//! # Sharing
//!
//! A KDBX file stores every attachment once, in a pool, and the entries (and their history
//! versions) refer to it. KeePassXC writes identical content once, however many entries and
//! versions use it (checked: `testdata/xc-ref-shared.kdbx`, written by `keepassxc-cli
//! attachment-import` of the same file on two entries). Adding or replacing an attachment here
//! does the same: when the database already holds the same bytes with the same protection flag,
//! the entry points at that one. Deleting or replacing an attachment of an entry never touches
//! another entry or a history version that uses it; the content goes away only when nothing
//! refers to it (an entry, a history version), for example when the history is cleared.
//!
//! # Editing
//!
//! Like every change of an entry (see [`edit`](super::edit)), a real change stores the previous
//! state in the history, sets the modification and access times to now, applies the history
//! limits and marks the vault as modified; a call that would change nothing returns `false` and
//! leaves everything alone; one that fails changes nothing. The history limit `HistoryMaxSize`
//! counts attachment content once per distinct attachment, as KeePassXC does.
//!
//! # Names
//!
//! A name is not empty or only white space, has no character XML cannot carry, no other control
//! character and no `/` or `\`, and is unique within the entry (compared exactly, upper and lower
//! case are different). Names already in a file are shown as they are.

use keepass::db::{self as kp, Value};

use super::{
    EntryId, SecretBytes, Vault,
    edit::{EditError, check_text},
};

/// The most bytes one attachment can have: the length of a KDBX 4 inner header field is 32 bits
/// and counts the protection flag byte.
const MAX_ATTACHMENT_SIZE: usize = (u32::MAX as usize) - 1;

/// Checks an attachment name.
fn check_attachment_name(name: &str) -> Result<(), EditError> {
    if name.trim().is_empty() {
        return Err(EditError::EmptyAttachmentName);
    }
    check_text("attachment name", name)?;
    if name
        .chars()
        .any(|ch| ch.is_control() || matches!(ch, '/' | '\\'))
    {
        return Err(EditError::InvalidAttachmentName);
    }
    Ok(())
}

/// Checks the size of attachment content.
fn check_attachment_size(len: usize) -> Result<(), EditError> {
    if len > MAX_ATTACHMENT_SIZE {
        Err(EditError::AttachmentTooLarge)
    } else {
        Ok(())
    }
}

/// A protected or unprotected value holding a copy of `bytes` of exactly their length (never
/// reallocated, so no stray copy is left behind).
fn content_value(bytes: &[u8], protected: bool) -> Value<Vec<u8>> {
    let mut owned = Vec::with_capacity(bytes.len());
    owned.extend_from_slice(bytes);
    if protected {
        Value::protected(owned)
    } else {
        Value::Unprotected(owned)
    }
}

impl Vault {
    /// The attachment called `name` in `version` (an entry or a history version of the entry
    /// `id`): `Ok(None)` when the file lists it but does not contain it.
    fn attachment_in(
        &self,
        version: &kp::Entry,
        id: EntryId,
        name: &str,
    ) -> Result<Option<&kp::Attachment>, EditError> {
        let (_, attachment) = version
            .attachment_ids()
            .find(|(existing, _)| *existing == name)
            .ok_or(EditError::AttachmentNotFound(id))?;
        Ok(self.db.get_attachment(attachment))
    }

    /// Applies `change` to the entry as one tracked edit of its attachments. The state before it
    /// goes to the history first, so that the attachment the change removes is still referred to
    /// by the new history version when the references are counted.
    fn change_attachments(
        &mut self,
        entry: EntryId,
        change: impl FnOnce(&mut kp::EntryMut<'_>),
    ) -> Result<(), EditError> {
        let key = self.entry_key(entry)?;
        let now = kp::Times::now();
        {
            let Some(mut entry_mut) = self.db.entry_mut(key) else {
                return Err(EditError::EntryNotFound(entry));
            };
            // dropping the tracker at once stores the state before the change in the history
            drop(entry_mut.track_changes());
            change(&mut entry_mut);
            entry_mut.times.last_modification = Some(now);
            entry_mut.times.last_access = Some(now);
        }
        self.trim_history(key);
        self.mark_modified();
        Ok(())
    }

    fn current_entry(&self, entry: EntryId) -> Result<&kp::Entry, EditError> {
        self.db
            .get_entry(entry.to_kp())
            .ok_or(EditError::EntryNotFound(entry))
    }

    /// Copies the content of the attachment `name` of the entry into a buffer that is wiped when
    /// dropped. An attachment the file lists but does not contain reads as empty (its size in
    /// [`AttachmentInfo`](super::AttachmentInfo) is 0).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::AttachmentNotFound`].
    pub fn read_attachment(&self, entry: EntryId, name: &str) -> Result<SecretBytes, EditError> {
        let found = self.current_entry(entry)?;
        self.read_from(found, entry, name)
    }

    /// Like [`read_attachment`](Self::read_attachment), for the history version `index` of the
    /// entry (0 is the oldest): an attachment an older version had stays readable after the
    /// current version lost or replaced it.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::VersionNotFound`];
    /// [`EditError::AttachmentNotFound`].
    pub fn read_history_attachment(
        &self,
        entry: EntryId,
        index: usize,
        name: &str,
    ) -> Result<SecretBytes, EditError> {
        let version = self
            .current_entry(entry)?
            .history
            .as_ref()
            .and_then(|history| history.get_entries().get(index))
            .ok_or(EditError::VersionNotFound { entry, index })?;
        self.read_from(version, entry, name)
    }

    fn read_from(
        &self,
        version: &kp::Entry,
        entry: EntryId,
        name: &str,
    ) -> Result<SecretBytes, EditError> {
        let attachment = self.attachment_in(version, entry, name)?;
        Ok(SecretBytes::copy_of(
            attachment.map_or(&[][..], |attachment| attachment.data.get().as_slice()),
        ))
    }

    /// Adds an attachment called `name` with the content `data` (it may be empty) to the entry,
    /// as the last attachment. It is stored protected. Identical content already in the database
    /// is shared, not stored twice (see the [module documentation](self)).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::EmptyAttachmentName`];
    /// [`EditError::InvalidAttachmentName`]; [`EditError::InvalidText`] for a name XML cannot
    /// carry; [`EditError::DuplicateAttachmentName`]; [`EditError::AttachmentTooLarge`].
    pub fn add_attachment(
        &mut self,
        entry: EntryId,
        name: &str,
        data: &[u8],
    ) -> Result<(), EditError> {
        check_attachment_name(name)?;
        check_attachment_size(data.len())?;
        let found = self.current_entry(entry)?;
        if found.attachment_ids().any(|(existing, _)| existing == name) {
            return Err(EditError::DuplicateAttachmentName);
        }
        self.change_attachments(entry, |entry_mut| {
            entry_mut.add_attachment_pooled(name, content_value(data, true));
        })
    }

    /// Renames the attachment `old` of the entry to `new`, keeping its content and its place
    /// among the attachments. Returns whether anything changed (the same name changes nothing).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::AttachmentNotFound`] when there is no
    /// attachment called `old`; the name errors of [`add_attachment`](Self::add_attachment) for
    /// `new`; [`EditError::DuplicateAttachmentName`] when the entry has an attachment called
    /// `new` already.
    pub fn rename_attachment(
        &mut self,
        entry: EntryId,
        old: &str,
        new: &str,
    ) -> Result<bool, EditError> {
        let found = self.current_entry(entry)?;
        if !found.attachment_ids().any(|(existing, _)| existing == old) {
            return Err(EditError::AttachmentNotFound(entry));
        }
        check_attachment_name(new)?;
        if old == new {
            return Ok(false);
        }
        if found.attachment_ids().any(|(existing, _)| existing == new) {
            return Err(EditError::DuplicateAttachmentName);
        }
        self.change_attachments(entry, |entry_mut| {
            entry_mut.rename_attachment(old, new);
        })?;
        Ok(true)
    }

    /// Replaces the content of the attachment `name` of the entry with `data`, keeping its name,
    /// its place and its protection flag. Other entries and history versions that use the old
    /// content keep it. Returns whether anything changed (the same content changes nothing).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::AttachmentNotFound`];
    /// [`EditError::AttachmentTooLarge`].
    pub fn replace_attachment(
        &mut self,
        entry: EntryId,
        name: &str,
        data: &[u8],
    ) -> Result<bool, EditError> {
        check_attachment_size(data.len())?;
        let found = self.current_entry(entry)?;
        let existing = self.attachment_in(found, entry, name)?;
        let protected = existing.is_none_or(|attachment| attachment.data.is_protected());
        if existing.is_some_and(|attachment| attachment.data.get().as_slice() == data) {
            return Ok(false);
        }
        self.change_attachments(entry, |entry_mut| {
            entry_mut.add_attachment_pooled(name, content_value(data, protected));
        })?;
        Ok(true)
    }

    /// Removes the attachment `name` from the entry. The content stays in the database while
    /// another entry or a history version uses it, and is wiped when nothing does.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::AttachmentNotFound`].
    pub fn delete_attachment(&mut self, entry: EntryId, name: &str) -> Result<(), EditError> {
        let found = self.current_entry(entry)?;
        self.attachment_in(found, entry, name)?;
        self.change_attachments(entry, |entry_mut| entry_mut.remove_attachment_by_name(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert_eq!(check_attachment_name("a.txt"), Ok(()));
        assert_eq!(check_attachment_name(" a b. "), Ok(()));
        assert_eq!(check_attachment_name("é 日本.pdf"), Ok(()));
        assert_eq!(
            check_attachment_name(""),
            Err(EditError::EmptyAttachmentName)
        );
        assert_eq!(
            check_attachment_name(" \t"),
            Err(EditError::EmptyAttachmentName)
        );
        for bad in ["a/b", "a\\b", "a\tb", "a\nb", "a\u{7f}b", "a\u{85}b"] {
            assert_eq!(
                check_attachment_name(bad),
                Err(EditError::InvalidAttachmentName),
                "{bad:?}"
            );
        }
        assert_eq!(
            check_attachment_name("a\u{1}b"),
            Err(EditError::InvalidText {
                field: "attachment name"
            })
        );
    }

    #[test]
    fn size_limit_is_the_inner_header_field() {
        assert_eq!(check_attachment_size(0), Ok(()));
        assert_eq!(check_attachment_size(MAX_ATTACHMENT_SIZE), Ok(()));
        assert_eq!(
            check_attachment_size(MAX_ATTACHMENT_SIZE + 1),
            Err(EditError::AttachmentTooLarge)
        );
    }
}
