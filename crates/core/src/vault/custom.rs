//! Custom fields, tags and expiry of an entry.
//!
//! Like every change of an entry (see [`edit`](super::edit)), a real change here stores the
//! previous state in the entry's history, sets the modification and access times to now, applies
//! the history limits and marks the vault as having unsaved changes; a call that would change
//! nothing returns `false` and leaves everything alone; one that fails changes nothing.
//!
//! # Custom fields
//!
//! A custom field is any field of an entry except the five standard ones (`Title`, `UserName`,
//! `Password`, `URL`, `Notes`; compared exactly, as KeePassXC's `EntryAttributes::isDefaultAttribute`
//! does). Names are case sensitive, must not be empty or only white space, and are unique within
//! an entry. The TOTP fields (`otp`, `TOTP Seed`, `TOTP Settings` and `TimeOtp-*`, whatever the
//! case) are custom fields in the file, but these functions refuse them all with
//! [`EditError::TotpFieldName`], as a field to add, change, rename (from or to such a name),
//! delete or protect: the TOTP is edited with the functions of [`otp`](super::otp) only
//! (decision D56; KeePassXC lets the user edit them as plain fields).
//! [`FieldInfo::is_totp`](super::FieldInfo::is_totp) tells them apart for an interface that
//! handles TOTP separately. The value of a protected field is wiped from memory when it is
//! replaced or deleted, and is only read through
//! [`EntryView::field_secret`](super::EntryView::field_secret).
//!
//! # Tags
//!
//! Tags follow KeePassXC 2.8.0 (`Entry::setTags` / `addTag` / `removeTag` / `tags`, read from its
//! sources): a tag is trimmed, the list has no duplicates and is sorted (by UTF-16 code units, as
//! `QStringList::sort` does), and the file holds them joined by `,` (`;` and tab are read too).
//! One difference: KeePassXC silently removes `,`, `;` and tab from a tag it is given; here such a
//! tag is refused ([`EditError::TagWithSeparator`]), so that no text is changed without telling.
//!
//! # Expiry
//!
//! An entry has an `Expires` flag and an `ExpiryTime`. [`Vault::set_expiry`] sets both or clears
//! the flag (keeping the time, as KeePassXC's editor does when the box is unticked).
//! Whether an entry is expired is asked with an instant given by the caller
//! ([`EntryView::is_expired_at`](super::EntryView::is_expired_at)).

use std::{cmp::Ordering, collections::HashSet};

use keepass::db::{self as kp, Times, Value, fields};

use super::{
    EntryId, Timestamp, Vault,
    edit::{EditError, check_text, stored_text, value},
    model::is_totp_field,
};

/// What separates tags in a file; none of them can be part of a tag.
const TAG_SEPARATORS: [char; 3] = [',', ';', '\t'];

/// True for the names of the TOTP fields: `otp`, `TOTP Seed`, `TOTP Settings` and the KeePass 2
/// plug-in's `TimeOtp-*`, whatever the case (decision D56). The fields [`is_totp_field`] knows
/// and, to be prudent, any other name starting with `TimeOtp-`.
fn is_reserved_totp_name(name: &str) -> bool {
    is_totp_field(name)
        || name
            .as_bytes()
            .get(..8)
            .is_some_and(|start| start.eq_ignore_ascii_case(b"TimeOtp-"))
}

/// Checks a custom field name: not empty, not a standard field, not a TOTP field, XML-safe.
fn check_field_name(name: &str) -> Result<(), EditError> {
    if is_reserved_totp_name(name) {
        return Err(EditError::TotpFieldName);
    }
    if name.trim().is_empty() {
        return Err(EditError::EmptyFieldName);
    }
    if fields::KNOWN_FIELDS.contains(&name) {
        return Err(EditError::StandardFieldName);
    }
    check_text("field name", name)
}

/// A tag as KeePassXC stores it (trimmed), or why it cannot be one.
pub(super) fn clean_tag(tag: &str) -> Result<String, EditError> {
    let tag = tag.trim();
    if tag.is_empty() {
        return Err(EditError::EmptyTag);
    }
    if tag.contains(TAG_SEPARATORS) {
        return Err(EditError::TagWithSeparator);
    }
    check_text("tag", tag)?;
    Ok(tag.to_owned())
}

/// Sorts by UTF-16 code units, the order of `QString::operator<` that `QStringList::sort`
/// uses (it differs from the order of Rust's `str` only for characters above U+FFFF against
/// those from U+E000 to U+FFFF).
pub(super) fn utf16_cmp(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Order of the list of all tags of a database: ignoring case, digits compared as numbers (what
/// KeePassXC's `QCollator` in numeric, case insensitive mode does, without the language rules
/// of the locale), then by code points for a stable result.
fn natural_cmp(a: &str, b: &str) -> Ordering {
    let (mut left, mut right) = (a.chars().peekable(), b.chars().peekable());
    loop {
        match (left.peek().copied(), right.peek().copied()) {
            (None, None) => return a.cmp(b),
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(x), Some(y)) if x.is_ascii_digit() && y.is_ascii_digit() => {
                let number = |chars: &mut std::iter::Peekable<std::str::Chars<'_>>| {
                    let mut digits = String::new();
                    while let Some(d) = chars.next_if(char::is_ascii_digit) {
                        digits.push(d);
                    }
                    digits.trim_start_matches('0').to_owned()
                };
                let (x, y) = (number(&mut left), number(&mut right));
                let order = x.len().cmp(&y.len()).then_with(|| x.cmp(&y));
                if order != Ordering::Equal {
                    return order;
                }
            }
            (Some(x), Some(y)) => {
                let (lx, ly) = (x.to_lowercase().next(), y.to_lowercase().next());
                if lx != ly {
                    return lx.cmp(&ly);
                }
                left.next();
                right.next();
            }
        }
    }
}

impl Vault {
    /// Applies `change` to the entry as one tracked edit: the state before it goes to the
    /// history, the modification and access times are set to now, the history limits are applied
    /// and the vault is marked as modified. The caller has checked that `change` changes
    /// something, and everything that can fail.
    pub(super) fn change_entry(
        &mut self,
        entry: EntryId,
        change: impl FnOnce(&mut kp::EntryTrack<'_>),
    ) -> Result<(), EditError> {
        let key = self.entry_key(entry)?;
        let now = Times::now();
        {
            let Some(mut entry_mut) = self.db.entry_mut(key) else {
                return Err(EditError::EntryNotFound(entry));
            };
            // dropping `tracked` stores the state it was created with in the history
            let mut tracked = entry_mut.track_changes();
            change(&mut tracked);
            tracked.times.last_modification = Some(now);
            tracked.times.last_access = Some(now);
        }
        self.trim_history(key);
        self.mark_modified();
        Ok(())
    }

    pub(super) fn entry_of(&self, entry: EntryId) -> Result<&kp::Entry, EditError> {
        self.db
            .get_entry(entry.to_kp())
            .ok_or(EditError::EntryNotFound(entry))
    }

    // ---- custom fields ----------------------------------------------------------------------

    /// Adds a custom field, `protected` or not, as the last field of the entry.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::EmptyFieldName`];
    /// [`EditError::StandardFieldName`]; [`EditError::TotpFieldName`]; [`EditError::DuplicateFieldName`];
    /// [`EditError::InvalidText`] for a name or value XML cannot carry.
    pub fn add_custom_field(
        &mut self,
        entry: EntryId,
        name: &str,
        text: &str,
        protected: bool,
    ) -> Result<(), EditError> {
        check_field_name(name)?;
        check_text("custom field value", text)?;
        if self.entry_of(entry)?.fields.contains_key(name) {
            return Err(EditError::DuplicateFieldName);
        }
        self.change_entry(entry, |tracked| {
            tracked
                .fields
                .insert(name.to_owned(), value(text, protected));
        })
    }

    /// Changes the value of a custom field; it keeps its protection. Returns whether anything
    /// changed (setting the same value changes nothing).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::StandardFieldName`] for a standard field; [`EditError::TotpFieldName`];
    /// [`EditError::FieldNotFound`]; [`EditError::InvalidText`].
    pub fn set_custom_field_value(
        &mut self,
        entry: EntryId,
        name: &str,
        text: &str,
    ) -> Result<bool, EditError> {
        let existing = self.custom_field_of(entry, name)?;
        check_text("custom field value", text)?;
        let protected = existing.is_protected();
        if existing.get().as_str() == stored_text(text, protected) {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| {
            if let Some(slot) = tracked.fields.get_mut(name) {
                // the replaced value is dropped here: a protected one is wiped
                *slot = value(text, protected);
            }
        })?;
        Ok(true)
    }

    /// Renames a custom field, keeping its value, its protection and its place among the
    /// fields. Returns whether anything changed (the same name changes nothing).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::FieldNotFound`] when `old` is not a custom
    /// field of the entry; [`EditError::StandardFieldName`] when `old` or `new` is a standard
    /// field; [`EditError::EmptyFieldName`]; [`EditError::DuplicateFieldName`] when the entry
    /// has a field called `new` already; [`EditError::InvalidText`].
    pub fn rename_custom_field(
        &mut self,
        entry: EntryId,
        old: &str,
        new: &str,
    ) -> Result<bool, EditError> {
        self.custom_field_of(entry, old)?;
        check_field_name(new)?;
        if old == new {
            return Ok(false);
        }
        if self.entry_of(entry)?.fields.contains_key(new) {
            return Err(EditError::DuplicateFieldName);
        }
        self.change_entry(entry, |tracked| {
            if let Some((index, _, field)) = tracked.fields.shift_remove_full(old) {
                tracked.fields.shift_insert(index, new.to_owned(), field);
            }
        })?;
        Ok(true)
    }

    /// Deletes a custom field. The value of a protected field is wiped from memory (the
    /// history keeps the field as it was, until the history is cleared or trimmed).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::StandardFieldName`]; [`EditError::TotpFieldName`];
    /// [`EditError::FieldNotFound`].
    pub fn delete_custom_field(&mut self, entry: EntryId, name: &str) -> Result<(), EditError> {
        self.custom_field_of(entry, name)?;
        self.change_entry(entry, |tracked| {
            tracked.fields.shift_remove(name);
        })
    }

    /// Marks a custom field as protected or not. The value does not change; a value that
    /// becomes protected is moved, not copied, into its protected storage, and one that stops
    /// being protected is copied out of it and the protected copy wiped. Returns whether
    /// anything changed. The history keeps the field with the protection it had (a protected
    /// copy of a value that stops being protected is wiped when its history version goes).
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::StandardFieldName`]; [`EditError::TotpFieldName`];
    /// [`EditError::FieldNotFound`].
    pub fn set_custom_field_protected(
        &mut self,
        entry: EntryId,
        name: &str,
        protected: bool,
    ) -> Result<bool, EditError> {
        if self.custom_field_of(entry, name)?.is_protected() == protected {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| {
            let Some(slot) = tracked.fields.get_mut(name) else {
                return;
            };
            let old = std::mem::take(slot);
            *slot = match old {
                // the text buffer itself becomes the protected value
                Value::Unprotected(text) => Value::protected(text),
                protected @ Value::Protected(_) => {
                    // an exactly sized copy; the protected value is wiped when it is dropped
                    let mut copy = String::with_capacity(protected.get().len());
                    copy.push_str(protected.get());
                    Value::Unprotected(copy)
                }
            };
        })?;
        Ok(true)
    }

    /// The field `name` of the entry, which must be a custom field.
    fn custom_field_of(&self, entry: EntryId, name: &str) -> Result<&Value<String>, EditError> {
        if fields::KNOWN_FIELDS.contains(&name) {
            return Err(EditError::StandardFieldName);
        }
        if is_reserved_totp_name(name) {
            return Err(EditError::TotpFieldName);
        }
        self.entry_of(entry)?
            .fields
            .get(name)
            .ok_or(EditError::FieldNotFound(entry))
    }

    // ---- tags -------------------------------------------------------------------------------

    /// Replaces the tags of an entry with `tags`: each trimmed, duplicates removed, sorted (see
    /// the [module documentation](self)). An empty list removes all tags. Returns whether the
    /// entry's tags changed.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::EmptyTag`]; [`EditError::TagWithSeparator`];
    /// [`EditError::InvalidText`].
    pub fn set_tags(&mut self, entry: EntryId, tags: &[&str]) -> Result<bool, EditError> {
        let mut wanted = tags
            .iter()
            .map(|tag| clean_tag(tag))
            .collect::<Result<Vec<_>, _>>()?;
        wanted.sort_by(|a, b| utf16_cmp(a, b));
        wanted.dedup();
        if self.entry_of(entry)?.tags == wanted {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| tracked.tags = wanted)?;
        Ok(true)
    }

    /// Adds a tag (trimmed) to an entry, keeping the tags sorted. Returns whether the entry
    /// changed; a tag it has already is not added twice.
    ///
    /// # Errors
    ///
    /// As [`set_tags`](Self::set_tags).
    pub fn add_tag(&mut self, entry: EntryId, tag: &str) -> Result<bool, EditError> {
        let tag = clean_tag(tag)?;
        let current = &self.entry_of(entry)?.tags;
        if current.contains(&tag) {
            return Ok(false);
        }
        let mut wanted = current.clone();
        wanted.push(tag);
        wanted.sort_by(|a, b| utf16_cmp(a, b));
        self.change_entry(entry, |tracked| tracked.tags = wanted)?;
        Ok(true)
    }

    /// Removes a tag (trimmed) from an entry; the others keep their order. Returns whether the
    /// entry had it.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`].
    pub fn remove_tag(&mut self, entry: EntryId, tag: &str) -> Result<bool, EditError> {
        let tag = tag.trim();
        let current = &self.entry_of(entry)?.tags;
        if !current.iter().any(|existing| existing == tag) {
            return Ok(false);
        }
        let wanted: Vec<String> = current
            .iter()
            .filter(|existing| *existing != tag)
            .cloned()
            .collect();
        self.change_entry(entry, |tracked| tracked.tags = wanted)?;
        Ok(true)
    }

    /// Every tag used by the entries of the database, once each, the recycle bin's entries left
    /// out (as KeePassXC's tag list does), ordered ignoring case with digits compared as numbers.
    pub fn all_tags(&self) -> Vec<String> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut tags: Vec<String> = Vec::new();
        for entry in self.entries().filter(|entry| !entry.in_recycle_bin()) {
            for tag in entry.tags().iter().filter(|tag| !tag.is_empty()) {
                if seen.insert(tag.as_str()) {
                    tags.push(tag.clone());
                }
            }
        }
        tags.sort_by(|a, b| natural_cmp(a, b));
        tags
    }

    // ---- expiry -----------------------------------------------------------------------------

    /// Makes the entry expire at `expiry`, or not expire (`None`). Setting an instant switches
    /// `Expires` on and records `ExpiryTime`; `None` switches `Expires` off and leaves the time
    /// in the file, as KeePassXC does. Returns whether anything changed.
    ///
    /// # Errors
    ///
    /// [`EditError::EntryNotFound`]; [`EditError::InvalidTimestamp`] for an instant outside the
    /// years 1 to 9999.
    pub fn set_expiry(
        &mut self,
        entry: EntryId,
        expiry: Option<Timestamp>,
    ) -> Result<bool, EditError> {
        let wanted = match expiry {
            Some(instant) => Some(instant.to_kp().ok_or(EditError::InvalidTimestamp)?),
            None => None,
        };
        let times = &self.entry_of(entry)?.times;
        let expires = times.expires == Some(true);
        let unchanged = match wanted {
            Some(time) => expires && times.expiry == time,
            None => !expires,
        };
        if unchanged {
            return Ok(false);
        }
        self.change_entry(entry, |tracked| match wanted {
            Some(time) => {
                tracked.times.expires = Some(true);
                tracked.times.expiry = time;
            }
            None => tracked.times.expires = Some(false),
        })?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_order_compares_digits_as_numbers_and_ignores_case() {
        let mut tags = vec!["item10", "Item2", "item1", "beta", "Alpha", "item02"];
        tags.sort_by(|a, b| natural_cmp(a, b));
        assert_eq!(
            tags,
            ["Alpha", "beta", "item1", "Item2", "item02", "item10"]
        );
    }

    #[test]
    fn utf16_order_puts_supplementary_characters_before_the_private_use_area() {
        // U+1F511 is the surrogate pair D83D DD11 in UTF-16, which sorts before U+E000
        assert_eq!(utf16_cmp("\u{1f511}", "\u{e000}"), Ordering::Less);
        assert_eq!("\u{1f511}".cmp("\u{e000}"), Ordering::Greater);
        assert_eq!(utf16_cmp("B", "a"), Ordering::Less);
    }

    #[test]
    fn tags_are_cleaned_like_keepassxc() {
        assert_eq!(clean_tag("  work "), Ok("work".to_owned()));
        assert_eq!(clean_tag("   "), Err(EditError::EmptyTag));
        assert_eq!(clean_tag("a,b"), Err(EditError::TagWithSeparator));
        assert_eq!(clean_tag("a;b"), Err(EditError::TagWithSeparator));
        assert_eq!(clean_tag("a\tb"), Err(EditError::TagWithSeparator));
        assert_eq!(
            clean_tag("a\u{1}b"),
            Err(EditError::InvalidText { field: "tag" })
        );
    }

    #[test]
    fn field_names_are_checked() {
        assert_eq!(check_field_name(""), Err(EditError::EmptyFieldName));
        assert_eq!(check_field_name(" \t"), Err(EditError::EmptyFieldName));
        assert_eq!(check_field_name("Title"), Err(EditError::StandardFieldName));
        assert_eq!(check_field_name("Notes"), Err(EditError::StandardFieldName));
        // exact comparison, as KeePassXC
        assert_eq!(check_field_name("title"), Ok(()));
        // the TOTP fields are not custom fields (step 1.12, D56)
        for name in [
            "otp",
            "OTP",
            "TOTP Seed",
            "totp settings",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Whatever",
        ] {
            assert_eq!(
                check_field_name(name),
                Err(EditError::TotpFieldName),
                "{name}"
            );
        }
        assert_eq!(check_field_name("otpx"), Ok(()));
        assert_eq!(check_field_name("TimeOtp"), Ok(()));
        assert_eq!(
            check_field_name("a\u{0}b"),
            Err(EditError::InvalidText {
                field: "field name"
            })
        );
    }
}
