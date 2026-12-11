//! Entry lists for virtualised views: a shared table of rows and an order over it.
//!
//! The app builds a [`RowTable`] (one [`EntryRow`] per entry) when the database changes and
//! shares it behind an `Arc`: the main list and the quick-search popup use the same table. A
//! search or a group selection only sends a new [`RowOrder`], a list of row positions (4 bytes
//! per shown entry, about 20 KB for 5,000 entries), never the rows again. A virtualised list
//! widget asks for row `i` on the GUI thread and gets it with [`RowView::row`] without any call
//! to the app and without copying.

use std::sync::Arc;

use crate::{EntryId, GroupId, IconRef, Revision};

/// The title, user name and URL of a row, in one allocation (step 4.13: three `String`s per row
/// were a third of a 5,000-entry table).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct RowText {
    /// Title, user name and URL one after the other.
    joined: Box<str>,
    /// End of the title in `joined`.
    title_end: u32,
    /// End of the user name in `joined`.
    username_end: u32,
}

impl RowText {
    /// The text of a row. A title or user name longer than 4 GiB is cut (it cannot be shown).
    pub fn new(title: &str, username: &str, url: &str) -> Self {
        let title = cut(title, u32::MAX as usize);
        let username = cut(username, u32::MAX as usize - title.len());
        let mut joined = String::with_capacity(title.len() + username.len() + url.len());
        joined.push_str(title);
        joined.push_str(username);
        joined.push_str(url);
        Self {
            title_end: u32::try_from(title.len()).unwrap_or(u32::MAX),
            username_end: u32::try_from(title.len() + username.len()).unwrap_or(u32::MAX),
            joined: joined.into_boxed_str(),
        }
    }

    /// Title.
    pub fn title(&self) -> &str {
        self.joined.get(..self.title_end as usize).unwrap_or("")
    }

    /// User name.
    pub fn username(&self) -> &str {
        self.joined
            .get(self.title_end as usize..self.username_end as usize)
            .unwrap_or("")
    }

    /// URL as stored.
    pub fn url(&self) -> &str {
        self.joined.get(self.username_end as usize..).unwrap_or("")
    }
}

/// `text` cut to at most `max` bytes, on a character boundary.
fn cut(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

impl std::fmt::Debug for RowText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RowText")
            .field("title", &self.title())
            .field("username", &self.username())
            .field("url", &self.url())
            .finish()
    }
}

/// What a list shows for one entry. No secret: the password is never in a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRow {
    /// The entry.
    pub id: EntryId,
    /// Title, user name and URL ([`EntryRow::title`], [`EntryRow::username`],
    /// [`EntryRow::url`]).
    pub text: RowText,
    /// The group the entry is in (drag and drop refuses to drop it onto its own group).
    pub group: GroupId,
    /// Path of the entry's group (root excluded), for the popup and search results. Shared by
    /// the rows of one group.
    pub group_path: Arc<str>,
    /// Icon (`None`: the default entry icon).
    pub icon: Option<IconRef>,
    /// The entry has expired (still listed; the GUI marks it, D50).
    pub expired: bool,
    /// The entry has a TOTP.
    pub has_totp: bool,
    /// The entry has at least one attachment.
    pub has_attachments: bool,
    /// The entry is in the recycle bin.
    pub in_recycle_bin: bool,
}

impl EntryRow {
    /// Title.
    pub fn title(&self) -> &str {
        self.text.title()
    }

    /// User name.
    pub fn username(&self) -> &str {
        self.text.username()
    }

    /// URL as stored.
    pub fn url(&self) -> &str {
        self.text.url()
    }
}

/// Every row the app may show, shared between views. Rebuilt only when entries change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowTable {
    /// Version of the table; orders name the version they index.
    pub revision: Revision,
    /// The rows, in no particular order.
    pub rows: Arc<[EntryRow]>,
}

impl RowTable {
    /// An empty table at `revision`.
    pub fn empty(revision: Revision) -> Self {
        Self {
            revision,
            rows: Arc::from(Vec::new()),
        }
    }
}

/// The rows a view shows, in display order, as positions in a [`RowTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowOrder {
    /// The table revision the positions refer to.
    pub table: Revision,
    /// Positions in [`RowTable::rows`], in display order.
    pub indices: Arc<[u32]>,
}

impl RowOrder {
    /// No rows, for `table`.
    pub fn empty(table: Revision) -> Self {
        Self {
            table,
            indices: Arc::from(Vec::new()),
        }
    }
}

/// A table with an order over it: what a virtualised list widget reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowView {
    /// The shared rows.
    pub table: RowTable,
    /// Which rows are shown, in which order.
    pub order: RowOrder,
}

impl RowView {
    /// An empty view.
    pub fn empty(revision: Revision) -> Self {
        Self {
            table: RowTable::empty(revision),
            order: RowOrder::empty(revision),
        }
    }

    /// True when the order refers to this table's revision. A view that is not consistent
    /// shows no rows (it would only happen through an app bug: the app always sends a new order
    /// together with, or after, a new table).
    pub fn is_consistent(&self) -> bool {
        self.order.table == self.table.revision
    }

    /// Number of rows shown.
    pub fn len(&self) -> usize {
        if self.is_consistent() {
            self.order.indices.len()
        } else {
            0
        }
    }

    /// True when no row is shown.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The row shown at `position`, if any.
    pub fn row(&self, position: usize) -> Option<&EntryRow> {
        if !self.is_consistent() {
            return None;
        }
        let index = *self.order.indices.get(position)?;
        self.table.rows.get(usize::try_from(index).ok()?)
    }

    /// The display position of `entry`, if shown (linear scan: for keyboard navigation and
    /// scrolling to the selection, not per frame).
    pub fn position_of(&self, entry: EntryId) -> Option<usize> {
        (0..self.len()).find(|&position| self.row(position).is_some_and(|row| row.id == entry))
    }

    /// Replaces the order, keeping the table. Returns `false` (and changes nothing) when the
    /// order is for another table revision.
    pub fn set_order(&mut self, order: RowOrder) -> bool {
        if order.table != self.table.revision {
            return false;
        }
        self.order = order;
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn row(n: u8) -> EntryRow {
        EntryRow {
            id: EntryId::from_bytes([n; 16]),
            text: RowText::new(&format!("entry {n}"), "", ""),
            group_path: Arc::from(""),
            group: GroupId::from_bytes([0; 16]),
            icon: None,
            expired: false,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: false,
        }
    }

    pub(crate) fn view(revision: u64, rows: u8, order: &[u32]) -> RowView {
        let revision = Revision::new(revision);
        RowView {
            table: RowTable {
                revision,
                rows: (0..rows).map(row).collect(),
            },
            order: RowOrder {
                table: revision,
                indices: Arc::from(order),
            },
        }
    }

    #[test]
    fn row_text_keeps_its_three_parts() {
        let text = RowText::new("Mail", "anna", "https://mail.example");
        assert_eq!(text.title(), "Mail");
        assert_eq!(text.username(), "anna");
        assert_eq!(text.url(), "https://mail.example");
        let empty = RowText::new("", "", "");
        assert_eq!((empty.title(), empty.username(), empty.url()), ("", "", ""));
        assert_eq!(empty, RowText::default());
        let only_url = RowText::new("", "", "x");
        assert_eq!(
            (only_url.title(), only_url.username(), only_url.url()),
            ("", "", "x")
        );
        assert_ne!(RowText::new("ab", "", ""), RowText::new("a", "b", ""));
        assert_eq!(cut("aé", 2), "a");
    }

    #[test]
    fn rows_follow_the_order() {
        let view = view(1, 3, &[2, 0]);
        assert_eq!(view.len(), 2);
        assert_eq!(
            view.row(0).map(|r| r.id),
            Some(EntryId::from_bytes([2; 16]))
        );
        assert_eq!(
            view.row(1).map(|r| r.id),
            Some(EntryId::from_bytes([0; 16]))
        );
        assert!(view.row(2).is_none());
        assert_eq!(view.position_of(EntryId::from_bytes([0; 16])), Some(1));
        assert_eq!(view.position_of(EntryId::from_bytes([1; 16])), None);
    }

    #[test]
    fn out_of_range_index_gives_no_row() {
        let view = view(1, 2, &[5]);
        assert_eq!(view.len(), 1);
        assert!(view.row(0).is_none());
    }

    #[test]
    fn stale_order_shows_nothing_and_is_refused() {
        let mut view = view(2, 3, &[0, 1, 2]);
        view.order.table = Revision::new(1);
        assert!(!view.is_consistent());
        assert!(view.is_empty());
        assert!(view.row(0).is_none());

        let mut view = self::view(2, 3, &[0]);
        let stale = RowOrder {
            table: Revision::new(1),
            indices: Arc::from(&[1u32, 2][..]),
        };
        assert!(!view.set_order(stale));
        assert_eq!(view.len(), 1);
        let fresh = RowOrder {
            table: Revision::new(2),
            indices: Arc::from(&[1u32, 2][..]),
        };
        assert!(view.set_order(fresh));
        assert_eq!(view.len(), 2);
    }

    #[test]
    fn empty_view() {
        let view = RowView::empty(Revision::new(0));
        assert!(view.is_consistent());
        assert!(view.is_empty());
    }
}
