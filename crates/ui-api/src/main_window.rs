//! Main window: group tree, entry list, detail pane.

use std::sync::Arc;

use crate::{
    AttachmentId, EntryId, FieldId, GroupId, IconRef, PasskeyId, RowView, UrlId, VersionId,
};

/// The main window of an unlocked database.
#[derive(Debug, Clone, PartialEq)]
pub struct MainWindow {
    /// Title bar / header information.
    pub header: DatabaseHeader,
    /// The group tree.
    pub groups: GroupTree,
    /// The group whose entries are listed; `None` while a search lists the whole database.
    pub selected_group: Option<GroupId>,
    /// The text in the search box (kept so that a rebuilt GUI shows it again). A GUI does not
    /// overwrite its search box with this while the user is typing in it.
    pub search_query: String,
    /// The entry list.
    pub list: EntryList,
    /// The detail pane of the selected entry; `None` when nothing is selected.
    pub detail: Option<Box<EntryDetail>>,
    /// Which pane has the keyboard focus.
    pub focus: Pane,
    /// Widths of the entry list columns (D136). The same for the header and every row.
    pub columns: ColumnWidths,
    /// Width in pixels of the groups pane (D144): the user's, or [`MainWindow::GROUPS_WIDTH_DEFAULT`].
    /// The GUI shows at most half of its window, whatever this says.
    pub groups_width: u16,
}

impl MainWindow {
    /// Narrowest width the user can give the groups pane (D144).
    pub const GROUPS_WIDTH_MIN: u16 = 140;
    /// Width of the groups pane until the user changes it (D144).
    pub const GROUPS_WIDTH_DEFAULT: u16 = 200;
    /// Widest width the app accepts for the groups pane (D144); the GUI also keeps it within
    /// half of its window.
    pub const GROUPS_WIDTH_MAX: u16 = 1200;
}

/// Size of the main window, in logical pixels without the frame, its position, and whether it is
/// maximized (D147, D148). When it is maximized the size and the position are the ones it goes
/// back to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowGeometry {
    /// Width when not maximized.
    pub width: u16,
    /// Height when not maximized.
    pub height: u16,
    /// Where the window is; `None` when it is not known: the system decides.
    pub position: Option<WindowPosition>,
    /// The window fills the screen.
    pub maximized: bool,
}

/// The top left corner of the frame of the main window, on the whole desktop (D148): in physical
/// pixels on Windows, in points on macOS. Screens may have different scales, and a screen on the left or above the main one has
/// negative coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WindowPosition {
    /// Horizontal.
    pub x: i32,
    /// Vertical.
    pub y: i32,
}

impl WindowPosition {
    /// Farthest coordinate accepted, on both sides of zero. Windows puts a minimised window
    /// beyond it.
    pub const MAX: i32 = 31_000;

    /// Whether both coordinates are within the limits.
    pub fn is_valid(self) -> bool {
        let limits = -Self::MAX..=Self::MAX;
        limits.contains(&self.x) && limits.contains(&self.y)
    }
}

impl WindowGeometry {
    /// Narrowest window.
    pub const WIDTH_MIN: u16 = 760;
    /// Lowest window.
    pub const HEIGHT_MIN: u16 = 440;
    /// Largest width or height the app accepts.
    pub const SIDE_MAX: u16 = 16_384;

    /// The same geometry with the size within the limits, and without a position out of them.
    #[must_use]
    pub fn clamped(self) -> Self {
        Self {
            width: self.width.clamp(Self::WIDTH_MIN, Self::SIDE_MAX),
            height: self.height.clamp(Self::HEIGHT_MIN, Self::SIDE_MAX),
            position: self.position.filter(|p| p.is_valid()),
            maximized: self.maximized,
        }
    }
}

impl Default for WindowGeometry {
    /// The window of a user who never resized it.
    fn default() -> Self {
        Self {
            width: 960,
            height: 620,
            position: None,
            maximized: false,
        }
    }
}

/// A column of the entry list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Column {
    /// The title.
    Title,
    /// The user name.
    Username,
    /// The URL, or the group path while a search lists the whole database.
    Third,
}

/// Widths of the three text columns of the entry list, in logical pixels. The app decides them
/// (fitted to the content, or the user's own); the GUI draws them and does not change them
/// by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ColumnWidths {
    /// Title column.
    pub title: u16,
    /// User name column.
    pub username: u16,
    /// URL (or group) column.
    pub third: u16,
}

impl ColumnWidths {
    /// Narrowest width a column may have.
    pub const MIN: u16 = 40;
    /// Widest width a column may have.
    pub const MAX: u16 = 1200;

    /// The width of `column`.
    pub fn get(&self, column: Column) -> u16 {
        match column {
            Column::Title => self.title,
            Column::Username => self.username,
            Column::Third => self.third,
        }
    }

    /// Sets the width of `column`.
    pub fn set(&mut self, column: Column, width: u16) {
        match column {
            Column::Title => self.title = width,
            Column::Username => self.username = width,
            Column::Third => self.third = width,
        }
    }

    /// The same widths with the columns that are not `locked` (the user's are) made narrower, in
    /// proportion, until the three fit into `space` pixels together. No column goes below
    /// [`MIN`](Self::MIN); when even that does not fit, the free columns are `MIN` wide.
    #[must_use]
    pub fn fitted_into(self, space: u16, locked: [bool; 3]) -> Self {
        let wanted = [self.title, self.username, self.third];
        let free = |i: usize| !locked[i];
        let fixed: u32 = (0..3)
            .filter(|i| !free(*i))
            .map(|i| u32::from(wanted[i]))
            .sum();
        let room = u32::from(space).saturating_sub(fixed);
        let wanted_free: u32 = (0..3)
            .filter(|i| free(*i))
            .map(|i| u32::from(wanted[i]))
            .sum();
        if wanted_free <= room {
            return self;
        }
        // proportional shares; a column whose share is under the minimum stays at the minimum
        // and the others share what is left
        let min = u32::from(Self::MIN);
        let mut pinned = [false; 3];
        let (mut left, mut sum) = (room, wanted_free);
        loop {
            let mut again = false;
            for i in 0..3 {
                if free(i) && !pinned[i] && sum > 0 && u32::from(wanted[i]) * left / sum < min {
                    pinned[i] = true;
                    left = left.saturating_sub(min);
                    sum -= u32::from(wanted[i]);
                    again = true;
                    break;
                }
            }
            if !again {
                break;
            }
        }
        let mut out = wanted;
        for i in 0..3 {
            if free(i) {
                out[i] = if pinned[i] || sum == 0 {
                    Self::MIN
                } else {
                    u16::try_from(u32::from(wanted[i]) * left / sum).unwrap_or(Self::MAX)
                };
            }
        }
        Self {
            title: out[0],
            username: out[1],
            third: out[2],
        }
    }

    /// The same widths, each brought within [`MIN`](Self::MIN) and [`MAX`](Self::MAX).
    #[must_use]
    pub fn clamped(self) -> Self {
        let fit = |w: u16| w.clamp(Self::MIN, Self::MAX);
        Self {
            title: fit(self.title),
            username: fit(self.username),
            third: fit(self.third),
        }
    }
}

impl Default for ColumnWidths {
    /// What the list shows before the app has measured anything.
    fn default() -> Self {
        Self {
            title: 150,
            username: 120,
            third: 180,
        }
    }
}

/// Header of the main window: which database is open and its state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseHeader {
    /// Database name (from its settings, or the file name).
    pub name: String,
    /// File path, for display.
    pub path: String,
    /// There are changes not saved yet.
    pub unsaved: bool,
    /// The file cannot be written (D43): saving is refused and the GUI says so.
    pub read_only: bool,
}

/// A pane of the main window that can hold the keyboard focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Pane {
    /// The search box.
    Search,
    /// The group tree.
    Groups,
    /// The entry list.
    Entries,
    /// The detail pane.
    Detail,
}

/// The group tree, flattened in display order (pre-order: a group is followed by its
/// subgroups). Only the visible part is sent: children of a collapsed group are left out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupTree {
    /// The visible groups, in display order.
    pub nodes: Arc<[GroupNode]>,
}

/// One visible group of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupNode {
    /// The group.
    pub id: GroupId,
    /// Depth in the tree (0 for the root).
    pub depth: u16,
    /// Name.
    pub name: String,
    /// Icon (`None`: the default group icon).
    pub icon: Option<IconRef>,
    /// Entries directly in the group.
    pub entry_count: u32,
    /// The group has subgroups (an expander is shown).
    pub has_children: bool,
    /// The subgroups are shown.
    pub expanded: bool,
    /// This is the recycle bin.
    pub is_recycle_bin: bool,
    /// The group is inside the recycle bin (restorable).
    pub in_recycle_bin: bool,
}

/// The entry list: rows and the selected entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryList {
    /// Rows and order (see [`RowView`]).
    pub rows: RowView,
    /// The selected entry, if any (it may be outside the shown rows after a search).
    pub selected: Option<EntryId>,
}

/// What the detail pane shows for the selected entry (or one of its history versions).
/// Secrets are never in it: the password and protected fields are only marked as present and
/// arrive on request ([`Action::Reveal`](crate::Action::Reveal)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryDetail {
    /// The entry.
    pub id: EntryId,
    /// `Some` when a history version is shown instead of the current entry (read only).
    pub version: Option<VersionId>,
    /// Title.
    pub title: String,
    /// User name.
    pub username: String,
    /// URL.
    pub url: String,
    /// The other URLs of the entry (not empty), in order; they have an identifier of their
    /// own because the pane can open or copy each one.
    pub other_urls: Vec<UrlRow>,
    /// Notes.
    pub notes: String,
    /// The entry has a non-empty password (shown masked).
    pub has_password: bool,
    /// Tags, sorted.
    pub tags: Vec<String>,
    /// Icon.
    pub icon: Option<IconRef>,
    /// Expiry, formatted; `None` when the entry does not expire.
    pub expiry: Option<String>,
    /// The entry has expired.
    pub expired: bool,
    /// Creation time, formatted.
    pub created: Option<String>,
    /// Last modification time, formatted.
    pub modified: Option<String>,
    /// Custom fields, TOTP fields, passkey fields and the other URLs excluded (D37).
    pub fields: Vec<FieldRow>,
    /// Attachments (names and sizes; the content never crosses to the GUI).
    pub attachments: Vec<AttachmentRow>,
    /// TOTP state; the code itself arrives as [`Transient::TotpCode`](crate::Transient::TotpCode).
    pub totp: TotpStatus,
    /// History versions, oldest first.
    pub history: Vec<HistoryRow>,
    /// The passkey of the entry (at most one; empty when there is none). The private key and
    /// the credential ID never cross to the GUI.
    pub passkeys: Vec<PasskeyRow>,
    /// The entry is in the recycle bin.
    pub in_recycle_bin: bool,
}

/// A custom field in the detail pane or the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldRow {
    /// The field.
    pub id: FieldId,
    /// Name.
    pub name: String,
    /// The value is protected (masked; revealed on request).
    pub protected: bool,
    /// The value when not protected; `None` when protected.
    pub value: Option<String>,
}

/// One of the other URLs of an entry, in the detail pane or the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlRow {
    /// The URL (in the detail pane: its position in the list).
    pub id: UrlId,
    /// The URL as stored.
    pub url: String,
}

/// An attachment of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentRow {
    /// The attachment.
    pub id: AttachmentId,
    /// File name.
    pub name: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// Size formatted for display ("12 KB").
    pub size_text: String,
}

/// A history version of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRow {
    /// The version.
    pub id: VersionId,
    /// When this version was replaced (its modification time), formatted.
    pub modified: String,
    /// Title of the version.
    pub title: String,
}

/// TOTP of an entry, without code or secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpStatus {
    /// No TOTP.
    None,
    /// A usable TOTP with this period in seconds.
    Configured {
        /// Period in seconds.
        period: u32,
    },
    /// A TOTP field exists but cannot be used ("invalid TOTP").
    Invalid,
}

/// A passkey of an entry, as the detail pane lists it (step 7.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyRow {
    /// The passkey.
    pub id: PasskeyId,
    /// Site (relying party identifier).
    pub relying_party: String,
    /// User name at the site.
    pub user_name: String,
    /// Creation time, formatted.
    pub created: Option<String>,
}
