//! What the main window shows, as plain Rust: the state of `ui-api` turned into the small
//! structures the Slint markup draws.
//!
//! Nothing here touches Slint. The shell copies these structures into the generated Slint types,
//! so the translation (which icon, which text, what is enabled) is tested without a window. No
//! text of this file is visible: every label is a [`TextKey`] read from the catalogue, every other
//! text comes from the app inside the state.

use aegis_ui_api::{
    Catalog, ChoiceRole, CustomIconId, Dialog, DialogKind, EntryDetail, EntryRow, GroupNode,
    IconRef, MainWindow, NoticeKind, RevealTarget, TextKey, TotpOwner, TotpStatus,
};

use crate::icons;

/// What a masked value shows in place of its characters (a symbol, not a word).
pub(crate) const MASK: &str = "\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}";

/// The KeePass icon number of a folder, an open folder and the recycle bin (D78/254).
const ICON_FOLDER: u8 = 48;
const ICON_FOLDER_OPEN: u8 = 49;
const ICON_BIN: u8 = 43;
/// The icon of an entry that names none: the key.
const ICON_ENTRY: u8 = 0;

/// The custom image an icon asks for, if it is one. The glyph functions below give what is drawn
/// while the image is not available (not in the table, or not a PNG that can be decoded).
pub(crate) fn custom_of(icon: Option<IconRef>) -> Option<CustomIconId> {
    match icon {
        Some(IconRef::Custom(id)) => Some(id),
        Some(IconRef::Standard(_)) | None => None,
    }
}

/// The glyph (a character of the icon font) of a group, or the one that stands in for its custom
/// image.
pub(crate) fn group_glyph(node: &GroupNode) -> char {
    if node.is_recycle_bin {
        return icons::standard_glyph(ICON_BIN);
    }
    match node.icon {
        Some(IconRef::Standard(number)) => icons::standard_glyph(number),
        Some(IconRef::Custom(_)) | None if node.has_children && node.expanded => {
            icons::standard_glyph(ICON_FOLDER_OPEN)
        }
        Some(IconRef::Custom(_)) | None => icons::standard_glyph(ICON_FOLDER),
    }
}

/// The glyph of an entry (a custom image that cannot be drawn shows the key, see
/// [`group_glyph`]).
pub(crate) fn entry_glyph(icon: Option<IconRef>) -> char {
    match icon {
        Some(IconRef::Standard(number)) => icons::standard_glyph(number),
        Some(IconRef::Custom(_)) | None => icons::standard_glyph(ICON_ENTRY),
    }
}

/// One row of the group tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupRowView {
    pub name: String,
    pub depth: i32,
    pub has_children: bool,
    pub expanded: bool,
    pub selected: bool,
    pub glyph: char,
    /// The custom image of the group, drawn in place of the glyph when it is available.
    pub custom: Option<CustomIconId>,
    /// Number of entries directly in the group; empty when there are none.
    pub count: String,
}

/// The name shown for a group. The root of a database may have no name: it then shows the name
/// of the database and, when that is empty too, the name of the file (D86/296).
pub(crate) fn group_name(main: &MainWindow, node: &GroupNode) -> String {
    if node.depth > 0 || !node.name.is_empty() {
        return node.name.clone();
    }
    if !main.header.name.is_empty() {
        return main.header.name.clone();
    }
    main.header
        .path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// The rows of the group tree, in display order.
pub(crate) fn group_rows(main: &MainWindow) -> Vec<GroupRowView> {
    main.groups
        .nodes
        .iter()
        .map(|node| GroupRowView {
            name: group_name(main, node),
            depth: i32::from(node.depth),
            has_children: node.has_children,
            expanded: node.expanded,
            selected: main.selected_group == Some(node.id),
            glyph: group_glyph(node),
            custom: custom_of(node.icon),
            count: if node.entry_count == 0 {
                String::new()
            } else {
                node.entry_count.to_string()
            },
        })
        .collect()
}

/// The position of the selected group in the tree, if it is shown.
pub(crate) fn selected_group_position(main: &MainWindow) -> Option<usize> {
    let selected = main.selected_group?;
    main.groups
        .nodes
        .iter()
        .position(|node| node.id == selected)
}

/// One row of the entry list. Built when the list asks for it, only for the rows in view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryRowView {
    pub title: String,
    pub username: String,
    /// The URL, or the path of the group while a search lists the whole database.
    pub third: String,
    pub glyph: char,
    pub custom: Option<CustomIconId>,
    pub expired: bool,
    /// The entry is in the recycle bin.
    pub in_bin: bool,
    /// What a mouse drag of the row carries; empty: the row cannot be dragged (D145).
    pub drag_key: String,
}

/// The row of an entry; `searching` is true while a search lists the whole database.
pub(crate) fn entry_row_view(row: &EntryRow, searching: bool) -> EntryRowView {
    EntryRowView {
        title: row.title().to_owned(),
        username: row.username().to_owned(),
        third: if searching {
            row.group_path.to_string()
        } else {
            row.url().to_owned()
        },
        glyph: entry_glyph(row.icon),
        custom: custom_of(row.icon),
        expired: row.expired,
        in_bin: row.in_recycle_bin,
        drag_key: crate::nav::drag_key(row),
    }
}

/// The password of the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PasswordView {
    /// The entry has none.
    Absent,
    /// It has one, shown as a mask.
    Masked,
    /// The app sent it on request and it is shown.
    Shown(String),
}

/// A custom field in the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FieldView {
    pub name: String,
    pub protected: bool,
    /// What is shown: the value, the mask, or the revealed secret.
    pub value: String,
    pub revealed: bool,
}

/// An attachment in the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachmentView {
    pub name: String,
    pub size: String,
}

/// A history version in the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HistoryView {
    pub modified: String,
    pub title: String,
}

/// A passkey in the detail pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PasskeyView {
    pub relying_party: String,
    pub user_name: String,
}

/// The one-time password of an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TotpView {
    None,
    /// Usable; the code is shown only after the user asks (D58/141).
    Configured,
    /// Usable and shown: the code the app sent and its countdown.
    Shown(TotpDisplay),
    Invalid,
}

/// A TOTP code and its countdown, as the markup draws them. The app sends a new one every second
/// while the window shows it; the window runs no timer of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TotpDisplay {
    /// The code, in groups to read it more easily ("123 456").
    pub code: String,
    /// "12 seconds left", from the catalogue.
    pub left: String,
    /// What is left of the period, from 0 to 1000 (a whole number so that the view compares).
    pub permille: u32,
    /// The last seconds of the period.
    pub urgent: bool,
}

/// The last seconds of a period, drawn in the warning colour.
const TOTP_URGENT_SECONDS: u32 = 5;

/// A code the app sent, with its countdown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TotpShown<'a> {
    pub code: &'a str,
    pub seconds_remaining: u32,
    pub period: u32,
}

/// A code in groups of three or four characters ("123 456", "1234 5678"); a code that does not
/// split evenly (Steam's five letters, seven digits) is left as it is.
pub(crate) fn group_code(code: &str) -> String {
    let chars: Vec<char> = code.chars().collect();
    let group = match chars.len() {
        6 | 9 => 3,
        8 => 4,
        _ => return code.to_owned(),
    };
    let mut out = String::with_capacity(code.len() + chars.len() / group);
    for (at, c) in chars.iter().enumerate() {
        if at > 0 && at % group == 0 {
            out.push(' ');
        }
        out.push(*c);
    }
    out
}

/// The code and countdown to draw.
pub(crate) fn totp_display(shown: TotpShown<'_>, catalog: &Catalog) -> TotpDisplay {
    let period = shown.period.max(1);
    let left = shown.seconds_remaining.min(period);
    TotpDisplay {
        code: group_code(shown.code),
        left: format!("{left} {}", catalog.get(TextKey::TotpSecondsLeft)),
        permille: left.saturating_mul(1000) / period,
        urgent: left <= TOTP_URGENT_SECONDS,
    }
}

/// The detail pane of the selected entry (or of one of its history versions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DetailView {
    pub title: String,
    pub glyph: char,
    pub custom: Option<CustomIconId>,
    pub username: String,
    pub url: String,
    /// The other URLs of the entry (not empty), shown under the URL.
    pub other_urls: Vec<String>,
    pub notes: String,
    pub password: PasswordView,
    pub tags: Vec<String>,
    /// The expiry date, or the catalogue's "never expires".
    pub expiry: String,
    pub expired: bool,
    pub created: String,
    pub modified: String,
    pub fields: Vec<FieldView>,
    pub attachments: Vec<AttachmentView>,
    pub totp: TotpView,
    pub history: Vec<HistoryView>,
    pub passkeys: Vec<PasskeyView>,
    /// A history version is shown instead of the entry (read only).
    pub viewing_version: bool,
    pub in_bin: bool,
}

/// What the GUI holds of the values the app revealed.
pub(crate) trait Revealed {
    /// The revealed text of `target`, if the app sent it and it was not concealed.
    fn revealed(&self, target: RevealTarget) -> Option<&str>;

    /// The TOTP code the app sent for `owner` and has not hidden; none by default.
    fn totp(&self, _owner: TotpOwner) -> Option<TotpShown<'_>> {
        None
    }
}

/// The value a password reveal is asked and shown for.
pub(crate) fn password_target(detail: &EntryDetail) -> RevealTarget {
    match detail.version {
        Some(version) => RevealTarget::VersionPassword(version),
        None => RevealTarget::EntryPassword(detail.id),
    }
}

/// The value a custom field reveal is asked and shown for.
pub(crate) fn field_target(detail: &EntryDetail, field: aegis_ui_api::FieldId) -> RevealTarget {
    match detail.version {
        Some(version) => RevealTarget::VersionField(version, field),
        None => RevealTarget::EntryField(detail.id, field),
    }
}

/// The one-time password of the entry in the detail pane, with its code while the app sends it.
pub(crate) fn totp_view(
    detail: &EntryDetail,
    revealed: &impl Revealed,
    catalog: &Catalog,
) -> TotpView {
    match detail.totp {
        TotpStatus::None => TotpView::None,
        // (the code is the live entry's: a history version has none to show)
        TotpStatus::Configured { .. } => match revealed.totp(TotpOwner::Entry(detail.id)) {
            Some(shown) if detail.version.is_none() => {
                TotpView::Shown(totp_display(shown, catalog))
            }
            _ => TotpView::Configured,
        },
        TotpStatus::Invalid => TotpView::Invalid,
    }
}

/// The detail pane for `detail`.
pub(crate) fn detail_view(
    detail: &EntryDetail,
    revealed: &impl Revealed,
    catalog: &Catalog,
) -> DetailView {
    let password = if !detail.has_password {
        PasswordView::Absent
    } else {
        match revealed.revealed(password_target(detail)) {
            Some(text) => PasswordView::Shown(text.to_owned()),
            None => PasswordView::Masked,
        }
    };
    let fields = detail
        .fields
        .iter()
        .map(|field| match (&field.value, field.protected) {
            (Some(value), false) => FieldView {
                name: field.name.clone(),
                protected: false,
                value: value.clone(),
                revealed: false,
            },
            _ => match revealed.revealed(field_target(detail, field.id)) {
                Some(text) => FieldView {
                    name: field.name.clone(),
                    protected: true,
                    value: text.to_owned(),
                    revealed: true,
                },
                None => FieldView {
                    name: field.name.clone(),
                    protected: true,
                    value: MASK.to_owned(),
                    revealed: false,
                },
            },
        })
        .collect();
    DetailView {
        title: detail.title.clone(),
        glyph: entry_glyph(detail.icon),
        custom: custom_of(detail.icon),
        username: detail.username.clone(),
        url: detail.url.clone(),
        other_urls: detail.other_urls.iter().map(|u| u.url.clone()).collect(),
        notes: detail.notes.clone(),
        password,
        tags: detail.tags.clone(),
        expiry: detail
            .expiry
            .clone()
            .unwrap_or_else(|| catalog.get(TextKey::FieldNeverExpires).to_owned()),
        expired: detail.expired,
        created: detail.created.clone().unwrap_or_default(),
        modified: detail.modified.clone().unwrap_or_default(),
        fields,
        attachments: detail
            .attachments
            .iter()
            .map(|attachment| AttachmentView {
                name: attachment.name.clone(),
                size: attachment.size_text.clone(),
            })
            .collect(),
        totp: totp_view(detail, revealed, catalog),
        history: detail
            .history
            .iter()
            .map(|version| HistoryView {
                modified: version.modified.clone(),
                title: version.title.clone(),
            })
            .collect(),
        passkeys: detail
            .passkeys
            .iter()
            .map(|passkey| PasskeyView {
                relying_party: passkey.relying_party.clone(),
                user_name: passkey.user_name.clone(),
            })
            .collect(),
        viewing_version: detail.version.is_some(),
        in_bin: detail.in_recycle_bin,
    }
}

/// How a dialog or a notice looks: its colour and icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Info,
    Success,
    Warning,
    Error,
}

/// The tone of a notice.
pub(crate) fn notice_tone(kind: NoticeKind) -> Tone {
    match kind {
        NoticeKind::Info => Tone::Info,
        NoticeKind::Success => Tone::Success,
        NoticeKind::Warning => Tone::Warning,
        NoticeKind::Error => Tone::Error,
    }
}

/// The tone of a dialog. Exhaustive on purpose: a new kind of dialog in the contract does not
/// compile until the GUI says what it looks like.
pub(crate) fn dialog_tone(kind: &DialogKind) -> Tone {
    match kind {
        DialogKind::Info | DialogKind::BrowserAssociation { .. } | DialogKind::GroupPicker => {
            Tone::Info
        }
        DialogKind::Confirm
        | DialogKind::FileChangedOnDisk
        | DialogKind::UnsavedChanges
        | DialogKind::ReadOnlyFile => Tone::Warning,
        DialogKind::Error => Tone::Error,
    }
}

/// How a dialog button looks, as the number the markup reads.
pub(crate) fn role_code(role: ChoiceRole) -> i32 {
    match role {
        ChoiceRole::Primary => 0,
        ChoiceRole::Neutral => 1,
        ChoiceRole::Destructive => 2,
        ChoiceRole::Cancel => 3,
    }
}

/// One button of a dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ChoiceView {
    pub label: String,
    pub role: i32,
}

/// The dialog on top of the stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DialogView {
    pub title: String,
    pub message: String,
    /// The technical detail; empty when there is none.
    pub detail: String,
    pub tone: Tone,
    pub choices: Vec<ChoiceView>,
    /// The button `Enter` activates; -1: none.
    pub default_index: i32,
    /// The button Escape means; -1: Escape does nothing.
    pub cancel_index: i32,
    /// How many of the first choices are rows of a list to pick from (the group picker, whose
    /// last choice is the cancel button); 0: all are buttons.
    pub list_count: i32,
}

fn index_of(dialog: &Dialog, choice: Option<aegis_ui_api::ChoiceId>) -> i32 {
    choice
        .and_then(|id| dialog.choices.iter().position(|c| c.id == id))
        .and_then(|position| i32::try_from(position).ok())
        .unwrap_or(-1)
}

/// The dialog to draw: the top one (only it takes input).
pub(crate) fn dialog_view(dialog: &Dialog) -> DialogView {
    DialogView {
        title: dialog.title.clone(),
        message: dialog.message.clone(),
        detail: dialog.detail.clone().unwrap_or_default(),
        tone: dialog_tone(&dialog.kind),
        choices: dialog
            .choices
            .iter()
            .map(|choice| ChoiceView {
                label: choice.label.clone(),
                role: role_code(choice.role),
            })
            .collect(),
        default_index: index_of(dialog, dialog.default_choice),
        cancel_index: index_of(dialog, dialog.cancel_choice),
        list_count: if dialog.kind == DialogKind::GroupPicker {
            i32::try_from(dialog.choices.len().saturating_sub(1)).unwrap_or(i32::MAX)
        } else {
            0
        },
    }
}

/// Which commands of the panes are available.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Commands {
    pub save: bool,
    pub new_entry: bool,
    pub edit_entry: bool,
    pub new_group: bool,
    pub rename_group: bool,
    pub delete_group: bool,
    pub empty_bin: bool,
    pub restore_group: bool,
    pub delete_entry: bool,
    pub restore_entry: bool,
}

/// The commands the window offers now. The app decides what each does and refuses what it must:
/// this only keeps the buttons from offering what plainly makes no sense.
pub(crate) fn commands(main: &MainWindow) -> Commands {
    let group = main
        .selected_group
        .and_then(|id| main.groups.nodes.iter().find(|node| node.id == id));
    let entry = main.detail.as_deref();
    Commands {
        save: main.header.unsaved,
        // an entry is created in the group that is shown: not while a search lists the whole
        // database, and not in the recycle bin
        new_entry: group.is_some_and(|g| !g.is_recycle_bin && !g.in_recycle_bin),
        edit_entry: entry.is_some(),
        new_group: group.is_some_and(|g| !g.is_recycle_bin && !g.in_recycle_bin),
        rename_group: group.is_some_and(|g| !g.is_recycle_bin && !g.in_recycle_bin),
        // the root cannot be deleted
        delete_group: group.is_some_and(|g| g.depth > 0 && !g.is_recycle_bin),
        empty_bin: group.is_some_and(|g| g.is_recycle_bin),
        restore_group: group.is_some_and(|g| g.in_recycle_bin),
        delete_entry: entry.is_some(),
        restore_entry: entry.is_some_and(|e| e.in_recycle_bin),
    }
}

/// Icon drawn beside an item of the entry list's right-click context menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryMenuIcon {
    None,
    User,
    Key,
    Globe,
    Totp,
    ExternalLink,
    Edit,
    Restore,
    Delete,
    Add,
    Folder,
}

/// One row of the entry list's right-click context menu (or a separator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EntryMenuItemView {
    pub separator: bool,
    pub danger: bool,
    pub enabled: bool,
    pub icon: EntryMenuIcon,
    pub label: String,
    pub shortcut: String,
    pub command: crate::nav::Command,
}

impl EntryMenuItemView {
    fn action(
        icon: EntryMenuIcon,
        label: &str,
        shortcut: &str,
        enabled: bool,
        danger: bool,
        command: crate::nav::Command,
    ) -> Self {
        Self {
            separator: false,
            danger,
            enabled,
            icon,
            label: label.to_owned(),
            shortcut: shortcut.to_owned(),
            command,
        }
    }

    fn separator() -> Self {
        Self {
            separator: true,
            danger: false,
            enabled: false,
            icon: EntryMenuIcon::None,
            label: String::new(),
            shortcut: String::new(),
            command: crate::nav::Command::Save,
        }
    }
}

/// Whether the database has any group an entry could be moved to: more than the bare root. The
/// tree shows only the expanded part, so this cannot tell that the one other group is the entry's
/// own; the app says so when the user asks (it never opens an empty list).
pub(crate) fn has_move_target(main: &MainWindow) -> bool {
    let nodes = &main.groups.nodes;
    nodes.len() > 1 || nodes.first().is_some_and(|root| root.has_children)
}

/// Builds the right-click context menu for `row` in the entry list.
///
/// Availability of username, URL, TOTP and recycle-bin actions comes straight from `row` (no
/// async wait on the detail pane). Password presence uses `main.detail` when it already matches
/// `row.id` and defaults to `true` while the detail pane catches up after right-clicking an
/// unselected row.
pub(crate) fn entry_menu_items(
    main: &MainWindow,
    catalog: &Catalog,
    row: &EntryRow,
) -> Vec<EntryMenuItemView> {
    use crate::nav::Command;

    let has_username = !row.username().is_empty();
    let has_password = match main.detail.as_deref() {
        Some(detail) if detail.id == row.id => detail.has_password,
        _ => true,
    };
    let has_url = !row.url().is_empty();
    let has_totp = row.has_totp;
    let in_bin = row.in_recycle_bin;
    let can_new = commands(main).new_entry;
    let can_move = has_move_target(main);
    // the keys are texts of the app: their names depend on the language and on the system
    let enter_key = catalog.get(TextKey::MainKeyEnter);
    let del_key = catalog.get(TextKey::MainKeyDelete);

    let mut items = Vec::with_capacity(12);
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::User,
        catalog.get(TextKey::QuickCopyUsername),
        catalog.get(TextKey::MainKeyCopyUsername),
        has_username,
        false,
        Command::CopyUsername,
    ));
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::Key,
        catalog.get(TextKey::QuickCopyPassword),
        catalog.get(TextKey::MainKeyCopyPassword),
        has_password,
        false,
        Command::CopyPassword,
    ));
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::Globe,
        catalog.get(TextKey::MainCopyUrl),
        "",
        has_url,
        false,
        Command::CopyUrl,
    ));
    if has_totp {
        items.push(EntryMenuItemView::action(
            EntryMenuIcon::Totp,
            catalog.get(TextKey::QuickCopyTotp),
            catalog.get(TextKey::MainKeyCopyTotp),
            true,
            false,
            Command::CopyTotp,
        ));
    }
    items.push(EntryMenuItemView::separator());
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::ExternalLink,
        catalog.get(TextKey::MainOpenUrl),
        catalog.get(TextKey::MainKeyOpenUrl),
        has_url,
        false,
        Command::OpenUrl,
    ));
    items.push(EntryMenuItemView::separator());
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::Edit,
        catalog.get(TextKey::MainEditEntry),
        enter_key,
        true,
        false,
        Command::EditEntry,
    ));
    if !in_bin {
        items.push(EntryMenuItemView::action(
            EntryMenuIcon::Folder,
            catalog.get(TextKey::MainMoveEntryTo),
            "",
            can_move,
            false,
            Command::MoveEntry,
        ));
    }
    if in_bin {
        items.push(EntryMenuItemView::action(
            EntryMenuIcon::Restore,
            catalog.get(TextKey::Restore),
            "",
            true,
            false,
            Command::RestoreEntry,
        ));
    }
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::Delete,
        catalog.get(TextKey::MainDeleteEntry),
        del_key,
        true,
        true,
        Command::DeleteEntry,
    ));
    if can_new {
        items.push(EntryMenuItemView::separator());
        items.push(EntryMenuItemView::action(
            EntryMenuIcon::Add,
            catalog.get(TextKey::MainNewEntry),
            "",
            true,
            false,
            Command::NewEntry,
        ));
    }
    // the header's menu item here too: with an entry selected the Menu key and Shift+F10 open
    // this menu, and the columns must stay reachable from the keyboard (D143)
    items.push(EntryMenuItemView::separator());
    items.push(EntryMenuItemView::action(
        EntryMenuIcon::None,
        catalog.get(TextKey::MainAutomaticWidths),
        "",
        true,
        false,
        Command::AutomaticWidths,
    ));
    items
}

/// The title of the window: the database name (a star before it while there are unsaved
/// changes) and the name of the program.
pub(crate) fn window_title(main: &MainWindow, catalog: &Catalog) -> String {
    let app = catalog.get(TextKey::AppName);
    let star = if main.header.unsaved { "*" } else { "" };
    if main.header.name.is_empty() {
        format!("{star}{app}")
    } else {
        format!("{star}{} - {app}", main.header.name)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{
        AttachmentId, AttachmentRow, ChoiceId, CustomIconId, DatabaseHeader, DialogChoice,
        DialogId, EntryId, EntryList, FieldId, FieldRow, GroupId, GroupTree, HistoryRow, Language,
        Pane, Revision, RowView, VersionId,
    };

    use super::*;

    fn catalog() -> Catalog {
        Catalog::build(Language::English, |key| format!("<{}>", key.id()))
    }

    fn node(n: u8, depth: u16, name: &str) -> GroupNode {
        GroupNode {
            id: GroupId::from_bytes([n; 16]),
            depth,
            name: name.to_owned(),
            icon: None,
            entry_count: 0,
            has_children: false,
            expanded: false,
            is_recycle_bin: false,
            in_recycle_bin: false,
        }
    }

    fn main_with(nodes: Vec<GroupNode>, selected: Option<u8>) -> MainWindow {
        MainWindow {
            header: DatabaseHeader {
                name: "Family".to_owned(),
                path: "f.kdbx".to_owned(),
                unsaved: false,
                read_only: false,
            },
            groups: GroupTree {
                nodes: Arc::from(nodes),
            },
            selected_group: selected.map(|n| GroupId::from_bytes([n; 16])),
            search_query: String::new(),
            list: EntryList {
                rows: RowView::empty(Revision::new(0)),
                selected: None,
            },
            detail: None,
            focus: Pane::Entries,
            columns: Default::default(),
            groups_width: 200,
        }
    }

    fn detail() -> EntryDetail {
        EntryDetail {
            id: EntryId::from_bytes([9; 16]),
            version: None,
            title: "Bank".to_owned(),
            username: "me".to_owned(),
            url: "https://bank.example".to_owned(),
            other_urls: vec![aegis_ui_api::UrlRow {
                id: aegis_ui_api::UrlId::new(0),
                url: "https://bank.example/pro".to_owned(),
            }],
            notes: String::new(),
            has_password: true,
            tags: vec!["money".to_owned()],
            icon: Some(IconRef::Standard(37)),
            expiry: None,
            expired: false,
            created: Some("2026-01-01".to_owned()),
            modified: None,
            fields: vec![
                FieldRow {
                    id: FieldId::new(1),
                    name: "PIN".to_owned(),
                    protected: true,
                    value: None,
                },
                FieldRow {
                    id: FieldId::new(2),
                    name: "Branch".to_owned(),
                    protected: false,
                    value: Some("North".to_owned()),
                },
            ],
            attachments: vec![AttachmentRow {
                id: AttachmentId::new(1),
                name: "card.png".to_owned(),
                size_bytes: 2048,
                size_text: "2 KB".to_owned(),
            }],
            totp: TotpStatus::Configured { period: 30 },
            history: vec![HistoryRow {
                id: VersionId::new(0),
                modified: "2025-12-31".to_owned(),
                title: "Old bank".to_owned(),
            }],
            passkeys: Vec::new(),
            in_recycle_bin: false,
        }
    }

    struct Reveals(Vec<(RevealTarget, String)>);

    impl Revealed for Reveals {
        fn revealed(&self, target: RevealTarget) -> Option<&str> {
            self.0
                .iter()
                .find(|(t, _)| *t == target)
                .map(|(_, v)| v.as_str())
        }
    }

    #[test]
    fn group_icons_follow_the_node() {
        let mut bin = node(1, 1, "Bin");
        bin.is_recycle_bin = true;
        assert_eq!(group_glyph(&bin), icons::standard_glyph(43));
        let mut plain = node(2, 1, "Plain");
        assert_eq!(group_glyph(&plain), icons::standard_glyph(48));
        plain.has_children = true;
        plain.expanded = true;
        assert_eq!(group_glyph(&plain), icons::standard_glyph(49));
        plain.icon = Some(IconRef::Standard(60));
        assert_eq!(group_glyph(&plain), icons::standard_glyph(60));
        plain.icon = Some(IconRef::Custom(CustomIconId::from_bytes([1; 16])));
        assert_eq!(group_glyph(&plain), icons::standard_glyph(49));
    }

    #[test]
    fn entry_icons_default_to_the_key() {
        assert_eq!(entry_glyph(None), icons::standard_glyph(0));
        assert_eq!(
            entry_glyph(Some(IconRef::Standard(19))),
            icons::standard_glyph(19)
        );
        assert_eq!(
            entry_glyph(Some(IconRef::Custom(CustomIconId::from_bytes([1; 16])))),
            icons::standard_glyph(0)
        );
    }

    #[test]
    fn the_tree_rows_mark_the_selected_group_and_show_counts() {
        let mut root = node(1, 0, "Root");
        root.has_children = true;
        root.expanded = true;
        root.entry_count = 3;
        let main = main_with(vec![root, node(2, 1, "Mail")], Some(2));
        let rows = group_rows(&main);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Root");
        assert_eq!(rows[0].depth, 0);
        assert_eq!(rows[0].count, "3");
        assert!(rows[0].has_children && rows[0].expanded && !rows[0].selected);
        assert_eq!(rows[1].depth, 1);
        assert_eq!(rows[1].count, "");
        assert!(rows[1].selected);
        assert_eq!(selected_group_position(&main), Some(1));
        let none = main_with(vec![node(1, 0, "Root")], None);
        assert!(group_rows(&none).iter().all(|row| !row.selected));
        assert_eq!(selected_group_position(&none), None);
    }

    #[test]
    fn a_list_row_shows_the_url_or_the_group_while_searching() {
        let row = EntryRow {
            id: EntryId::from_bytes([1; 16]),
            text: aegis_ui_api::RowText::new("Mail", "me", "https://mail.example"),
            group_path: "Work/Mail".into(),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: Some(IconRef::Standard(19)),
            expired: true,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: true,
        };
        let plain = entry_row_view(&row, false);
        assert_eq!(plain.third, "https://mail.example");
        assert_eq!(plain.title, "Mail");
        assert_eq!(plain.username, "me");
        assert_eq!(plain.glyph, icons::standard_glyph(19));
        assert!(plain.expired && plain.in_bin);
        assert_eq!(entry_row_view(&row, true).third, "Work/Mail");
    }

    #[test]
    fn the_detail_pane_masks_secrets_until_the_app_sends_them() {
        let none = Reveals(Vec::new());
        let view = detail_view(&detail(), &none, &catalog());
        assert_eq!(view.password, PasswordView::Masked);
        assert_eq!(view.fields[0].value, MASK);
        assert!(view.fields[0].protected && !view.fields[0].revealed);
        assert_eq!(view.fields[1].value, "North");
        assert!(!view.fields[1].protected);
        assert_eq!(view.expiry, "<field.never_expires>");
        assert_eq!(view.created, "2026-01-01");
        assert_eq!(view.modified, "");
        assert_eq!(view.attachments[0].size, "2 KB");
        assert_eq!(
            view.totp,
            TotpView::Configured,
            "hidden until asked (D58/141)"
        );
        assert_eq!(view.history[0].title, "Old bank");
        assert_eq!(view.glyph, icons::standard_glyph(37));
        assert!(!view.viewing_version);
        assert_eq!(view.other_urls, ["https://bank.example/pro"]);

        let d = detail();
        let shown = Reveals(vec![
            (RevealTarget::EntryPassword(d.id), "hunter2".to_owned()),
            (
                RevealTarget::EntryField(d.id, FieldId::new(1)),
                "4321".to_owned(),
            ),
        ]);
        let view = detail_view(&d, &shown, &catalog());
        assert_eq!(view.password, PasswordView::Shown("hunter2".to_owned()));
        assert_eq!(view.fields[0].value, "4321");
        assert!(view.fields[0].revealed);
    }

    #[test]
    fn an_entry_without_a_password_shows_no_password_row() {
        let mut d = detail();
        d.has_password = false;
        let view = detail_view(&d, &Reveals(Vec::new()), &catalog());
        assert_eq!(view.password, PasswordView::Absent);
    }

    #[test]
    fn a_history_version_reveals_through_its_own_targets() {
        let mut d = detail();
        d.version = Some(VersionId::new(4));
        assert_eq!(
            password_target(&d),
            RevealTarget::VersionPassword(VersionId::new(4))
        );
        assert_eq!(
            field_target(&d, FieldId::new(1)),
            RevealTarget::VersionField(VersionId::new(4), FieldId::new(1))
        );
        // what is revealed for the entry is not shown for the version
        let shown = Reveals(vec![(RevealTarget::EntryPassword(d.id), "x".to_owned())]);
        let view = detail_view(&d, &shown, &catalog());
        assert_eq!(view.password, PasswordView::Masked);
        assert!(view.viewing_version);
    }

    #[test]
    fn totp_states_are_translated() {
        let mut d = detail();
        d.totp = TotpStatus::None;
        assert_eq!(
            detail_view(&d, &Reveals(Vec::new()), &catalog()).totp,
            TotpView::None
        );
        d.totp = TotpStatus::Invalid;
        assert_eq!(
            detail_view(&d, &Reveals(Vec::new()), &catalog()).totp,
            TotpView::Invalid
        );
        d.expiry = Some("2030-02-03".to_owned());
        d.expired = true;
        let view = detail_view(&d, &Reveals(Vec::new()), &catalog());
        assert_eq!(view.expiry, "2030-02-03");
        assert!(view.expired);
    }

    /// A window that shows one TOTP code.
    struct WithTotp(TotpOwner, &'static str, u32, u32);

    impl Revealed for WithTotp {
        fn revealed(&self, _target: RevealTarget) -> Option<&str> {
            None
        }

        fn totp(&self, owner: TotpOwner) -> Option<TotpShown<'_>> {
            (owner == self.0).then_some(TotpShown {
                code: self.1,
                seconds_remaining: self.2,
                period: self.3,
            })
        }
    }

    #[test]
    fn codes_are_grouped_to_be_read() {
        assert_eq!(group_code("123456"), "123 456");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("123456789"), "123 456 789");
        assert_eq!(group_code("1234567"), "1234567");
        assert_eq!(group_code("2BC9D"), "2BC9D", "Steam codes stay whole");
        assert_eq!(group_code(""), "");
    }

    #[test]
    fn the_countdown_is_a_fraction_of_the_period_and_turns_urgent_at_the_end() {
        let shown = |left, period| {
            totp_display(
                TotpShown {
                    code: "123456",
                    seconds_remaining: left,
                    period,
                },
                &catalog(),
            )
        };
        let full = shown(30, 30);
        assert_eq!(full.permille, 1000);
        assert!(!full.urgent);
        assert_eq!(full.left, "30 <totp.seconds_left>");
        assert_eq!(shown(15, 30).permille, 500);
        assert!(!shown(6, 30).urgent);
        assert!(shown(5, 30).urgent);
        assert_eq!(shown(0, 30).permille, 0);
        // a value the app should not send is kept inside the bar
        assert_eq!(shown(99, 30).permille, 1000);
        assert_eq!(shown(3, 0).permille, 1000, "no division by zero");
    }

    #[test]
    fn the_code_is_drawn_only_while_the_app_sends_it_for_this_entry() {
        let mut d = detail();
        let own = WithTotp(TotpOwner::Entry(d.id), "492817", 12, 30);
        match detail_view(&d, &own, &catalog()).totp {
            TotpView::Shown(display) => {
                assert_eq!(display.code, "492 817");
                assert_eq!(display.permille, 400);
            }
            other => panic!("not shown: {other:?}"),
        }
        // the code of another entry (a late message) is not this one's
        let other = WithTotp(
            TotpOwner::Entry(EntryId::from_bytes([1; 16])),
            "492817",
            12,
            30,
        );
        assert_eq!(
            detail_view(&d, &other, &catalog()).totp,
            TotpView::Configured
        );
        // nor is the editor's
        let editor = WithTotp(TotpOwner::Editor, "492817", 12, 30);
        assert_eq!(
            detail_view(&d, &editor, &catalog()).totp,
            TotpView::Configured
        );
        // a history version shows no code, and an invalid one never has one
        d.version = Some(VersionId::new(0));
        assert_eq!(detail_view(&d, &own, &catalog()).totp, TotpView::Configured);
        d.version = None;
        d.totp = TotpStatus::Invalid;
        assert_eq!(detail_view(&d, &own, &catalog()).totp, TotpView::Invalid);
    }

    fn dialog(kind: DialogKind) -> Dialog {
        Dialog {
            id: DialogId::new(1),
            kind,
            title: "Title".to_owned(),
            message: "Message".to_owned(),
            detail: Some("why".to_owned()),
            choices: vec![
                DialogChoice {
                    id: ChoiceId::new(10),
                    label: "Delete".to_owned(),
                    role: ChoiceRole::Destructive,
                },
                DialogChoice {
                    id: ChoiceId::new(11),
                    label: "Cancel".to_owned(),
                    role: ChoiceRole::Cancel,
                },
            ],
            default_choice: Some(ChoiceId::new(11)),
            cancel_choice: Some(ChoiceId::new(11)),
        }
    }

    #[test]
    fn a_dialog_keeps_its_buttons_and_the_default_and_cancel_positions() {
        let view = dialog_view(&dialog(DialogKind::Confirm));
        assert_eq!(view.title, "Title");
        assert_eq!(view.message, "Message");
        assert_eq!(view.detail, "why");
        assert_eq!(view.tone, Tone::Warning);
        assert_eq!(view.choices.len(), 2);
        assert_eq!(view.choices[0].role, 2);
        assert_eq!(view.choices[1].role, 3);
        assert_eq!(view.default_index, 1);
        assert_eq!(view.cancel_index, 1);
    }

    #[test]
    fn a_group_picker_is_a_list_whose_last_choice_is_the_cancel_button() {
        let mut d = dialog(DialogKind::GroupPicker);
        d.choices = vec![
            DialogChoice {
                id: ChoiceId::new(1),
                label: "Mail".into(),
                role: ChoiceRole::Neutral,
            },
            DialogChoice {
                id: ChoiceId::new(2),
                label: "Mail/Work".into(),
                role: ChoiceRole::Neutral,
            },
            DialogChoice {
                id: ChoiceId::new(3),
                label: "Cancel".into(),
                role: ChoiceRole::Cancel,
            },
        ];
        d.default_choice = Some(ChoiceId::new(1));
        d.cancel_choice = Some(ChoiceId::new(3));
        let view = dialog_view(&d);
        assert_eq!(view.list_count, 2);
        assert_eq!(view.default_index, 0);
        assert_eq!(view.cancel_index, 2);
        assert_eq!(dialog_view(&dialog(DialogKind::Confirm)).list_count, 0);
    }

    #[test]
    fn a_dialog_may_have_no_default_and_no_way_out() {
        let mut d = dialog(DialogKind::Error);
        d.default_choice = None;
        d.cancel_choice = None;
        d.detail = None;
        let view = dialog_view(&d);
        assert_eq!(view.default_index, -1);
        assert_eq!(view.cancel_index, -1);
        assert_eq!(view.detail, "");
        assert_eq!(view.tone, Tone::Error);
        // a choice the dialog does not offer is no choice
        d.default_choice = Some(ChoiceId::new(999));
        assert_eq!(dialog_view(&d).default_index, -1);
    }

    #[test]
    fn every_kind_of_dialog_has_a_tone() {
        for (kind, tone) in [
            (DialogKind::Info, Tone::Info),
            (DialogKind::Confirm, Tone::Warning),
            (DialogKind::Error, Tone::Error),
            (DialogKind::FileChangedOnDisk, Tone::Warning),
            (DialogKind::UnsavedChanges, Tone::Warning),
            (DialogKind::GroupPicker, Tone::Info),
            (DialogKind::ReadOnlyFile, Tone::Warning),
            (
                DialogKind::BrowserAssociation {
                    browser: "x".to_owned(),
                },
                Tone::Info,
            ),
        ] {
            assert_eq!(dialog_tone(&kind), tone, "{kind:?}");
        }
    }

    #[test]
    fn notices_keep_their_kind() {
        assert_eq!(notice_tone(NoticeKind::Success), Tone::Success);
        assert_eq!(notice_tone(NoticeKind::Warning), Tone::Warning);
        assert_eq!(notice_tone(NoticeKind::Error), Tone::Error);
        assert_eq!(notice_tone(NoticeKind::Info), Tone::Info);
    }

    #[test]
    fn commands_follow_the_selection() {
        let mut root = node(1, 0, "Root");
        root.has_children = true;
        let mut bin = node(2, 1, "Bin");
        bin.is_recycle_bin = true;
        let mut old = node(3, 2, "Old");
        old.in_recycle_bin = true;
        let nodes = vec![root, node(4, 1, "Mail"), bin, old];

        let none = main_with(nodes.clone(), None);
        assert_eq!(commands(&none), Commands::default());

        let at_root = commands(&main_with(nodes.clone(), Some(1)));
        assert!(at_root.new_group && at_root.rename_group);
        assert!(!at_root.delete_group, "the root stays");

        let at_mail = commands(&main_with(nodes.clone(), Some(4)));
        assert!(at_mail.new_group && at_mail.rename_group && at_mail.delete_group);
        assert!(!at_mail.empty_bin && !at_mail.restore_group);

        let at_bin = commands(&main_with(nodes.clone(), Some(2)));
        assert!(at_bin.empty_bin);
        assert!(!at_bin.new_group && !at_bin.delete_group && !at_bin.rename_group);

        let in_bin = commands(&main_with(nodes, Some(3)));
        assert!(in_bin.restore_group && in_bin.delete_group);
        assert!(!in_bin.new_group);
    }

    #[test]
    fn entry_commands_need_a_selected_entry() {
        let mut main = main_with(vec![node(1, 0, "Root")], Some(1));
        assert!(!commands(&main).delete_entry);
        main.detail = Some(Box::new(detail()));
        let with_entry = commands(&main);
        assert!(with_entry.delete_entry && !with_entry.restore_entry);
        main.detail.as_mut().expect("detail").in_recycle_bin = true;
        assert!(commands(&main).restore_entry);
        assert!(!commands(&main).save);
        main.header.unsaved = true;
        assert!(commands(&main).save);
    }

    #[test]
    fn an_entry_can_be_created_where_a_group_is_shown_and_edited_when_one_is_selected() {
        let mut bin = node(2, 1, "Bin");
        bin.is_recycle_bin = true;
        let mut old = node(3, 2, "Old");
        old.in_recycle_bin = true;
        let nodes = vec![node(1, 0, "Root"), bin, old, node(4, 1, "Mail")];
        // a search lists the whole database: no group to create in
        assert!(!commands(&main_with(nodes.clone(), None)).new_entry);
        assert!(commands(&main_with(nodes.clone(), Some(1))).new_entry);
        assert!(commands(&main_with(nodes.clone(), Some(4))).new_entry);
        // not in the recycle bin, nor in a group inside it
        assert!(!commands(&main_with(nodes.clone(), Some(2))).new_entry);
        assert!(!commands(&main_with(nodes.clone(), Some(3))).new_entry);
        let mut main = main_with(nodes, Some(4));
        assert!(!commands(&main).edit_entry);
        main.detail = Some(Box::new(detail()));
        assert!(commands(&main).edit_entry);
    }

    #[test]
    fn the_root_without_a_name_shows_the_database_or_the_file() {
        let mut root = node(1, 0, "");
        root.has_children = true;
        let nodes = vec![root, node(2, 1, "Mail"), node(3, 1, "")];
        let mut main = main_with(nodes, Some(1));
        // the database's name first
        let names: Vec<String> = group_rows(&main).into_iter().map(|row| row.name).collect();
        assert_eq!(
            names,
            ["Family", "Mail", ""],
            "only the root is named for its database"
        );
        // then the name of the file, in either kind of path
        main.header.name.clear();
        main.header.path = "C:\\Users\\me\\Passwords.kdbx".to_owned();
        assert_eq!(group_rows(&main)[0].name, "Passwords.kdbx");
        main.header.path = "/home/me/work.kdbx".to_owned();
        assert_eq!(group_rows(&main)[0].name, "work.kdbx");
        main.header.path = "bare.kdbx".to_owned();
        assert_eq!(group_rows(&main)[0].name, "bare.kdbx");
        main.header.path.clear();
        assert_eq!(group_rows(&main)[0].name, "");
        // a root that has a name keeps it
        main.groups = GroupTree {
            nodes: Arc::from(vec![node(1, 0, "Everything")]),
        };
        assert_eq!(group_rows(&main)[0].name, "Everything");
    }

    #[test]
    fn a_custom_icon_is_asked_for_by_its_id_and_has_a_glyph_to_stand_in() {
        let id = CustomIconId::from_bytes([5; 16]);
        assert_eq!(custom_of(Some(IconRef::Custom(id))), Some(id));
        assert_eq!(custom_of(Some(IconRef::Standard(3))), None);
        assert_eq!(custom_of(None), None);

        let mut group = node(1, 1, "G");
        group.icon = Some(IconRef::Custom(id));
        let main = main_with(vec![group], Some(1));
        let row = &group_rows(&main)[0];
        assert_eq!(row.custom, Some(id));
        assert_eq!(
            row.glyph,
            icons::standard_glyph(48),
            "the folder, until the image is there"
        );

        let entry = EntryRow {
            id: EntryId::from_bytes([1; 16]),
            text: aegis_ui_api::RowText::default(),
            group_path: "".into(),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: Some(IconRef::Custom(id)),
            expired: false,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: false,
        };
        let view = entry_row_view(&entry, false);
        assert_eq!(view.custom, Some(id));
        assert_eq!(
            view.glyph,
            icons::standard_glyph(0),
            "the key, until the image is there"
        );

        let mut shown = detail();
        shown.icon = Some(IconRef::Custom(id));
        let view = detail_view(&shown, &Reveals(Vec::new()), &catalog());
        assert_eq!(view.custom, Some(id));
    }

    #[test]
    fn the_title_names_the_database_and_marks_unsaved_changes() {
        let mut main = main_with(Vec::new(), None);
        assert_eq!(window_title(&main, &catalog()), "Family - <app.name>");
        main.header.unsaved = true;
        assert_eq!(window_title(&main, &catalog()), "*Family - <app.name>");
        main.header.name.clear();
        assert_eq!(window_title(&main, &catalog()), "*<app.name>");
    }

    #[test]
    fn entry_menu_reflects_username_password_url_totp_recycle_bin_and_language() {
        use crate::nav::Command;

        let mut root = node(1, 0, "Root");
        root.has_children = true;
        let mut main = main_with(vec![root], Some(1));
        let full = EntryRow {
            id: EntryId::from_bytes([1; 16]),
            text: aegis_ui_api::RowText::new("Bank", "alice", "https://bank.example"),
            group_path: "".into(),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: None,
            expired: false,
            has_totp: true,
            has_attachments: false,
            in_recycle_bin: false,
        };
        let en = catalog();
        let items = entry_menu_items(&main, &en, &full);
        let cmds: Vec<Command> = items
            .iter()
            .filter(|i| !i.separator)
            .map(|i| i.command)
            .collect();
        assert_eq!(
            cmds,
            vec![
                Command::CopyUsername,
                Command::CopyPassword,
                Command::CopyUrl,
                Command::CopyTotp,
                Command::OpenUrl,
                Command::EditEntry,
                Command::MoveEntry,
                Command::DeleteEntry,
                Command::NewEntry,
                Command::AutomaticWidths,
            ]
        );
        assert!(items.iter().filter(|i| !i.separator).all(|i| i.enabled));
        let edit = items
            .iter()
            .find(|i| i.command == Command::EditEntry)
            .unwrap();
        let delete = items
            .iter()
            .find(|i| i.command == Command::DeleteEntry)
            .unwrap();
        // the names of the keys come from the catalogue (the app writes them for the language and
        // the system); no item has a key written here
        assert_eq!(edit.shortcut, "<main.key_enter>");
        assert_eq!(delete.shortcut, "<main.key_delete>");
        let shortcuts: Vec<(Command, &str)> = items
            .iter()
            .filter(|i| !i.separator && !i.shortcut.is_empty())
            .map(|i| (i.command, i.shortcut.as_str()))
            .collect();
        assert_eq!(
            shortcuts,
            vec![
                (Command::CopyUsername, "<main.key_copy_username>"),
                (Command::CopyPassword, "<main.key_copy_password>"),
                (Command::CopyTotp, "<main.key_copy_totp>"),
                (Command::OpenUrl, "<main.key_open_url>"),
                (Command::EditEntry, "<main.key_enter>"),
                (Command::DeleteEntry, "<main.key_delete>"),
            ]
        );
        assert!(delete.danger);

        // Entry without username, URL, TOTP, password (detail matches), in recycle bin.
        let mut bare_detail = detail();
        bare_detail.id = EntryId::from_bytes([2; 16]);
        bare_detail.has_password = false;
        bare_detail.in_recycle_bin = true;
        main.detail = Some(Box::new(bare_detail));
        let mut bin_group = node(2, 1, "Bin");
        bin_group.is_recycle_bin = true;
        main.groups.nodes = Arc::from(vec![node(1, 0, "Root"), bin_group]);
        main.selected_group = Some(GroupId::from_bytes([2; 16]));
        let bare = EntryRow {
            id: EntryId::from_bytes([2; 16]),
            text: aegis_ui_api::RowText::new("Note", "", ""),
            group_path: "Bin".into(),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: None,
            expired: false,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: true,
        };
        let bare_items = entry_menu_items(&main, &en, &bare);
        let enabled_of = |c: Command| {
            bare_items
                .iter()
                .find(|i| !i.separator && i.command == c)
                .map(|i| i.enabled)
        };
        assert_eq!(enabled_of(Command::CopyUsername), Some(false));
        assert_eq!(enabled_of(Command::CopyPassword), Some(false));
        assert_eq!(enabled_of(Command::CopyUrl), Some(false));
        assert_eq!(enabled_of(Command::OpenUrl), Some(false));
        assert_eq!(enabled_of(Command::CopyTotp), None, "omitted when no TOTP");
        assert_eq!(
            enabled_of(Command::RestoreEntry),
            Some(true),
            "shown in bin"
        );
        assert_eq!(enabled_of(Command::NewEntry), None, "omitted in bin");
        assert_eq!(
            enabled_of(Command::MoveEntry),
            None,
            "restored, not moved, in bin"
        );

        // a database that is only its root has nowhere to move to: the item is there, disabled
        main.groups.nodes = Arc::from(vec![node(1, 0, "Root")]);
        assert!(!has_move_target(&main));
        let lone = entry_menu_items(&main, &en, &full);
        let move_item = lone
            .iter()
            .find(|i| i.command == Command::MoveEntry)
            .unwrap();
        assert!(!move_item.enabled);
        assert_eq!(move_item.label, "<main.move_entry_to>");
    }
}
