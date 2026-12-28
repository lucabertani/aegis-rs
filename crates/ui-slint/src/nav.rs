//! What the user's keys and clicks mean in the main window, as plain Rust.
//!
//! The GUI holds no logic about the database: a key press or a click is turned here into the
//! [`Action`]s the contract defines, plus the few things only the window can do (move the focus,
//! scroll a list, ask for the name of a group). The shell carries the [`Effect`]s out. Nothing
//! here touches Slint, so every key of the main window is tested without a window.
//!
//! # Keys of the main window
//!
//! `Ctrl` in this table is the main modifier of the system: Ctrl on Windows, Command on macOS (see
//! [`parse_key`]).
//!
//! | where           | key                         | what                                          |
//! |-----------------|-----------------------------|-----------------------------------------------|
//! | anywhere        | `Ctrl+F`                    | go to the search box and select its text      |
//! |                 | `Ctrl+L`                    | lock the database                             |
//! |                 | `Ctrl+S`                    | save the database                             |
//! |                 | `Ctrl+Shift+D`              | open the database settings                    |
//! |                 | `Ctrl+B`                    | copy the user name of the selected entry      |
//! |                 | `Ctrl+P`                    | copy its password                             |
//! |                 | `Ctrl+T`                    | copy its one-time code                        |
//! |                 | `Ctrl+U`                    | open its URL in the browser                   |
//! |                 | `Ctrl+,`                    | open the settings (`settings.rs`)             |
//! |                 | `F6`, `Shift+F6`            | next / previous pane (search, groups, list, details) |
//! |                 | `Tab`, `Shift+Tab`          | next / previous control (Slint)               |
//! | search box      | `Esc`                       | clear the search; empty: go to the list       |
//! |                 | `Enter`, `Down`             | go to the list (selecting the first entry)    |
//! | group tree      | `Up` `Down` `Home` `End` `PageUp` `PageDown` | select a group               |
//! |                 | `Right`                     | expand; on an open group the first subgroup; on a leaf go to the list |
//! |                 | `Left`                      | collapse; on a closed group its parent        |
//! |                 | `Enter`                     | go to the list                                |
//! |                 | `Insert`, `F2`, `Delete`    | new subgroup, rename, delete the group        |
//! | entry list      | `Up` `Down` `Home` `End` `PageUp` `PageDown` | select an entry              |
//! |                 | `Left`, `Right`             | go to the groups / to the details             |
//! |                 | `Enter`                     | edit the selected entry (also a double click) |
//! |                 | `Delete`                    | delete the selected entry                     |
//! | details         | `Up` `Down` `PageUp` `PageDown` `Home` `End` | scroll (in the markup)       |
//! | a dialog        | `Tab`, `Shift+Tab`, `Left`, `Right` | move between its buttons (the focus stays inside it) |
//! |                 | `Space`                     | the button that has the focus                 |
//! |                 | `Enter`                     | the dialog's default button                   |
//! |                 | `Esc`                       | the dialog's cancel button                    |

use aegis_ui_api::{
    Action, AppAction, ChoiceId, Column, ColumnWidths, Credential, Delivery, DialogId, EntryId,
    EntryRow, GroupId, MainAction, MainWindow, Pane, RevealTarget, Snapshot, System, TotpOwner,
    TotpStatus,
};
use slint::platform::Key as SlintKey;

use crate::views::{self, Revealed};

/// A key, as far as the main window cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Key {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Escape,
    Backspace,
    Delete,
    Insert,
    F2,
    F6,
    /// A key that makes a character; letters are lowercase.
    Char(char),
}

/// A key with its modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyInput {
    pub key: Key,
    /// The main modifier of the system (Slint's `control`): Ctrl on Windows, Command on macOS.
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
}

impl KeyInput {
    #[cfg(test)]
    pub(crate) fn plain(key: Key) -> Self {
        Self {
            key,
            ctrl: false,
            shift: false,
            alt: false,
        }
    }

    #[cfg(test)]
    pub(crate) fn ctrl(c: char) -> Self {
        Self {
            key: Key::Char(c),
            ctrl: true,
            shift: false,
            alt: false,
        }
    }
}

/// Reads the text of a Slint key event. `None`: a key the main window has no use for.
///
/// `ctrl` is Slint's `control` flag as it is, with no translation to physical keys
/// (`keys.rs`): Slint gives it the meaning these shortcuts want, Ctrl on Windows and Command on
/// macOS, so `Ctrl+F` here is Command+F there.
pub(crate) fn parse_key(text: &str, ctrl: bool, shift: bool, alt: bool) -> Option<KeyInput> {
    let mut chars = text.chars();
    let c = chars.next()?;
    if chars.next().is_some() {
        return None;
    }
    let named = [
        (SlintKey::UpArrow, Key::Up),
        (SlintKey::DownArrow, Key::Down),
        (SlintKey::LeftArrow, Key::Left),
        (SlintKey::RightArrow, Key::Right),
        (SlintKey::Home, Key::Home),
        (SlintKey::End, Key::End),
        (SlintKey::PageUp, Key::PageUp),
        (SlintKey::PageDown, Key::PageDown),
        (SlintKey::Return, Key::Enter),
        (SlintKey::Escape, Key::Escape),
        (SlintKey::Backspace, Key::Backspace),
        (SlintKey::Delete, Key::Delete),
        (SlintKey::Insert, Key::Insert),
        (SlintKey::F2, Key::F2),
        (SlintKey::F6, Key::F6),
    ]
    .into_iter()
    .find(|(slint, _)| char::from(*slint) == c)
    .map(|(_, key)| key);
    let key = match named {
        Some(key) => key,
        // some systems give Ctrl+letter as the control character (Ctrl+A is 1)
        None if ctrl && ('\u{1}'..='\u{1a}').contains(&c) => {
            Key::Char(char::from(b'a' + (c as u8) - 1))
        }
        // a control character, or one of the private-use codes Slint gives to the keys it names
        // and this window does not use (F5, Shift, ...)
        None if c.is_control() || ('\u{e000}'..='\u{f8ff}').contains(&c) => return None,
        None => Key::Char(c.to_lowercase().next().unwrap_or(c)),
    };
    Some(KeyInput {
        key,
        ctrl,
        shift,
        alt,
    })
}

/// Something the shell must do.
#[derive(Debug)]
pub(crate) enum Effect {
    /// Send this to the app.
    Send(Action),
    /// Move the keyboard focus to a pane.
    Focus(Pane),
    /// Move the focus to the search box and select what it holds.
    FocusSearch,
    /// Empty the search box (the app is told with its own effect).
    ClearSearchText,
    /// Ask for the name of a new subgroup of this group.
    PromptNewGroup(GroupId),
    /// Ask for the new name of this group, offering its current one.
    PromptRenameGroup(GroupId, String),
}

fn app(action: AppAction) -> Effect {
    Effect::Send(Action::App(action))
}

fn main_action(action: MainAction) -> Effect {
    Effect::Send(Action::Main(action))
}

/// The panes in the order `F6` visits them.
const PANES: [Pane; 4] = [Pane::Search, Pane::Groups, Pane::Entries, Pane::Detail];

/// The pane after (or before) `pane` in the order of [`PANES`].
fn cycle(pane: Pane, backwards: bool) -> Pane {
    let at = PANES.iter().position(|p| *p == pane).unwrap_or(0);
    let next = if backwards {
        (at + PANES.len() - 1) % PANES.len()
    } else {
        (at + 1) % PANES.len()
    };
    PANES[next]
}

/// What a key does. An empty list: the key means nothing here and the window passes it on (a
/// pane that does not use a key lets the whole window try it).
///
/// `pane` is the pane that holds the focus, or `None` when the key reaches the whole window from
/// a control that belongs to no pane (a toolbar button): then only the keys that work anywhere
/// apply. `page_rows` is how many rows a page of a list holds.
pub(crate) fn on_key(
    state: &Snapshot,
    pane: Option<Pane>,
    input: KeyInput,
    page_rows: usize,
) -> Vec<Effect> {
    on_key_for(System::CURRENT, state, pane, input, page_rows)
}

pub(crate) fn on_key_for(
    system: System,
    state: &Snapshot,
    pane: Option<Pane>,
    input: KeyInput,
    page_rows: usize,
) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    // a dialog has its own keys, in the markup, and takes every key while it is open; the editor
    // has its own too (`editor.rs`) and covers the panes
    // (the settings window and the About screen cover the panes too, and have their own keys)
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    let KeyInput {
        key,
        ctrl,
        shift,
        alt,
    } = input;
    if alt {
        return Vec::new();
    }
    match pane {
        Some(pane) => {
            // `F6` is the same in every pane
            if key == Key::F6 && !ctrl {
                return vec![Effect::Focus(cycle(pane, shift))];
            }
            // on macOS, Command+Backspace deletes the selected entry or group alongside Delete
            if system == System::MacOs && key == Key::Backspace && ctrl && !shift {
                return match pane {
                    Pane::Entries => entries_key(main, Key::Delete, page_rows),
                    Pane::Groups => groups_key(main, Key::Delete, page_rows),
                    _ => Vec::new(),
                };
            }
            // the keys of a pane use no modifier
            if ctrl || shift {
                return Vec::new();
            }
            match pane {
                Pane::Search => search_key(main, key),
                Pane::Groups => groups_key(main, key, page_rows),
                Pane::Entries => entries_key(main, key, page_rows),
                Pane::Detail => Vec::new(),
            }
        }
        None => global_key(main, key, ctrl, shift),
    }
}

fn first_entry(main: &MainWindow) -> Option<EntryId> {
    main.list.rows.row(0).map(|row| row.id)
}

fn search_key(main: &MainWindow, key: Key) -> Vec<Effect> {
    match key {
        Key::Escape if !main.search_query.is_empty() => vec![
            Effect::ClearSearchText,
            main_action(MainAction::ClearSearch),
        ],
        Key::Escape => vec![Effect::Focus(Pane::Entries)],
        Key::Enter | Key::Down => {
            let mut effects = vec![Effect::Focus(Pane::Entries)];
            // nothing selected yet: the first match is the natural pick
            if main.list.selected.is_none()
                && let Some(first) = first_entry(main)
            {
                effects.push(main_action(MainAction::SelectEntry(Some(first))));
            }
            effects
        }
        _ => Vec::new(),
    }
}

/// Where a movement key takes a selection in a list of `len` rows, from `current`. `None`: it
/// stays where it is (or there is nothing to select).
fn move_target(len: usize, current: Option<usize>, key: Key, page: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let last = len - 1;
    let page = page.max(1);
    let target = match (key, current) {
        (Key::Home, _) => 0,
        (Key::End, _) => last,
        (Key::Down | Key::PageDown, None) => 0,
        (Key::Up | Key::PageUp, None) => last,
        (Key::Down, Some(at)) => (at + 1).min(last),
        (Key::Up, Some(at)) => at.saturating_sub(1),
        (Key::PageDown, Some(at)) => (at + page).min(last),
        (Key::PageUp, Some(at)) => at.saturating_sub(page),
        _ => return None,
    };
    (current != Some(target)).then_some(target)
}

fn entries_key(main: &MainWindow, key: Key, page_rows: usize) -> Vec<Effect> {
    match key {
        Key::Up | Key::Down | Key::Home | Key::End | Key::PageUp | Key::PageDown => {
            let rows = &main.list.rows;
            let current = main
                .list
                .selected
                .and_then(|selected| rows.position_of(selected));
            // the list scrolls by itself to the selection when it changes
            match move_target(rows.len(), current, key, page_rows).and_then(|t| rows.row(t)) {
                Some(row) => vec![main_action(MainAction::SelectEntry(Some(row.id)))],
                None => Vec::new(),
            }
        }
        Key::Left => vec![Effect::Focus(Pane::Groups)],
        Key::Right if main.detail.is_some() => vec![Effect::Focus(Pane::Detail)],
        Key::Enter => match main.detail.as_deref() {
            Some(detail) => vec![main_action(MainAction::EditEntry(detail.id))],
            None => Vec::new(),
        },
        Key::Delete => match main.detail.as_deref() {
            Some(detail) => vec![main_action(MainAction::DeleteEntry(detail.id))],
            None => Vec::new(),
        },
        _ => Vec::new(),
    }
}

fn select_group_at(main: &MainWindow, position: usize) -> Vec<Effect> {
    match main.groups.nodes.get(position) {
        Some(node) => vec![main_action(MainAction::SelectGroup(node.id))],
        None => Vec::new(),
    }
}

fn groups_key(main: &MainWindow, key: Key, page_rows: usize) -> Vec<Effect> {
    let nodes = &main.groups.nodes;
    let current = views::selected_group_position(main);
    match key {
        Key::Up | Key::Down | Key::Home | Key::End | Key::PageUp | Key::PageDown => {
            match move_target(nodes.len(), current, key, page_rows) {
                Some(target) => select_group_at(main, target),
                None => Vec::new(),
            }
        }
        Key::Right => {
            let Some(at) = current else {
                return Vec::new();
            };
            let node = &nodes[at];
            if node.has_children && !node.expanded {
                vec![main_action(MainAction::SetGroupExpanded {
                    group: node.id,
                    expanded: true,
                })]
            } else if node.has_children && at + 1 < nodes.len() {
                // open: the next row in display order is its first subgroup
                select_group_at(main, at + 1)
            } else {
                vec![Effect::Focus(Pane::Entries)]
            }
        }
        Key::Left => {
            let Some(at) = current else {
                return Vec::new();
            };
            let node = &nodes[at];
            if node.has_children && node.expanded {
                vec![main_action(MainAction::SetGroupExpanded {
                    group: node.id,
                    expanded: false,
                })]
            } else {
                // the parent is the nearest row above with a smaller depth
                match nodes[..at].iter().rposition(|n| n.depth < node.depth) {
                    Some(parent) => select_group_at(main, parent),
                    None => Vec::new(),
                }
            }
        }
        Key::Enter => vec![Effect::Focus(Pane::Entries)],
        Key::Insert => command_in(main, Command::NewGroup),
        Key::F2 => command_in(main, Command::RenameGroup),
        Key::Delete => command_in(main, Command::DeleteGroup),
        _ => Vec::new(),
    }
}

/// True while a screen of the window covers the panes (the entry editor, the database settings):
/// the keys and commands of the panes do nothing then, the screen has its own.
fn covered(state: &Snapshot) -> bool {
    state.editor.is_some()
        || state.database_settings.is_some()
        || state.settings.is_some()
        || state.about.is_some()
}

/// The keys that work in the whole window.
fn global_key(main: &MainWindow, key: Key, ctrl: bool, shift: bool) -> Vec<Effect> {
    if !ctrl {
        // `F6` from a control that is in no pane: the list is the usual place to go to
        return match (key, shift) {
            (Key::F6, false) => vec![Effect::Focus(Pane::Entries)],
            (Key::F6, true) => vec![Effect::Focus(Pane::Search)],
            _ => Vec::new(),
        };
    }
    if shift {
        return match key {
            Key::Char('d') => command_in(main, Command::DatabaseSettings),
            _ => Vec::new(),
        };
    }
    let command = match key {
        Key::Char('f') => return vec![Effect::FocusSearch],
        Key::Char(',') => return vec![app(AppAction::OpenSettings)],
        Key::Char('l') => Command::Lock,
        Key::Char('s') => Command::Save,
        Key::Char('b') => Command::CopyUsername,
        Key::Char('p') => Command::CopyPassword,
        Key::Char('t') => Command::CopyTotp,
        Key::Char('u') => Command::OpenUrl,
        _ => return Vec::new(),
    };
    command_in(main, command)
}

/// What a button of the window asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Command {
    Save,
    Lock,
    NewEntry,
    EditEntry,
    NewGroup,
    RenameGroup,
    DeleteGroup,
    EmptyBin,
    RestoreGroup,
    DeleteEntry,
    RestoreEntry,
    /// Ask where to move the entry (the "Move to…" item of its menu).
    MoveEntry,
    CopyUsername,
    CopyPassword,
    CopyUrl,
    CopyTotp,
    /// Show the one-time code of the selected entry, or stop showing it (D58/141).
    ToggleTotp,
    /// Back to the automatic widths of the entry list's columns (D139/916; also in the entry's
    /// menu, so the Menu key and Shift+F10 still reach it, D143).
    AutomaticWidths,
    OpenUrl,
    /// Open the other URL at this position.
    OpenOtherUrl(usize),
    /// Copy the other URL at this position.
    CopyOtherUrl(usize),
    /// Show or mask the password.
    TogglePassword,
    /// Show or mask the protected custom field at this position.
    ToggleField(usize),
    /// Copy the custom field at this position.
    CopyField(usize),
    /// Save the attachment at this position to a file.
    SaveAttachment(usize),
    /// Remove the passkey at this position (the app asks first).
    DeletePasskey(usize),
    /// Show the history version at this position.
    ShowVersion(usize),
    /// Back from a history version to the entry.
    BackToEntry,
    /// Open the database settings window.
    DatabaseSettings,
}

/// What a command does in the state, for the buttons and for the keys that stand for them.
pub(crate) fn command(state: &Snapshot, revealed: &impl Revealed, command: Command) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() {
        return Vec::new();
    }
    // the editor covers the panes; the only commands that still work are those of a history version
    // the window draws over it (its "back" button, and showing its password and fields)
    if covered(state)
        && !matches!(
            command,
            Command::BackToEntry | Command::TogglePassword | Command::ToggleField(_)
        )
    {
        return Vec::new();
    }
    match command {
        Command::AutomaticWidths => automatic_columns(state),
        Command::ToggleTotp => {
            let Some(detail) = main.detail.as_deref() else {
                return Vec::new();
            };
            // only a usable one-time password of the entry itself (a history version has none to
            // show)
            if detail.version.is_some() || !matches!(detail.totp, TotpStatus::Configured { .. }) {
                return Vec::new();
            }
            let owner = TotpOwner::Entry(detail.id);
            let watching = if revealed.totp(owner).is_some() {
                None
            } else {
                Some(owner)
            };
            vec![Effect::Send(Action::WatchTotp(watching))]
        }
        Command::TogglePassword | Command::ToggleField(_) => {
            let Some(detail) = main.detail.as_deref() else {
                return Vec::new();
            };
            let target = match command {
                Command::ToggleField(at) => match detail.fields.get(at) {
                    Some(field) if field.protected => views::field_target(detail, field.id),
                    _ => return Vec::new(),
                },
                _ => views::password_target(detail),
            };
            vec![reveal_or_conceal(revealed, target)]
        }
        other => command_in(main, other),
    }
}

fn reveal_or_conceal(revealed: &impl Revealed, target: RevealTarget) -> Effect {
    if revealed.revealed(target).is_some() {
        Effect::Send(Action::Conceal(target))
    } else {
        Effect::Send(Action::Reveal(target))
    }
}

fn deliver(entry: EntryId, credential: Credential) -> Effect {
    Effect::Send(Action::Deliver {
        entry,
        credential,
        delivery: Delivery::Copy,
    })
}

/// The commands that need only the main window's state.
fn command_in(main: &MainWindow, command: Command) -> Vec<Effect> {
    let available = views::commands(main);
    let group = main
        .selected_group
        .and_then(|id| main.groups.nodes.iter().find(|node| node.id == id));
    let detail = main.detail.as_deref();
    let effect = match command {
        Command::Save => app(AppAction::Save),
        Command::Lock => app(AppAction::Lock),
        Command::DatabaseSettings => app(AppAction::OpenDatabaseSettings),
        Command::NewEntry => match group {
            Some(group) if available.new_entry => {
                main_action(MainAction::NewEntry { group: group.id })
            }
            _ => return Vec::new(),
        },
        Command::EditEntry => match detail {
            Some(detail) => main_action(MainAction::EditEntry(detail.id)),
            None => return Vec::new(),
        },
        Command::NewGroup => match group {
            Some(group) if available.new_group => Effect::PromptNewGroup(group.id),
            _ => return Vec::new(),
        },
        Command::RenameGroup => match group {
            Some(group) if available.rename_group => {
                Effect::PromptRenameGroup(group.id, group.name.clone())
            }
            _ => return Vec::new(),
        },
        Command::DeleteGroup => match group {
            Some(group) if available.delete_group => main_action(MainAction::DeleteGroup(group.id)),
            _ => return Vec::new(),
        },
        Command::EmptyBin if available.empty_bin => main_action(MainAction::EmptyRecycleBin),
        Command::RestoreGroup => match group {
            Some(group) if available.restore_group => {
                main_action(MainAction::RestoreGroup(group.id))
            }
            _ => return Vec::new(),
        },
        Command::DeleteEntry => match detail {
            Some(detail) => main_action(MainAction::DeleteEntry(detail.id)),
            None => return Vec::new(),
        },
        Command::MoveEntry => match detail {
            Some(detail) if !detail.in_recycle_bin => {
                main_action(MainAction::ChooseEntryGroup(detail.id))
            }
            _ => return Vec::new(),
        },
        Command::RestoreEntry => match detail {
            Some(detail) if available.restore_entry => {
                main_action(MainAction::RestoreEntry(detail.id))
            }
            _ => return Vec::new(),
        },
        Command::CopyUsername => match detail {
            Some(detail) => deliver(detail.id, Credential::Username),
            None => return Vec::new(),
        },
        Command::CopyPassword => match detail {
            Some(detail) => deliver(detail.id, Credential::Password),
            None => return Vec::new(),
        },
        Command::CopyUrl => match detail {
            Some(detail) => deliver(detail.id, Credential::Url),
            None => return Vec::new(),
        },
        Command::CopyTotp => match detail {
            Some(detail) => deliver(detail.id, Credential::Totp),
            None => return Vec::new(),
        },
        Command::OpenUrl => match detail {
            Some(detail) => main_action(MainAction::OpenUrl(detail.id)),
            None => return Vec::new(),
        },
        Command::OpenOtherUrl(at) => match detail.and_then(|d| Some((d, d.other_urls.get(at)?))) {
            Some((detail, url)) => main_action(MainAction::OpenOtherUrl(detail.id, url.id)),
            None => return Vec::new(),
        },
        Command::CopyOtherUrl(at) => match detail.and_then(|d| Some((d, d.other_urls.get(at)?))) {
            Some((detail, url)) => deliver(detail.id, Credential::OtherUrl(url.id)),
            None => return Vec::new(),
        },
        Command::CopyField(at) => match detail.and_then(|d| Some((d, d.fields.get(at)?))) {
            Some((detail, field)) => deliver(detail.id, Credential::Field(field.id)),
            None => return Vec::new(),
        },
        Command::SaveAttachment(at) => match detail.and_then(|d| d.attachments.get(at)) {
            Some(attachment) => main_action(MainAction::SaveAttachment(attachment.id)),
            None => return Vec::new(),
        },
        Command::DeletePasskey(at) => match detail.and_then(|d| d.passkeys.get(at)) {
            Some(passkey) => main_action(MainAction::DeletePasskey(passkey.id)),
            None => return Vec::new(),
        },
        Command::ShowVersion(at) => match detail.and_then(|d| d.history.get(at)) {
            Some(version) => main_action(MainAction::ShowVersion(Some(version.id))),
            None => return Vec::new(),
        },
        Command::BackToEntry => main_action(MainAction::ShowVersion(None)),
        // the toggles are handled by `command`, which knows what is revealed; the widths by
        // `command` too, which has the whole state
        Command::AutomaticWidths
        | Command::EmptyBin
        | Command::TogglePassword
        | Command::ToggleField(_)
        | Command::ToggleTotp => {
            return Vec::new();
        }
    };
    vec![effect]
}

/// A double click on the entry list row at `position`: the editor opens on that entry. (The first
/// click of the double click has selected it already.)
pub(crate) fn open_entry(state: &Snapshot, position: usize) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    match main.list.rows.row(position) {
        Some(row) => vec![main_action(MainAction::EditEntry(row.id))],
        None => Vec::new(),
    }
}

/// The user changed the widths of the entry list columns by dragging a border of the header
/// (pixels; the app keeps them from then on, D136).
pub(crate) fn set_columns(state: &Snapshot, widths: [i32; 3]) -> Vec<Effect> {
    if state.main.is_none() || !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    let width = |w: i32| u16::try_from(w.max(0)).unwrap_or(u16::MAX);
    vec![main_action(MainAction::SetColumnWidths(ColumnWidths {
        title: width(widths[0]),
        username: width(widths[1]),
        third: width(widths[2]),
    }))]
}

/// The user dragged the border of the groups pane (`Some`, pixels) or double-clicked it
/// (`None`: back to the default width, D144).
pub(crate) fn set_groups_width(state: &Snapshot, width: Option<i32>) -> Vec<Effect> {
    if state.main.is_none() || !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    let width = width.map(|w| u16::try_from(w.max(0)).unwrap_or(u16::MAX));
    vec![main_action(MainAction::SetGroupsWidth(width))]
}

/// A double click on the border after column 0, 1 or 2: fit that column to its content.
pub(crate) fn fit_column(state: &Snapshot, column: i32) -> Vec<Effect> {
    if state.main.is_none() || !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    let column = match column {
        0 => Column::Title,
        1 => Column::Username,
        2 => Column::Third,
        _ => return Vec::new(),
    };
    vec![main_action(MainAction::FitColumn(column))]
}

/// The room of the three list columns changed (the window was resized, or the list is shown for
/// the first time). It does not need a database: the app keeps it for the first list.
pub(crate) fn set_column_space(space: i32) -> Vec<Effect> {
    match u16::try_from(space) {
        Ok(space) if space > 0 => vec![main_action(MainAction::SetColumnSpace(space))],
        _ => Vec::new(),
    }
}

/// "Automatic widths" in the menu of the list header: the app forgets the user's widths.
pub(crate) fn automatic_columns(state: &Snapshot) -> Vec<Effect> {
    if state.main.is_none() || !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    vec![main_action(MainAction::AutomaticColumns)]
}

/// A click on the entry list row at `position`.
pub(crate) fn click_entry(state: &Snapshot, position: usize) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    match main.list.rows.row(position) {
        Some(row) if main.list.selected != Some(row.id) => {
            vec![main_action(MainAction::SelectEntry(Some(row.id)))]
        }
        _ => Vec::new(),
    }
}

/// Right-click (or keyboard Menu key) on the entry list row at `position`: resolves the target
/// entry and returns any selection effect needed so the row becomes selected immediately.
pub(crate) fn open_entry_menu(state: &Snapshot, position: usize) -> Option<(EntryId, Vec<Effect>)> {
    let main = state.main.as_deref()?;
    if !state.dialogs.is_empty() || covered(state) {
        return None;
    }
    let row = main.list.rows.row(position)?;
    let effects = if main.list.selected != Some(row.id) {
        vec![main_action(MainAction::SelectEntry(Some(row.id)))]
    } else {
        Vec::new()
    };
    Some((row.id, effects))
}

/// Executes a command chosen from the entry context menu, targeting `target` directly so a quick
/// click right after right-clicking an unselected row never acts on the previous entry.
pub(crate) fn entry_menu_command(
    state: &Snapshot,
    target: EntryId,
    command: Command,
) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    let effect = match command {
        Command::CopyUsername => deliver(target, Credential::Username),
        Command::CopyPassword => deliver(target, Credential::Password),
        Command::CopyUrl => deliver(target, Credential::Url),
        Command::CopyTotp => deliver(target, Credential::Totp),
        Command::OpenUrl => main_action(MainAction::OpenUrl(target)),
        Command::EditEntry => main_action(MainAction::EditEntry(target)),
        Command::DeleteEntry => main_action(MainAction::DeleteEntry(target)),
        Command::MoveEntry => {
            // an entry in the recycle bin is restored, not moved
            let in_bin = main
                .list
                .rows
                .position_of(target)
                .and_then(|pos| main.list.rows.row(pos))
                .is_some_and(|row| row.in_recycle_bin);
            if in_bin {
                return Vec::new();
            }
            main_action(MainAction::ChooseEntryGroup(target))
        }
        Command::RestoreEntry => {
            let in_bin = main
                .list
                .rows
                .position_of(target)
                .and_then(|pos| main.list.rows.row(pos))
                .map(|row| row.in_recycle_bin)
                .or_else(|| {
                    main.detail
                        .as_deref()
                        .filter(|d| d.id == target)
                        .map(|d| d.in_recycle_bin)
                })
                .unwrap_or(false);
            if !in_bin {
                return Vec::new();
            }
            main_action(MainAction::RestoreEntry(target))
        }
        Command::NewEntry => return command_in(main, Command::NewEntry),
        Command::AutomaticWidths => return automatic_columns(state),
        _ => return Vec::new(),
    };
    vec![effect]
}

/// Moves the keyboard highlight inside a context menu, skipping separators and disabled items.
/// `direction` is `"down"`, `"up"`, `"home"`, or `"end"`. Returns `-1` when no item is enabled.
pub(crate) fn menu_move(items: &[views::EntryMenuItemView], current: i32, direction: &str) -> i32 {
    let is_selectable = |i: usize| items.get(i).is_some_and(|it| !it.separator && it.enabled);
    let len = items.len();
    if len == 0 {
        return -1;
    }
    let found = match direction {
        "home" => (0..len).find(|&i| is_selectable(i)),
        "end" => (0..len).rev().find(|&i| is_selectable(i)),
        "down" => {
            let start = usize::try_from(current)
                .ok()
                .filter(|&i| i < len)
                .map(|i| (i + 1) % len)
                .unwrap_or(0);
            (0..len)
                .map(|step| (start + step) % len)
                .find(|&i| is_selectable(i))
        }
        "up" => {
            let start = usize::try_from(current)
                .ok()
                .filter(|&i| i < len)
                .map(|i| (i + len - 1) % len)
                .unwrap_or(len - 1);
            (0..len)
                .map(|step| (start + len - step) % len)
                .find(|&i| is_selectable(i))
        }
        _ => None,
    };
    found.and_then(|i| i32::try_from(i).ok()).unwrap_or(-1)
}

/// Rows a Page Up or Page Down key jumps in the list of a dialog.
const LIST_PAGE: i32 = 8;

/// Moves the highlight inside the list of a dialog (the group picker) that has `count` rows:
/// "down", "up", "home", "end", "page-down" or "page-up". It stops at the ends (no wrap, unlike
/// a menu). `current` out of range counts as the first row; no rows gives 0.
pub(crate) fn list_move(count: i32, current: i32, direction: &str) -> i32 {
    if count <= 0 {
        return 0;
    }
    let last = count - 1;
    let current = if (0..count).contains(&current) {
        current
    } else {
        0
    };
    match direction {
        "down" => (current + 1).min(last),
        "up" => (current - 1).max(0),
        "page-down" => (current + LIST_PAGE).min(last),
        "page-up" => (current - LIST_PAGE).max(0),
        "home" => 0,
        "end" => last,
        _ => current,
    }
}

/// A click on the group tree row at `position`.
pub(crate) fn click_group(state: &Snapshot, position: usize) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    match main.groups.nodes.get(position) {
        Some(node) if main.selected_group != Some(node.id) => {
            vec![main_action(MainAction::SelectGroup(node.id))]
        }
        _ => Vec::new(),
    }
}

/// The start of the payload of an entry drag; a text from anywhere else is not accepted.
const DRAG_PREFIX: &str = "aegis-entry:";

/// What a mouse drag of an entry list row carries: the entry, as text. Empty: the row cannot
/// be dragged. An entry in the recycle bin is restored with its own command, not dragged.
pub(crate) fn drag_key(row: &EntryRow) -> String {
    if row.in_recycle_bin {
        return String::new();
    }
    let mut key = String::from(DRAG_PREFIX);
    for byte in row.id.as_bytes() {
        key.push_str(&format!("{byte:02x}"));
    }
    key
}

/// The entry a drag payload names; `None` for any other text.
fn dragged_entry(payload: &str) -> Option<EntryId> {
    let hex = payload.strip_prefix(DRAG_PREFIX)?;
    if hex.len() != 32 || !hex.is_ascii() {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[at * 2..at * 2 + 2], 16).ok()?;
    }
    Some(EntryId::from_bytes(bytes))
}

/// The entry of a drag and the group a drop at tree row `position` would move it to, when the
/// drop is allowed: the group is not the recycle bin nor inside it, and it is not the group the
/// entry is in (the entry's own, which during a search is not the selected group).
fn drop_move(state: &Snapshot, payload: &str, position: usize) -> Option<(EntryId, GroupId)> {
    let main = state.main.as_deref()?;
    if !state.dialogs.is_empty() || covered(state) {
        return None;
    }
    let entry = dragged_entry(payload)?;
    let row = main.list.rows.row(main.list.rows.position_of(entry)?)?;
    let node = main.groups.nodes.get(position)?;
    let allowed =
        !row.in_recycle_bin && !node.is_recycle_bin && !node.in_recycle_bin && node.id != row.group;
    allowed.then_some((entry, node.id))
}

/// Whether the group at tree row `position` takes the dragged entry (shows the highlight).
pub(crate) fn can_drop(state: &Snapshot, payload: &str, position: usize) -> bool {
    drop_move(state, payload, position).is_some()
}

/// The entry dragged by `payload` is dropped on the group at tree row `position`. The selected
/// group does not change: the entry leaves the list with the refresh that follows the edit.
pub(crate) fn drop_entry(state: &Snapshot, payload: &str, position: usize) -> Vec<Effect> {
    drop_move(state, payload, position)
        .map(|(entry, group)| vec![main_action(MainAction::MoveEntry { entry, group })])
        .unwrap_or_default()
}

/// A click on the arrow of the group tree row at `position`.
pub(crate) fn toggle_group(state: &Snapshot, position: usize) -> Vec<Effect> {
    let Some(main) = state.main.as_deref() else {
        return Vec::new();
    };
    if !state.dialogs.is_empty() || covered(state) {
        return Vec::new();
    }
    match main.groups.nodes.get(position) {
        Some(node) if node.has_children => vec![main_action(MainAction::SetGroupExpanded {
            group: node.id,
            expanded: !node.expanded,
        })],
        _ => Vec::new(),
    }
}

/// The answer to the dialog on top when the user picks its button number `index`.
pub(crate) fn dialog_answer(state: &Snapshot, index: usize) -> Option<Action> {
    let dialog = state.dialogs.last()?;
    let choice: ChoiceId = dialog.choices.get(index)?.id;
    let id: DialogId = dialog.id;
    Some(Action::Dialog { dialog: id, choice })
}

/// What the window asked a name for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameFor {
    /// A new subgroup of this group.
    NewGroup(GroupId),
    /// A new name for this group.
    Rename(GroupId),
}

/// The action for a name the user typed (the app trims it and refuses an empty one).
pub(crate) fn name_answer(what: NameFor, name: String) -> Action {
    match what {
        NameFor::NewGroup(parent) => Action::Main(MainAction::NewGroup { parent, name }),
        NameFor::Rename(group) => Action::Main(MainAction::RenameGroup { group, name }),
    }
}

/// The number the markup uses for a pane.
pub(crate) fn pane_code(pane: Pane) -> i32 {
    match pane {
        Pane::Search => 0,
        Pane::Groups => 1,
        Pane::Entries => 2,
        Pane::Detail => 3,
    }
}

/// The pane of a number the markup sends back; `None` for any other number (no pane).
pub(crate) fn pane_of_code(code: i32) -> Option<Pane> {
    match code {
        0 => Some(Pane::Search),
        1 => Some(Pane::Groups),
        2 => Some(Pane::Entries),
        3 => Some(Pane::Detail),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
