//! The state a GUI draws: a full snapshot, the partial updates that change it, and the
//! transient messages that carry secrets and are never kept.

use std::sync::Arc;

use crate::{
    AboutScreen, Appearance, Catalog, ColumnWidths, DatabaseHeader, DatabaseSettings, Dialog,
    EntryDetail, EntryEditor, EntryId, EntryList, FieldId, GroupId, GroupTree, IconTable,
    MainWindow, Notice, Pane, PasskeyPrompt, QuickSearch, RowOrder, SecretText, SettingsWindow,
    UnlockScreen, VersionId, WindowGeometry,
};

/// Whether a database is unlocked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lifecycle {
    /// No database unlocked: the unlock screen is the main surface.
    Locked,
    /// A database is unlocked: the main window is the main surface.
    Unlocked,
}

/// A window or screen of the interface. Whether a surface is a separate window or a panel of
/// the main window is the GUI's choice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Surface {
    /// Unlock / create screen.
    Unlock,
    /// Main window.
    Main,
    /// Entry editor.
    Editor,
    /// Quick-search popup.
    QuickSearch,
    /// Passkey confirmation window (D126).
    PasskeyPrompt,
    /// Application settings.
    Settings,
    /// Database settings.
    DatabaseSettings,
    /// About screen.
    About,
}

/// Everything a GUI needs to draw the whole interface from nothing.
///
/// A surface is open when its field is `Some`. Secrets are never in a snapshot (see
/// [`Transient`]).
///
/// A snapshot that arrives without a [`UiUpdate::Release`] before it is a resync: the GUI
/// redraws from it and **keeps** the revealed values and TOTP codes it is showing; only
/// [`UiUpdate::Release`], [`Transient::Conceal`], [`Transient::ConcealAll`] and
/// [`Transient::TotpHidden`] drop them (D59).
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    /// Labels in the current language.
    pub catalog: Arc<Catalog>,
    /// Theme and language.
    pub appearance: Appearance,
    /// Size of the main window the user chose (D147); `None` until they change it. The GUI reads
    /// it when it builds the window and does not resize a window that is open.
    pub window: Option<WindowGeometry>,
    /// Locked or unlocked.
    pub lifecycle: Lifecycle,
    /// Custom icons of the open database (empty when locked).
    pub icons: IconTable,
    /// Unlock screen.
    pub unlock: Option<Box<UnlockScreen>>,
    /// Main window.
    pub main: Option<Box<MainWindow>>,
    /// Entry editor.
    pub editor: Option<Box<EntryEditor>>,
    /// Quick-search popup.
    pub quick_search: Option<Box<QuickSearch>>,
    /// Passkey confirmation window (D126).
    pub passkey_prompt: Option<Box<PasskeyPrompt>>,
    /// Application settings window.
    pub settings: Option<Box<SettingsWindow>>,
    /// Database settings window.
    pub database_settings: Option<Box<DatabaseSettings>>,
    /// About screen.
    pub about: Option<Box<AboutScreen>>,
    /// Open dialogs, the last one on top (only the top one takes input).
    pub dialogs: Vec<Dialog>,
    /// Status message.
    pub notice: Option<Notice>,
}

impl Snapshot {
    /// A snapshot with no surface open.
    pub fn new(catalog: Arc<Catalog>, appearance: Appearance, lifecycle: Lifecycle) -> Self {
        Self {
            catalog,
            appearance,
            window: None,
            lifecycle,
            icons: IconTable::default(),
            unlock: None,
            main: None,
            editor: None,
            quick_search: None,
            passkey_prompt: None,
            settings: None,
            database_settings: None,
            about: None,
            dialogs: Vec::new(),
            notice: None,
        }
    }

    /// True when `surface` is open.
    pub fn is_open(&self, surface: Surface) -> bool {
        match surface {
            Surface::Unlock => self.unlock.is_some(),
            Surface::Main => self.main.is_some(),
            Surface::Editor => self.editor.is_some(),
            Surface::QuickSearch => self.quick_search.is_some(),
            Surface::PasskeyPrompt => self.passkey_prompt.is_some(),
            Surface::Settings => self.settings.is_some(),
            Surface::DatabaseSettings => self.database_settings.is_some(),
            Surface::About => self.about.is_some(),
        }
    }

    /// Applies a partial update. Returns `false`, changing nothing, when the update refers to
    /// a surface that is not open or to a table revision the list does not have (both are app
    /// bugs: the app sends updates in order on one channel).
    pub fn apply(&mut self, update: StateUpdate) -> bool {
        match update {
            StateUpdate::Catalog(catalog) => self.catalog = catalog,
            StateUpdate::Appearance(appearance) => self.appearance = appearance,
            StateUpdate::Window(window) => self.window = window,
            StateUpdate::Lifecycle(lifecycle) => self.lifecycle = lifecycle,
            StateUpdate::Icons(icons) => self.icons = icons,
            StateUpdate::Unlock(unlock) => self.unlock = unlock,
            StateUpdate::Main(main) => self.main = main,
            StateUpdate::Header(header) => match self.main.as_deref_mut() {
                Some(main) => main.header = header,
                None => return false,
            },
            StateUpdate::Groups { tree, selected } => match self.main.as_deref_mut() {
                Some(main) => {
                    main.groups = tree;
                    main.selected_group = selected;
                }
                None => return false,
            },
            StateUpdate::EntryList(list) => match self.main.as_deref_mut() {
                Some(main) => main.list = list,
                None => return false,
            },
            StateUpdate::EntryOrder {
                query,
                order,
                selected,
            } => {
                let Some(main) = self.main.as_deref_mut() else {
                    return false;
                };
                if !main.list.rows.set_order(order) {
                    return false;
                }
                main.search_query = query;
                main.list.selected = selected;
            }
            StateUpdate::Columns(columns) => match self.main.as_deref_mut() {
                Some(main) => main.columns = columns,
                None => return false,
            },
            StateUpdate::GroupsWidth(width) => match self.main.as_deref_mut() {
                Some(main) => main.groups_width = width,
                None => return false,
            },
            StateUpdate::SelectedEntry(selected) => match self.main.as_deref_mut() {
                Some(main) => main.list.selected = selected,
                None => return false,
            },
            StateUpdate::Detail(detail) => match self.main.as_deref_mut() {
                Some(main) => main.detail = detail,
                None => return false,
            },
            StateUpdate::Focus(pane) => match self.main.as_deref_mut() {
                Some(main) => main.focus = pane,
                None => return false,
            },
            StateUpdate::Editor(editor) => self.editor = editor,
            StateUpdate::QuickSearch(popup) => self.quick_search = popup,
            StateUpdate::PasskeyPrompt(prompt) => self.passkey_prompt = prompt,
            StateUpdate::QuickSearchResults {
                query,
                order,
                suggested,
                selected,
            } => {
                let Some(popup) = self.quick_search.as_deref_mut() else {
                    return false;
                };
                if !popup.rows.set_order(order) {
                    return false;
                }
                popup.query = query;
                popup.suggested = suggested;
                popup.selected = selected;
            }
            StateUpdate::Settings(settings) => self.settings = settings,
            StateUpdate::DatabaseSettings(settings) => self.database_settings = settings,
            StateUpdate::About(about) => self.about = about,
            StateUpdate::Dialogs(dialogs) => self.dialogs = dialogs,
            StateUpdate::Notice(notice) => self.notice = notice,
        }
        true
    }
}

/// A partial change of the [`Snapshot`]. Each variant replaces one part whole; folding the
/// updates into the last snapshot gives exactly the state the app holds.
#[derive(Debug, Clone, PartialEq)]
pub enum StateUpdate {
    /// New labels (language changed).
    Catalog(Arc<Catalog>),
    /// New theme or language.
    Appearance(Appearance),
    /// Locked or unlocked.
    Lifecycle(Lifecycle),
    /// Custom icons changed.
    Icons(IconTable),
    /// Unlock screen opened, changed or closed.
    Unlock(Option<Box<UnlockScreen>>),
    /// Main window opened, replaced or closed.
    Main(Option<Box<MainWindow>>),
    /// Main window header (unsaved marker, read-only flag, name).
    Header(DatabaseHeader),
    /// Group tree and selected group.
    Groups {
        /// The visible tree.
        tree: GroupTree,
        /// The selected group.
        selected: Option<GroupId>,
    },
    /// Entry list with a new table (entries changed).
    EntryList(EntryList),
    /// A new order over the current table: the per-keystroke update of a search. Small: no
    /// row is copied.
    EntryOrder {
        /// The query the order answers.
        query: String,
        /// The rows shown.
        order: RowOrder,
        /// The selected entry.
        selected: Option<EntryId>,
    },
    /// The column widths of the entry list changed.
    Columns(ColumnWidths),
    /// The width of the groups pane changed (D144).
    GroupsWidth(u16),
    /// The remembered size of the main window changed (D147). Nothing to draw: the window already
    /// has it.
    Window(Option<WindowGeometry>),
    /// Selection changed.
    SelectedEntry(Option<EntryId>),
    /// Detail pane changed.
    Detail(Option<Box<EntryDetail>>),
    /// Keyboard focus moved to another pane.
    Focus(Pane),
    /// Editor opened, changed or closed.
    Editor(Option<Box<EntryEditor>>),
    /// Quick-search popup opened, replaced or closed.
    QuickSearch(Option<Box<QuickSearch>>),
    /// Passkey confirmation window opened, changed (another account selected) or closed.
    PasskeyPrompt(Option<Box<PasskeyPrompt>>),
    /// New results of the popup over its current table.
    QuickSearchResults {
        /// The query the results answer.
        query: String,
        /// The rows shown.
        order: RowOrder,
        /// How many first rows are suggestions.
        suggested: u32,
        /// The selected result.
        selected: Option<EntryId>,
    },
    /// Settings window opened, changed or closed.
    Settings(Option<Box<SettingsWindow>>),
    /// Database settings opened, changed or closed.
    DatabaseSettings(Option<Box<DatabaseSettings>>),
    /// About screen opened or closed.
    About(Option<Box<AboutScreen>>),
    /// The dialog stack.
    Dialogs(Vec<Dialog>),
    /// Status message set or cleared.
    Notice(Option<Notice>),
}

/// A secret value that can be shown on request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevealTarget {
    /// The password of an entry (detail pane).
    EntryPassword(EntryId),
    /// A protected custom field of an entry (detail pane).
    EntryField(EntryId, FieldId),
    /// The password of a history version.
    VersionPassword(VersionId),
    /// A protected custom field of a history version.
    VersionField(VersionId, FieldId),
    /// The password in the editor's draft.
    EditorPassword,
    /// A protected custom field in the editor's draft.
    EditorField(FieldId),
    /// The TOTP secret in the editor's draft.
    EditorTotpSecret,
    /// The password the generator proposes.
    GeneratorPreview,
}

/// Whose TOTP code a [`Transient::TotpCode`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TotpOwner {
    /// The entry in the detail pane.
    Entry(EntryId),
    /// The editor's draft (to check a TOTP just set up).
    Editor,
}

/// A TOTP code with its countdown, sent by the app once per second while the GUI shows it.
#[derive(Debug)]
pub struct TotpCode {
    /// Whose code.
    pub owner: TotpOwner,
    /// The current code.
    pub code: SecretText,
    /// Seconds until the code changes.
    pub seconds_remaining: u32,
    /// Length of a period in seconds (for a progress ring).
    pub period: u32,
}

/// Messages a GUI acts on but never keeps in its state: they carry secrets, or are one-off
/// requests. A rebuilt GUI does not get them again (a revealed password is masked again after
/// a GUI rebuild).
///
/// A [`Reveal`](Self::Reveal), [`TotpCode`](Self::TotpCode) or [`Raise`](Self::Raise) that
/// arrives while the GUI has no windows (before the first snapshot, or after a
/// [`UiUpdate::Release`]) must be **dropped** by the GUI (D59). A snapshot that arrives without
/// a release (a resync) keeps what is revealed.
#[derive(Debug)]
pub enum Transient {
    /// Show this secret in place of its mask, until [`Conceal`](Self::Conceal).
    Reveal {
        /// Which value.
        target: RevealTarget,
        /// The value.
        value: SecretText,
    },
    /// Mask this value again and drop the GUI's copy.
    Conceal(RevealTarget),
    /// Mask every revealed value and drop the GUI's copies (sent on lock and before release).
    ConcealAll,
    /// Empty every password input box (unlock, create, change password, editor typing boxes).
    ClearSecretInputs,
    /// A TOTP code and its countdown.
    TotpCode(TotpCode),
    /// Stop showing a TOTP code.
    TotpHidden(TotpOwner),
    /// Bring a surface to the front and give it the focus.
    Raise(crate::Surface),
}

/// What the app sends to a GUI.
#[derive(Debug)]
pub enum UiUpdate {
    /// Draw everything from this state (first build, rebuild after the tray, or resync).
    Snapshot(Box<Snapshot>),
    /// One partial change.
    State(StateUpdate),
    /// Several partial changes to apply together, before the next redraw.
    Batch(Vec<StateUpdate>),
    /// A secret or one-off message, never kept.
    Transient(Transient),
    /// Destroy every window and release the framework's resources (going to the tray, V2).
    /// Until the next [`Snapshot`](Self::Snapshot) there is nothing to draw.
    Release,
}

/// A GUI's copy of the state: the last snapshot with the updates since folded in. A `ui-*`
/// crate can keep one to answer its widgets; `ui-null` keeps one to let tests read the state.
#[derive(Debug, Default)]
pub struct Mirror {
    state: Option<Snapshot>,
    rejected: usize,
}

impl Mirror {
    /// An empty mirror (nothing to draw).
    pub fn new() -> Self {
        Self::default()
    }

    /// The current state; `None` before the first snapshot and after a release.
    pub fn state(&self) -> Option<&Snapshot> {
        self.state.as_ref()
    }

    /// Updates refused so far (see [`Snapshot::apply`]); always 0 with a correct app.
    pub fn rejected(&self) -> usize {
        self.rejected
    }

    /// Folds `update` in. Transient messages are not kept and are handed back for the GUI to
    /// act on; partial updates received with no state are refused.
    pub fn apply(&mut self, update: UiUpdate) -> Option<Transient> {
        match update {
            UiUpdate::Snapshot(snapshot) => self.state = Some(*snapshot),
            UiUpdate::Release => self.state = None,
            UiUpdate::State(change) => self.fold(change),
            UiUpdate::Batch(changes) => {
                for change in changes {
                    self.fold(change);
                }
            }
            UiUpdate::Transient(transient) => return Some(transient),
        }
        None
    }

    fn fold(&mut self, change: StateUpdate) {
        let applied = self.state.as_mut().is_some_and(|state| state.apply(change));
        if !applied {
            self.rejected += 1;
        }
    }
}
