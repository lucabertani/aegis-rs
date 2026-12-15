//! What the window shows and what the GUI does with each update, as plain Rust.
//!
//! Nothing here touches Slint: [`Core`] folds the updates of the app into a [`Mirror`] and says
//! what the window must look like afterwards ([`Outcome`]) and which of its parts changed
//! ([`Dirty`]). The shell (`shell.rs`) only applies that to the real window, so every rule of the
//! contract (D59) is tested without a window. The structures the markup draws are built in
//! `views.rs`; what the keys and clicks mean is in `nav.rs`.
//!
//! The window has two faces: the main window of an unlocked database (step 4.2) and the unlock
//! screen with the "new database" form (step 4.3).

use std::collections::HashMap;

use aegis_ui_api::{
    Mirror, RevealTarget, SecretText, Snapshot, StateUpdate, Surface, TextKey, Theme, TotpCode,
    TotpOwner, Transient, UiUpdate,
};

use crate::views::{self, Revealed, TotpShown};

/// What the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct View {
    /// Dark background and light text, or the reverse.
    pub dark: bool,
    /// The title of the window.
    pub title: String,
    /// The surface the window stands for (what a close request refers to).
    pub surface: Surface,
}

/// Whether the GUI draws the dark palette for `theme`. Exhaustive on purpose: a new theme in the
/// contract does not compile until the GUI says what it looks like.
pub(crate) fn is_dark(theme: Theme) -> bool {
    match theme {
        Theme::Dark => true,
        Theme::Light => false,
    }
}

/// The window of a snapshot, or `None` when the snapshot has no surface this GUI draws.
///
/// The window exists when the unlock screen or the main window is open. A snapshot that holds
/// only the quick-search popup (the app is in the tray) has no window: the popup is not drawn
/// yet.
pub(crate) fn view_of(snapshot: &Snapshot) -> Option<View> {
    let catalog = &snapshot.catalog;
    let (surface, title) = if let Some(main) = snapshot.main.as_deref() {
        (Surface::Main, views::window_title(main, catalog))
    } else {
        snapshot.unlock.as_deref()?;
        (Surface::Unlock, catalog.get(TextKey::AppName).to_owned())
    };
    Some(View {
        dark: is_dark(snapshot.appearance.theme),
        title,
        surface,
    })
}

/// Which parts of the window an update changed. The shell redraws only these: a keystroke in the
/// search box changes the list and nothing else, so nothing else is rebuilt.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Dirty {
    /// Theme, title, surface.
    pub window: bool,
    /// The fixed labels (language).
    pub labels: bool,
    /// The group tree.
    pub groups: bool,
    /// The entry rows and their order.
    pub list: bool,
    /// The selected entry.
    pub selection: bool,
    /// The widths of the entry list columns.
    pub columns: bool,
    /// The width of the groups pane (D144).
    pub groups_width: bool,
    /// The detail pane (including what is revealed in it).
    pub detail: bool,
    /// The dialog.
    pub dialog: bool,
    /// The notice.
    pub notice: bool,
    /// The text of the search box.
    pub search: bool,
    /// The unlock screen and the "new database" form.
    pub unlock: bool,
    /// Which commands are available.
    pub commands: bool,
    /// The entry editor.
    pub editor: bool,
    /// The database settings window.
    pub dbsettings: bool,
    /// The custom icon images (the table of the state changed).
    pub icons: bool,
    /// A TOTP code shown now, or one that is gone (step 4.5). Only the code and its countdown are
    /// redrawn, in the detail pane and in the editor.
    pub totp: bool,
    /// The settings window and the About screen.
    pub settings: bool,
}

impl Dirty {
    /// Everything: a snapshot, or a state that replaces the whole window.
    pub(crate) fn all() -> Self {
        Self {
            window: true,
            labels: true,
            groups: true,
            list: true,
            selection: true,
            columns: true,
            groups_width: true,
            detail: true,
            dialog: true,
            notice: true,
            search: true,
            unlock: true,
            commands: true,
            editor: true,
            dbsettings: true,
            icons: true,
            totp: true,
            settings: true,
        }
    }

    fn merge(&mut self, other: Self) {
        self.window |= other.window;
        self.labels |= other.labels;
        self.groups |= other.groups;
        self.list |= other.list;
        self.selection |= other.selection;
        self.columns |= other.columns;
        self.detail |= other.detail;
        self.dialog |= other.dialog;
        self.notice |= other.notice;
        self.search |= other.search;
        self.unlock |= other.unlock;
        self.commands |= other.commands;
        self.editor |= other.editor;
        self.dbsettings |= other.dbsettings;
        self.icons |= other.icons;
        self.totp |= other.totp;
        self.settings |= other.settings;
    }

    /// What `update` changes. An update of a surface the window does not draw changes nothing.
    fn of(update: &UiUpdate) -> Self {
        match update {
            UiUpdate::Snapshot(_) => Self::all(),
            UiUpdate::Release => Self {
                window: true,
                ..Self::default()
            },
            UiUpdate::State(change) => Self::of_state(change),
            UiUpdate::Batch(changes) => {
                let mut dirty = Self::default();
                for change in changes {
                    dirty.merge(Self::of_state(change));
                }
                dirty
            }
            UiUpdate::Transient(_) => Self::default(),
        }
    }

    fn of_state(change: &StateUpdate) -> Self {
        let window = Self {
            window: true,
            ..Self::default()
        };
        match change {
            StateUpdate::Catalog(_) | StateUpdate::Main(_) => Self::all(),
            StateUpdate::Appearance(_) | StateUpdate::Lifecycle(_) => window,
            StateUpdate::Unlock(_) => Self {
                unlock: true,
                ..window
            },
            StateUpdate::Header(_) => Self {
                commands: true,
                ..window
            },
            // the tree decides whether the list shows a group or a search
            StateUpdate::Groups { .. } => Self {
                groups: true,
                list: true,
                commands: true,
                ..Self::default()
            },
            StateUpdate::EntryList(_) => Self {
                list: true,
                selection: true,
                ..Self::default()
            },
            StateUpdate::EntryOrder { .. } => Self {
                list: true,
                selection: true,
                search: true,
                ..Self::default()
            },
            StateUpdate::Columns(_) => Self {
                columns: true,
                ..Self::default()
            },
            StateUpdate::GroupsWidth(_) => Self {
                groups_width: true,
                ..Self::default()
            },
            StateUpdate::SelectedEntry(_) => Self {
                selection: true,
                ..Self::default()
            },
            StateUpdate::Detail(_) => Self {
                detail: true,
                commands: true,
                ..Self::default()
            },
            StateUpdate::Dialogs(_) => Self {
                dialog: true,
                ..Self::default()
            },
            StateUpdate::Notice(_) => Self {
                notice: true,
                ..Self::default()
            },
            // every part that draws an icon, and the editor's picker
            StateUpdate::Icons(_) => Self {
                icons: true,
                list: true,
                groups: true,
                detail: true,
                editor: true,
                ..Self::default()
            },
            StateUpdate::Editor(_) => Self {
                editor: true,
                ..Self::default()
            },
            StateUpdate::DatabaseSettings(_) => Self {
                dbsettings: true,
                ..Self::default()
            },
            // the keyboard focus is the GUI's to move; the app only remembers it
            // the size comes from the window itself: it already has it (D147)
            StateUpdate::Focus(_)
            | StateUpdate::Window(_)
            | StateUpdate::QuickSearch(_)
            | StateUpdate::PasskeyPrompt(_)
            | StateUpdate::QuickSearchResults { .. } => Self::default(),
            StateUpdate::Settings(_) | StateUpdate::About(_) => Self {
                settings: true,
                ..Self::default()
            },
        }
    }
}

/// True for the secrets of the entry editor's draft.
fn is_editor_target(target: RevealTarget) -> bool {
    matches!(
        target,
        RevealTarget::EditorPassword
            | RevealTarget::EditorField(_)
            | RevealTarget::EditorTotpSecret
            | RevealTarget::GeneratorPreview
    )
}

/// True for the secrets of the editor that the editor draws: the password, the protected custom
/// fields, the TOTP secret and the password the generator proposes.
fn is_drawn_in_editor(target: RevealTarget) -> bool {
    matches!(
        target,
        RevealTarget::EditorPassword
            | RevealTarget::EditorField(_)
            | RevealTarget::EditorTotpSecret
            | RevealTarget::GeneratorPreview
    )
}

/// What the window must do after an update.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The window as it must be now; `None`: no window.
    pub view: Option<View>,
    /// Bring the window to the front and give it the focus.
    pub raise: bool,
    /// Empty every box that holds a password (`Transient::ClearSecretInputs`).
    pub clear_secrets: bool,
    /// What changed.
    pub dirty: Dirty,
}

/// The GUI's state: the mirror of the app's, the values the app revealed, and the rules of the
/// contract.
#[derive(Debug, Default)]
pub(crate) struct Core {
    mirror: Mirror,
    /// The secrets the app sent on request, until it conceals them. Wiped when dropped.
    reveals: HashMap<RevealTarget, SecretText>,
    /// The TOTP codes the app sends once per second while the window shows them, until it says it
    /// stops. The window has no timer of its own: when the app stops (nothing shown, window in the
    /// tray, locked) nothing runs here. Wiped when dropped.
    totp: HashMap<TotpOwner, TotpCode>,
}

impl Revealed for Core {
    fn revealed(&self, target: RevealTarget) -> Option<&str> {
        self.reveals.get(&target).map(SecretText::as_str)
    }

    fn totp(&self, owner: TotpOwner) -> Option<TotpShown<'_>> {
        self.totp.get(&owner).map(|code| TotpShown {
            code: code.code.as_str(),
            seconds_remaining: code.seconds_remaining,
            period: code.period,
        })
    }
}

impl Core {
    /// A core with nothing to draw.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Folds one update in and says what the window must do.
    ///
    /// - a snapshot rebuilds everything, whatever came before, and **keeps** what is revealed; a
    ///   release leaves nothing, revealed values included (D59);
    /// - a partial update with no snapshot is refused by the mirror and changes nothing;
    /// - a revealed value is kept until the app conceals it, and dropped on arrival when there is
    ///   no main window to show it in; a TOTP code is kept until the app hides it (the one of an
    ///   entry only with a main window, the one of the editor only with the editor open); a raise
    ///   of the window that exists has an effect.
    pub(crate) fn apply(&mut self, update: UiUpdate) -> Outcome {
        let mut dirty = Dirty::of(&update);
        let releasing = matches!(update, UiUpdate::Release);
        let mut raise = false;
        let mut clear_secrets = false;
        let generator_was_open = self.generator_open();
        let transient = self.mirror.apply(update);
        if releasing {
            self.reveals.clear();
            self.totp.clear();
        }
        let had_main = self
            .mirror
            .state()
            .is_some_and(|state| state.main.is_some());
        let had_editor = self
            .mirror
            .state()
            .is_some_and(|state| state.editor.is_some());
        if let Some(transient) = transient {
            let had_window = self.view().is_some();
            match transient {
                // the editor, the settings and the About screen are screens of the window: raising one
                // raises the window
                Transient::Raise(
                    Surface::Main
                    | Surface::Unlock
                    | Surface::Editor
                    | Surface::Settings
                    | Surface::About,
                ) => {
                    raise = had_window;
                }
                // a secret of the editor is shown only while the editor is open, and only the
                // ones this GUI draws (the password and the protected custom fields)
                Transient::Reveal { target, value } if is_editor_target(target) => {
                    if had_editor && is_drawn_in_editor(target) {
                        self.reveals.insert(target, value);
                        dirty.editor = true;
                    }
                }
                Transient::Reveal { target, value } => {
                    if had_main {
                        self.reveals.insert(target, value);
                        dirty.detail = true;
                    }
                }
                Transient::Conceal(target) => {
                    self.reveals.remove(&target);
                    if is_editor_target(target) {
                        dirty.editor = true;
                    } else {
                        dirty.detail = true;
                    }
                }
                Transient::ConcealAll => {
                    self.reveals.clear();
                    self.totp.clear();
                    dirty.detail = true;
                    dirty.editor = true;
                    dirty.totp = true;
                }
                Transient::ClearSecretInputs => clear_secrets = true,
                Transient::TotpCode(code) => {
                    let shown = match code.owner {
                        TotpOwner::Entry(_) => had_main,
                        TotpOwner::Editor => had_editor,
                    };
                    if shown {
                        self.totp.insert(code.owner, code);
                        dirty.totp = true;
                    }
                }
                Transient::TotpHidden(owner) => {
                    if self.totp.remove(&owner).is_some() {
                        dirty.totp = true;
                    }
                }
                Transient::Raise(_) => {}
            }
        }
        // nothing to show a secret in any more (locked, or no window)
        if !had_main {
            self.reveals.clear();
            self.totp.clear();
        }
        // the editor closed (or the app locked): what it had revealed goes with it
        let has_editor = self
            .mirror
            .state()
            .is_some_and(|state| state.editor.is_some());
        if !has_editor {
            self.reveals.retain(|target, _| !is_editor_target(*target));
            self.totp.remove(&TotpOwner::Editor);
        }
        // the generator closed: the password it proposed goes with it
        if generator_was_open && !self.generator_open() {
            self.reveals.remove(&RevealTarget::GeneratorPreview);
        }
        Outcome {
            view: self.view(),
            raise,
            clear_secrets,
            dirty,
        }
    }

    /// True while the editor has its password generator open.
    fn generator_open(&self) -> bool {
        self.mirror
            .state()
            .and_then(|state| state.editor.as_deref())
            .is_some_and(|editor| editor.generator.is_some())
    }

    /// The window now.
    pub(crate) fn view(&self) -> Option<View> {
        self.mirror.state().and_then(view_of)
    }

    /// The state the window draws; `None` before the first snapshot and after a release.
    pub(crate) fn state(&self) -> Option<&Snapshot> {
        self.mirror.state()
    }

    /// Updates the app sent in the wrong order (a partial update with no snapshot).
    #[cfg(test)]
    pub(crate) fn rejected(&self) -> usize {
        self.mirror.rejected()
    }

    /// How many values are revealed (for tests).
    #[cfg(test)]
    pub(crate) fn revealed_count(&self) -> usize {
        self.reveals.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{
        Appearance, Catalog, DatabaseHeader, Dialog, DialogChoice, DialogId, DialogKind, EntryId,
        EntryList, FieldId, GroupId, GroupTree, IconTable, Language, Lifecycle, MainWindow, Notice,
        NoticeKind, Pane, Revision, RowOrder, RowView, SecretText, StateUpdate, TotpCode,
        TotpOwner, UnlockScreen,
    };

    use super::*;

    fn catalog() -> Arc<Catalog> {
        Arc::new(Catalog::build(Language::English, |key| {
            format!("<{}>", key.id())
        }))
    }

    fn appearance(theme: Theme) -> Appearance {
        Appearance {
            theme,
            language: Language::English,
        }
    }

    fn unlock_screen(path: &str) -> Box<UnlockScreen> {
        Box::new(UnlockScreen {
            database_path: path.to_owned(),
            key_file_path: None,
            system_unlock_available: false,
            busy: false,
            error: None,
            create: None,
        })
    }

    fn locked(theme: Theme, path: &str) -> Snapshot {
        let mut snapshot = Snapshot::new(catalog(), appearance(theme), Lifecycle::Locked);
        snapshot.unlock = Some(unlock_screen(path));
        snapshot
    }

    fn main_window(name: &str) -> Box<MainWindow> {
        Box::new(MainWindow {
            header: DatabaseHeader {
                name: name.to_owned(),
                path: "x.kdbx".to_owned(),
                unsaved: false,
                read_only: false,
            },
            groups: GroupTree::default(),
            selected_group: None,
            search_query: String::new(),
            list: EntryList {
                rows: RowView::empty(Revision::new(0)),
                selected: None,
            },
            detail: None,
            focus: Pane::Entries,
            columns: Default::default(),
            groups_width: 200,
        })
    }

    fn unlocked(name: &str) -> Snapshot {
        let mut snapshot = Snapshot::new(catalog(), appearance(Theme::Dark), Lifecycle::Unlocked);
        snapshot.main = Some(main_window(name));
        snapshot
    }

    fn snapshot_update(snapshot: Snapshot) -> UiUpdate {
        UiUpdate::Snapshot(Box::new(snapshot))
    }

    fn state(change: StateUpdate) -> UiUpdate {
        UiUpdate::State(change)
    }

    fn reveal(target: RevealTarget, text: &str) -> UiUpdate {
        UiUpdate::Transient(Transient::Reveal {
            target,
            value: SecretText::copy_of(text),
        })
    }

    fn password_of(n: u8) -> RevealTarget {
        RevealTarget::EntryPassword(EntryId::from_bytes([n; 16]))
    }

    #[test]
    fn nothing_is_drawn_before_the_first_snapshot() {
        let core = Core::new();
        assert_eq!(core.view(), None);
        assert!(core.state().is_none());
    }

    #[test]
    fn the_unlock_screen_is_a_window_titled_with_the_app() {
        for path in ["", "C:\\db.kdbx"] {
            let view = view_of(&locked(Theme::Dark, path)).expect("window");
            assert_eq!(view.title, "<app.name>");
            assert_eq!(view.surface, Surface::Unlock);
        }
    }

    #[test]
    fn unlocked_is_the_main_window_titled_with_the_database() {
        let view = view_of(&unlocked("Family")).expect("window");
        assert_eq!(view.title, "Family - <app.name>");
        assert_eq!(view.surface, Surface::Main);
    }

    #[test]
    fn the_theme_picks_the_background() {
        assert!(view_of(&locked(Theme::Dark, "")).expect("window").dark);
        assert!(!view_of(&locked(Theme::Light, "")).expect("window").dark);
    }

    #[test]
    fn a_snapshot_with_only_the_popup_has_no_window() {
        let snapshot = Snapshot::new(catalog(), appearance(Theme::Dark), Lifecycle::Locked);
        assert_eq!(view_of(&snapshot), None);
    }

    #[test]
    fn a_snapshot_builds_the_window_and_a_release_removes_it() {
        let mut core = Core::new();
        let out = core.apply(snapshot_update(locked(Theme::Dark, "")));
        assert!(out.view.is_some());
        assert_eq!(out.dirty, Dirty::all());
        let out = core.apply(UiUpdate::Release);
        assert_eq!(out.view, None);
        assert!(core.state().is_none());
        // and a later snapshot builds it again from nothing
        let out = core.apply(snapshot_update(unlocked("Again")));
        assert_eq!(out.view.expect("window").title, "Again - <app.name>");
    }

    #[test]
    fn partial_updates_with_no_snapshot_are_ignored() {
        let mut core = Core::new();
        let out = core.apply(state(StateUpdate::Appearance(appearance(Theme::Light))));
        assert_eq!(out.view, None);
        let out = core.apply(UiUpdate::Batch(vec![
            StateUpdate::Lifecycle(Lifecycle::Unlocked),
            StateUpdate::Main(Some(main_window("x"))),
        ]));
        assert_eq!(out.view, None);
        assert_eq!(core.rejected(), 3);
        // and after a release as well
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        core.apply(UiUpdate::Release);
        let out = core.apply(state(StateUpdate::Main(Some(main_window("x")))));
        assert_eq!(out.view, None);
    }

    #[test]
    fn partial_updates_change_the_window() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let out = core.apply(state(StateUpdate::Appearance(appearance(Theme::Light))));
        assert!(!out.view.expect("window").dark);
        let out = core.apply(UiUpdate::Batch(vec![
            StateUpdate::Lifecycle(Lifecycle::Unlocked),
            StateUpdate::Unlock(None),
            StateUpdate::Main(Some(main_window("Work"))),
        ]));
        let view = out.view.expect("window");
        assert_eq!(view.title, "Work - <app.name>");
        assert_eq!(view.surface, Surface::Main);
        // the keyboard focus is the GUI's own: the app's note of it changes nothing
        let out = core.apply(state(StateUpdate::Focus(Pane::Search)));
        assert_eq!(out.dirty, Dirty::default());
        assert_eq!(core.rejected(), 0);
    }

    #[test]
    fn a_resync_redraws_without_a_release() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("One")));
        let out = core.apply(snapshot_update(unlocked("Two")));
        assert_eq!(out.view.expect("window").title, "Two - <app.name>");
        assert_eq!(out.dirty, Dirty::all());
    }

    #[test]
    fn each_update_marks_only_the_parts_it_changes() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        let revision = Revision::new(1);
        let order = RowOrder {
            table: revision,
            indices: Arc::from(Vec::new()),
        };
        // a new table first, so that an order for it is accepted
        core.apply(state(StateUpdate::EntryList(EntryList {
            rows: RowView::empty(revision),
            selected: None,
        })));
        let dirty = |core: &mut Core, change: StateUpdate| core.apply(state(change)).dirty;

        let search = dirty(
            &mut core,
            StateUpdate::EntryOrder {
                query: "x".to_owned(),
                order,
                selected: None,
            },
        );
        assert!(search.list && search.selection && search.search);
        assert!(!search.groups && !search.detail && !search.window && !search.dialog);

        let selection = dirty(&mut core, StateUpdate::SelectedEntry(None));
        assert!(selection.selection);
        assert!(!selection.list && !selection.detail && !selection.groups);

        let detail = dirty(&mut core, StateUpdate::Detail(None));
        assert!(detail.detail && detail.commands);
        assert!(!detail.list);

        let groups = dirty(
            &mut core,
            StateUpdate::Groups {
                tree: GroupTree::default(),
                selected: Some(GroupId::from_bytes([1; 16])),
            },
        );
        assert!(groups.groups && groups.list && groups.commands);
        assert!(!groups.detail && !groups.dialog);

        let notice = dirty(
            &mut core,
            StateUpdate::Notice(Some(Notice {
                kind: NoticeKind::Info,
                text: "x".to_owned(),
            })),
        );
        assert_eq!(
            notice,
            Dirty {
                notice: true,
                ..Dirty::default()
            }
        );

        let columns = dirty(&mut core, StateUpdate::Columns(Default::default()));
        assert_eq!(
            columns,
            Dirty {
                columns: true,
                ..Dirty::default()
            },
            "only the widths are applied, no row is rebuilt"
        );

        let dialogs = dirty(&mut core, StateUpdate::Dialogs(Vec::new()));
        assert_eq!(
            dialogs,
            Dirty {
                dialog: true,
                ..Dirty::default()
            }
        );

        let header = dirty(
            &mut core,
            StateUpdate::Header(DatabaseHeader {
                name: "n".to_owned(),
                path: String::new(),
                unsaved: true,
                read_only: false,
            }),
        );
        assert!(header.window && header.commands);

        // the editor and the icons it draws
        assert_eq!(
            dirty(&mut core, StateUpdate::Editor(None)),
            Dirty {
                editor: true,
                ..Dirty::default()
            }
        );
        let icons = dirty(&mut core, StateUpdate::Icons(IconTable::default()));
        assert!(icons.icons && icons.list && icons.groups && icons.detail && icons.editor);
        assert!(!icons.window && !icons.dialog && !icons.notice);

        // the settings and the About screen are drawn by the window
        assert_eq!(
            dirty(&mut core, StateUpdate::Settings(None)),
            Dirty {
                settings: true,
                ..Dirty::default()
            }
        );
        // the database settings window (step 4.10) is drawn by the window too
        assert_eq!(
            dirty(&mut core, StateUpdate::DatabaseSettings(None)),
            Dirty {
                dbsettings: true,
                ..Dirty::default()
            }
        );
    }

    fn open_editor(core: &mut Core) {
        let editor = Box::new(crate::editor::tests::editor());
        core.apply(state(StateUpdate::Editor(Some(editor))));
    }

    #[test]
    fn what_the_editor_reveals_is_kept_until_it_is_concealed_or_closed() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        open_editor(&mut core);
        let field = RevealTarget::EditorField(FieldId::new(10));
        let out = core.apply(reveal(RevealTarget::EditorPassword, "hunter2"));
        assert!(
            out.dirty.editor && !out.dirty.detail,
            "the editor is redrawn, not the pane"
        );
        core.apply(reveal(field, "1234"));
        assert_eq!(core.revealed(RevealTarget::EditorPassword), Some("hunter2"));
        assert_eq!(core.revealed(field), Some("1234"));
        // other updates leave it alone, and so does a resync
        core.apply(state(StateUpdate::Notice(None)));
        assert_eq!(core.revealed(RevealTarget::EditorPassword), Some("hunter2"));
        // one value concealed, the other stays
        let out = core.apply(UiUpdate::Transient(Transient::Conceal(
            RevealTarget::EditorPassword,
        )));
        assert!(out.dirty.editor && !out.dirty.detail);
        assert_eq!(core.revealed(RevealTarget::EditorPassword), None);
        assert_eq!(core.revealed(field), Some("1234"));
        // everything concealed redraws both
        let out = core.apply(UiUpdate::Transient(Transient::ConcealAll));
        assert!(out.dirty.editor && out.dirty.detail);
        assert_eq!(core.revealed_count(), 0);
        // the editor closing takes what it revealed with it, and not what the pane revealed
        core.apply(reveal(RevealTarget::EditorPassword, "again"));
        core.apply(reveal(password_of(1), "pane"));
        let out = core.apply(state(StateUpdate::Editor(None)));
        assert!(out.dirty.editor);
        assert_eq!(core.revealed(RevealTarget::EditorPassword), None);
        assert_eq!(core.revealed(password_of(1)), Some("pane"));
    }

    #[test]
    fn a_secret_for_an_editor_that_is_not_open_is_dropped() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        let out = core.apply(reveal(RevealTarget::EditorPassword, "late"));
        assert_eq!(core.revealed_count(), 0);
        assert!(!out.dirty.editor && !out.dirty.detail);
    }

    #[test]
    fn the_editor_keeps_only_the_secrets_it_draws() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        open_editor(&mut core);
        // the secret of the one-time password is (4.5)
        core.apply(reveal(RevealTarget::EditorTotpSecret, "JBSWY3DPEHPK3PXP"));
        assert_eq!(
            core.revealed(RevealTarget::EditorTotpSecret),
            Some("JBSWY3DPEHPK3PXP")
        );
        core.apply(UiUpdate::Transient(Transient::Conceal(
            RevealTarget::EditorTotpSecret,
        )));
        assert_eq!(core.revealed_count(), 0);
        // the generator's password is drawn (4.4b); the app sends it only when asked (D90/305)
        core.apply(reveal(RevealTarget::GeneratorPreview, "proposal"));
        assert_eq!(
            core.revealed(RevealTarget::GeneratorPreview),
            Some("proposal")
        );
        // concealed (by the app or the user): masked again
        core.apply(UiUpdate::Transient(Transient::Conceal(
            RevealTarget::GeneratorPreview,
        )));
        assert_eq!(core.revealed(RevealTarget::GeneratorPreview), None);
        // it goes with the editor
        core.apply(reveal(RevealTarget::GeneratorPreview, "third"));
        core.apply(state(StateUpdate::Editor(None)));
        assert_eq!(core.revealed_count(), 0);
    }

    #[test]
    fn a_lock_drops_what_the_editor_revealed() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        open_editor(&mut core);
        core.apply(reveal(RevealTarget::EditorPassword, "hunter2"));
        core.apply(snapshot_update(locked(Theme::Dark, "x.kdbx")));
        assert_eq!(core.revealed_count(), 0);
    }

    #[test]
    fn a_change_of_the_unlock_screen_marks_only_it() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let out = core.apply(state(StateUpdate::Unlock(Some(unlock_screen("x.kdbx")))));
        assert!(out.dirty.unlock && out.dirty.window);
        assert!(!out.dirty.list && !out.dirty.groups && !out.dirty.labels);
        assert!(!out.clear_secrets);
    }

    #[test]
    fn clearing_the_secret_boxes_is_asked_of_the_window() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let out = core.apply(UiUpdate::Transient(Transient::ClearSecretInputs));
        assert!(out.clear_secrets);
        assert_eq!(out.dirty, Dirty::default());
        assert!(out.view.is_some());
        // an ordinary update asks nothing of the kind
        let out = core.apply(state(StateUpdate::Appearance(appearance(Theme::Light))));
        assert!(!out.clear_secrets);
    }

    #[test]
    fn a_batch_marks_the_union_of_its_parts() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        let out = core.apply(UiUpdate::Batch(vec![
            StateUpdate::SelectedEntry(None),
            StateUpdate::Detail(None),
            StateUpdate::Notice(None),
        ]));
        assert!(out.dirty.selection && out.dirty.detail && out.dirty.notice);
        assert!(!out.dirty.list && !out.dirty.groups);
    }

    #[test]
    fn a_dialog_in_the_state_is_found_in_the_mirror() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        core.apply(state(StateUpdate::Dialogs(vec![Dialog {
            id: DialogId::new(1),
            kind: DialogKind::Info,
            title: "t".to_owned(),
            message: "m".to_owned(),
            detail: None,
            choices: Vec::<DialogChoice>::new(),
            default_choice: None,
            cancel_choice: None,
        }])));
        assert_eq!(core.state().expect("state").dialogs.len(), 1);
    }

    // ---- secrets (D59) -------------------------------------------------------------------------

    #[test]
    fn a_revealed_value_is_kept_until_the_app_conceals_it() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        let out = core.apply(reveal(password_of(1), "hunter2"));
        assert!(out.dirty.detail, "the pane is redrawn with the value");
        assert_eq!(core.revealed(password_of(1)), Some("hunter2"));
        // other updates leave it alone
        core.apply(state(StateUpdate::Notice(None)));
        assert_eq!(core.revealed(password_of(1)), Some("hunter2"));
        // a resync keeps it (D59)
        core.apply(snapshot_update(unlocked("Db")));
        assert_eq!(core.revealed(password_of(1)), Some("hunter2"));
        // one value concealed, the other stays
        core.apply(reveal(password_of(2), "other"));
        let out = core.apply(UiUpdate::Transient(Transient::Conceal(password_of(1))));
        assert!(out.dirty.detail);
        assert_eq!(core.revealed(password_of(1)), None);
        assert_eq!(core.revealed(password_of(2)), Some("other"));
        let out = core.apply(UiUpdate::Transient(Transient::ConcealAll));
        assert!(out.dirty.detail);
        assert_eq!(core.revealed_count(), 0);
    }

    #[test]
    fn a_release_drops_every_revealed_value() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        core.apply(reveal(password_of(1), "hunter2"));
        core.apply(UiUpdate::Release);
        assert_eq!(core.revealed_count(), 0);
        core.apply(snapshot_update(unlocked("Db")));
        assert_eq!(core.revealed(password_of(1)), None, "not shown again");
    }

    #[test]
    fn a_lock_with_no_main_window_drops_the_values_too() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("Db")));
        core.apply(reveal(password_of(1), "hunter2"));
        core.apply(snapshot_update(locked(Theme::Dark, "x.kdbx")));
        assert_eq!(core.revealed_count(), 0);
    }

    #[test]
    fn secrets_and_raise_with_no_window_are_dropped() {
        let mut core = Core::new();
        let out = core.apply(reveal(RevealTarget::EditorPassword, "secret"));
        assert_eq!(
            out,
            Outcome {
                view: None,
                raise: false,
                clear_secrets: false,
                dirty: Dirty::default()
            }
        );
        assert_eq!(core.revealed_count(), 0);
        let code = UiUpdate::Transient(Transient::TotpCode(TotpCode {
            owner: TotpOwner::Editor,
            code: SecretText::copy_of("123456"),
            seconds_remaining: 5,
            period: 30,
        }));
        assert!(!core.apply(code).raise);
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Main)));
        assert!(!out.raise);
        // after a release too
        core.apply(snapshot_update(unlocked("x")));
        core.apply(UiUpdate::Release);
        let out = core.apply(reveal(password_of(1), "late"));
        assert_eq!(core.revealed_count(), 0);
        assert!(!out.dirty.detail);
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Unlock)));
        assert!(!out.raise);
        assert_eq!(out.view, None);
    }

    #[test]
    fn a_value_revealed_while_only_the_unlock_screen_exists_is_dropped() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        core.apply(reveal(password_of(1), "secret"));
        assert_eq!(core.revealed_count(), 0);
    }

    fn code_for(owner: TotpOwner, text: &str, left: u32) -> UiUpdate {
        UiUpdate::Transient(Transient::TotpCode(TotpCode {
            owner,
            code: SecretText::copy_of(text),
            seconds_remaining: left,
            period: 30,
        }))
    }

    fn entry_owner() -> TotpOwner {
        TotpOwner::Entry(EntryId::from_bytes([1; 16]))
    }

    #[test]
    fn a_totp_code_is_kept_until_the_app_hides_it_and_redraws_only_the_code() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        let out = core.apply(code_for(entry_owner(), "123456", 5));
        assert_eq!(
            out.dirty,
            Dirty {
                totp: true,
                ..Dirty::default()
            },
            "no list, no pane, no editor is rebuilt for a second of countdown"
        );
        assert_eq!(core.totp(entry_owner()).map(|t| t.code), Some("123456"));
        // the next second replaces it
        core.apply(code_for(entry_owner(), "654321", 4));
        let shown = core.totp(entry_owner()).expect("shown");
        assert_eq!((shown.code, shown.seconds_remaining), ("654321", 4));
        // other updates and a resync keep it (D59)
        core.apply(state(StateUpdate::Notice(None)));
        core.apply(snapshot_update(unlocked("x")));
        assert!(core.totp(entry_owner()).is_some());
        // revealed values are another thing
        assert_eq!(core.revealed_count(), 0);
        let out = core.apply(UiUpdate::Transient(Transient::TotpHidden(entry_owner())));
        assert!(out.dirty.totp);
        assert!(core.totp(entry_owner()).is_none());
        // hiding what is not shown redraws nothing
        let out = core.apply(UiUpdate::Transient(Transient::TotpHidden(entry_owner())));
        assert_eq!(out.dirty, Dirty::default());
    }

    #[test]
    fn a_totp_code_goes_with_the_window_the_lock_and_the_conceal_all() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        core.apply(code_for(entry_owner(), "123456", 5));
        core.apply(UiUpdate::Release);
        assert!(core.totp(entry_owner()).is_none(), "released window");
        // a code that arrives with no window is dropped, and does not ask for a redraw
        let out = core.apply(code_for(entry_owner(), "123456", 5));
        assert!(!out.dirty.totp);
        assert!(core.totp(entry_owner()).is_none());
        core.apply(snapshot_update(unlocked("x")));
        core.apply(code_for(entry_owner(), "123456", 5));
        let out = core.apply(UiUpdate::Transient(Transient::ConcealAll));
        assert!(out.dirty.totp && out.dirty.detail && out.dirty.editor);
        assert!(core.totp(entry_owner()).is_none());
        core.apply(code_for(entry_owner(), "123456", 5));
        core.apply(snapshot_update(locked(Theme::Dark, "x.kdbx")));
        assert!(
            core.totp(entry_owner()).is_none(),
            "locked: nothing to show it in"
        );
    }

    #[test]
    fn the_code_of_the_editor_lives_only_while_the_editor_is_open() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        // no editor yet: dropped
        let out = core.apply(code_for(TotpOwner::Editor, "123456", 5));
        assert!(!out.dirty.totp);
        assert!(core.totp(TotpOwner::Editor).is_none());
        open_editor(&mut core);
        core.apply(code_for(TotpOwner::Editor, "123456", 5));
        core.apply(code_for(entry_owner(), "111111", 5));
        assert!(core.totp(TotpOwner::Editor).is_some());
        // the editor closes: its code goes, the pane's stays
        core.apply(state(StateUpdate::Editor(None)));
        assert!(core.totp(TotpOwner::Editor).is_none());
        assert!(core.totp(entry_owner()).is_some());
    }

    #[test]
    fn nothing_here_keeps_a_timer_for_the_countdown() {
        // The window has no clock of its own: the countdown is redrawn only when the app sends
        // the next second, so when the app stops sending (nothing shown, tray, lock) nothing
        // runs. This is the whole mechanism: a code stays as it was until the next message.
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        core.apply(code_for(entry_owner(), "123456", 5));
        let before = core.totp(entry_owner()).map(|t| t.seconds_remaining);
        let out = core.apply(state(StateUpdate::Notice(None)));
        assert!(!out.dirty.totp);
        assert_eq!(
            core.totp(entry_owner()).map(|t| t.seconds_remaining),
            before
        );
    }

    #[test]
    fn a_transient_never_builds_a_window() {
        let mut core = Core::new();
        core.apply(snapshot_update(Snapshot::new(
            catalog(),
            appearance(Theme::Dark),
            Lifecycle::Locked,
        )));
        // a state with no drawn surface: still nothing to raise
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Main)));
        assert!(!out.raise);
        assert_eq!(out.view, None);
    }

    #[test]
    fn raise_with_a_window_asks_to_bring_it_to_the_front() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Main)));
        assert!(out.raise);
        assert!(out.view.is_some());
        // the editor is in this window too
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Editor)));
        assert!(out.raise);
        // the settings and the About screen are in this window too
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Settings)));
        assert!(out.raise);
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::About)));
        assert!(out.raise);
        // a surface that is not drawn has nothing to raise
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::QuickSearch)));
        assert!(!out.raise);
    }

    #[test]
    fn other_transients_change_nothing() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("x")));
        let before = core.view();
        for transient in [
            Transient::ClearSecretInputs,
            Transient::TotpHidden(TotpOwner::Editor),
        ] {
            let out = core.apply(UiUpdate::Transient(transient));
            assert_eq!(out.view, before);
            assert!(!out.raise);
            assert_eq!(out.dirty, Dirty::default());
        }
    }
}
