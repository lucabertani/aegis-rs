//! What the main window shows and what the GUI does with each update, as plain Rust.
//!
//! Nothing here touches Slint: [`Core`] folds the updates of the app into a [`Mirror`] and says
//! what the window must look like afterwards ([`Outcome`]). The shell (`shell.rs`) only applies
//! that to the real window, so every rule of the contract (D59) is tested without a window.
//!
//! Step 4.0 draws one thing: the background (dark or light), the window title and one line that
//! names the state. Every other part of the state is accepted by the mirror and not drawn yet.

use aegis_ui_api::{Snapshot, Surface, TextKey, Theme, Transient, UiUpdate};

/// What the main window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct View {
    /// Dark background and light text, or the reverse.
    pub dark: bool,
    /// The title of the window.
    pub title: String,
    /// The centred line that names the state.
    pub line: String,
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
    let (surface, line) = if let Some(main) = snapshot.main.as_deref() {
        // already translated by the app: the name of the open database
        (Surface::Main, main.header.name.clone())
    } else {
        let unlock = snapshot.unlock.as_deref()?;
        // no key says "no database" or "locked" for a window title, so the closest existing
        // ones are used (see the report of step 4.0)
        let key = if unlock.database_path.is_empty() {
            TextKey::UnlockOpenOther
        } else {
            TextKey::QuickLocked
        };
        (Surface::Unlock, catalog.get(key).to_owned())
    };
    Some(View {
        dark: is_dark(snapshot.appearance.theme),
        title: catalog.get(TextKey::AppName).to_owned(),
        line,
        surface,
    })
}

/// What the window must do after an update.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The window as it must be now; `None`: no window.
    pub view: Option<View>,
    /// Bring the window to the front and give it the focus.
    pub raise: bool,
}

/// The GUI's state: the mirror of the app's, and the rules of the contract.
#[derive(Debug, Default)]
pub(crate) struct Core {
    mirror: aegis_ui_api::Mirror,
}

impl Core {
    /// A core with nothing to draw.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Folds one update in and says what the window must do.
    ///
    /// - a snapshot rebuilds everything, whatever came before; a release leaves nothing;
    /// - a partial update with no snapshot is refused by the mirror and changes nothing;
    /// - a transient is never kept: with no window it is dropped, and with a window it is
    ///   dropped too, because step 4.0 draws no secret (a reveal or a TOTP code is wiped as it
    ///   is dropped); only a raise of the window that exists has an effect.
    pub(crate) fn apply(&mut self, update: UiUpdate) -> Outcome {
        let mut raise = false;
        if let Some(transient) = self.mirror.apply(update) {
            let had_window = self.view().is_some();
            raise = had_window
                && matches!(transient, Transient::Raise(Surface::Main | Surface::Unlock));
        }
        Outcome {
            view: self.view(),
            raise,
        }
    }

    /// The window now.
    pub(crate) fn view(&self) -> Option<View> {
        self.mirror.state().and_then(view_of)
    }

    /// Updates the app sent in the wrong order (a partial update with no snapshot).
    #[cfg(test)]
    pub(crate) fn rejected(&self) -> usize {
        self.mirror.rejected()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{
        Appearance, Catalog, DatabaseHeader, EntryList, GroupTree, Language, Lifecycle, MainWindow,
        Pane, Revision, RowView, SecretText, StateUpdate, TotpCode, TotpOwner, UnlockScreen,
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

    #[test]
    fn nothing_is_drawn_before_the_first_snapshot() {
        let core = Core::new();
        assert_eq!(core.view(), None);
    }

    #[test]
    fn no_database_names_the_state_with_a_catalogue_text() {
        let view = view_of(&locked(Theme::Dark, "")).expect("window");
        assert_eq!(view.line, "<unlock.open_other>");
        assert_eq!(view.title, "<app.name>");
        assert_eq!(view.surface, Surface::Unlock);
    }

    #[test]
    fn locked_names_the_state_with_a_catalogue_text() {
        let view = view_of(&locked(Theme::Dark, "C:\\db.kdbx")).expect("window");
        assert_eq!(view.line, "<quick.locked>");
        assert_eq!(view.surface, Surface::Unlock);
    }

    #[test]
    fn unlocked_shows_the_name_the_app_sent() {
        let view = view_of(&unlocked("Family")).expect("window");
        assert_eq!(view.line, "Family");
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
        let out = core.apply(UiUpdate::Release);
        assert_eq!(out.view, None);
        // and a later snapshot builds it again from nothing
        let out = core.apply(snapshot_update(unlocked("Again")));
        assert_eq!(out.view.expect("window").line, "Again");
    }

    #[test]
    fn partial_updates_with_no_snapshot_are_ignored() {
        let mut core = Core::new();
        let out = core.apply(UiUpdate::State(StateUpdate::Appearance(appearance(
            Theme::Light,
        ))));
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
        let out = core.apply(UiUpdate::State(StateUpdate::Main(Some(main_window("x")))));
        assert_eq!(out.view, None);
    }

    #[test]
    fn partial_updates_change_the_window() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let out = core.apply(UiUpdate::State(StateUpdate::Appearance(appearance(
            Theme::Light,
        ))));
        assert!(!out.view.expect("window").dark);
        let out = core.apply(UiUpdate::Batch(vec![
            StateUpdate::Lifecycle(Lifecycle::Unlocked),
            StateUpdate::Unlock(None),
            StateUpdate::Main(Some(main_window("Work"))),
        ]));
        let view = out.view.expect("window");
        assert_eq!(view.line, "Work");
        assert_eq!(view.surface, Surface::Main);
        // parts that are not drawn are accepted
        let out = core.apply(UiUpdate::State(StateUpdate::Focus(Pane::Search)));
        assert_eq!(out.view.expect("window").line, "Work");
        assert_eq!(core.rejected(), 0);
    }

    #[test]
    fn a_resync_redraws_without_a_release() {
        let mut core = Core::new();
        core.apply(snapshot_update(unlocked("One")));
        let out = core.apply(snapshot_update(unlocked("Two")));
        assert_eq!(out.view.expect("window").line, "Two");
    }

    #[test]
    fn secrets_and_raise_with_no_window_are_dropped() {
        let mut core = Core::new();
        let reveal = UiUpdate::Transient(Transient::Reveal {
            target: aegis_ui_api::RevealTarget::EditorPassword,
            value: SecretText::copy_of("secret"),
        });
        assert_eq!(
            core.apply(reveal),
            Outcome {
                view: None,
                raise: false
            }
        );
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
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Unlock)));
        assert!(!out.raise);
        assert_eq!(out.view, None);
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
        assert_eq!(
            out,
            Outcome {
                view: None,
                raise: false
            }
        );
    }

    #[test]
    fn raise_with_a_window_asks_to_bring_it_to_the_front() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Unlock)));
        assert!(out.raise);
        assert!(out.view.is_some());
        // a surface that is not drawn has nothing to raise
        let out = core.apply(UiUpdate::Transient(Transient::Raise(Surface::Settings)));
        assert!(!out.raise);
    }

    #[test]
    fn other_transients_change_nothing() {
        let mut core = Core::new();
        core.apply(snapshot_update(locked(Theme::Dark, "")));
        let before = core.view();
        for transient in [
            Transient::ConcealAll,
            Transient::ClearSecretInputs,
            Transient::TotpHidden(TotpOwner::Editor),
            Transient::Conceal(aegis_ui_api::RevealTarget::GeneratorPreview),
        ] {
            let out = core.apply(UiUpdate::Transient(transient));
            assert_eq!(out.view, before);
            assert!(!out.raise);
        }
    }
}
