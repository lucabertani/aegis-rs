//! The tray (step 3.1, D67): what the app tells it to show, what it does with what the user did
//! with the icon, and "start with Windows" through the autostart service.

mod common;

use std::path::PathBuf;

use aegis_app::{AppConfig, Event, State};
use aegis_platform::{TrayAction, TrayIcon};
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, DialogKind, GroupId, Lifecycle, MainAction, NoticeKind,
    SettingChange, SettingsAction, Surface,
};
use aegis_ui_null::TransientEvent;
use common::{FakeLocale, FakeSettingsStore, Harness, per_system, standard_db};

const MINUTE: u64 = 60;

fn open_standard() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn tray(h: &Harness, action: TrayAction) {
    h.event(Event::Tray(action));
}

fn state(h: &Harness) -> State {
    h.app(|a| a.state())
}

fn set(h: &Harness, change: SettingChange) {
    h.send(Action::Settings(SettingsAction::Set(change)));
}

fn open_settings(h: &Harness) {
    h.send(Action::App(AppAction::OpenSettings));
    assert!(h.is_open(Surface::Settings));
}

fn root(h: &Harness) -> GroupId {
    h.snapshot().main.expect("main").groups.nodes[0].id
}

/// Makes the open database hold a change that is not saved (automatic saving is off).
fn make_unsaved(h: &Harness) {
    let parent = root(h);
    h.send(Action::Main(MainAction::NewGroup {
        parent,
        name: "Unsaved".into(),
    }));
    assert!(h.app(|a| a.has_unsaved_changes()));
}

// ---- what the tray is told ------------------------------------------------------------------

#[test]
fn at_the_start_the_tray_gets_the_english_texts_and_no_lock() {
    let h = Harness::new();
    let view = h.tray.current();
    assert_eq!(view.tooltip, "Aegis \u{2014} no database");
    assert_eq!(view.open_label, "Open Aegis");
    assert_eq!(view.lock_label, "Lock");
    assert_eq!(view.quit_label, "Quit");
    assert!(!view.lock_available);
    assert_eq!(h.tray.updates(), 1, "told before the GUI even starts");
    h.start();
    assert_eq!(
        h.tray.updates(),
        1,
        "the GUI starting changes nothing for the tray"
    );
}

#[test]
fn at_the_start_with_a_known_database_the_tooltip_says_locked() {
    let h = Harness::with_config(AppConfig {
        initial_database: Some(PathBuf::from("somewhere.kdbx")),
        ..AppConfig::default()
    });
    assert_eq!(state(&h), State::Locked);
    assert_eq!(h.tray.current().tooltip, "Aegis \u{2014} locked");
    assert!(!h.tray.current().lock_available);
}

#[test]
fn at_the_start_the_tray_speaks_the_language_of_the_system() {
    let h = Harness::with_parts(
        AppConfig::default(),
        FakeSettingsStore::default(),
        FakeLocale::tag("it-IT"),
    );
    let view = h.tray.current();
    assert_eq!(view.tooltip, "Aegis \u{2014} nessun database");
    assert_eq!(view.open_label, "Apri Aegis");
    assert_eq!(view.lock_label, "Blocca");
    assert_eq!(view.quit_label, "Esci");
}

#[test]
fn unlocking_and_locking_update_the_tooltip_and_the_lock_flag() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    assert_eq!(h.tray.updates(), 1);
    h.unlock(&path, common::PASSWORD);
    // typing the path moved the state from "no database" to "locked", then the unlock
    let view = h.tray.current();
    assert_eq!(view.tooltip, "Aegis \u{2014} unlocked");
    assert!(view.lock_available);
    // the texts of the menu do not change with the state
    assert_eq!(view.open_label, "Open Aegis");
    let after_unlock = h.tray.updates();

    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.tray.updates(), after_unlock + 1);
    let view = h.tray.current();
    assert_eq!(view.tooltip, "Aegis \u{2014} locked");
    assert!(!view.lock_available);
}

#[test]
fn the_icon_is_blue_only_while_a_database_is_unlocked() {
    // no database: grey (provisional, D73)
    let h = Harness::new();
    assert_eq!(h.tray.current().icon, TrayIcon::Inactive);
    // a known database that is locked: grey
    let locked = Harness::with_config(AppConfig {
        initial_database: Some(PathBuf::from("somewhere.kdbx")),
        ..AppConfig::default()
    });
    assert_eq!(state(&locked), State::Locked);
    assert_eq!(locked.tray.current().icon, TrayIcon::Inactive);
    // unlocked: blue
    let (h, _) = open_standard();
    assert_eq!(h.tray.current().icon, TrayIcon::Active);
}

#[test]
fn every_transition_pushes_a_view_with_the_new_icon() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    assert_eq!(h.tray.current().icon, TrayIcon::Inactive);
    h.unlock(&path, common::PASSWORD);
    assert_eq!(h.tray.current().icon, TrayIcon::Active);
    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.tray.current().icon, TrayIcon::Inactive);
    h.unlock(&path, common::PASSWORD);
    assert_eq!(h.tray.current().icon, TrayIcon::Active);
    h.event(Event::ScreenLocked);
    assert_eq!(h.tray.current().icon, TrayIcon::Inactive);
    // the views were pushed in this order: grey, ..., blue, grey, blue, grey
    let icons: Vec<TrayIcon> = h.tray.views().iter().map(|v| v.icon).collect();
    let mut changes = icons.clone();
    changes.dedup();
    assert_eq!(
        changes,
        [
            TrayIcon::Inactive,
            TrayIcon::Active,
            TrayIcon::Inactive,
            TrayIcon::Active,
            TrayIcon::Inactive
        ]
    );
}

#[test]
fn an_automatic_lock_in_the_tray_updates_the_tray_too() {
    let (h, _) = open_standard();
    assert!(h.tray.current().lock_available);
    h.event(Event::HideToTray);
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(!h.tray.current().lock_available);
    assert_eq!(h.tray.current().tooltip, "Aegis \u{2014} locked");
}

#[test]
fn the_screen_lock_updates_the_tray() {
    let (h, _) = open_standard();
    h.event(Event::ScreenLocked);
    assert!(!h.tray.current().lock_available);
}

#[test]
fn a_change_of_language_retranslates_every_text_of_the_tray() {
    let (h, _) = open_standard();
    let before = h.tray.updates();
    open_settings(&h);
    set(&h, SettingChange::Language(aegis_ui_api::Language::Italian));
    assert_eq!(h.tray.updates(), before + 1);
    let view = h.tray.current();
    assert_eq!(view.tooltip, "Aegis \u{2014} sbloccato");
    assert_eq!(view.open_label, "Apri Aegis");
    assert_eq!(view.lock_label, "Blocca");
    assert_eq!(view.quit_label, "Esci");
    assert!(
        view.lock_available,
        "the language does not change what is available"
    );
    set(&h, SettingChange::Language(aegis_ui_api::Language::English));
    assert_eq!(h.tray.current().tooltip, "Aegis \u{2014} unlocked");
    assert_eq!(h.tray.current().quit_label, "Quit");
}

#[test]
fn the_tray_is_not_told_again_when_nothing_it_shows_has_changed() {
    let (h, _) = open_standard();
    let before = h.tray.updates();
    open_settings(&h);
    set(&h, SettingChange::Theme(aegis_ui_api::Theme::Light));
    set(&h, SettingChange::AutoLockMinutes(20));
    h.send(Action::App(AppAction::Save));
    h.event(Event::HideToTray);
    h.event(Event::ShowMainWindow);
    h.advance(5);
    assert_eq!(h.tray.updates(), before);
}

// ---- what the user does with the icon -------------------------------------------------------

#[test]
fn a_click_or_open_in_the_tray_shows_the_window_and_raises_it() {
    for action in [TrayAction::Click, TrayAction::Open] {
        let (h, _) = open_standard();
        h.event(Event::HideToTray);
        assert!(h.ui.is_released());
        tray(&h, action);
        assert!(h.app(|a| a.is_shown()), "{action:?}");
        assert!(h.is_open(Surface::Main), "{action:?}");
        assert!(
            h.ui.events()
                .contains(&TransientEvent::Raised(Surface::Main)),
            "{action:?}"
        );
    }
}

#[test]
fn a_click_on_a_locked_app_in_the_tray_shows_the_unlock_screen() {
    let h = Harness::new();
    h.start();
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Click);
    assert!(h.is_open(Surface::Unlock));
}

#[test]
fn a_click_when_the_window_is_already_open_only_brings_it_to_the_front() {
    let (h, _) = open_standard();
    let raised = |h: &Harness| {
        h.ui.events()
            .iter()
            .filter(|e| **e == TransientEvent::Raised(Surface::Main))
            .count()
    };
    let before = raised(&h);
    tray(&h, TrayAction::Click);
    assert!(h.is_open(Surface::Main));
    assert_eq!(raised(&h), before + 1);
    assert_eq!(state(&h), State::Unlocked);
}

#[test]
fn lock_from_the_tray_locks_without_bringing_a_window_up() {
    let (h, _) = open_standard();
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Lock);
    assert_eq!(state(&h), State::Locked);
    assert!(
        !h.app(|a| a.is_shown()),
        "nothing to ask: the app stays in the tray"
    );
    assert!(h.ui.is_released());
    assert!(!h.tray.current().lock_available);
}

#[test]
fn lock_from_the_tray_with_unsaved_changes_brings_the_window_and_asks() {
    let (h, _) = open_standard();
    make_unsaved(&h);
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
    tray(&h, TrayAction::Lock);
    assert!(h.app(|a| a.is_shown()), "the question must be visible");
    assert!(h.is_open(Surface::Main));
    let dialog = h.ui.top_dialog().expect("the unsaved-changes question");
    assert_eq!(dialog.kind, DialogKind::UnsavedChanges);
    assert_eq!(
        state(&h),
        State::Unlocked,
        "nothing happens before the answer"
    );
    // answering "discard and lock" locks
    let discard = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Destructive)
        .expect("a discard choice");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: discard.id,
    });
    assert_eq!(state(&h), State::Locked);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn lock_from_the_tray_with_an_edited_draft_asks_too() {
    let (h, _) = open_standard();
    let entry = h.entry("Bank");
    h.send(Action::Main(MainAction::EditEntry(entry)));
    h.send(Action::Editor(aegis_ui_api::EditorAction::SetTitle(
        "Changed".into(),
    )));
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Lock);
    assert!(h.app(|a| a.is_shown()));
    assert_eq!(
        h.ui.top_dialog().expect("a question").kind,
        DialogKind::UnsavedChanges
    );
    assert_eq!(state(&h), State::Unlocked);
}

#[test]
fn a_late_lock_on_an_app_that_is_already_locked_does_nothing() {
    let (h, _) = open_standard();
    h.send(Action::App(AppAction::Lock));
    let updates = h.tray.updates();
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Lock);
    assert_eq!(state(&h), State::Locked);
    assert!(!h.app(|a| a.is_shown()));
    assert!(h.ui.top_dialog().is_none());
    assert_eq!(h.tray.updates(), updates);
}

#[test]
fn quit_from_the_tray_quits() {
    let (h, _) = open_standard();
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Quit);
    assert!(h.app(|a| a.should_quit()));
}

#[test]
fn quit_from_the_tray_with_nothing_open_quits_too() {
    let h = Harness::new();
    h.start();
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Quit);
    assert!(h.app(|a| a.should_quit()));
}

#[test]
fn quit_from_the_tray_with_unsaved_changes_brings_the_window_and_asks() {
    let (h, _) = open_standard();
    make_unsaved(&h);
    h.event(Event::HideToTray);
    tray(&h, TrayAction::Quit);
    assert!(!h.app(|a| a.should_quit()));
    assert!(h.app(|a| a.is_shown()));
    assert_eq!(
        h.ui.top_dialog().expect("a question").kind,
        DialogKind::UnsavedChanges
    );
}

// ---- quitting from outside the windows (macOS: ⌘Q, the Dock) -------------------------------

#[test]
fn a_quit_asked_by_the_system_quits_like_the_tray() {
    let (h, _) = open_standard();
    h.event(Event::QuitRequested);
    assert!(h.app(|a| a.should_quit()));
}

#[test]
fn a_quit_asked_by_the_system_with_unsaved_changes_asks_first_and_can_be_cancelled() {
    let (h, _) = open_standard();
    make_unsaved(&h);
    h.event(Event::QuitRequested);
    assert!(!h.app(|a| a.should_quit()));
    assert_eq!(
        h.ui.top_dialog().expect("a question").kind,
        DialogKind::UnsavedChanges
    );
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Cancel));
    assert!(h.ui.dialogs().is_empty());
    assert!(!h.app(|a| a.should_quit()));
    assert!(h.app(|a| a.has_unsaved_changes()));
    assert_eq!(state(&h), State::Unlocked);
    // asked again, "discard and quit" quits
    h.event(Event::QuitRequested);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    assert!(h.app(|a| a.should_quit()));
}

#[test]
fn a_quit_asked_by_the_system_in_the_tray_with_unsaved_changes_brings_the_window_and_asks() {
    let (h, _) = open_standard();
    make_unsaved(&h);
    h.event(Event::HideToTray);
    h.event(Event::QuitRequested);
    assert!(!h.app(|a| a.should_quit()));
    assert!(h.app(|a| a.is_shown()));
    assert_eq!(
        h.ui.top_dialog().expect("a question").kind,
        DialogKind::UnsavedChanges
    );
}

#[test]
fn the_tray_events_do_not_count_as_activity_for_the_inactivity_lock() {
    let (h, _) = open_standard();
    h.event(Event::HideToTray);
    h.advance(14 * MINUTE);
    tray(&h, TrayAction::Click);
    h.advance(MINUTE);
    assert_eq!(
        state(&h),
        State::Locked,
        "showing the window is not activity (as it was)"
    );
}

// ---- start with Windows ---------------------------------------------------------------------

#[test]
fn turning_start_with_windows_on_and_off_calls_the_autostart_service() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(&h, SettingChange::StartAtLogin(true));
    assert_eq!(h.autostart.calls(), [true]);
    assert!(h.autostart.enabled());
    assert!(h.snapshot().settings.unwrap().values.start_at_login);
    assert_eq!(h.settings.value("start_at_login").as_deref(), Some("true"));
    set(&h, SettingChange::StartAtLogin(false));
    assert_eq!(h.autostart.calls(), [true, false]);
    assert!(!h.autostart.enabled());
    assert!(!h.snapshot().settings.unwrap().values.start_at_login);
    assert!(h.snapshot().notice.is_none());
}

#[test]
fn other_settings_never_touch_the_autostart_service() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(&h, SettingChange::StartMinimized(true));
    set(&h, SettingChange::Theme(aegis_ui_api::Theme::Light));
    set(&h, SettingChange::AutoLockMinutes(30));
    assert!(h.autostart.calls().is_empty());
}

#[test]
fn a_failed_autostart_change_shows_a_notice_and_the_setting_stays_as_it_was() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    h.autostart.set_failing(true);
    h.app(|a| a.take_changed_settings());
    set(&h, SettingChange::StartAtLogin(true));
    assert_eq!(h.autostart.calls(), [true]);
    // what the window shows is what the system does
    assert!(!h.snapshot().settings.unwrap().values.start_at_login);
    assert!(!h.app(|a| a.settings().values.start_at_login));
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(
        notice
            .text
            .contains(per_system("Start with Windows", "Open at login")),
        "{}",
        notice.text
    );
    assert!(
        notice.text.contains("access denied"),
        "the detail is in English: {}",
        notice.text
    );
    // nothing was applied, reported for the platform layer or written to the file
    assert!(h.app(|a| a.take_changed_settings()).is_empty());
    assert_eq!(h.settings.saves(), 0);
    // trying again once the system lets us works
    h.autostart.set_failing(false);
    set(&h, SettingChange::StartAtLogin(true));
    assert!(h.snapshot().settings.unwrap().values.start_at_login);
    assert!(h.autostart.enabled());
}

#[test]
fn a_failed_switching_off_keeps_the_setting_on() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(&h, SettingChange::StartAtLogin(true));
    h.autostart.set_failing(true);
    set(&h, SettingChange::StartAtLogin(false));
    assert_eq!(h.autostart.calls(), [true, false]);
    assert!(h.snapshot().settings.unwrap().values.start_at_login);
    assert_eq!(
        h.snapshot().notice.expect("a notice").kind,
        NoticeKind::Error
    );
    assert!(h.autostart.enabled(), "the system still starts the program");
}

#[test]
fn the_failure_notice_is_in_italian_without_the_english_detail() {
    let h = Harness::with_parts(
        AppConfig::default(),
        FakeSettingsStore::default(),
        FakeLocale::tag("it"),
    );
    h.start();
    open_settings(&h);
    h.autostart.set_failing(true);
    set(&h, SettingChange::StartAtLogin(true));
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(
        notice.text,
        per_system(
            "L'impostazione \u{ab}Avvia con Windows\u{bb} non \u{e8} stata modificata.",
            "L'impostazione \u{ab}Apri al login\u{bb} non \u{e8} stata modificata. Se l'hai disattivata in Impostazioni di Sistema > Generali > Elementi login ed estensioni, riattivala l\u{ec}."
        )
    );
}

/// Starts an app whose file says `stored` and whose system says `system`, and checks that the
/// start called nothing, showed no notice and wrote no file. Returns the value the app holds.
fn start_aligned(stored: bool, system: Option<bool>) -> bool {
    let store = FakeSettingsStore::with_text(&format!(
        "format_version = 1
start_at_login = {stored}
"
    ));
    let h = Harness::with_autostart_answer(store, system);
    h.start();
    assert!(h.autostart.calls().is_empty(), "no enable or disable call");
    assert!(h.snapshot().notice.is_none(), "no notice");
    assert_eq!(h.settings.saves(), 0, "no write of the settings file");
    assert!(h.app(|a| a.take_changed_settings()).is_empty());
    if let Some(on) = system {
        assert_eq!(h.autostart.enabled(), on, "the system is left as it was");
    }
    h.app(|a| a.settings().values.start_at_login)
}

#[test]
fn at_the_start_a_setting_on_while_the_system_is_off_is_shown_off() {
    assert!(!start_aligned(true, Some(false)));
}

#[test]
fn at_the_start_a_setting_off_while_the_system_is_on_is_shown_on() {
    assert!(start_aligned(false, Some(true)));
}

#[test]
fn at_the_start_a_setting_that_agrees_with_the_system_is_unchanged() {
    assert!(start_aligned(true, Some(true)));
    assert!(!start_aligned(false, Some(false)));
}

#[test]
fn at_the_start_an_unreadable_system_answer_keeps_the_stored_setting() {
    assert!(start_aligned(true, None));
    assert!(!start_aligned(false, None));
}
