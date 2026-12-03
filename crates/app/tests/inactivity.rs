//! The automatic lock after inactivity (D11, step 2.6), on the simulated clock: the time, what
//! counts as activity, the shared lock path (inactivity, screen lock, suspend), the tray, and
//! what an automatic lock does with whatever is open.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use aegis_app::{Event, Settings, State, Timer};
use aegis_ui_api::{
    Action, AppAction, Credential, DatabaseSettingsAction, Delivery, EditorAction, Lifecycle,
    MainAction, NoticeKind, QuickSearchAction, RevealTarget, SettingChange, SettingsAction,
    Surface, TotpOwner, UnlockAction,
};
use common::{Harness, PASSWORD, assert_timers, change_on_disk, read_db, standard_db};

const MINUTE: u64 = 60;

fn open_with(minutes: u32) -> (Harness, PathBuf) {
    let mut settings = Settings::default();
    settings.values.auto_lock_minutes = minutes;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn open_default() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn is_locked(h: &Harness) -> bool {
    h.ui.lifecycle() == Some(Lifecycle::Locked)
}

fn state(h: &Harness) -> State {
    h.app(|a| a.state())
}

fn delete(h: &Harness, title: &str) {
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry(title))));
}

fn in_bin(path: &Path, title: &str) -> bool {
    let file = read_db(path);
    file.vault()
        .entries()
        .find(|e| e.title() == title)
        .unwrap()
        .in_recycle_bin()
}

fn readonly(path: &Path, on: bool) {
    let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
    permissions.set_readonly(on);
    std::fs::set_permissions(path, permissions).expect("permissions");
}

fn lock_wait(h: &Harness) -> Duration {
    h.app(|a| a.pending_timers())
        .into_iter()
        .find(|(timer, _)| *timer == Timer::InactivityLock)
        .expect("the inactivity lock is pending")
        .1
}

// ---- the time -------------------------------------------------------------------------------

#[test]
fn the_default_is_fifteen_minutes_and_it_locks_at_the_minute_not_before() {
    let (h, _) = open_default();
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(15 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert_eq!(state(&h), State::Locked);
    assert!(is_locked(&h));
    assert!(h.is_open(Surface::Unlock));
    assert!(h.ui.notice().is_none(), "nothing was lost: no warning");
    assert_timers(&h, &[]);
    assert!(h.app(|a| a.next_wakeup()).is_none());
}

#[test]
fn the_bounds_one_and_nine_hundred_ninety_nine_minutes() {
    let (h, _) = open_with(1);
    assert_eq!(lock_wait(&h), Duration::from_secs(MINUTE));
    h.advance(MINUTE);
    assert!(is_locked(&h));

    let (h, _) = open_with(999);
    assert_eq!(lock_wait(&h), Duration::from_secs(999 * MINUTE));
    h.advance(999 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));
}

#[test]
fn every_action_of_the_gui_counts_as_activity() {
    let (h, _) = open_default();
    h.advance(10 * MINUTE);
    h.ui.activity();
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(14 * MINUTE + 59);
    assert_eq!(state(&h), State::Unlocked);
    // any other action does too
    h.ui.select_entry(h.entry("Bank"));
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(14 * MINUTE + 59);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));
}

#[test]
fn things_that_happen_by_themselves_are_not_activity() {
    let (h, path) = open_default();
    h.advance(10 * MINUTE);
    // the platform and the app's own work: none of it postpones the lock
    // (showing the main window from the tray was not decided to be activity: it is not)
    h.event(Event::FileMaybeChanged);
    h.event(Event::ShowMainWindow);
    // a change on disk is reloaded by the app itself (timer, background job, result)
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(
                root,
                &aegis_core::vault::EntryFields::new().title("External"),
            )
            .unwrap();
    });
    h.advance(5);
    h.run_jobs();
    assert!(h.ui.main_titles().contains(&"External".to_owned()));
    h.advance(5 * MINUTE - 5 - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(
        is_locked(&h),
        "15 minutes after the last thing the user did"
    );
}

#[test]
fn a_late_action_or_event_finds_the_database_locked_and_does_not_revive_it() {
    // no tick happened: the time is up all the same
    let (h, _) = open_default();
    h.clock.advance_secs(20 * MINUTE);
    h.ui.select_entry(h.entry("Bank"));
    assert_eq!(state(&h), State::Locked);

    let (h, _) = open_default();
    h.clock.advance_secs(20 * MINUTE);
    h.event(Event::UserActivity);
    assert_eq!(state(&h), State::Locked);

    let (h, _) = open_default();
    h.clock.advance_secs(20 * MINUTE);
    h.event(Event::SystemIdle(Duration::ZERO));
    assert_eq!(state(&h), State::Locked);

    // the global shortcut counts as activity, but it does not revive an expired session: the app
    // locks first and the shortcut meets a locked app (D61/172)
    let (h, _) = open_default();
    h.clock.advance_secs(20 * MINUTE);
    h.event(shortcut());
    assert_eq!(state(&h), State::Locked);
    assert!(h.snapshot().quick_search.unwrap().locked);
    assert!(h.ui.popup_rows().is_empty());
}

fn shortcut() -> Event {
    Event::GlobalShortcut {
        active_window_title: None,
    }
}

// ---- the entry points for a platform layer --------------------------------------------------

#[test]
fn the_platform_can_report_activity_and_system_idle_time() {
    let (h, _) = open_default();
    h.advance(10 * MINUTE);
    h.event(Event::UserActivity);
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));

    // the whole system was idle for 5 minutes: the last input was 5 minutes ago (minute 19 of 24)
    h.advance(14 * MINUTE);
    h.event(Event::SystemIdle(Duration::from_secs(5 * MINUTE)));
    assert_eq!(lock_wait(&h), Duration::from_secs(10 * MINUTE));
    // a system idle time longer than what the app knows never shortens it
    h.event(Event::SystemIdle(Duration::from_secs(60 * MINUTE)));
    assert_eq!(lock_wait(&h), Duration::from_secs(10 * MINUTE));
    h.advance(10 * MINUTE);
    assert!(is_locked(&h));
}

// ---- changing the setting -------------------------------------------------------------------

fn set_auto_lock(h: &Harness, minutes: u32) {
    h.send(Action::App(AppAction::OpenSettings));
    h.send(Action::Settings(SettingsAction::Set(
        SettingChange::AutoLockMinutes(minutes),
    )));
}

#[test]
fn a_new_time_applies_at_once_counted_from_the_last_activity() {
    let (h, _) = open_default();
    h.advance(MINUTE);
    set_auto_lock(&h, 2);
    // the settings window is the user's last act (an action): 2 minutes from it
    assert_eq!(lock_wait(&h), Duration::from_secs(2 * MINUTE));
    h.advance(2 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));

    // longer too
    h.unlock(&h.dir.join("std.kdbx"), PASSWORD);
    set_auto_lock(&h, 30);
    assert_eq!(lock_wait(&h), Duration::from_secs(30 * MINUTE));
    h.advance(29 * MINUTE + 59);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));

    // a refused value changes nothing
    h.unlock(&h.dir.join("std.kdbx"), PASSWORD);
    set_auto_lock(&h, 0);
    assert_eq!(lock_wait(&h), Duration::from_secs(30 * MINUTE));
}

// ---- the three causes share one path --------------------------------------------------------

type Cause = (&'static str, fn(&Harness));

fn causes() -> [Cause; 4] {
    [
        ("timer", |h| h.advance(15 * MINUTE)),
        ("inactivity event", |h| h.event(Event::InactivityTimeout)),
        ("screen lock", |h| h.event(Event::ScreenLocked)),
        ("suspend", |h| h.event(Event::Suspending)),
    ]
}

#[test]
fn every_cause_saves_first_and_locks() {
    for (name, cause) in causes() {
        let (h, path) = open_default();
        delete(&h, "Bank");
        assert!(h.snapshot().main.unwrap().header.unsaved);
        cause(&h);
        assert!(is_locked(&h), "{name}");
        assert!(
            in_bin(&path, "Bank"),
            "{name}: the changes were saved before locking"
        );
        assert!(h.ui.notice().is_none(), "{name}");
        assert!(h.ui.dialogs().is_empty(), "{name}");
        assert_timers(&h, &[]);
    }
}

#[test]
fn every_cause_locks_anyway_and_warns_when_the_save_failed() {
    let mut texts = Vec::new();
    for (name, cause) in causes() {
        let (h, path) = open_default();
        delete(&h, "Bank");
        readonly(&path, true);
        cause(&h);
        assert!(is_locked(&h), "{name}");
        let notice =
            h.ui.notice()
                .unwrap_or_else(|| panic!("{name}: no warning"));
        assert_eq!(notice.kind, NoticeKind::Warning, "{name}");
        assert!(
            h.ui.dialogs().is_empty(),
            "{name}: no question is left open"
        );
        readonly(&path, false);
        assert!(!in_bin(&path, "Bank"), "{name}: nothing was written");
        texts.push(notice.text);
    }
    assert!(
        texts.windows(2).all(|pair| pair[0] == pair[1]),
        "one path, one message"
    );
}

#[test]
fn a_file_changed_by_another_program_is_not_overwritten_by_an_automatic_lock() {
    let (h, path) = open_default();
    delete(&h, "Bank");
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &aegis_core::vault::EntryFields::new().title("Theirs"))
            .unwrap();
    });
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.ui.dialogs().is_empty());
    let file = read_db(&path);
    assert!(file.vault().entries().any(|e| e.title() == "Theirs"));
    assert!(
        !file
            .vault()
            .entries()
            .find(|e| e.title() == "Bank")
            .unwrap()
            .in_recycle_bin()
    );
}

// ---- the tray -------------------------------------------------------------------------------

#[test]
fn in_the_tray_the_lock_sends_nothing_and_brings_no_window_up() {
    let (h, path) = open_default();
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
    let sent = h.sent_log().len();
    let releases = h.ui.release_count();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(h.ui.is_released());
    assert!(!h.app(|a| a.is_shown()));
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert_eq!(h.ui.release_count(), releases);
    assert_timers(&h, &[]);
    // the window comes back on the user's request, locked
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Unlock));
    h.unlock(&path, PASSWORD);
    assert_eq!(state(&h), State::Unlocked);
}

#[test]
fn in_the_tray_a_failed_save_neither_asks_nor_shows_the_window() {
    let (h, path) = open_default();
    delete(&h, "Bank");
    h.event(Event::HideToTray);
    readonly(&path, true);
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(
        h.ui.is_released(),
        "the read-only question did not bring the window up"
    );
    assert!(!h.app(|a| a.is_shown()));
    assert_eq!(h.sent_log().len(), sent);
    // the warning waits for the window and does not expire by itself (D61/176)
    assert_timers(&h, &[]);
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Unlock));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.ui.dialogs().is_empty());
    readonly(&path, false);
}

#[test]
fn in_the_tray_with_the_popup_open_the_popup_is_locked_and_empty() {
    let (h, _) = open_default();
    h.event(Event::HideToTray);
    h.event(Event::GlobalShortcut {
        active_window_title: None,
    });
    assert!(h.is_open(Surface::QuickSearch));
    assert!(!h.ui.popup_rows().is_empty());
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(
        h.is_open(Surface::QuickSearch),
        "the popup is the user's, the app leaves it"
    );
    assert!(h.snapshot().quick_search.unwrap().locked);
    assert!(h.ui.popup_rows().is_empty());
    assert!(!h.is_open(Surface::Unlock) && !h.is_open(Surface::Main));
    assert_timers(&h, &[]);
}

#[test]
fn the_shortcut_and_the_use_of_the_popup_count_as_activity() {
    let (h, _) = open_default();
    h.advance(10 * MINUTE);
    // opening the popup with the shortcut: 15 minutes from now
    h.event(shortcut());
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(14 * MINUTE + 59);
    assert_eq!(state(&h), State::Unlocked);
    // pressing it again (closing the popup) counts too
    h.event(shortcut());
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.event(shortcut());
    h.advance(10 * MINUTE);
    // a key typed in the popup is an action: it counts
    h.send(Action::QuickSearch(QuickSearchAction::Query("ban".into())));
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(14 * MINUTE + 59);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert_eq!(state(&h), State::Locked);
    assert!(h.snapshot().quick_search.unwrap().locked);
}

#[test]
fn the_shortcut_in_the_tray_counts_too_and_the_popup_does_not_bring_the_window_up() {
    let (h, _) = open_default();
    h.event(Event::HideToTray);
    h.advance(10 * MINUTE);
    h.event(shortcut());
    assert!(h.is_open(Surface::QuickSearch));
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    assert!(!h.app(|a| a.is_shown()));
}

// ---- what is open ---------------------------------------------------------------------------

#[test]
fn an_editor_with_an_edited_draft_is_applied_and_saved_before_the_lock() {
    for (name, cause) in causes() {
        let (h, path) = open_default();
        let history_before = read_db(&path)
            .vault()
            .entries()
            .find(|e| e.title() == "Bank")
            .unwrap()
            .history_count();
        h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
        h.send(Action::Editor(EditorAction::SetTitle(
            "Bank renamed".into(),
        )));
        assert!(h.snapshot().editor.unwrap().dirty);
        cause(&h);
        assert!(is_locked(&h), "{name}");
        assert!(!h.is_open(Surface::Editor), "{name}");
        assert!(
            h.ui.notice().is_none(),
            "{name}: nothing was lost, no warning"
        );
        assert!(h.ui.dialogs().is_empty(), "{name}");
        assert!(!h.app(|a| a.has_unsaved_changes()), "{name}");
        assert_eq!(h.app(|a| a.save_counts()), (1, 1), "{name}: one attempt");
        let file = read_db(&path);
        let titles: Vec<&str> = file.vault().entries().map(|e| e.title()).collect();
        assert!(
            titles.contains(&"Bank renamed"),
            "{name}: the draft was applied and saved"
        );
        assert!(!titles.contains(&"Bank"), "{name}");
        // the same single history version as the user's own save (D60/149)
        let renamed = file
            .vault()
            .entries()
            .find(|e| e.title() == "Bank renamed")
            .unwrap();
        assert_eq!(renamed.history_count(), history_before + 1, "{name}");
        drop(file);
        assert_timers(&h, &[]);
        // unlocking again: no editor, no draft
        h.unlock(&path, PASSWORD);
        assert!(!h.is_open(Surface::Editor), "{name}");
        assert!(
            h.ui.main_titles().contains(&"Bank renamed".to_owned()),
            "{name}"
        );
    }
}

#[test]
fn a_new_entry_in_the_editor_is_created_and_saved_by_the_lock() {
    let (h, path) = open_default();
    let root = h.snapshot().main.unwrap().groups.nodes[0].id;
    h.send(Action::Main(MainAction::NewEntry { group: root }));
    h.send(Action::Editor(EditorAction::SetTitle("Gym".into())));
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(h.ui.notice().is_none());
    assert!(read_db(&path).vault().entries().any(|e| e.title() == "Gym"));
}

#[test]
fn an_edited_draft_that_does_not_validate_is_discarded_with_a_warning_and_the_rest_is_saved() {
    let (h, path) = open_default();
    let tags_before: Vec<String> = read_db(&path)
        .vault()
        .entries()
        .find(|e| e.title() == "Bank")
        .unwrap()
        .tags()
        .iter()
        .map(|t| t.to_string())
        .collect();
    delete(&h, "Shop");
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    // a tag with a separator is refused when the draft is applied (as by the user's own save)
    h.send(Action::Editor(EditorAction::SetTags(vec![
        "bad,tag".into(),
    ])));
    // replacing the tags drops the old ones: that asks first
    let _ =
        h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Destructive);
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(!h.is_open(Surface::Editor));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.ui.dialogs().is_empty());
    assert!(
        in_bin(&path, "Shop"),
        "the other changes were saved all the same"
    );
    let file = read_db(&path);
    let bank = file
        .vault()
        .entries()
        .find(|e| e.title() == "Bank")
        .unwrap();
    assert_eq!(
        bank.tags(),
        tags_before.as_slice(),
        "the draft was not applied"
    );
    drop(file);
    assert_timers(&h, &[]);
    h.unlock(&path, PASSWORD);
    assert!(!h.is_open(Surface::Editor));
}

#[test]
fn an_edited_draft_is_not_saved_over_a_file_changed_by_another_program() {
    let (h, path) = open_default();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &aegis_core::vault::EntryFields::new().title("Theirs"))
            .unwrap();
    });
    h.event(Event::ScreenLocked);
    assert!(is_locked(&h));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.ui.dialogs().is_empty());
    let file = read_db(&path);
    assert!(file.vault().entries().any(|e| e.title() == "Theirs"));
    assert!(file.vault().entries().any(|e| e.title() == "Bank"));
    assert!(!file.vault().entries().any(|e| e.title() == "Bank renamed"));
    assert_eq!(
        h.app(|a| a.save_counts()),
        (1, 0),
        "one attempt, which failed"
    );
}

#[test]
fn in_the_tray_an_edited_draft_is_applied_and_saved_without_sending_anything() {
    let (h, path) = open_default();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(h.ui.is_released());
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert!(
        read_db(&path)
            .vault()
            .entries()
            .any(|e| e.title() == "Bank renamed")
    );
    assert_timers(&h, &[]);
    assert!(h.app(|a| a.snapshot().notice).is_none());
}

#[test]
fn in_the_tray_a_draft_that_does_not_validate_is_lost_silently_until_the_window_returns() {
    let (h, path) = open_default();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTags(vec![
        "bad,tag".into(),
    ])));
    // replacing the tags drops the old ones: that asks first
    let _ =
        h.ui.answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Destructive);
    h.event(Event::HideToTray);
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert_timers(&h, &[]);
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(
        read_db(&path)
            .vault()
            .entries()
            .any(|e| e.title() == "Bank")
    );
}

fn open_db_settings(h: &Harness) {
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert!(h.is_open(Surface::DatabaseSettings));
}

fn dbs(action: DatabaseSettingsAction) -> Action {
    Action::DatabaseSettings(action)
}

#[test]
fn a_database_settings_draft_is_applied_and_saved_before_the_lock() {
    for (name, cause) in causes() {
        let (h, path) = open_default();
        open_db_settings(&h);
        h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
        assert!(h.snapshot().database_settings.unwrap().dirty);
        cause(&h);
        assert!(is_locked(&h), "{name}");
        assert!(!h.is_open(Surface::DatabaseSettings), "{name}");
        assert!(h.ui.notice().is_none(), "{name}");
        assert!(h.ui.dialogs().is_empty(), "{name}");
        assert_eq!(h.app(|a| a.save_counts()), (1, 1), "{name}: one attempt");
        assert_eq!(
            read_db(&path).vault().metadata().name(),
            Some("Renamed"),
            "{name}"
        );
        assert_timers(&h, &[]);
    }
}

/// Opens `path` with `password` and no key file.
fn opens_with_password(path: &Path, password: &str) -> bool {
    aegis_core::vault::VaultFile::open(
        path,
        aegis_core::vault::Credentials::new().with_password(password),
    )
    .is_ok()
}

fn new_password(text: &str) -> DatabaseSettingsAction {
    DatabaseSettingsAction::ChangePassword {
        password: aegis_ui_api::SecretText::copy_of(text),
        confirmation: aegis_ui_api::SecretText::copy_of(text),
    }
}

fn other_crypto(h: &Harness) -> DatabaseSettingsAction {
    let window = h.snapshot().database_settings.unwrap();
    DatabaseSettingsAction::SetCrypto(aegis_ui_api::CryptoForm {
        aes_rounds: window.crypto.aes_rounds + 1,
        ..window.crypto
    })
}

type Sensitive = (
    &'static str,
    fn(&Harness, &Path) -> Vec<DatabaseSettingsAction>,
);

/// D62/183: every kind of master-key or encryption change that a draft can hold.
fn sensitive_changes() -> Vec<Sensitive> {
    vec![
        ("new password", |_, _| vec![new_password("new-password")]),
        ("encryption", |h, _| vec![other_crypto(h)]),
        ("generated key file", |_, dir| {
            vec![DatabaseSettingsAction::ChangeKeyFile(
                aegis_ui_api::KeyFileChoice::Generate(
                    dir.join("generated.key").display().to_string(),
                ),
            )]
        }),
        ("existing key file", |_, dir| {
            let key = aegis_core::vault::KeyFile::generate().unwrap();
            key.write_new(&dir.join("existing.key")).unwrap();
            vec![DatabaseSettingsAction::ChangeKeyFile(
                aegis_ui_api::KeyFileChoice::Existing(
                    dir.join("existing.key").display().to_string(),
                ),
            )]
        }),
        ("password removed for a key file", |_, dir| {
            vec![
                DatabaseSettingsAction::ChangeKeyFile(aegis_ui_api::KeyFileChoice::Generate(
                    dir.join("generated.key").display().to_string(),
                )),
                DatabaseSettingsAction::RemovePassword,
            ]
        }),
    ]
}

#[test]
fn master_key_and_encryption_in_the_draft_are_discarded_with_a_warning_and_the_rest_is_saved() {
    for (what, make) in sensitive_changes() {
        for (name, cause) in causes() {
            let label = format!("{what} / {name}");
            let (h, path) = open_default();
            let crypto_before = read_db(&path).vault().crypto_settings().clone();
            open_db_settings(&h);
            h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
            for action in make(&h, h.dir.path()) {
                h.send(dbs(action));
            }
            assert!(h.snapshot().database_settings.unwrap().dirty, "{label}");
            cause(&h);
            assert!(is_locked(&h), "{label}");
            assert!(!h.is_open(Surface::DatabaseSettings), "{label}");
            assert!(h.ui.dialogs().is_empty(), "{label}: no dialog");
            assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning, "{label}");
            assert_eq!(h.app(|a| a.save_counts()), (1, 1), "{label}: one attempt");
            assert_timers(&h, &[]);
            // the other settings were applied and saved
            let file = read_db(&path);
            assert_eq!(file.vault().metadata().name(), Some("Renamed"), "{label}");
            // the old credentials open it, with the old encryption
            assert_eq!(file.vault().crypto_settings(), &crypto_before, "{label}");
            assert!(
                file.vault().has_password() && !file.vault().has_key_file(),
                "{label}"
            );
            drop(file);
            assert!(!opens_with_password(&path, "new-password"), "{label}");
            // no key file was generated or written at lock time
            assert!(!h.dir.join("generated.key").exists(), "{label}");
            assert!(!h.sent_log().contains("new-password"), "{label}");
            h.unlock(&path, PASSWORD);
            assert_eq!(state(&h), State::Unlocked, "{label}");
            assert!(!h.is_open(Surface::DatabaseSettings), "{label}");
        }
    }
}

#[test]
fn a_draft_with_only_master_key_or_encryption_changes_saves_nothing_and_warns() {
    for (what, make) in sensitive_changes() {
        let (h, path) = open_default();
        let before = std::fs::read(&path).unwrap();
        open_db_settings(&h);
        for action in make(&h, h.dir.path()) {
            h.send(dbs(action));
        }
        h.advance(15 * MINUTE);
        assert!(is_locked(&h), "{what}");
        assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning, "{what}");
        assert_eq!(
            h.app(|a| a.save_counts()),
            (0, 0),
            "{what}: nothing to save"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "{what}: the file is untouched"
        );
        assert!(!h.dir.join("generated.key").exists(), "{what}");
        assert_timers(&h, &[]);
    }
}

#[test]
fn other_changes_are_saved_with_unsaved_vault_changes_by_one_attempt_and_one_warning() {
    let (h, path) = open_default();
    delete(&h, "Shop");
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetDescription(
        "Described".into(),
    )));
    h.send(dbs(new_password("new-password")));
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1), "one attempt");
    assert!(in_bin(&path, "Shop"));
    assert_eq!(
        read_db(&path).vault().metadata().description(),
        Some("Described")
    );
    assert!(!opens_with_password(&path, "new-password"));
}

#[test]
fn a_database_settings_draft_with_invalid_encryption_keeps_the_other_settings_and_warns() {
    // (before D62 the whole draft was refused) the invalid encryption part is discarded
    let (h, path) = open_default();
    delete(&h, "Shop");
    open_db_settings(&h);
    let window = h.snapshot().database_settings.unwrap();
    h.send(dbs(DatabaseSettingsAction::SetName("Kept".into())));
    h.send(dbs(DatabaseSettingsAction::SetCrypto(
        aegis_ui_api::CryptoForm {
            aes_rounds: 0,
            ..window.crypto
        },
    )));
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(!h.is_open(Surface::DatabaseSettings));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.ui.dialogs().is_empty());
    assert!(
        in_bin(&path, "Shop"),
        "the other changes were saved all the same"
    );
    assert_eq!(read_db(&path).vault().metadata().name(), Some("Kept"));
}

#[test]
fn an_untouched_database_settings_window_closes_without_a_warning() {
    let (h, _) = open_default();
    open_db_settings(&h);
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(!h.is_open(Surface::DatabaseSettings));
    assert!(h.ui.notice().is_none());
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
}

#[test]
fn in_the_tray_a_database_settings_draft_is_applied_and_saved_without_sending_anything() {
    let (h, path) = open_default();
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
    h.event(Event::HideToTray);
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert_eq!(read_db(&path).vault().metadata().name(), Some("Renamed"));
    assert_timers(&h, &[]);
}

#[test]
fn in_the_tray_a_discarded_master_key_sends_nothing_and_the_warning_waits_for_the_window() {
    let (h, path) = open_default();
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
    h.send(dbs(new_password("new-password")));
    h.event(Event::HideToTray);
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    assert_eq!(state(&h), State::Locked);
    assert!(h.ui.is_released());
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert_eq!(read_db(&path).vault().metadata().name(), Some("Renamed"));
    assert!(!opens_with_password(&path, "new-password"));
    assert_timers(&h, &[]);
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(!h.sent_log().contains("new-password"));
}

#[test]
fn a_manual_lock_still_asks_about_an_edited_entry_draft() {
    // out of scope of D61/174: the user's own "Lock" keeps asking
    let (h, _) = open_default();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    h.send(Action::App(AppAction::Lock));
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        aegis_ui_api::DialogKind::UnsavedChanges
    );
    assert_eq!(state(&h), State::Unlocked);
}

#[test]
fn an_editor_nothing_was_typed_in_closes_without_a_warning() {
    let (h, _) = open_default();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    assert!(h.is_open(Surface::Editor));
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(!h.is_open(Surface::Editor));
    assert!(h.ui.notice().is_none());
}

#[test]
fn an_open_question_is_gone_and_what_it_was_about_is_saved() {
    let (h, path) = open_default();
    delete(&h, "Bank");
    h.send(Action::App(AppAction::Lock));
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        aegis_ui_api::DialogKind::UnsavedChanges
    );
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert!(h.ui.dialogs().is_empty());
    assert!(in_bin(&path, "Bank"));
    assert!(h.ui.notice().is_none());
}

#[test]
fn a_background_reload_that_is_still_running_is_dropped() {
    let (h, path) = open_default();
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(
                root,
                &aegis_core::vault::EntryFields::new().title("External"),
            )
            .unwrap();
    });
    h.advance(5);
    assert_eq!(h.spawner.pending(), 1, "the reload started");
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    h.run_jobs();
    assert!(
        is_locked(&h),
        "the result did not unlock or reload anything"
    );
    assert!(h.ui.dialogs().is_empty());
    assert!(h.ui.notice().is_none());
    assert_timers(&h, &[]);
}

#[test]
fn revealed_values_totp_codes_and_the_clipboard_end_concealed_with_no_timer_left() {
    let (h, _) = open_default();
    let bank = h.entry("Bank");
    let password = RevealTarget::EntryPassword(bank);
    let owner = TotpOwner::Entry(bank);
    h.send(Action::Reveal(password));
    h.send(Action::WatchTotp(Some(owner)));
    h.send(Action::Deliver {
        entry: bank,
        credential: Credential::Password,
        delivery: Delivery::Copy,
    });
    assert!(h.ui.revealed_text(password).is_some());
    assert!(h.ui.totp_text(owner).is_some());
    assert_timers(
        &h,
        &[
            Timer::RevealMask,
            Timer::ClipboardClear,
            Timer::FilePoll,
            Timer::TotpRefresh,
            Timer::NoticeExpiry,
            Timer::InactivityLock,
        ],
    );
    // one big step: the lock comes before the reveal's own timer is looked at
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert_eq!(h.ui.revealed_count(), 0);
    assert_eq!(h.ui.revealed_text(password), None);
    assert_eq!(h.ui.totp_text(owner), None);
    assert_eq!(h.clipboard.text(), None);
    assert_timers(&h, &[]);
    assert!(!h.sent_log().contains("bank-secret"));
}

#[test]
fn a_watched_totp_code_does_not_keep_the_database_unlocked() {
    let (h, _) = open_default();
    let bank = h.entry("Bank");
    let owner = TotpOwner::Entry(bank);
    h.send(Action::Reveal(RevealTarget::EntryPassword(bank)));
    h.send(Action::WatchTotp(Some(owner)));
    // the code refreshes every second all along: still not activity
    for _ in 0..(15 * MINUTE / 10 - 1) {
        h.advance(10);
        assert_eq!(state(&h), State::Unlocked);
    }
    assert!(h.ui.totp_text(owner).is_some());
    h.advance(10);
    assert!(is_locked(&h));
    assert_eq!(h.ui.totp_text(owner), None);
    assert_eq!(h.ui.revealed_count(), 0);
    assert_timers(&h, &[]);
}

#[cfg(windows)]
mod held_file {
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;

    fn hold(path: &Path) -> std::fs::File {
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(path)
            .expect("hold the file")
    }

    #[test]
    fn a_save_that_is_being_retried_is_tried_once_more_and_then_given_up_with_a_warning() {
        let (h, path) = open_default();
        delete(&h, "Bank");
        let held = hold(&path);
        h.send(Action::App(AppAction::Save));
        assert_timers(
            &h,
            &[
                Timer::SaveRetry,
                Timer::FilePoll,
                Timer::NoticeExpiry,
                Timer::InactivityLock,
            ],
        );
        h.advance(15 * MINUTE);
        assert!(is_locked(&h));
        assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
        assert!(h.ui.dialogs().is_empty());
        // no retry survives the lock, and the warning does not expire by itself (D61/176)
        assert_timers(&h, &[]);
        drop(held);
        h.advance(30);
        assert!(!in_bin(&path, "Bank"));
        assert_timers(&h, &[]);
    }

    #[test]
    fn a_pending_retry_that_would_now_succeed_is_saved_by_the_lock() {
        let (h, path) = open_default();
        delete(&h, "Bank");
        let held = hold(&path);
        h.send(Action::App(AppAction::Save));
        drop(held);
        h.advance(15 * MINUTE);
        assert!(is_locked(&h));
        assert!(h.ui.notice().is_none());
        assert!(in_bin(&path, "Bank"));
        assert_timers(&h, &[]);
    }
}

// ---- locked state and unlocking -------------------------------------------------------------

#[test]
fn there_is_no_timer_while_locked_and_unlocking_restarts_the_count() {
    let (h, path) = open_default();
    h.advance(15 * MINUTE);
    assert!(is_locked(&h));
    assert_timers(&h, &[]);
    // nothing happens however long it stays locked, and the event is harmless
    h.advance(100 * MINUTE);
    h.event(Event::InactivityTimeout);
    assert!(is_locked(&h));
    assert_timers(&h, &[]);

    h.unlock(&path, PASSWORD);
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(15 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));
}

#[test]
fn the_count_starts_when_the_database_is_open_not_when_the_password_was_sent() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(aegis_ui_api::SecretText::copy_of(PASSWORD)),
    }));
    // a slow key derivation
    h.advance(30);
    h.run_jobs();
    assert_eq!(state(&h), State::Unlocked);
    assert_eq!(lock_wait(&h), Duration::from_secs(15 * MINUTE));
    h.advance(15 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
}

// ---- the clocks -----------------------------------------------------------------------------

#[test]
fn a_wall_clock_that_ran_while_the_monotonic_one_stood_still_locks() {
    // a computer that slept: the monotonic clock did not advance, the wall clock did
    let (h, _) = open_default();
    h.advance(MINUTE);
    h.clock.set_unix(1_700_000_000 + 3600);
    h.advance(0);
    assert!(is_locked(&h));
}

#[test]
fn a_wall_clock_set_back_or_a_small_wall_step_changes_nothing() {
    let (h, _) = open_default();
    h.advance(MINUTE);
    h.clock.set_unix(1_700_000_000 - 3600);
    h.advance(0);
    assert_eq!(state(&h), State::Unlocked);
    h.ui.activity();
    // the count goes on by the monotonic clock
    h.advance(15 * MINUTE - 1);
    assert_eq!(state(&h), State::Unlocked);
    h.advance(1);
    assert!(is_locked(&h));

    // a step of a few seconds is never mistaken for the sleep of a computer
    let (h, _) = open_default();
    h.clock.set_unix(1_700_000_000 + 10);
    h.advance(0);
    assert_eq!(state(&h), State::Unlocked);
}

#[test]
fn password_boxes_are_emptied_on_an_automatic_lock() {
    let (h, _) = open_default();
    let before = h.ui.secret_inputs_cleared();
    h.advance(15 * MINUTE);
    assert!(h.ui.secret_inputs_cleared() > before);
}
