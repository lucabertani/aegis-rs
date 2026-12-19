//! Status notices go away by themselves after a fixed time (D60/158), driven by the injected
//! clock; a new notice restarts the time; a released GUI is sent nothing.

mod common;

use aegis_app::{NOTICE_TIMEOUT_SECONDS, Settings, Timer};
use aegis_ui_api::{Action, AppAction, Credential, Delivery, MainAction, NoticeKind};
use common::{Harness, assert_timers, per_system, standard_db};

fn open_standard() -> Harness {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn copy(h: &Harness, title: &str) {
    h.send(Action::Deliver {
        entry: h.entry(title),
        credential: Credential::Password,
        delivery: Delivery::Copy,
    });
}

#[test]
fn the_time_is_between_five_and_eight_seconds() {
    assert!((5..=8).contains(&NOTICE_TIMEOUT_SECONDS));
    assert_eq!(NOTICE_TIMEOUT_SECONDS, 6);
}

#[test]
fn a_notice_is_removed_by_the_app_after_six_seconds_and_the_gui_is_told() {
    let h = open_standard();
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    assert_timers(
        &h,
        &[
            Timer::ClipboardClear,
            Timer::FilePoll,
            Timer::NoticeExpiry,
            Timer::InactivityLock,
        ],
    );

    h.advance_ms(5_900);
    assert!(h.ui.notice().is_some());
    h.advance_ms(100);
    assert!(h.ui.notice().is_none());
    // the snapshot agrees (checked by `advance_ms` too)
    assert!(h.snapshot().notice.is_none());
    assert_timers(
        &h,
        &[
            Timer::ClipboardClear,
            Timer::FilePoll,
            Timer::InactivityLock,
        ],
    );
}

#[test]
fn a_new_notice_restarts_the_time() {
    let h = open_standard();
    copy(&h, "Bank");
    h.advance(4);
    copy(&h, "Shop");
    let second = h.ui.notice().unwrap();
    h.advance(4);
    // 8 s after the first, 4 s after the second
    assert_eq!(h.ui.notice(), Some(second));
    h.advance(1);
    assert!(h.ui.notice().is_some());
    h.advance(1);
    assert!(h.ui.notice().is_none());
}

#[test]
fn every_kind_of_notice_expires() {
    let h = open_standard();
    // success
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    h.advance(6);
    assert!(h.ui.notice().is_none());
    // the clipboard is cleared at 15 s: an info notice
    h.advance(9);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);
    h.advance(6);
    assert!(h.ui.notice().is_none());
    // warning: a code that does not exist
    h.send(Action::Deliver {
        entry: h.entry("Shop"),
        credential: Credential::Totp,
        delivery: Delivery::Copy,
    });
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    h.advance(6);
    assert!(h.ui.notice().is_none());
    // error
    h.clipboard.set_failing(true);
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Error);
    h.advance(6);
    assert!(h.ui.notice().is_none());
    // info
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);
    h.advance(6);
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_wakeup_is_asked_for_the_expiry() {
    let h = open_standard();
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    let pending = h.app(|a| a.pending_timers());
    let expiry = pending
        .iter()
        .find(|(timer, _)| *timer == Timer::NoticeExpiry)
        .expect("the notice has a deadline");
    assert_eq!(expiry.1.as_secs(), 6);
}

#[test]
fn nothing_is_sent_to_a_released_gui_when_a_notice_expires_in_the_tray() {
    let mut settings = Settings::default();
    settings.values.minimize_to_tray = true;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert!(h.ui.notice().is_some());

    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());
    let sent = h.sent_log().len();
    h.advance(7);
    assert_eq!(
        h.sent_log().len(),
        sent,
        "the released GUI was sent something"
    );
    assert!(h.ui.is_released());
    // the app dropped the notice all the same: the next snapshot has none
    assert!(h.app(|a| a.snapshot().notice).is_none());
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);

    h.event(aegis_app::Event::ShowMainWindow);
    assert!(h.ui.notice().is_none());
}

#[test]
fn locking_removes_the_notice_and_its_deadline() {
    let h = open_standard();
    copy(&h, "Bank");
    h.send(Action::App(AppAction::Lock));
    assert_timers(&h, &[]);
}

// ---- the warning of an automatic lock stays until the user's first action (D61/176) ----------

const MINUTE: u64 = 60;

fn readonly(path: &std::path::Path, on: bool) {
    let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
    permissions.set_readonly(on);
    std::fs::set_permissions(path, permissions).expect("permissions");
}

/// An open database with a deletion that cannot be saved: the automatic lock will lose it.
fn with_unsavable_change() -> (Harness, std::path::PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    readonly(&path, true);
    (h, path)
}

#[test]
fn the_locked_changes_lost_warning_does_not_expire_and_goes_at_the_first_action() {
    let (h, path) = with_unsavable_change();
    h.advance(15 * MINUTE);
    readonly(&path, false);
    assert_eq!(h.ui.lifecycle(), Some(aegis_ui_api::Lifecycle::Locked));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert_timers(&h, &[]);
    // far beyond the 6 s of every other notice
    h.advance(3600);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.snapshot().notice.is_some());
    assert_timers(&h, &[]);
    // the first action of the user removes it, and the GUI is told
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
    assert!(h.snapshot().notice.is_none());
}

#[test]
fn in_the_tray_the_warning_waits_for_the_window_and_showing_it_does_not_remove_it() {
    let (h, path) = with_unsavable_change();
    h.event(aegis_app::Event::HideToTray);
    let sent = h.sent_log().len();
    h.advance(15 * MINUTE);
    readonly(&path, false);
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    assert_timers(&h, &[]);
    h.advance(3600);
    // the popup is a window of the user's, but not the one that shows the warning: its action
    // does not remove what nobody has seen
    h.event(aegis_app::Event::GlobalShortcut {
        active_window_title: None,
    });
    h.send(Action::QuickSearch(aegis_ui_api::QuickSearchAction::Query(
        "x".into(),
    )));
    assert!(h.app(|a| a.snapshot().notice).is_some());

    h.event(aegis_app::Event::ShowMainWindow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    // showing the window again (a raise) is not an action either
    h.event(aegis_app::Event::ShowMainWindow);
    h.advance(60);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert_timers(&h, &[]);
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_action_that_meets_the_lock_does_not_remove_the_warning_it_raised() {
    let (h, path) = with_unsavable_change();
    // no tick: the time is up when the action arrives, the app locks first
    h.clock.advance_secs(15 * MINUTE);
    h.ui.select_entry(h.entry("Shop"));
    readonly(&path, false);
    assert_eq!(h.ui.lifecycle(), Some(aegis_ui_api::Lifecycle::Locked));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

#[test]
fn another_notice_replaces_the_sticky_warning_and_expires_normally() {
    let (h, path) = with_unsavable_change();
    h.advance(15 * MINUTE);
    readonly(&path, false);
    // the warning is replaced by the notice of the action; that one is an ordinary notice
    h.send(Action::App(AppAction::Save));
    h.unlock(&path, common::PASSWORD);
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    assert_timers(
        &h,
        &[
            Timer::ClipboardClear,
            Timer::FilePoll,
            Timer::NoticeExpiry,
            Timer::InactivityLock,
        ],
    );
    h.advance(6);
    assert!(h.ui.notice().is_none());
}

#[test]
fn a_released_window_shows_the_warning_again_after_a_tray_round_trip() {
    let (h, path) = with_unsavable_change();
    h.advance(15 * MINUTE);
    readonly(&path, false);
    h.event(aegis_app::Event::HideToTray);
    h.event(aegis_app::Event::ShowMainWindow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

/// What the window sends without the user having commanded anything (D80/269).
fn not_commands(h: &Harness) {
    h.ui.activity();
    h.ui.ready();
    h.send(Action::Main(MainAction::Focus(aegis_ui_api::Pane::Entries)));
    h.send(Action::WatchTotp(None));
    h.ui.window_activated();
}

#[test]
fn the_locked_changes_lost_warning_survives_what_is_not_a_command() {
    let (h, path) = with_unsavable_change();
    h.advance(15 * MINUTE);
    readonly(&path, false);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    // a mouse move, a key that does nothing, the focus moving: the warning is still there
    not_commands(&h);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert!(h.snapshot().notice.is_some());
    // a command removes it
    h.send(Action::App(AppAction::OpenSettings));
    assert!(h.ui.notice().is_none());
}

/// Something the user commands, sent to the app.
type Command = Box<dyn Fn(&Harness)>;

#[test]
fn every_kind_of_command_removes_a_seen_sticky_warning() {
    let commands: Vec<Command> = vec![
        Box::new(|h| h.ui.search("x")),
        Box::new(|h| h.ui.lock_database()),
        Box::new(|h| h.send(Action::App(AppAction::OpenAbout))),
        Box::new(|h| h.send(Action::Main(MainAction::ClearSearch))),
        Box::new(|h| h.send(Action::Main(MainAction::SelectEntry(None)))),
    ];
    for command in commands {
        let h = Harness::new();
        h.start();
        h.event(aegis_app::Event::SessionEventsUnavailable);
        assert!(h.ui.notice().is_some());
        command(&h);
        assert!(h.ui.notice().is_none());
    }
}

// ---- The system does not deliver the lock-screen notices (D79/260) ------------------------------

fn session_warning_text(h: &Harness) -> String {
    h.ui.notice().expect("the warning is on screen").text
}

const SESSION_WARNING_EN: &str = per_system(
    "Aegis does not receive screen-lock and sleep notices from Windows: it will not lock itself in those cases. Locking on inactivity still works.",
    "Aegis does not receive screen-lock and sleep notices from macOS: it will not lock itself in those cases. Locking on inactivity still works.",
);

#[test]
fn the_session_warning_is_a_sticky_warning_shown_at_once_when_the_window_is_up() {
    let h = Harness::new();
    h.start();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    let notice = h.ui.notice().expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert_eq!(notice.text, SESSION_WARNING_EN);
    // no expiry: nothing to wait for, and it is still there a long time later
    assert_timers(&h, &[]);
    h.advance(3600);
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    // the user's first action after the window showed it removes it, as for every sticky warning
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_session_warning_survives_what_is_not_a_command() {
    let h = Harness::new();
    h.start();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    not_commands(&h);
    h.advance(3600);
    not_commands(&h);
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_session_warning_says_that_the_inactivity_lock_still_works_in_both_languages() {
    assert!(SESSION_WARNING_EN.ends_with(" Locking on inactivity still works."));
    let mut settings = Settings::default();
    settings.values.language = aegis_ui_api::Language::Italian;
    let h = Harness::with_settings(settings);
    h.start();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    let text = session_warning_text(&h);
    assert!(
        text.ends_with(" Il blocco per inattività funziona comunque."),
        "{text}"
    );
}

#[test]
fn the_session_warning_is_not_lost_before_the_first_window() {
    let mut settings = Settings::default();
    settings.values.start_minimized = true;
    let h = Harness::with_settings(settings);
    h.ui.ready();
    assert!(!h.ui.has_state());
    // arrives while nothing is on screen: nothing is sent to the GUI
    h.event(aegis_app::Event::SessionEventsUnavailable);
    assert!(!h.ui.has_state());
    h.advance(3600);
    // the first time the main window is shown, the warning is in its very first snapshot
    h.event(aegis_app::Event::ShowMainWindow);
    let notice = h.ui.notice().expect("the warning");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert_eq!(notice.text, SESSION_WARNING_EN);
}

#[test]
fn the_session_warning_waits_in_the_tray_and_the_quick_popup_does_not_spend_it() {
    let h = Harness::new();
    h.start();
    h.event(aegis_app::Event::HideToTray);
    assert!(h.ui.is_released());
    let sent = h.sent_log().len();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    assert_eq!(
        h.sent_log().len(),
        sent,
        "a released GUI was sent something"
    );
    // the popup alone is not the main window: the warning stays owed
    h.event(aegis_app::Event::GlobalShortcut {
        active_window_title: None,
    });
    assert!(h.ui.notice().is_none());
    h.event(aegis_app::Event::ShowMainWindow);
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
}

#[test]
fn the_session_warning_survives_a_lock_that_nobody_asked_for_and_returns_after_the_tray() {
    let h = open_standard();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    // the system locks the screen while no user action happened: the lock keeps the warning
    h.event(aegis_app::Event::ScreenLocked);
    assert_eq!(h.ui.lifecycle(), Some(aegis_ui_api::Lifecycle::Locked));
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    // a window that was gone showed nothing: it comes back with the window
    h.event(aegis_app::Event::HideToTray);
    h.event(aegis_app::Event::ShowMainWindow);
    assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    h.ui.search("x");
    assert!(h.ui.notice().is_none());
}

#[test]
fn another_notice_replaces_the_session_warning() {
    let h = open_standard();
    h.event(aegis_app::Event::SessionEventsUnavailable);
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    h.advance(6);
    assert!(h.ui.notice().is_none());
}

// ---- The icon font is missing (D81/272) -----------------------------------------------------

const ICON_FONT_WARNING_EN: &str = per_system(
    "The icon font \"Segoe Fluent Icons\" is not installed on this computer: some icons may be missing or shown as text. Everything still works.",
    "The icon font of Aegis could not be loaded: some icons may be missing or shown as text. Everything still works.",
);

#[test]
fn the_icon_font_warning_is_a_sticky_warning_shown_at_once_in_both_languages() {
    let h = Harness::new();
    h.start();
    h.event(aegis_app::Event::IconFontMissing);
    let notice = h.ui.notice().expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert_eq!(notice.text, ICON_FONT_WARNING_EN);
    assert_timers(&h, &[]);
    h.advance(3600);
    assert_eq!(
        h.ui.notice().expect("still there").text,
        ICON_FONT_WARNING_EN
    );
    // what is not a command leaves it, a command removes it
    not_commands(&h);
    assert!(h.ui.notice().is_some());
    h.ui.search("x");
    assert!(h.ui.notice().is_none());

    let mut settings = Settings::default();
    settings.values.language = aegis_ui_api::Language::Italian;
    let h = Harness::with_settings(settings);
    h.start();
    h.event(aegis_app::Event::IconFontMissing);
    let text = h.ui.notice().expect("a notice").text;
    let font = per_system(
        "Segoe Fluent Icons",
        "Il carattere delle icone di Aegis non è stato caricato",
    );
    assert!(text.contains(font), "{text}");
    assert!(text.contains("icone"), "{text}");
}

#[test]
fn the_icon_font_warning_waits_for_the_first_window_and_survives_an_unlock_at_start() {
    let mut settings = Settings::default();
    settings.values.start_minimized = true;
    let h = Harness::with_settings(settings);
    h.ui.ready();
    h.event(aegis_app::Event::IconFontMissing);
    assert!(!h.ui.has_state());
    h.event(aegis_app::Event::ShowMainWindow);
    assert_eq!(
        h.ui.notice().expect("the warning").text,
        ICON_FONT_WARNING_EN
    );
    // a lock nobody asked for does not hide it before it was read
    h.event(aegis_app::Event::ScreenLocked);
    assert_eq!(
        h.ui.notice().expect("still there").text,
        ICON_FONT_WARNING_EN
    );
}

#[test]
fn the_lock_screen_warning_is_not_pushed_out_by_the_icon_font_warning() {
    for session_first in [true, false] {
        let mut settings = Settings::default();
        settings.values.start_minimized = true;
        let h = Harness::with_settings(settings);
        h.ui.ready();
        if session_first {
            h.event(aegis_app::Event::SessionEventsUnavailable);
            h.event(aegis_app::Event::IconFontMissing);
        } else {
            h.event(aegis_app::Event::IconFontMissing);
            h.event(aegis_app::Event::SessionEventsUnavailable);
        }
        h.event(aegis_app::Event::ShowMainWindow);
        assert_eq!(session_warning_text(&h), SESSION_WARNING_EN);
    }
}

#[test]
fn the_warning_about_a_temporary_copy_comes_after_security_and_before_the_icon_font() {
    use aegis_app::Event::{IconFontMissing, SessionEventsUnavailable, TemporaryCopy};
    let shown = |events: Vec<aegis_app::Event>| {
        let mut settings = Settings::default();
        settings.values.start_minimized = true;
        let h = Harness::with_settings(settings);
        h.ui.ready();
        for event in events {
            h.event(event);
        }
        h.event(aegis_app::Event::ShowMainWindow);
        h.ui.notice().expect("a warning").text
    };
    let temporary = shown(vec![TemporaryCopy]);
    assert!(temporary.contains("Applications"), "{temporary}");
    assert_eq!(shown(vec![TemporaryCopy, IconFontMissing]), temporary);
    assert_eq!(shown(vec![IconFontMissing, TemporaryCopy]), temporary);
    for events in [
        vec![SessionEventsUnavailable, TemporaryCopy],
        vec![TemporaryCopy, SessionEventsUnavailable],
    ] {
        assert_eq!(shown(events), SESSION_WARNING_EN);
    }
}

#[test]
fn another_notice_replaces_the_icon_font_warning() {
    let h = open_standard();
    h.event(aegis_app::Event::IconFontMissing);
    copy(&h, "Bank");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    h.advance(6);
    assert!(h.ui.notice().is_none());
}
