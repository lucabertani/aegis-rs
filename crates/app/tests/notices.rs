//! Status notices go away by themselves after a fixed time (D60/158), driven by the injected
//! clock; a new notice restarts the time; a released GUI is sent nothing.

mod common;

use aegis_app::{NOTICE_TIMEOUT_SECONDS, Settings, Timer};
use aegis_ui_api::{
    Action, AppAction, Credential, Delivery, MainAction, NoticeKind,
};
use common::{Harness, assert_timers, standard_db};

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
    assert_timers(&h, &[Timer::ClipboardClear, Timer::FilePoll, Timer::NoticeExpiry, Timer::InactivityLock]);

    h.advance_ms(5_900);
    assert!(h.ui.notice().is_some());
    h.advance_ms(100);
    assert!(h.ui.notice().is_none());
    // the snapshot agrees (checked by `advance_ms` too)
    assert!(h.snapshot().notice.is_none());
    assert_timers(&h, &[Timer::ClipboardClear, Timer::FilePoll, Timer::InactivityLock]);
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
    h.send(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);
    h.advance(6);
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_wakeup_is_asked_for_the_expiry() {
    let h = open_standard();
    h.send(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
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
    h.send(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert!(h.ui.notice().is_some());

    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());
    let sent = h.sent_log().len();
    h.advance(7);
    assert_eq!(h.sent_log().len(), sent, "the released GUI was sent something");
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
