//! Revealing, copying, typing and TOTP codes: secrets only on request, only as transients, and
//! with the timers of D17 and D58/144 on a simulated clock.

mod common;

use aegis_app::AppConfig;
use aegis_app::Timer;
use aegis_platform::PlatformErrorKind;
use aegis_ui_api::{
    Action, Credential, Delivery, Language, MainAction, NoticeKind, RevealTarget, SettingChange,
    SettingsAction, TotpOwner,
};
use common::{
    FakeLocale, FakeSettingsStore, Harness, assert_timers, make_db, per_system, standard_db,
};

fn open_standard() -> Harness {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn select(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::SelectEntry(Some(h.entry(title)))));
}

fn deliver(h: &Harness, title: &str, credential: Credential, delivery: Delivery) {
    h.send(Action::Deliver {
        entry: h.entry(title),
        credential,
        delivery,
    });
}

#[test]
fn a_revealed_password_masks_itself_again_after_thirty_seconds() {
    let h = open_standard();
    select(&h, "Bank");
    let target = RevealTarget::EntryPassword(h.entry("Bank"));
    // nothing is sent before the user asks
    assert_eq!(h.ui.revealed_count(), 0);
    assert!(!h.sent_log().contains("bank-secret"));

    h.send(Action::Reveal(target));
    assert_eq!(h.ui.revealed_text(target).as_deref(), Some("bank-secret"));
    h.advance(29);
    assert_eq!(h.ui.revealed_text(target).as_deref(), Some("bank-secret"));
    h.advance(1);
    assert_eq!(h.ui.revealed_text(target), None);
    assert!(
        h.ui.events()
            .contains(&aegis_ui_null::TransientEvent::Concealed(target))
    );

    // asking again starts a new thirty seconds; showing it again later restarts the count
    h.send(Action::Reveal(target));
    h.advance(20);
    h.send(Action::Reveal(target));
    h.advance(20);
    assert!(h.ui.revealed_text(target).is_some(), "the timer restarted");
    h.advance(10);
    assert_eq!(h.ui.revealed_text(target), None);

    // the app asks to be woken when the value must be masked
    h.send(Action::Reveal(target));
    // (the poll of the file, due within 5 s, comes before the 30 s of the reveal)
    assert_timers(
        &h,
        &[Timer::RevealMask, Timer::FilePoll, Timer::InactivityLock],
    );
    let pending = h.app(|a| a.pending_timers());
    assert_eq!(pending[0].1.as_secs(), 30, "{pending:?}");
    h.send(Action::Conceal(target));
    assert_eq!(h.ui.revealed_text(target), None);
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);
}

#[test]
fn protected_fields_reveal_like_the_password_and_changing_entry_masks_them() {
    let h = open_standard();
    select(&h, "Bank");
    let detail = *h.snapshot().main.unwrap().detail.unwrap();
    let pin = detail.fields.iter().find(|f| f.name == "PIN").unwrap().id;
    let pin_target = RevealTarget::EntryField(h.entry("Bank"), pin);
    h.send(Action::Reveal(pin_target));
    assert_eq!(h.ui.revealed_text(pin_target).as_deref(), Some("pin-4821x"));
    h.send(Action::Reveal(RevealTarget::EntryPassword(h.entry("Bank"))));
    assert_eq!(h.ui.revealed_count(), 2);

    // selecting another entry masks everything of the pane
    select(&h, "Shop");
    assert_eq!(h.ui.revealed_count(), 0);
    // a target that does not exist reveals nothing
    h.send(Action::Reveal(RevealTarget::EntryPassword(
        aegis_ui_api::EntryId::from_bytes([3; 16]),
    )));
    assert_eq!(h.ui.revealed_count(), 0);
}

#[test]
fn a_resync_keeps_revealed_values_and_only_release_lock_and_conceal_remove_them() {
    let h = open_standard();
    select(&h, "Bank");
    let target = RevealTarget::EntryPassword(h.entry("Bank"));
    h.send(Action::Reveal(target));
    h.send(Action::App(aegis_ui_api::AppAction::OpenSettings));
    // changing the language sends a whole new snapshot, without a release (D59)
    h.send(Action::Settings(SettingsAction::Set(
        SettingChange::Language(Language::Italian),
    )));
    assert_eq!(h.ui.release_count(), 0);
    assert_eq!(h.snapshot().catalog.language(), Language::Italian);
    assert_eq!(h.ui.revealed_text(target).as_deref(), Some("bank-secret"));
    // and the timer is still running
    h.advance(30);
    assert_eq!(h.ui.revealed_text(target), None);

    // locking removes them at once
    h.send(Action::Reveal(target));
    h.send(Action::App(aegis_ui_api::AppAction::Lock));
    assert_eq!(h.ui.revealed_count(), 0);
}

#[test]
fn copying_clears_the_clipboard_after_the_configured_time_but_not_what_the_user_copied_since() {
    let h = open_standard();
    deliver(&h, "Bank", Credential::Password, Delivery::Copy);
    assert_eq!(
        h.clipboard.content(),
        Some(("bank-secret".to_owned(), true))
    );
    let notice = h.ui.notice().expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Success);
    assert!(notice.text.contains("15"), "{}", notice.text);
    // the value went app -> clipboard: it is nowhere in what the GUI was sent
    assert!(!h.sent_log().contains("bank-secret"));

    h.advance(14);
    assert_eq!(h.clipboard.text().as_deref(), Some("bank-secret"));
    assert_eq!(h.clipboard.clears(), 0);
    h.advance(1);
    assert_eq!(h.clipboard.content(), None);
    assert_eq!(h.clipboard.clears(), 1);
    // nothing more is pending but the file poll and the "cleared" notice
    assert_timers(
        &h,
        &[Timer::FilePoll, Timer::NoticeExpiry, Timer::InactivityLock],
    );
    h.advance(6);
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);

    // the user copies something else in between: the clear leaves it alone
    deliver(&h, "Bank", Credential::Password, Delivery::Copy);
    h.clipboard.user_copies("my own text");
    h.advance(15);
    assert_eq!(h.clipboard.text().as_deref(), Some("my own text"));
}

#[test]
fn the_clearing_time_is_a_setting_and_a_new_copy_restarts_it() {
    let h = open_standard();
    h.send(Action::App(aegis_ui_api::AppAction::OpenSettings));
    h.send(Action::Settings(SettingsAction::Set(
        SettingChange::ClipboardClearSeconds(5),
    )));
    deliver(&h, "Bank", Credential::Password, Delivery::Copy);
    h.advance(3);
    deliver(&h, "Shop", Credential::Password, Delivery::Copy);
    h.advance(3);
    assert_eq!(h.clipboard.text().as_deref(), Some("shop-secret"));
    h.advance(2);
    assert_eq!(h.clipboard.content(), None);
    assert_eq!(h.clipboard.clears(), 1, "one clear for the two copies");
}

#[test]
fn locking_clears_the_clipboard_at_once() {
    let h = open_standard();
    deliver(&h, "Bank", Credential::Password, Delivery::Copy);
    h.send(Action::App(aegis_ui_api::AppAction::Lock));
    assert_eq!(h.clipboard.content(), None);
    // locked: no file to poll, no notice, no clipboard timer
    assert_timers(&h, &[]);
}

#[test]
fn every_kind_of_value_can_be_copied_and_only_secrets_are_marked_sensitive() {
    let h = open_standard();
    h.clock.set_unix(59);
    deliver(&h, "Bank", Credential::Username, Delivery::Copy);
    deliver(&h, "Bank", Credential::Url, Delivery::Copy);
    deliver(&h, "Bank", Credential::Totp, Delivery::Copy);
    select(&h, "Bank");
    let detail = *h.snapshot().main.unwrap().detail.unwrap();
    let pin = detail.fields.iter().find(|f| f.name == "PIN").unwrap().id;
    let account = detail
        .fields
        .iter()
        .find(|f| f.name == "Account")
        .unwrap()
        .id;
    deliver(&h, "Bank", Credential::Field(pin), Delivery::Copy);
    deliver(&h, "Bank", Credential::Field(account), Delivery::Copy);
    assert_eq!(
        h.clipboard.copies(),
        [
            ("alice".to_owned(), false),
            ("https://bank.example.com/login".to_owned(), false),
            ("287082".to_owned(), true),
            ("pin-4821x".to_owned(), true),
            ("AC-1".to_owned(), false),
        ]
    );
}

#[test]
fn nothing_is_copied_when_the_value_is_empty_or_missing_and_a_failing_clipboard_is_reported() {
    let h = Harness::new();
    let path = make_db(&h.dir, "bare.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &aegis_core::vault::EntryFields::new().title("Bare"))
            .unwrap();
    });
    h.open(&path);
    deliver(&h, "Bare", Credential::Password, Delivery::Copy);
    assert!(h.clipboard.copies().is_empty());
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    deliver(&h, "Bare", Credential::Totp, Delivery::Copy);
    assert!(h.clipboard.copies().is_empty());
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    deliver(&h, "Bare", Credential::Username, Delivery::Type);
    assert!(h.autotype.typed().is_empty());

    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.send(Action::App(aegis_ui_api::AppAction::Lock));
    h.unlock(&path, common::PASSWORD);
    h.clipboard.set_failing(true);
    deliver(&h, "Bank", Credential::Password, Delivery::Copy);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Error);
    // no clearing was scheduled for a copy that did not happen: only the error notice waits
    assert_timers(
        &h,
        &[Timer::FilePoll, Timer::NoticeExpiry, Timer::InactivityLock],
    );
    h.advance(6);
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);
}

#[test]
fn typing_goes_to_the_auto_type_service_never_to_the_gui() {
    let h = open_standard();
    deliver(&h, "Bank", Credential::Username, Delivery::Type);
    deliver(&h, "Bank", Credential::Password, Delivery::Type);
    assert_eq!(h.autotype.typed(), ["alice", "bank-secret"]);
    assert!(!h.sent_log().contains("bank-secret"));
    assert!(h.clipboard.copies().is_empty());
}

/// What the user is told when auto-type fails with each of the dedicated kinds, in both languages.
const TYPE_FAILURES: [(PlatformErrorKind, &str, &str); 3] = [
    (
        PlatformErrorKind::NoTarget,
        "There is no window to type into: the target window is no longer in the foreground.",
        "Non c'\u{e8} una finestra in cui digitare: la finestra di destinazione non \u{e8} pi\u{f9} in primo piano.",
    ),
    (
        PlatformErrorKind::KeysHeld,
        per_system(
            "Typing cancelled: release the Ctrl, Shift, Alt and Win keys and try again.",
            "Typing cancelled: release the \u{2318}, \u{2303}, \u{2325} and \u{21E7} keys and try again.",
        ),
        per_system(
            "Digitazione annullata: rilascia i tasti Ctrl, Shift, Alt e Win e riprova.",
            "Digitazione annullata: rilascia i tasti \u{2318}, \u{2303}, \u{2325} e \u{21E7} e riprova.",
        ),
    ),
    (
        PlatformErrorKind::TargetElevated,
        per_system(
            "Cannot type into a window that was started as administrator.",
            "macOS does not let Aegis type into this window. Allow it in System Settings > Privacy & Security > System & App Protection Override, then try again.",
        ),
        per_system(
            "Non \u{e8} possibile digitare in una finestra avviata come amministratore.",
            "macOS non consente ad Aegis di digitare in questa finestra. Consentilo in Impostazioni di Sistema > Privacy e sicurezza > Ignora protezioni di sistema e app, poi riprova.",
        ),
    ),
];

#[test]
fn each_auto_type_failure_has_its_own_message_and_nothing_is_reported_as_typed() {
    for (kind, english, _) in TYPE_FAILURES {
        let h = open_standard();
        h.autotype.set_failing(Some(kind));
        deliver(&h, "Bank", Credential::Password, Delivery::Type);
        let notice = h.snapshot().notice.expect("a notice");
        assert_eq!(notice.kind, NoticeKind::Error, "{kind:?}");
        assert_eq!(notice.text, english, "{kind:?}");
        assert!(h.autotype.typed().is_empty(), "{kind:?}");
        assert!(!h.sent_log().contains("bank-secret"));
        assert!(!notice.text.contains("technical detail"));
    }
}

#[test]
fn the_auto_type_failure_messages_are_in_italian() {
    for (kind, _, italian) in TYPE_FAILURES {
        let h = Harness::with_parts(
            AppConfig::default(),
            FakeSettingsStore::default(),
            FakeLocale::tag("it"),
        );
        let (path, _) = standard_db(&h.dir, "std.kdbx");
        h.open(&path);
        h.autotype.set_failing(Some(kind));
        deliver(&h, "Bank", Credential::Password, Delivery::Type);
        let notice = h.snapshot().notice.expect("a notice");
        assert_eq!(notice.text, italian, "{kind:?}");
        assert!(h.autotype.typed().is_empty(), "{kind:?}");
    }
}

/// Auto-type without the permission of the system, which the user gives in its settings: a dialog
/// that stays, not a notice that goes away after a few seconds.
#[test]
fn without_the_permission_to_type_a_dialog_stays_and_its_button_opens_the_settings() {
    let h = open_standard();
    h.autotype
        .set_failing(Some(PlatformErrorKind::PermissionNeeded));
    deliver(&h, "Bank", Credential::Password, Delivery::Type);
    assert!(h.autotype.typed().is_empty());
    assert!(h.snapshot().notice.is_none());
    h.advance(3600 / 6);
    let dialog = h.ui.top_dialog().expect("the dialog is still there");
    assert_eq!(dialog.title, "Aegis needs your permission to type");
    assert!(
        dialog.message.contains("press + under the list"),
        "{}",
        dialog.message
    );
    assert_eq!(dialog.choices[0].label, "Open System Settings");
    assert_eq!(dialog.default_choice, Some(dialog.choices[0].id));
    assert_eq!(dialog.cancel_choice, Some(dialog.choices[1].id));
    assert!(!h.sent_log().contains("bank-secret"));
    assert!(!h.sent_log().contains("technical detail"));

    // trying again does not pile up a second one
    deliver(&h, "Bank", Credential::Username, Delivery::Type);
    assert_eq!(h.ui.top_dialog().map(|d| d.id), Some(dialog.id));
    assert_eq!(h.autotype.settings_asked(), 0, "only the button opens them");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: dialog.choices[0].id,
    });
    assert_eq!(h.autotype.settings_asked(), 1);
    assert!(h.ui.top_dialog().is_none());

    // allowed: it types, and says so as always
    h.autotype.set_failing(None);
    deliver(&h, "Bank", Credential::Username, Delivery::Type);
    assert_eq!(h.autotype.typed(), ["alice"]);
    assert!(h.ui.top_dialog().is_none());
}

#[test]
fn the_dialog_of_the_permission_can_be_left_and_says_where_to_go_if_the_settings_do_not_open() {
    let h = open_standard();
    h.autotype
        .set_failing(Some(PlatformErrorKind::PermissionNeeded));
    deliver(&h, "Bank", Credential::Password, Delivery::Type);
    let dialog = h.ui.top_dialog().expect("the dialog");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: dialog.choices[1].id,
    });
    assert!(h.ui.top_dialog().is_none());
    assert_eq!(h.autotype.settings_asked(), 0);

    h.autotype.set_settings_failing(true);
    deliver(&h, "Bank", Credential::Password, Delivery::Type);
    let dialog = h.ui.top_dialog().expect("the dialog again");
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: dialog.choices[0].id,
    });
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Error);
    assert!(!notice.text.contains("technical detail"));
}

#[test]
fn a_generic_auto_type_failure_keeps_the_technical_detail_in_english() {
    let h = open_standard();
    h.autotype.set_failing(Some(PlatformErrorKind::Failed));
    deliver(&h, "Bank", Credential::Password, Delivery::Type);
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(notice.text, "It could not be sent: technical detail");
    assert!(h.autotype.typed().is_empty());
}

#[test]
fn a_totp_code_arrives_only_after_a_click_and_is_refreshed_every_second_until_hidden() {
    let h = open_standard();
    h.clock.set_unix(59);
    select(&h, "Bank");
    let owner = TotpOwner::Entry(h.entry("Bank"));
    // selecting does not show the code (D58/141)
    assert_eq!(h.ui.totp_text(owner), None);

    h.send(Action::WatchTotp(Some(owner)));
    assert_eq!(h.ui.totp_text(owner).as_deref(), Some("287082"));
    assert_eq!(h.ui.totp_countdown(owner), Some((1, 30)));
    assert!(!h.sent_log().contains("287082"));
    let wake = h.app(|a| a.next_wakeup()).expect("a refresh is due");
    assert!(wake.as_millis() <= 1000);

    // the same second again: no new code needed
    h.advance_ms(400);
    assert_eq!(h.ui.totp_text(owner).as_deref(), Some("287082"));
    // the next second: the code of the next period (RFC 6238, T=60 is a new counter)
    h.advance_ms(700);
    let next = h.ui.totp_text(owner).expect("still shown");
    assert_ne!(next, "287082");
    assert_eq!(h.ui.totp_countdown(owner), Some((30, 30)));
    h.advance(10);
    assert_eq!(h.ui.totp_countdown(owner), Some((20, 30)));

    h.send(Action::WatchTotp(None));
    assert_eq!(h.ui.totp_text(owner), None);
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);
}

#[test]
fn a_totp_code_stops_when_the_selection_changes_and_an_entry_without_totp_says_so() {
    let h = open_standard();
    select(&h, "Bank");
    let owner = TotpOwner::Entry(h.entry("Bank"));
    h.send(Action::WatchTotp(Some(owner)));
    assert!(h.ui.totp_text(owner).is_some());
    select(&h, "Shop");
    assert_eq!(h.ui.totp_text(owner), None);

    let shop = TotpOwner::Entry(h.entry("Shop"));
    h.send(Action::WatchTotp(Some(shop)));
    assert_eq!(h.ui.totp_text(shop), None);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
}

#[test]
fn totp_codes_are_dropped_by_the_gui_after_a_lock() {
    let h = open_standard();
    select(&h, "Bank");
    let owner = TotpOwner::Entry(h.entry("Bank"));
    h.send(Action::WatchTotp(Some(owner)));
    h.send(Action::App(aegis_ui_api::AppAction::Lock));
    assert_eq!(h.ui.totp_text(owner), None);
    h.advance(5);
    assert_eq!(h.ui.totp_text(owner), None, "nothing is sent while locked");
}
