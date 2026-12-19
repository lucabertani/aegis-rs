//! The application settings window, the About screen, the language, and the contract rules
//! about what a GUI without windows is sent (D59).

mod common;

use aegis_app::{Event, Settings};
use aegis_platform::SafariExtensionEvent;
use aegis_ui_api::{
    Action, AppAction, Key, KeyChord, Language, MainAction, Modifiers, RevealTarget, SettingChange,
    SettingsAction, Surface, Theme, TotpOwner,
};
use common::{Harness, per_system, standard_db};

fn open_settings(h: &Harness) {
    h.send(Action::App(AppAction::OpenSettings));
    assert!(h.is_open(Surface::Settings));
}

fn set(h: &Harness, change: SettingChange) {
    h.send(Action::Settings(SettingsAction::Set(change)));
}

fn window(h: &Harness) -> aegis_ui_api::SettingsWindow {
    *h.snapshot().settings.expect("settings window")
}

fn chord(ctrl: bool, alt: bool, shift: bool, key: Key) -> KeyChord {
    KeyChord {
        modifiers: Modifiers {
            ctrl,
            alt,
            shift,
            logo: false,
        },
        key,
    }
}

#[test]
fn the_window_shows_the_defaults_of_the_decisions() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    let w = window(&h);
    assert_eq!(w.values.auto_lock_minutes, 15, "D11");
    assert_eq!(w.values.clipboard_clear_seconds, 15, "D17");
    assert_eq!(w.values.theme, Theme::Dark, "D2");
    assert_eq!(
        w.global_shortcut_text,
        per_system("Ctrl+Shift+Space", "\u{2303}\u{21E7}Space"),
        "D14"
    );
    assert_eq!((w.auto_lock_minutes.min, w.auto_lock_minutes.max), (1, 999));
    assert_eq!(
        (w.clipboard_clear_seconds.min, w.clipboard_clear_seconds.max),
        (5, 999)
    );
    assert!(!w.capturing_shortcut && w.error.is_none());
    // opening it twice changes nothing; the close button closes it
    open_settings(&h);
    h.send(Action::App(AppAction::CloseRequested(Surface::Settings)));
    assert!(!h.is_open(Surface::Settings));
}

#[test]
fn settings_apply_at_once_and_are_reported_for_the_platform_layer() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(&h, SettingChange::StartAtLogin(true));
    set(&h, SettingChange::StartMinimized(true));
    set(&h, SettingChange::CloseMinimizes(true));
    set(&h, SettingChange::MinimizeToTray(true));
    set(&h, SettingChange::AutoLockMinutes(30));
    set(&h, SettingChange::ClipboardClearSeconds(60));
    set(&h, SettingChange::Theme(Theme::Light));
    let w = window(&h);
    assert!(w.values.start_at_login && w.values.start_minimized);
    assert!(w.values.close_minimizes && w.values.minimize_to_tray);
    assert_eq!(
        (w.values.auto_lock_minutes, w.values.clipboard_clear_seconds),
        (30, 60)
    );
    assert_eq!(h.snapshot().appearance.theme, Theme::Light);
    assert_eq!(h.app(|a| a.settings().values), w.values);
    let changes = h.app(|a| a.take_changed_settings());
    assert_eq!(changes.len(), 7);
    assert_eq!(changes[0], SettingChange::StartAtLogin(true));
    assert!(h.app(|a| a.take_changed_settings()).is_empty());
}

#[test]
fn out_of_range_values_and_unusable_shortcuts_are_refused_with_a_message() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    for bad in [
        SettingChange::AutoLockMinutes(0),
        SettingChange::AutoLockMinutes(1000),
        SettingChange::ClipboardClearSeconds(4),
        SettingChange::ClipboardClearSeconds(1000),
    ] {
        set(&h, bad);
        assert!(window(&h).error.is_some(), "{bad:?}");
    }
    assert_eq!(window(&h).values.auto_lock_minutes, 15);
    assert_eq!(window(&h).values.clipboard_clear_seconds, 15);
    // the limits themselves are accepted
    set(&h, SettingChange::AutoLockMinutes(999));
    assert!(window(&h).error.is_none());
    set(&h, SettingChange::ClipboardClearSeconds(5));
    assert!(window(&h).error.is_none());
    assert!(
        h.app(|a| a.take_changed_settings()).len() == 2,
        "refused changes are not reported"
    );

    // a shortcut with no modifier (or only Shift) would be taken every time it is typed
    h.send(Action::Settings(SettingsAction::BeginShortcutCapture));
    assert!(window(&h).capturing_shortcut);
    set(
        &h,
        SettingChange::GlobalShortcut(chord(false, false, true, Key::Char('a'))),
    );
    assert!(window(&h).error.is_some());
    assert!(window(&h).capturing_shortcut, "the recording goes on");
    let chosen = chord(true, true, false, Key::Char('p'));
    set(&h, SettingChange::GlobalShortcut(chosen));
    let w = window(&h);
    assert!(w.error.is_none() && !w.capturing_shortcut);
    assert_eq!(
        w.global_shortcut_text,
        per_system("Ctrl+Alt+P", "\u{2303}\u{2325}P")
    );
    assert_eq!(w.values.global_shortcut, chosen);
    h.send(Action::Settings(SettingsAction::BeginShortcutCapture));
    h.send(Action::Settings(SettingsAction::CancelShortcutCapture));
    assert!(!window(&h).capturing_shortcut);
    assert_eq!(window(&h).values.global_shortcut, chosen);
}

#[test]
fn the_language_changes_every_label_and_message_and_the_database_texts_follow_it() {
    let h = Harness::new();
    h.start();
    let english = h.snapshot().catalog;
    open_settings(&h);
    set(&h, SettingChange::Language(Language::Italian));
    let snapshot = h.snapshot();
    assert_eq!(snapshot.appearance.language, Language::Italian);
    assert_eq!(snapshot.catalog.language(), Language::Italian);
    assert_ne!(snapshot.catalog, english);
    // the open window is part of the new snapshot
    assert!(snapshot.settings.is_some());
    // dynamic texts follow: the same error in the other language
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::Submit {
        password: Some(aegis_ui_api::SecretText::copy_of("x")),
    }));
    let italian_error = h.snapshot().unlock.unwrap().error.unwrap();
    set(&h, SettingChange::Language(Language::English));
    let english_error = h.snapshot().unlock.unwrap().error.unwrap();
    assert_ne!(italian_error, english_error);
    assert_eq!(h.snapshot().catalog, english);
    assert_eq!(h.ui.rejected_updates(), 0);
}

#[test]
fn a_database_created_in_italian_gets_italian_group_names() {
    let mut settings = Settings::default();
    settings.values.language = Language::Italian;
    let h = Harness::with_settings(settings);
    h.start();
    let target = h.dir.join("it.kdbx");
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::StartCreate));
    let form = h.snapshot().unlock.unwrap().create.unwrap();
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::CreateSetCrypto(
        aegis_ui_api::CryptoForm {
            kdf: aegis_ui_api::KdfChoice::AesKdf,
            aes_rounds: 1,
            ..form.crypto
        },
    )));
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::CreateSetPath(
        target.display().to_string(),
    )));
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::CreateSubmit {
        password: Some(aegis_ui_api::SecretText::copy_of("pw")),
        confirmation: Some(aegis_ui_api::SecretText::copy_of("pw")),
    }));
    h.run_jobs();
    assert_eq!(h.snapshot().main.unwrap().groups.nodes[0].name, "Radice");
    let file = aegis_core::vault::VaultFile::open(
        &target,
        aegis_core::vault::Credentials::new().with_password("pw"),
    )
    .unwrap();
    assert_eq!(file.vault().root().name(), "Radice");
}

#[test]
fn the_about_screen_opens_and_closes() {
    let h = Harness::new();
    h.start();
    h.send(Action::App(AppAction::OpenAbout));
    let about = h.snapshot().about.expect("about");
    assert!(!about.version.is_empty());
    h.send(Action::App(AppAction::CloseRequested(Surface::About)));
    assert!(!h.is_open(Surface::About));
}

#[test]
fn a_gui_with_no_windows_is_sent_no_secret_and_no_request_to_raise_anything() {
    let mut settings = Settings::default();
    settings.values.minimize_to_tray = true;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    let bank = h.entry("Bank");
    h.send(Action::Main(MainAction::SelectEntry(Some(bank))));
    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());
    h.send(Action::Reveal(RevealTarget::EntryPassword(bank)));
    h.send(Action::WatchTotp(Some(TotpOwner::Entry(bank))));
    h.advance(3);
    assert_eq!(h.ui.revealed_count(), 0);
    assert_eq!(h.ui.totp_text(TotpOwner::Entry(bank)), None);
    assert!(h.ui.is_released());
    // the app did not even try (the GUI would drop it): nothing was counted as dropped
    assert_eq!(h.ui.dropped_transients(), 0);
    // hiding again while already hidden is harmless
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
}

#[test]
fn user_activity_is_recorded_and_time_alone_locks_nothing_without_a_database() {
    let h = Harness::new();
    h.start();
    let start = h.app(|a| a.last_activity_ms());
    h.clock.advance_secs(42);
    h.ui.activity();
    assert_eq!(h.app(|a| a.last_activity_ms()), start + 42_000);
    // no database is open: there is nothing to lock (the lock itself: tests/inactivity.rs)
    h.advance(100_000);
    assert_eq!(h.app(|a| a.state()), aegis_app::State::NoDatabase);
}

#[test]
fn without_the_extension_for_safari_the_window_says_nothing_of_it() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    assert_eq!(window(&h).safari_extension, None);
    assert!(!h.safari.watching());
    h.event(Event::SafariExtension(SafariExtensionEvent::On));
    assert_eq!(window(&h).safari_extension, None);
}

#[test]
fn the_state_of_the_extension_for_safari_follows_what_safari_says_while_the_window_is_open() {
    let h = Harness::new();
    h.safari.set_included(true);
    h.start();
    // nobody waits for it yet
    h.event(Event::SafariExtension(SafariExtensionEvent::Off));
    assert!(!h.safari.watching());
    let shown = |h: &Harness| window(h).safari_extension.expect("the extension");

    open_settings(&h);
    assert!(h.safari.watching());
    assert_eq!(shown(&h), "Asking Safari\u{2026}");
    for (event, start) in [
        (
            SafariExtensionEvent::Unknown,
            "Safari does not know it yet.",
        ),
        (SafariExtensionEvent::Off, "Off."),
        (SafariExtensionEvent::On, "On."),
    ] {
        h.event(Event::SafariExtension(event));
        assert!(shown(&h).starts_with(start), "{event:?}");
    }
    set(&h, SettingChange::Language(Language::Italian));
    assert!(shown(&h).starts_with("Attiva."), "said in the new language");

    h.send(Action::App(AppAction::CloseRequested(Surface::Settings)));
    assert!(!h.safari.watching());
    // asked again, not remembered: the user may have turned it off meanwhile
    open_settings(&h);
    assert_eq!(shown(&h), "Chiedo a Safari\u{2026}");
}

#[test]
fn the_button_opens_the_settings_of_safari_or_says_where_they_are() {
    let h = Harness::new();
    h.safari.set_included(true);
    h.start();
    open_settings(&h);
    let open = || h.send(Action::Settings(SettingsAction::OpenSafariSettings));
    open();
    assert_eq!(h.safari.settings_opened(), 1);
    assert!(h.snapshot().notice.is_none());
    // Safari refuses later, or cannot be asked at all
    h.event(Event::SafariExtension(
        SafariExtensionEvent::SettingsNotOpened,
    ));
    let notice = h.snapshot().notice.expect("a notice").text;
    assert!(
        notice.contains("Safari > Settings > Extensions"),
        "{notice}"
    );
    h.safari.set_refusing(true);
    open();
    assert_eq!(h.safari.settings_opened(), 1);
    assert_eq!(h.snapshot().notice.expect("a notice").text, notice);
}
