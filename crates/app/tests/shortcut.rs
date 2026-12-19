//! The global shortcut (step 3.2): registered at the start from the settings, changed through the
//! platform first, and what the user is told when the platform refuses.

mod common;

use aegis_app::{AppConfig, Event, State};
use aegis_platform::{Hotkey, HotkeyKey, HotkeyModifiers, PlatformErrorKind};
use aegis_ui_api::{
    Action, AppAction, Key, KeyChord, Modifiers, NoticeKind, SettingChange, SettingsAction, Surface,
};
use common::{FakeLocale, FakeSettingsStore, Harness, per_system, standard_db};

const IN_USE_EN: &str = per_system(
    "The global shortcut is already in use by another program.",
    "The global shortcut is already in use by macOS or by another program.",
);
const IN_USE_IT: &str = per_system(
    "La scorciatoia globale è già in uso da un altro programma.",
    "La scorciatoia globale è già in uso da macOS o da un altro programma.",
);

fn chord(ctrl: bool, alt: bool, shift: bool, logo: bool, key: Key) -> KeyChord {
    KeyChord {
        modifiers: Modifiers {
            ctrl,
            alt,
            shift,
            logo,
        },
        key,
    }
}

fn hotkey(ctrl: bool, alt: bool, shift: bool, win: bool, key: HotkeyKey) -> Hotkey {
    Hotkey {
        modifiers: HotkeyModifiers {
            ctrl,
            alt,
            shift,
            win,
        },
        key,
    }
}

fn default_hotkey() -> Hotkey {
    hotkey(true, false, true, false, HotkeyKey::Space)
}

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

fn italian() -> Harness {
    Harness::with_parts(
        AppConfig::default(),
        FakeSettingsStore::default(),
        FakeLocale::tag("it"),
    )
}

// ---- at the start -----------------------------------------------------------------------------

#[test]
fn at_the_start_the_default_shortcut_is_registered_without_a_notice() {
    let h = Harness::new();
    assert_eq!(h.hotkey.calls(), [default_hotkey()]);
    assert_eq!(h.hotkey.registered(), Some(default_hotkey()));
    h.start();
    assert!(h.snapshot().notice.is_none());
}

#[test]
fn at_the_start_the_stored_shortcut_is_registered() {
    let store =
        FakeSettingsStore::with_text("format_version = 1\nglobal_shortcut = ctrl+alt+win+f9\n");
    let h = Harness::with_parts(AppConfig::default(), store, FakeLocale::default());
    let expected = hotkey(true, true, false, true, HotkeyKey::F(9));
    assert_eq!(
        h.hotkey.calls(),
        [expected],
        "once, and only the stored one"
    );
    assert_eq!(h.hotkey.registered(), Some(expected));
}

#[test]
fn a_registration_failure_at_the_start_is_an_error_notice_and_the_setting_stays() {
    // question 215: provisional behaviour
    let h = Harness::with_failing_hotkey(PlatformErrorKind::AlreadyInUse);
    h.start();
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Error);
    assert_eq!(notice.text, IN_USE_EN);
    assert!(!notice.text.contains("SECRET-PROGRAM"));
    assert_eq!(h.hotkey.registered(), None);
    assert_eq!(
        h.app(|a| a.settings().values.global_shortcut),
        aegis_app::default_shortcut()
    );
    assert_eq!(h.settings.saves(), 0, "nothing is written");
    // the app works without it: the event still opens the popup
    assert_eq!(h.app(|a| a.state()), State::NoDatabase);
}

#[test]
fn a_registration_failure_at_the_start_stays_until_the_user_acts() {
    let h = Harness::with_failing_hotkey(PlatformErrorKind::AlreadyInUse);
    // nothing on screen yet, as in a start in the tray: the notice waits
    h.advance(3600);
    h.start();
    let text = |h: &Harness| h.ui.notice().map(|notice| notice.text);
    assert_eq!(text(&h).as_deref(), Some(IN_USE_EN));
    h.advance(3600);
    assert_eq!(text(&h).as_deref(), Some(IN_USE_EN));
    // a lock nobody asked for does not hide it, what the user does next removes it
    h.event(Event::ScreenLocked);
    assert_eq!(text(&h).as_deref(), Some(IN_USE_EN));
    open_settings(&h);
    assert_eq!(text(&h), None);
}

#[test]
fn a_generic_failure_at_the_start_gives_the_generic_text_with_the_detail() {
    let h = Harness::with_failing_hotkey(PlatformErrorKind::Failed);
    h.start();
    let notice = h.snapshot().notice.expect("a notice");
    assert_eq!(
        notice.text,
        "The global shortcut could not be registered: os error 5"
    );
}

#[test]
fn the_start_failure_is_in_italian_without_the_english_detail() {
    let h = Harness::with_failing_hotkey_and_locale(PlatformErrorKind::Failed, "it");
    h.start();
    assert_eq!(
        h.snapshot().notice.expect("a notice").text,
        "La scorciatoia globale non è stata registrata."
    );
    let h = Harness::with_failing_hotkey_and_locale(PlatformErrorKind::AlreadyInUse, "it");
    h.start();
    assert_eq!(h.snapshot().notice.expect("a notice").text, IN_USE_IT);
}

// ---- changing it ------------------------------------------------------------------------------

#[test]
fn a_change_registers_the_new_combination_first_then_applies_and_saves_it() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    h.send(Action::Settings(SettingsAction::BeginShortcutCapture));
    h.app(|a| a.take_changed_settings());
    let chosen = chord(true, true, false, false, Key::Char('p'));
    set(&h, SettingChange::GlobalShortcut(chosen));
    let expected = hotkey(true, true, false, false, HotkeyKey::Char('p'));
    assert_eq!(h.hotkey.calls(), [default_hotkey(), expected]);
    assert_eq!(h.hotkey.registered(), Some(expected));
    let w = window(&h);
    assert_eq!(w.values.global_shortcut, chosen);
    assert!(w.error.is_none() && !w.capturing_shortcut);
    assert_eq!(
        h.app(|a| a.take_changed_settings()),
        [SettingChange::GlobalShortcut(chosen)]
    );
    assert!(
        h.settings
            .text()
            .expect("file")
            .contains("global_shortcut = ctrl+alt+p"),
        "{:?}",
        h.settings.text()
    );
}

#[test]
fn the_win_key_and_every_other_key_kind_are_converted() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    let cases = [
        (
            chord(false, false, false, true, Key::Enter),
            hotkey(false, false, false, true, HotkeyKey::Enter),
        ),
        (
            chord(true, false, false, false, Key::Escape),
            hotkey(true, false, false, false, HotkeyKey::Escape),
        ),
        (
            chord(true, false, false, false, Key::Tab),
            hotkey(true, false, false, false, HotkeyKey::Tab),
        ),
        (
            chord(true, false, false, false, Key::Backspace),
            hotkey(true, false, false, false, HotkeyKey::Backspace),
        ),
        (
            chord(true, false, false, false, Key::Delete),
            hotkey(true, false, false, false, HotkeyKey::Delete),
        ),
        (
            chord(true, false, false, false, Key::Up),
            hotkey(true, false, false, false, HotkeyKey::Up),
        ),
        (
            chord(true, false, false, false, Key::Down),
            hotkey(true, false, false, false, HotkeyKey::Down),
        ),
        (
            chord(true, false, false, false, Key::Left),
            hotkey(true, false, false, false, HotkeyKey::Left),
        ),
        (
            chord(true, false, false, false, Key::Right),
            hotkey(true, false, false, false, HotkeyKey::Right),
        ),
        (
            chord(true, false, false, false, Key::Home),
            hotkey(true, false, false, false, HotkeyKey::Home),
        ),
        (
            chord(true, false, false, false, Key::End),
            hotkey(true, false, false, false, HotkeyKey::End),
        ),
        (
            chord(true, false, false, false, Key::PageUp),
            hotkey(true, false, false, false, HotkeyKey::PageUp),
        ),
        (
            chord(true, false, false, false, Key::PageDown),
            hotkey(true, false, false, false, HotkeyKey::PageDown),
        ),
        (
            chord(true, false, true, false, Key::F(24)),
            hotkey(true, false, true, false, HotkeyKey::F(24)),
        ),
        (
            chord(true, false, false, false, Key::Char('7')),
            hotkey(true, false, false, false, HotkeyKey::Char('7')),
        ),
    ];
    for (chosen, expected) in cases {
        set(&h, SettingChange::GlobalShortcut(chosen));
        assert_eq!(h.hotkey.registered(), Some(expected), "{chosen:?}");
    }
}

#[test]
fn a_shortcut_taken_by_another_program_changes_nothing_and_says_so() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    h.send(Action::Settings(SettingsAction::BeginShortcutCapture));
    h.app(|a| a.take_changed_settings());
    let saves = h.settings.saves();
    h.hotkey.set_failing(Some(PlatformErrorKind::AlreadyInUse));
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('p'))),
    );
    assert_eq!(h.hotkey.calls().len(), 2, "the platform was asked");
    let w = window(&h);
    assert_eq!(w.error.as_deref(), Some(IN_USE_EN));
    assert!(
        w.capturing_shortcut,
        "the recording stays on, as for a refused shortcut"
    );
    assert_eq!(w.values.global_shortcut, aegis_app::default_shortcut());
    assert_eq!(
        w.global_shortcut_text,
        per_system("Ctrl+Shift+Space", "\u{2303}\u{21E7}Space")
    );
    assert_eq!(
        h.hotkey.registered(),
        Some(default_hotkey()),
        "the old one still works"
    );
    assert!(h.app(|a| a.take_changed_settings()).is_empty());
    assert_eq!(h.settings.saves(), saves, "nothing was written");
    // the next try, with the platform willing, works and clears the error
    h.hotkey.set_failing(None);
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('o'))),
    );
    let w = window(&h);
    assert!(w.error.is_none() && !w.capturing_shortcut);
    assert_eq!(
        h.hotkey.registered(),
        Some(hotkey(true, true, false, false, HotkeyKey::Char('o')))
    );
}

#[test]
fn another_failure_shows_the_generic_text_with_the_detail_and_keeps_the_old_shortcut() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    h.hotkey.set_failing(Some(PlatformErrorKind::Failed));
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('='))),
    );
    let w = window(&h);
    assert_eq!(
        w.error.as_deref(),
        Some("The global shortcut could not be registered: os error 5")
    );
    assert_eq!(w.values.global_shortcut, aegis_app::default_shortcut());
    assert_eq!(h.hotkey.registered(), Some(default_hotkey()));
}

#[test]
fn the_errors_are_in_italian_when_the_language_is_italian() {
    let h = italian();
    h.start();
    open_settings(&h);
    h.hotkey.set_failing(Some(PlatformErrorKind::AlreadyInUse));
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('p'))),
    );
    assert_eq!(window(&h).error.as_deref(), Some(IN_USE_IT));
    h.hotkey.set_failing(Some(PlatformErrorKind::Failed));
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('p'))),
    );
    assert_eq!(
        window(&h).error.as_deref(),
        Some("La scorciatoia globale non è stata registrata.")
    );
}

#[test]
fn a_refused_shortcut_never_reaches_the_platform() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(
        &h,
        SettingChange::GlobalShortcut(chord(false, false, true, false, Key::Char('a'))),
    );
    assert!(window(&h).error.is_some());
    assert_eq!(
        h.hotkey.calls(),
        [default_hotkey()],
        "only the one of the start"
    );
    assert_eq!(h.hotkey.registered(), Some(default_hotkey()));
}

#[test]
fn other_settings_never_touch_the_hotkey_service() {
    let h = Harness::new();
    h.start();
    open_settings(&h);
    set(&h, SettingChange::StartMinimized(true));
    set(&h, SettingChange::AutoLockMinutes(30));
    set(&h, SettingChange::Theme(aegis_ui_api::Theme::Light));
    assert_eq!(h.hotkey.calls(), [default_hotkey()]);
    assert_eq!(h.hotkey.unregisters(), 0);
}

#[test]
fn a_failed_start_registration_can_be_fixed_by_choosing_another_shortcut() {
    let h = Harness::with_failing_hotkey(PlatformErrorKind::AlreadyInUse);
    h.start();
    open_settings(&h);
    h.hotkey.set_failing(None);
    set(
        &h,
        SettingChange::GlobalShortcut(chord(true, true, false, false, Key::Char('p'))),
    );
    assert_eq!(
        h.hotkey.registered(),
        Some(hotkey(true, true, false, false, HotkeyKey::Char('p')))
    );
}

// ---- the press --------------------------------------------------------------------------------

#[test]
fn the_press_still_opens_the_popup_whatever_the_registration_did() {
    let h = Harness::with_failing_hotkey(PlatformErrorKind::AlreadyInUse);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.event(Event::GlobalShortcut {
        active_window_title: None,
    });
    assert!(h.is_open(Surface::QuickSearch));
}
