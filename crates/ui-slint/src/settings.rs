//! What the settings window and the About screen show and send, as plain Rust.
//!
//! Nothing here touches a window. The state of `ui-api` ([`SettingsWindow`], [`AboutScreen`]) is turned
//! into the small values the markup draws ([`SettingsView`]), and what the user does in the markup
//! (a switch, a number, a choice, a key while a shortcut is being recorded) is turned into the
//! [`Action`]s of the contract, so that every rule of the two screens is tested without a window.
//! The GUI decides nothing: a change is sent as it is (the app applies it at once, D58/142, and
//! refuses what is out of range) and what comes back is what is drawn.
//!
//! # Keys
//!
//! | where                    | key                    | what                                          |
//! |--------------------------|------------------------|-----------------------------------------------|
//! | main window              | `Ctrl+,` (`Command+,` on macOS) | open the settings                    |
//! | settings                 | `Tab`, `Shift+Tab`   | next / previous control, in the order drawn   |
//! |                          | `Space`, `Enter`     | switch a setting, open a list, press a button |
//! |                          | `Up`, `Down`         | change a number or a choice                   |
//! |                          | `Esc`                | close the settings                            |
//! | recording the shortcut   | a key with `Ctrl`, `Alt` or `Win` (Control, Option or Command) | the new shortcut (every key goes to the recording) |
//! |                          | `Esc`                | stop recording, the shortcut stays            |
//! | About                    | `Esc`, `Enter`       | close it (back to the settings)               |
//!
//! While a shortcut is recorded the GUI refuses the keys that have no fixed key code (D68/216):
//! only letters, digits, the named keys (`Space`, `Enter`, the arrows, `Home`…) and `F1` to `F24`
//! make a shortcut. Any other character depends on the keyboard layout, and Windows would refuse
//! it with a generic error. Whether the shortcut has a modifier is the app's rule.

use aegis_ui_api::{
    Action, AppAction, ApprovedBrowser, Bounds, KeyChord, Language, Modifiers, SettingChange,
    SettingsAction, SettingsWindow, Surface, System, Theme,
};
use slint::platform::Key as SlintKey;

use aegis_ui_api::Key;

use crate::keys::physical_modifiers;

/// The themes in the order of the list the window shows.
pub(crate) const THEMES: [Theme; 2] = [Theme::Dark, Theme::Light];

/// The languages in the order of the list the window shows.
pub(crate) const LANGUAGES: [Language; 2] = [Language::Italian, Language::English];

/// A number box of the window, as the markup numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NumberBox {
    AutoLock,
    ClipboardClear,
}

impl NumberBox {
    pub(crate) fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::AutoLock),
            1 => Some(Self::ClipboardClear),
            _ => None,
        }
    }
}

/// What the markup draws of the settings window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SettingsView {
    pub start_at_login: bool,
    pub start_minimized: bool,
    pub close_minimizes: bool,
    pub minimize_to_tray: bool,
    pub save_automatically: bool,
    pub key_custody: bool,
    pub hello_unlock: bool,
    pub auto_lock: i32,
    pub auto_lock_bounds: (i32, i32),
    pub clipboard_clear: i32,
    pub clipboard_bounds: (i32, i32),
    pub theme_index: i32,
    pub language_index: i32,
    pub shortcut_text: String,
    pub capturing: bool,
    pub approved_browsers: Vec<ApprovedBrowser>,
    /// The state of the extension for Safari; empty: there is none.
    pub safari: String,
    /// Why the last change was refused; empty: nothing to say.
    pub error: String,
}

fn to_i32(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn bounds(bounds: Bounds) -> (i32, i32) {
    (to_i32(bounds.min), to_i32(bounds.max))
}

/// The position of a theme in [`THEMES`].
pub(crate) fn theme_index(theme: Theme) -> i32 {
    THEMES
        .iter()
        .position(|t| *t == theme)
        .and_then(|p| i32::try_from(p).ok())
        .unwrap_or(0)
}

/// The position of a language in [`LANGUAGES`].
pub(crate) fn language_index(language: Language) -> i32 {
    LANGUAGES
        .iter()
        .position(|l| *l == language)
        .and_then(|p| i32::try_from(p).ok())
        .unwrap_or(0)
}

/// Whether the settings offer "minimize to the tray". Not on macOS: there a minimized window is
/// never in the Dock, only in the menu bar (M2.13 of `PLAN-MACOS.md`).
pub(crate) fn minimize_choice(system: System) -> bool {
    match system {
        System::Windows => true,
        System::MacOs => false,
    }
}

/// The window of the state, as the markup draws it.
pub(crate) fn settings_view(window: &SettingsWindow) -> SettingsView {
    let values = &window.values;
    SettingsView {
        start_at_login: values.start_at_login,
        start_minimized: values.start_minimized,
        close_minimizes: values.close_minimizes,
        minimize_to_tray: values.minimize_to_tray,
        save_automatically: values.save_automatically,
        key_custody: values.key_custody,
        hello_unlock: values.hello_unlock,
        auto_lock: to_i32(u64::from(values.auto_lock_minutes)),
        auto_lock_bounds: bounds(window.auto_lock_minutes),
        clipboard_clear: to_i32(u64::from(values.clipboard_clear_seconds)),
        clipboard_bounds: bounds(window.clipboard_clear_seconds),
        theme_index: theme_index(values.theme),
        language_index: language_index(values.language),
        shortcut_text: window.global_shortcut_text.clone(),
        capturing: window.capturing_shortcut,
        approved_browsers: window.approved_browsers.clone(),
        safari: window.safari_extension.clone().unwrap_or_default(),
        error: window.error.clone().unwrap_or_default(),
    }
}

fn set(change: SettingChange) -> Action {
    Action::Settings(SettingsAction::Set(change))
}

/// A switch was flipped. The codes are the markup's: 0 start at login, 1 start minimized, 2 close
/// minimizes, 3 minimize to the tray, 4 save automatically, 5 key custody, 6 Windows Hello.
pub(crate) fn bool_changed(code: i32, on: bool) -> Option<Action> {
    Some(set(match code {
        0 => SettingChange::StartAtLogin(on),
        1 => SettingChange::StartMinimized(on),
        2 => SettingChange::CloseMinimizes(on),
        3 => SettingChange::MinimizeToTray(on),
        4 => SettingChange::SaveAutomatically(on),
        5 => SettingChange::KeyCustody(on),
        6 => SettingChange::HelloUnlock(on),
        _ => return None,
    }))
}

/// A number box changed (its value is already inside the bounds the app gave). A value that
/// cannot be a count is not sent.
pub(crate) fn number_changed(code: i32, value: i32) -> Option<Action> {
    let value = u32::try_from(value).ok()?;
    Some(set(match NumberBox::from_code(code)? {
        NumberBox::AutoLock => SettingChange::AutoLockMinutes(value),
        NumberBox::ClipboardClear => SettingChange::ClipboardClearSeconds(value),
    }))
}

/// A list was changed: 0 the theme, 1 the language, and the position chosen.
pub(crate) fn choice_changed(code: i32, index: i32) -> Option<Action> {
    let index = usize::try_from(index).ok()?;
    match code {
        0 => THEMES.get(index).map(|t| set(SettingChange::Theme(*t))),
        1 => LANGUAGES
            .get(index)
            .map(|l| set(SettingChange::Language(*l))),
        _ => None,
    }
}

/// The settings window (or its About screen) asked to be closed.
pub(crate) fn close(surface: Surface) -> Action {
    Action::App(AppAction::CloseRequested(surface))
}

/// The button of the main window, and its key.
pub(crate) fn open() -> Action {
    Action::App(AppAction::OpenSettings)
}

/// The About button of the settings window.
pub(crate) fn open_about() -> Action {
    Action::App(AppAction::OpenAbout)
}

/// The button that opens Safari's settings.
pub(crate) fn open_safari_settings() -> Action {
    Action::Settings(SettingsAction::OpenSafariSettings)
}

/// The Remove button on an approved browser row.
pub(crate) fn remove_browser(id: String) -> Action {
    Action::Settings(SettingsAction::RemoveBrowser(id))
}

/// What the recording of a shortcut does with a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Capture {
    /// Not a key to act on (a modifier alone, a control code): keep recording.
    Ignore,
    /// Escape: stop recording.
    Cancel,
    /// A key with no fixed code (D68/216): refused, keep recording and say what is accepted.
    Rejected,
    /// A shortcut; the app decides whether it is acceptable.
    Chord(KeyChord),
}

/// The Slint codes of the function keys, F1 to F24.
const FUNCTION_KEYS: [SlintKey; 24] = [
    SlintKey::F1,
    SlintKey::F2,
    SlintKey::F3,
    SlintKey::F4,
    SlintKey::F5,
    SlintKey::F6,
    SlintKey::F7,
    SlintKey::F8,
    SlintKey::F9,
    SlintKey::F10,
    SlintKey::F11,
    SlintKey::F12,
    SlintKey::F13,
    SlintKey::F14,
    SlintKey::F15,
    SlintKey::F16,
    SlintKey::F17,
    SlintKey::F18,
    SlintKey::F19,
    SlintKey::F20,
    SlintKey::F21,
    SlintKey::F22,
    SlintKey::F23,
    SlintKey::F24,
];

/// The named key a Slint key text stands for, with whether Shift is implied.
fn named_key(c: char) -> Option<(Key, bool)> {
    let named = [
        (SlintKey::Return, Key::Enter),
        (SlintKey::Escape, Key::Escape),
        (SlintKey::Tab, Key::Tab),
        (SlintKey::Backspace, Key::Backspace),
        (SlintKey::Delete, Key::Delete),
        (SlintKey::UpArrow, Key::Up),
        (SlintKey::DownArrow, Key::Down),
        (SlintKey::LeftArrow, Key::Left),
        (SlintKey::RightArrow, Key::Right),
        (SlintKey::Home, Key::Home),
        (SlintKey::End, Key::End),
        (SlintKey::PageUp, Key::PageUp),
        (SlintKey::PageDown, Key::PageDown),
    ];
    if let Some((_, key)) = named.iter().find(|(slint, _)| char::from(*slint) == c) {
        return Some((*key, false));
    }
    // Shift+Tab arrives as its own code
    if c == char::from(SlintKey::Backtab) {
        return Some((Key::Tab, true));
    }
    if c == ' ' {
        return Some((Key::Space, false));
    }
    FUNCTION_KEYS
        .iter()
        .position(|slint| char::from(*slint) == c)
        .and_then(|n| u8::try_from(n + 1).ok())
        .map(|n| (Key::F(n), false))
}

/// The text of a key for [`capture_key`]: the character written on the key when it is known
/// (`bare`), otherwise what Slint says of it. Only a printable character is ever replaced: the
/// named keys and the modifiers alone have a code of Slint.
pub(crate) fn recorded_text(text: &str, bare: Option<char>) -> String {
    match bare {
        Some(c) if !c.is_control() => c.to_string(),
        _ => text.to_owned(),
    }
}

/// A key pressed while a shortcut is being recorded: the text of Slint's key event and its modifier
/// flags as Slint gives them on `system`. The chord holds the physical keys
/// ([`physical_modifiers`]): what is recorded is what is registered.
pub(crate) fn capture_key(
    system: System,
    text: &str,
    control: bool,
    shift: bool,
    alt: bool,
    meta: bool,
) -> Capture {
    let mut chars = text.chars();
    let (Some(c), None) = (chars.next(), chars.next()) else {
        return Capture::Ignore;
    };
    let held = physical_modifiers(system, control, shift, alt, meta);
    let modifiers = |extra_shift: bool| Modifiers {
        shift: held.shift || extra_shift,
        ..held
    };
    if let Some((key, extra_shift)) = named_key(c) {
        if key == Key::Escape {
            return Capture::Cancel;
        }
        return Capture::Chord(KeyChord {
            modifiers: modifiers(extra_shift),
            key,
        });
    }
    // a modifier alone (Slint gives Control the code of Ctrl+Q, so a control character is never
    // read as a letter here), or another code, or another code Slint gives to keys it names and the window does not use
    if c.is_control() || ('\u{e000}'..='\u{f8ff}').contains(&c) {
        return Capture::Ignore;
    }
    let c = c.to_ascii_lowercase();
    if c.is_ascii_lowercase() || c.is_ascii_digit() {
        Capture::Chord(KeyChord {
            modifiers: modifiers(false),
            key: Key::Char(c),
        })
    } else {
        Capture::Rejected
    }
}

/// The action for a recorded chord.
pub(crate) fn chord_action(chord: KeyChord) -> Action {
    set(SettingChange::GlobalShortcut(chord))
}

/// Start recording a shortcut.
pub(crate) fn begin_capture() -> Action {
    Action::Settings(SettingsAction::BeginShortcutCapture)
}

/// Stop recording.
pub(crate) fn cancel_capture() -> Action {
    Action::Settings(SettingsAction::CancelShortcutCapture)
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::SettingsValues;

    use super::*;

    fn chord(ctrl: bool, shift: bool, alt: bool, key: Key) -> Capture {
        Capture::Chord(KeyChord {
            modifiers: Modifiers {
                ctrl,
                alt,
                shift,
                logo: false,
            },
            key,
        })
    }

    /// The recording on Windows, where the flags of Slint are the physical keys.
    fn capture_key(text: &str, ctrl: bool, shift: bool, alt: bool, logo: bool) -> Capture {
        super::capture_key(System::Windows, text, ctrl, shift, alt, logo)
    }

    fn text(key: SlintKey) -> String {
        char::from(key).to_string()
    }

    #[test]
    fn on_macos_option_with_a_letter_records_the_letter_on_the_key() {
        let record = |text: &str, bare: Option<char>| {
            super::capture_key(
                System::MacOs,
                &recorded_text(text, bare),
                false,
                false,
                true,
                false,
            )
        };
        // ⌥K is the character ˚, and alone it would be refused
        assert_eq!(record("\u{2da}", None), Capture::Rejected);
        assert_eq!(
            record("\u{2da}", Some('k')),
            chord(false, false, true, Key::Char('k'))
        );
        // a key with a name has no character on it
        assert_eq!(record(" ", None), chord(false, false, true, Key::Space));
        // nor does a key outside the letters and the digits become one
        assert_eq!(record("\u{2264}", Some(',')), Capture::Rejected);
    }

    #[test]
    fn letters_and_digits_make_a_shortcut() {
        assert_eq!(
            capture_key("k", true, false, false, false),
            chord(true, false, false, Key::Char('k'))
        );
        // Shift gives the capital: the key is the same
        assert_eq!(
            capture_key("K", true, true, false, false),
            chord(true, true, false, Key::Char('k'))
        );
        assert_eq!(
            capture_key("7", false, false, true, false),
            chord(false, false, true, Key::Char('7'))
        );
    }

    #[test]
    fn named_keys_and_function_keys_make_a_shortcut() {
        assert_eq!(
            capture_key(" ", true, true, false, false),
            chord(true, true, false, Key::Space)
        );
        assert_eq!(
            capture_key(&text(SlintKey::UpArrow), false, false, true, false),
            chord(false, false, true, Key::Up)
        );
        assert_eq!(
            capture_key(&text(SlintKey::Return), true, false, false, false),
            chord(true, false, false, Key::Enter)
        );
        assert_eq!(
            capture_key(&text(SlintKey::F1), true, false, false, false),
            chord(true, false, false, Key::F(1))
        );
        assert_eq!(
            capture_key(&text(SlintKey::F24), true, false, false, false),
            chord(true, false, false, Key::F(24))
        );
        // Shift+Tab arrives as its own code
        assert_eq!(
            capture_key(&text(SlintKey::Backtab), true, false, false, false),
            chord(true, true, false, Key::Tab)
        );
    }

    #[test]
    fn keys_without_a_fixed_code_are_refused() {
        // punctuation and letters outside a to z depend on the layout (D68/216)
        for c in [",", ";", "-", "[", "\u{e8}", "\u{e0}", "!", "\u{20ac}"] {
            assert_eq!(
                capture_key(c, true, false, false, false),
                Capture::Rejected,
                "{c}"
            );
        }
    }

    #[test]
    fn escape_stops_the_recording_and_a_modifier_alone_is_ignored() {
        assert_eq!(
            capture_key(&text(SlintKey::Escape), false, false, false, false),
            Capture::Cancel
        );
        assert_eq!(
            capture_key(&text(SlintKey::Escape), true, false, false, false),
            Capture::Cancel
        );
        for key in [
            SlintKey::Control,
            SlintKey::Shift,
            SlintKey::Alt,
            SlintKey::Meta,
            SlintKey::CapsLock,
        ] {
            assert_eq!(
                capture_key(&text(key), true, false, false, false),
                Capture::Ignore,
                "{key:?}"
            );
        }
        assert_eq!(capture_key("", true, false, false, false), Capture::Ignore);
        assert_eq!(
            capture_key("ab", true, false, false, false),
            Capture::Ignore
        );
    }

    #[test]
    fn on_macos_the_recorded_chord_holds_the_physical_keys() {
        let recorded = |control: bool, shift: bool, alt: bool, meta: bool| {
            super::capture_key(System::MacOs, " ", control, shift, alt, meta)
        };
        // Control+Shift+Space: Slint says meta for Control
        assert_eq!(
            recorded(false, true, false, true),
            chord(true, true, false, Key::Space)
        );
        // Option+Command+Space: Slint says control for Command
        assert_eq!(
            recorded(true, false, true, false),
            Capture::Chord(KeyChord {
                modifiers: Modifiers {
                    ctrl: false,
                    alt: true,
                    shift: false,
                    logo: true
                },
                key: Key::Space
            })
        );
    }

    #[test]
    fn the_windows_key_is_part_of_the_chord() {
        assert_eq!(
            capture_key("q", false, false, false, true),
            Capture::Chord(KeyChord {
                modifiers: Modifiers {
                    ctrl: false,
                    alt: false,
                    shift: false,
                    logo: true
                },
                key: Key::Char('q')
            })
        );
    }

    #[test]
    fn a_switch_sends_its_own_setting() {
        let cases = [
            (0, SettingChange::StartAtLogin(true)),
            (1, SettingChange::StartMinimized(true)),
            (2, SettingChange::CloseMinimizes(true)),
            (3, SettingChange::MinimizeToTray(true)),
            (4, SettingChange::SaveAutomatically(true)),
            (5, SettingChange::KeyCustody(true)),
            (6, SettingChange::HelloUnlock(true)),
        ];
        for (code, expected) in cases {
            match bool_changed(code, true) {
                Some(Action::Settings(SettingsAction::Set(change))) => {
                    assert_eq!(change, expected)
                }
                other => panic!("{code}: {other:?}"),
            }
        }
        assert!(bool_changed(7, true).is_none());
        assert!(bool_changed(-1, true).is_none());
    }

    #[test]
    fn numbers_are_sent_as_counts() {
        assert!(matches!(
            number_changed(0, 25),
            Some(Action::Settings(SettingsAction::Set(
                SettingChange::AutoLockMinutes(25)
            )))
        ));
        assert!(matches!(
            number_changed(1, 30),
            Some(Action::Settings(SettingsAction::Set(
                SettingChange::ClipboardClearSeconds(30)
            )))
        ));
        assert!(number_changed(0, -1).is_none());
        assert!(number_changed(2, 5).is_none());
    }

    #[test]
    fn minimizing_to_the_tray_is_a_choice_only_on_windows() {
        assert!(minimize_choice(System::Windows));
        assert!(!minimize_choice(System::MacOs));
    }

    #[test]
    fn a_choice_sends_the_theme_or_the_language() {
        assert!(matches!(
            choice_changed(0, 1),
            Some(Action::Settings(SettingsAction::Set(SettingChange::Theme(
                Theme::Light
            ))))
        ));
        assert!(matches!(
            choice_changed(1, 1),
            Some(Action::Settings(SettingsAction::Set(
                SettingChange::Language(Language::English)
            )))
        ));
        assert!(choice_changed(0, 2).is_none());
        assert!(choice_changed(1, -1).is_none());
        assert!(choice_changed(2, 0).is_none());
    }

    #[test]
    fn the_lists_and_their_positions_agree() {
        for (position, theme) in THEMES.iter().enumerate() {
            assert_eq!(theme_index(*theme), position as i32);
        }
        for (position, language) in LANGUAGES.iter().enumerate() {
            assert_eq!(language_index(*language), position as i32);
        }
    }

    #[test]
    fn the_view_carries_every_setting() {
        let window = SettingsWindow {
            values: SettingsValues {
                start_at_login: true,
                start_minimized: false,
                close_minimizes: true,
                minimize_to_tray: false,
                global_shortcut: KeyChord {
                    modifiers: Modifiers::default(),
                    key: Key::Space,
                },
                auto_lock_minutes: 15,
                clipboard_clear_seconds: 20,
                language: Language::English,
                theme: Theme::Light,
                save_automatically: true,
                key_custody: false,
                hello_unlock: true,
            },
            auto_lock_minutes: Bounds { min: 1, max: 999 },
            clipboard_clear_seconds: Bounds { min: 5, max: 999 },
            global_shortcut_text: "Ctrl+Shift+Space".to_owned(),
            capturing_shortcut: true,
            approved_browsers: vec![ApprovedBrowser {
                id: "01".repeat(16),
                name: "Firefox".to_owned(),
                version: "136.0".to_owned(),
                added_at: "2026-12-16 09:00".to_owned(),
            }],
            safari_extension: Some("on".to_owned()),
            error: Some("no".to_owned()),
        };
        let view = settings_view(&window);
        assert!(view.start_at_login && !view.start_minimized);
        assert!(view.close_minimizes && !view.minimize_to_tray);
        assert!(view.save_automatically && !view.key_custody && view.hello_unlock);
        assert_eq!((view.auto_lock, view.auto_lock_bounds), (15, (1, 999)));
        assert_eq!(
            (view.clipboard_clear, view.clipboard_bounds),
            (20, (5, 999))
        );
        assert_eq!((view.theme_index, view.language_index), (1, 1));
        assert_eq!(view.shortcut_text, "Ctrl+Shift+Space");
        assert!(view.capturing);
        assert_eq!(view.approved_browsers.len(), 1);
        assert_eq!(view.approved_browsers[0].name, "Firefox");
        assert_eq!((view.safari.as_str(), view.error.as_str()), ("on", "no"));
        let calm = SettingsWindow {
            safari_extension: None,
            error: None,
            ..window
        };
        let calm = settings_view(&calm);
        assert_eq!((calm.safari.as_str(), calm.error.as_str()), ("", ""));
    }

    #[test]
    fn closing_and_opening_are_app_actions() {
        assert!(matches!(
            close(Surface::Settings),
            Action::App(AppAction::CloseRequested(Surface::Settings))
        ));
        assert!(matches!(
            close(Surface::About),
            Action::App(AppAction::CloseRequested(Surface::About))
        ));
        assert!(matches!(open(), Action::App(AppAction::OpenSettings)));
        assert!(matches!(open_about(), Action::App(AppAction::OpenAbout)));
        assert!(matches!(
            begin_capture(),
            Action::Settings(SettingsAction::BeginShortcutCapture)
        ));
        assert!(matches!(
            cancel_capture(),
            Action::Settings(SettingsAction::CancelShortcutCapture)
        ));
    }
}
