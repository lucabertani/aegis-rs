//! The application settings the state machine reads.
//!
//! Here they are only an in-memory value with the defaults and the bounds of D11 and D17; the
//! file that keeps them between runs is the `persist` module.
//! A [`SettingChange`](aegis_ui_api::SettingChange) from the GUI is applied to it at once
//! (D58/142: no OK / Cancel); a value outside its bounds is refused, not clamped.

use aegis_ui_api::{
    Bounds, Key, KeyChord, Language, Modifiers, SettingChange, SettingsValues, Theme,
};

/// Accepted auto-lock time in minutes (D11, D58/143: there is no "off").
pub const AUTO_LOCK_MINUTES: Bounds = Bounds { min: 1, max: 999 };
/// Accepted clipboard clearing time in seconds (D17, D58/143).
pub const CLIPBOARD_CLEAR_SECONDS: Bounds = Bounds { min: 5, max: 999 };
/// Seconds after which a revealed value is masked again (D58/144).
pub const REVEAL_TIMEOUT_SECONDS: u64 = 30;
/// Seconds after which a status notice is removed by the app (D60/158: 5 to 8 seconds).
pub const NOTICE_TIMEOUT_SECONDS: u64 = 6;

/// The settings the app reads. Wraps the GUI-visible [`SettingsValues`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// The values, as the settings window shows them.
    pub values: SettingsValues,
}

/// Why a [`SettingChange`] was refused. Nothing was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingRefusal {
    /// The auto-lock time is outside [`AUTO_LOCK_MINUTES`].
    AutoLockOutOfRange,
    /// The clipboard time is outside [`CLIPBOARD_CLEAR_SECONDS`].
    ClipboardOutOfRange,
    /// A global shortcut needs Ctrl, Alt or the Windows key (a bare key or Shift+key would be
    /// taken every time it is typed).
    ShortcutNeedsModifier,
}

impl Default for Settings {
    /// Defaults: auto-lock 15 min (D11), clipboard 15 s (D17), dark theme (D2), shortcut
    /// `Ctrl+Shift+Space` (D14), English, and every behaviour switch off, automatic saving
    /// (D60/152) and the start already unlocked (key custody, D74/234) included, except the
    /// unlock with Windows Hello after a lock, which is on (D76/247).
    fn default() -> Self {
        Self {
            values: SettingsValues {
                start_at_login: false,
                start_minimized: false,
                close_minimizes: false,
                minimize_to_tray: false,
                global_shortcut: default_shortcut(),
                auto_lock_minutes: 15,
                clipboard_clear_seconds: 15,
                language: Language::English,
                theme: Theme::Dark,
                save_automatically: false,
                key_custody: false,
                hello_unlock: true,
            },
        }
    }
}

/// `Ctrl+Shift+Space` (D14).
pub fn default_shortcut() -> KeyChord {
    KeyChord {
        modifiers: Modifiers {
            ctrl: true,
            shift: true,
            ..Modifiers::default()
        },
        key: Key::Space,
    }
}

impl Settings {
    /// Whether `change` would be accepted, found without changing anything.
    ///
    /// # Errors
    ///
    /// The [`SettingRefusal`] that [`apply`](Self::apply) would give.
    pub(crate) fn apply_to_copy(&self, change: SettingChange) -> Result<(), SettingRefusal> {
        let mut copy = *self;
        copy.apply(change)
    }

    /// Applies `change` unless it is out of bounds.
    ///
    /// # Errors
    ///
    /// [`SettingRefusal`] when the value is not acceptable; the settings are unchanged.
    pub fn apply(&mut self, change: SettingChange) -> Result<(), SettingRefusal> {
        let values = &mut self.values;
        match change {
            SettingChange::StartAtLogin(on) => values.start_at_login = on,
            SettingChange::StartMinimized(on) => values.start_minimized = on,
            SettingChange::CloseMinimizes(on) => values.close_minimizes = on,
            SettingChange::MinimizeToTray(on) => values.minimize_to_tray = on,
            SettingChange::GlobalShortcut(chord) => {
                let modifiers = chord.modifiers;
                if !(modifiers.ctrl || modifiers.alt || modifiers.logo) {
                    return Err(SettingRefusal::ShortcutNeedsModifier);
                }
                values.global_shortcut = chord;
            }
            SettingChange::AutoLockMinutes(minutes) => {
                if !AUTO_LOCK_MINUTES.contains(u64::from(minutes)) {
                    return Err(SettingRefusal::AutoLockOutOfRange);
                }
                values.auto_lock_minutes = minutes;
            }
            SettingChange::ClipboardClearSeconds(seconds) => {
                if !CLIPBOARD_CLEAR_SECONDS.contains(u64::from(seconds)) {
                    return Err(SettingRefusal::ClipboardOutOfRange);
                }
                values.clipboard_clear_seconds = seconds;
            }
            SettingChange::Language(language) => values.language = language,
            SettingChange::Theme(theme) => values.theme = theme,
            SettingChange::SaveAutomatically(on) => values.save_automatically = on,
            SettingChange::KeyCustody(on) => values.key_custody = on,
            SettingChange::HelloUnlock(on) => values.hello_unlock = on,
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_follow_the_decisions() {
        let settings = Settings::default();
        assert_eq!(settings.values.auto_lock_minutes, 15);
        assert_eq!(settings.values.clipboard_clear_seconds, 15);
        assert_eq!(settings.values.theme, Theme::Dark);
        assert_eq!(settings.values.global_shortcut, default_shortcut());
        assert!(!settings.values.save_automatically, "D60/152");
        assert!(!settings.values.key_custody, "D74/234");
        assert!(settings.values.hello_unlock, "D76/247");
    }

    #[test]
    fn save_automatically_applies_at_once() {
        let mut settings = Settings::default();
        assert!(
            settings
                .apply(SettingChange::SaveAutomatically(true))
                .is_ok()
        );
        assert!(settings.values.save_automatically);
    }

    #[test]
    fn bounds_are_refused_not_clamped() {
        let mut settings = Settings::default();
        assert_eq!(
            settings.apply(SettingChange::AutoLockMinutes(0)),
            Err(SettingRefusal::AutoLockOutOfRange)
        );
        assert_eq!(
            settings.apply(SettingChange::AutoLockMinutes(1000)),
            Err(SettingRefusal::AutoLockOutOfRange)
        );
        assert_eq!(settings.values.auto_lock_minutes, 15);
        assert!(settings.apply(SettingChange::AutoLockMinutes(999)).is_ok());
        assert_eq!(
            settings.apply(SettingChange::ClipboardClearSeconds(4)),
            Err(SettingRefusal::ClipboardOutOfRange)
        );
        assert!(
            settings
                .apply(SettingChange::ClipboardClearSeconds(5))
                .is_ok()
        );
        let bare = KeyChord {
            modifiers: Modifiers {
                shift: true,
                ..Modifiers::default()
            },
            key: Key::Char('a'),
        };
        assert_eq!(
            settings.apply(SettingChange::GlobalShortcut(bare)),
            Err(SettingRefusal::ShortcutNeedsModifier)
        );
    }
}
