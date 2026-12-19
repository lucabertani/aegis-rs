//! The application settings window: what the GUI asks, how a change is applied (at once,
//! D58/142) and what the app tells the rest of the program about it.
//!
//! Every change is also written to the settings file (`persist`). The two settings that are a fact
//! about the system, autostart and the global shortcut, are first handed to the platform here;
//! the other effects plug in through [`App::take_changed_settings`].

use aegis_platform::{
    Hotkey, HotkeyKey, HotkeyModifiers, PlatformError, PlatformErrorKind, SafariExtensionEvent,
};
use aegis_ui_api::{
    Appearance, ApprovedBrowser, Key, KeyChord, NoticeKind, SettingChange, SettingsAction,
    SettingsWindow, StateUpdate, Surface,
};

use crate::App;
use crate::settings::{AUTO_LOCK_MINUTES, CLIPBOARD_CLEAR_SECONDS, SettingRefusal, Settings};
use crate::text::{Msg, Texts};

/// The state of the open settings window apart from the settings themselves.
#[derive(Debug, Default)]
pub(crate) struct SettingsUi {
    /// The GUI is recording a new global shortcut.
    pub capturing_shortcut: bool,
    /// Why the last change was refused.
    pub error: Option<Msg>,
    /// What to say of the extension for Safari; `None` when this Aegis has none.
    pub safari: Option<Msg>,
}

impl SettingsUi {
    /// The window as the GUI draws it.
    pub(crate) fn view(
        &self,
        settings: &Settings,
        approved_browsers: Vec<ApprovedBrowser>,
        texts: &Texts,
    ) -> SettingsWindow {
        SettingsWindow {
            values: settings.values,
            auto_lock_minutes: AUTO_LOCK_MINUTES,
            clipboard_clear_seconds: CLIPBOARD_CLEAR_SECONDS,
            global_shortcut_text: texts.chord(&settings.values.global_shortcut),
            capturing_shortcut: self.capturing_shortcut,
            approved_browsers,
            safari_extension: self.safari.as_ref().map(|msg| texts.msg(msg)),
            error: self.error.as_ref().map(|msg| texts.msg(msg)),
        }
    }
}

/// The platform's plain description of a key combination. Both sides name physical keys, so nothing
/// is translated here: `logo` is the Windows key, Command on macOS, and `win` is the same key.
pub(crate) fn hotkey_from_chord(chord: &KeyChord) -> Hotkey {
    let modifiers = chord.modifiers;
    Hotkey {
        modifiers: HotkeyModifiers {
            ctrl: modifiers.ctrl,
            alt: modifiers.alt,
            shift: modifiers.shift,
            win: modifiers.logo,
        },
        key: match chord.key {
            Key::Char(c) => HotkeyKey::Char(c),
            Key::Enter => HotkeyKey::Enter,
            Key::Escape => HotkeyKey::Escape,
            Key::Space => HotkeyKey::Space,
            Key::Tab => HotkeyKey::Tab,
            Key::Backspace => HotkeyKey::Backspace,
            Key::Delete => HotkeyKey::Delete,
            Key::Up => HotkeyKey::Up,
            Key::Down => HotkeyKey::Down,
            Key::Left => HotkeyKey::Left,
            Key::Right => HotkeyKey::Right,
            Key::Home => HotkeyKey::Home,
            Key::End => HotkeyKey::End,
            Key::PageUp => HotkeyKey::PageUp,
            Key::PageDown => HotkeyKey::PageDown,
            Key::F(n) => HotkeyKey::F(n),
        },
    }
}

/// What the user is told when the platform could not register the global shortcut.
pub(crate) fn shortcut_error_msg(error: PlatformError) -> Msg {
    match error.kind {
        PlatformErrorKind::AlreadyInUse => Msg::ShortcutInUse,
        PlatformErrorKind::Unavailable
        | PlatformErrorKind::Failed
        | PlatformErrorKind::NoTarget
        | PlatformErrorKind::KeysHeld
        | PlatformErrorKind::TargetElevated
        | PlatformErrorKind::PermissionNeeded => Msg::ShortcutFailed(error.detail),
    }
}

fn refusal_msg(refusal: SettingRefusal) -> Msg {
    match refusal {
        SettingRefusal::AutoLockOutOfRange => Msg::AutoLockRange,
        SettingRefusal::ClipboardOutOfRange => Msg::ClipboardRange,
        SettingRefusal::ShortcutNeedsModifier => Msg::ShortcutNeedsModifier,
    }
}

impl App {
    /// Opens the settings window; Safari is asked about its extension for as long as it is open.
    pub(crate) fn open_settings_window(&mut self) {
        let safari = self.services.safari.is_included();
        self.settings_ui = Some(SettingsUi {
            safari: safari.then_some(Msg::SafariChecking),
            ..SettingsUi::default()
        });
        self.services.safari.watch(safari);
        self.push_settings();
    }

    /// What Safari said of its extension. Nobody waits for it when the window is closed.
    pub(crate) fn on_safari_extension(&mut self, event: SafariExtensionEvent) {
        let Some(shown) = self.settings_ui.as_mut().and_then(|ui| ui.safari.as_mut()) else {
            return;
        };
        let state = match event {
            SafariExtensionEvent::On => Msg::SafariOn,
            SafariExtensionEvent::Off => Msg::SafariOff,
            SafariExtensionEvent::Unknown => Msg::SafariUnknown,
            SafariExtensionEvent::SettingsNotOpened => {
                self.notify(NoticeKind::Error, Msg::SafariSettingsNotOpened);
                return;
            }
        };
        if *shown != state {
            *shown = state;
            self.push_settings();
        }
    }

    pub(crate) fn push_settings(&mut self) {
        let browsers = self.approved_browsers_view();
        let view = self
            .settings_ui
            .as_ref()
            .map(|ui| Box::new(ui.view(&self.settings, browsers, &self.texts)));
        self.push(Surface::Settings, StateUpdate::Settings(view));
    }

    pub(crate) fn on_settings_action(&mut self, action: SettingsAction) {
        let Some(ui) = self.settings_ui.as_mut() else {
            return;
        };
        match action {
            SettingsAction::BeginShortcutCapture => ui.capturing_shortcut = true,
            SettingsAction::CancelShortcutCapture => ui.capturing_shortcut = false,
            SettingsAction::RemoveBrowser(id) => {
                self.ask_remove_browser(&id);
                return;
            }
            SettingsAction::OpenSafariSettings => {
                if self.services.safari.open_settings().is_err() {
                    self.notify(NoticeKind::Error, Msg::SafariSettingsNotOpened);
                }
                return;
            }
            SettingsAction::Set(change) => {
                ui.error = None;
                let was_automatic = self.settings.values.save_automatically;
                // starting at login is a fact about the system, not only a value of ours: it
                // is changed there first, and when that fails nothing changes here, so what the
                // window shows is what the system does
                if let SettingChange::StartAtLogin(on) = change
                    && let Err(error) = self.set_autostart(on)
                {
                    self.notify(NoticeKind::Error, Msg::AutostartFailed(error.detail));
                    self.push_settings();
                    return;
                }
                // the same, for the global shortcut: the platform registers the new combination
                // first (a failed replacement leaves the old one working), and only a combination
                // the settings would accept is offered to it
                if let SettingChange::GlobalShortcut(chord) = change
                    && self.settings.apply_to_copy(change).is_ok()
                    && let Err(error) = self.services.hotkey.register(hotkey_from_chord(&chord))
                {
                    // like a refused shortcut, the recording stays on: the user tries another
                    if let Some(ui) = self.settings_ui.as_mut() {
                        ui.error = Some(shortcut_error_msg(error));
                    }
                    self.push_settings();
                    return;
                }
                match self.settings.apply(change) {
                    Ok(()) => {
                        if matches!(change, SettingChange::GlobalShortcut(_))
                            && let Some(ui) = self.settings_ui.as_mut()
                        {
                            ui.capturing_shortcut = false;
                        }
                        self.changed_settings.push(change);
                        self.setting_changed_for_file(change);
                        self.settings_applied(change, was_automatic);
                    }
                    Err(refusal) => {
                        // a refused shortcut leaves the recording on: the user tries another
                        if let Some(ui) = self.settings_ui.as_mut() {
                            ui.error = Some(refusal_msg(refusal));
                        }
                    }
                }
            }
        }
        self.push_settings();
    }

    /// At the start: registers the shortcut of the settings. A failure (typically: another
    /// program took the combination while Aegis was closed) is an error notice, the setting stays
    /// as it is and the app works without the shortcut (provisional, question 215). The notice
    /// waits for the first window, also after a start in the tray, and stays until the user acts.
    pub(crate) fn register_shortcut_at_start(&mut self) {
        let hotkey = hotkey_from_chord(&self.settings.values.global_shortcut);
        if let Err(error) = self.services.hotkey.register(hotkey) {
            self.set_sticky_notice(NoticeKind::Error, shortcut_error_msg(error));
        }
    }

    /// At the start: starting at login follows what the system says (D68/211). A difference is
    /// corrected silently, in memory only: no `enable`/`disable`, no notice, and the file is not
    /// marked for writing (the system is asked again at every start). An answer that fails keeps
    /// the stored value.
    pub(crate) fn align_autostart_at_start(&mut self) {
        if let Ok(system) = self.services.autostart.is_enabled() {
            self.settings.values.start_at_login = system;
        }
    }

    /// Makes the system start (or not start) the program at login.
    fn set_autostart(&mut self, on: bool) -> Result<(), aegis_platform::PlatformError> {
        if on {
            self.services.autostart.enable()
        } else {
            self.services.autostart.disable()
        }
    }

    /// What a setting that was just applied changes in the app itself.
    fn settings_applied(&mut self, change: SettingChange, was_automatic: bool) {
        match change {
            SettingChange::Language(language) => {
                self.texts = Texts::with_system(language, self.texts.system());
                self.catalog = std::sync::Arc::new(self.texts.catalog());
                // every label and every message changes: a resync (revealed values survive, D59)
                self.resync();
            }
            SettingChange::Theme(theme) => {
                let appearance = Appearance {
                    theme,
                    language: self.settings.values.language,
                };
                self.push_global(StateUpdate::Appearance(appearance));
            }
            // read when they are needed
            SettingChange::StartAtLogin(_)
            | SettingChange::StartMinimized(_)
            | SettingChange::CloseMinimizes(_)
            | SettingChange::MinimizeToTray(_)
            | SettingChange::GlobalShortcut(_)
            | SettingChange::AutoLockMinutes(_)
            | SettingChange::ClipboardClearSeconds(_) => {}
            // read at every change of the database (`after_mutation`); turned on from off, what
            // is already unsaved is saved at once through the ordinary save queue (D63/185).
            // Drafts are not changes until applied, and a locked app has no database.
            SettingChange::SaveAutomatically(on) => {
                if on && !was_automatic && self.has_unsaved_changes() {
                    self.request_save(false);
                }
            }
            // on: the key is kept now if a database is unlocked with the master password,
            // otherwise from the next such unlock; off: the kept key is deleted (D75/242)
            SettingChange::KeyCustody(on) => self.key_custody_changed(on),
            // off: the key kept for Windows Hello is forgotten at once (D76/247)
            SettingChange::HelloUnlock(on) => self.hello_unlock_changed(on),
        }
    }
}
