//! The application settings window: what the GUI asks, how a change is applied (at once,
//! D58/142) and what the app tells the rest of the program about it.
//!
//! Every change is also written to the settings file (`persist`); the effects on the operating
//! system (autostart, the global shortcut: Phase 3) plug in through
//! [`App::take_changed_settings`].

use aegis_ui_api::{
    Appearance, NoticeKind, SettingChange, SettingsAction, SettingsWindow, StateUpdate, Surface,
};

use crate::settings::{
    SettingRefusal, Settings, AUTO_LOCK_MINUTES, CLIPBOARD_CLEAR_SECONDS,
};
use crate::text::{Msg, Texts};
use crate::App;

/// The state of the open settings window apart from the settings themselves.
#[derive(Debug, Default)]
pub(crate) struct SettingsUi {
    /// The GUI is recording a new global shortcut.
    pub capturing_shortcut: bool,
    /// Why the last change was refused.
    pub error: Option<Msg>,
}

impl SettingsUi {
    /// The window as the GUI draws it.
    pub(crate) fn view(&self, settings: &Settings, texts: &Texts) -> SettingsWindow {
        SettingsWindow {
            values: settings.values,
            auto_lock_minutes: AUTO_LOCK_MINUTES,
            clipboard_clear_seconds: CLIPBOARD_CLEAR_SECONDS,
            global_shortcut_text: texts.chord(&settings.values.global_shortcut),
            capturing_shortcut: self.capturing_shortcut,
            error: self.error.as_ref().map(|msg| texts.msg(msg)),
        }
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
    pub(crate) fn push_settings(&mut self) {
        let view = self
            .settings_ui
            .as_ref()
            .map(|ui| Box::new(ui.view(&self.settings, &self.texts)));
        self.push(Surface::Settings, StateUpdate::Settings(view));
    }

    pub(crate) fn on_settings_action(&mut self, action: SettingsAction) {
        let Some(ui) = self.settings_ui.as_mut() else {
            return;
        };
        match action {
            SettingsAction::BeginShortcutCapture => ui.capturing_shortcut = true,
            SettingsAction::CancelShortcutCapture => ui.capturing_shortcut = false,
            SettingsAction::Set(change) => {
                ui.error = None;
                let was_automatic = self.settings.values.save_automatically;
                // "Start with Windows" is a fact about the system, not only a value of ours: it
                // is changed there first, and when that fails nothing changes here, so what the
                // window shows is what the system does
                if let SettingChange::StartAtLogin(on) = change
                    && let Err(error) = self.set_autostart(on)
                {
                    self.notify(NoticeKind::Error, Msg::AutostartFailed(error.detail));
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
                self.texts = Texts::new(language);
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
        }
    }
}
