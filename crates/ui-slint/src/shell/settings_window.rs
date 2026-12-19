//! The settings window and the About screen in the real window: copies the state into the
//! markup's `SettingsState` and connects its callbacks to the actions of `crate::settings`. A child of
//! the shell because the generated markup types are private to it.

use std::rc::Rc;

use aegis_ui_api::{Action, Catalog, Snapshot, Surface, System, TextKey};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};

use super::generated::{
    AboutLabels, BrowserRow, MainWindow as WindowUi, SettingsLabels, SettingsState,
};
use super::{Inner, label, strings};
use crate::model::Dirty;
use crate::settings::{self, Capture, NumberBox};

/// The fixed labels of the settings window, from the catalogue.
fn settings_labels(catalog: &Catalog) -> SettingsLabels {
    SettingsLabels {
        title: label(catalog, TextKey::SettingsTitle),
        start_at_login: label(catalog, TextKey::SettingsStartAtLogin),
        start_minimized: label(catalog, TextKey::SettingsStartMinimized),
        close_minimizes: label(catalog, TextKey::SettingsCloseMinimizes),
        minimize_to_tray: label(catalog, TextKey::SettingsMinimizeToTray),
        global_shortcut: label(catalog, TextKey::SettingsGlobalShortcut),
        record_shortcut: label(catalog, TextKey::SettingsRecordShortcut),
        recording: label(catalog, TextKey::SettingsRecording),
        shortcut_key_hint: label(catalog, TextKey::SettingsShortcutKeyHint),
        auto_lock: label(catalog, TextKey::SettingsAutoLockMinutes),
        clipboard_clear: label(catalog, TextKey::SettingsClipboardClearSeconds),
        language: label(catalog, TextKey::SettingsLanguage),
        theme: label(catalog, TextKey::SettingsTheme),
        save_automatically: label(catalog, TextKey::SettingsSaveAutomatically),
        key_custody: label(catalog, TextKey::SettingsKeyCustody),
        key_custody_hint: label(catalog, TextKey::SettingsKeyCustodyHint),
        hello_unlock: label(catalog, TextKey::SettingsHelloUnlock),
        hello_unlock_hint: label(catalog, TextKey::SettingsHelloUnlockHint),
        theme_dark: label(catalog, TextKey::ThemeDark),
        theme_light: label(catalog, TextKey::ThemeLight),
        language_italian: label(catalog, TextKey::LanguageItalian),
        language_english: label(catalog, TextKey::LanguageEnglish),
        section_startup: label(catalog, TextKey::SettingsSectionStartup),
        section_security: label(catalog, TextKey::SettingsSectionSecurity),
        section_database: label(catalog, TextKey::SettingsSectionDatabase),
        section_appearance: label(catalog, TextKey::SettingsSectionAppearance),
        section_browsers: label(catalog, TextKey::SettingsSectionBrowsers),
        browsers_empty: label(catalog, TextKey::SettingsBrowsersEmpty),
        browser_col_name: label(catalog, TextKey::SettingsBrowserColName),
        browser_col_version: label(catalog, TextKey::SettingsBrowserColVersion),
        browser_col_added: label(catalog, TextKey::SettingsBrowserColAdded),
        browser_remove: label(catalog, TextKey::SettingsBrowserRemove),
        safari_extension: label(catalog, TextKey::SettingsSafariExtension),
        safari_open: label(catalog, TextKey::SettingsSafariOpen),
        about: label(catalog, TextKey::AppAbout),
        close: label(catalog, TextKey::Close),
        cancel: label(catalog, TextKey::Cancel),
    }
}

/// The fixed labels of the About screen.
fn about_labels(catalog: &Catalog) -> AboutLabels {
    AboutLabels {
        title: label(catalog, TextKey::AboutTitle),
        framework: label(catalog, TextKey::AboutFramework),
        slint_notice: label(catalog, TextKey::AboutSlintNotice),
        close: label(catalog, TextKey::Close),
    }
}

/// The names of the themes and of the languages, in the order of the lists of the window.
fn choice_names(catalog: &Catalog) -> (Vec<String>, Vec<String>) {
    let themes = settings::THEMES
        .iter()
        .map(|theme| {
            let key = match theme {
                aegis_ui_api::Theme::Dark => TextKey::ThemeDark,
                aegis_ui_api::Theme::Light => TextKey::ThemeLight,
            };
            catalog.get(key).to_owned()
        })
        .collect();
    let languages = settings::LANGUAGES
        .iter()
        .map(|language| {
            let key = match language {
                aegis_ui_api::Language::Italian => TextKey::LanguageItalian,
                aegis_ui_api::Language::English => TextKey::LanguageEnglish,
            };
            catalog.get(key).to_owned()
        })
        .collect();
    (themes, languages)
}

/// Copies the settings window and the About screen of the state into the window.
pub(super) fn sync(ui: &WindowUi, inner: &Inner, state: &Snapshot, dirty: Dirty) {
    let ss = ui.global::<SettingsState>();
    if dirty.labels {
        ss.set_t(settings_labels(&state.catalog));
        ss.set_at(about_labels(&state.catalog));
        let (themes, languages) = choice_names(&state.catalog);
        ss.set_themes(strings(&themes));
        ss.set_languages(strings(&languages));
        ss.set_minimize_choice(settings::minimize_choice(System::CURRENT));
    }
    match state.settings.as_deref() {
        Some(window) => {
            let view = settings::settings_view(window);
            ss.set_start_at_login(view.start_at_login);
            ss.set_start_minimized(view.start_minimized);
            ss.set_close_minimizes(view.close_minimizes);
            ss.set_minimize_to_tray(view.minimize_to_tray);
            ss.set_save_automatically(view.save_automatically);
            ss.set_key_custody(view.key_custody);
            ss.set_hello_unlock(view.hello_unlock);
            ss.set_auto_lock_min(view.auto_lock_bounds.0);
            ss.set_auto_lock_max(view.auto_lock_bounds.1);
            ss.set_clipboard_min(view.clipboard_bounds.0);
            ss.set_clipboard_max(view.clipboard_bounds.1);
            // the box the user is typing in is not written over: the app's copy may be a
            // keystroke behind
            if inner.settings_typing.get() != Some(NumberBox::AutoLock) {
                ss.set_auto_lock(view.auto_lock);
            }
            if inner.settings_typing.get() != Some(NumberBox::ClipboardClear) {
                ss.set_clipboard_clear(view.clipboard_clear);
            }
            ss.set_theme_index(view.theme_index);
            ss.set_language_index(view.language_index);
            ss.set_shortcut_text(SharedString::from(view.shortcut_text.as_str()));
            ss.set_capturing(view.capturing);
            if !view.capturing {
                inner.key_rejected.set(false);
            }
            ss.set_key_rejected(inner.key_rejected.get());
            ss.set_error(SharedString::from(view.error.as_str()));
            let browsers: Vec<BrowserRow> = view
                .approved_browsers
                .iter()
                .map(|b| BrowserRow {
                    id: SharedString::from(b.id.as_str()),
                    name: SharedString::from(b.name.as_str()),
                    version: SharedString::from(b.version.as_str()),
                    added_at: SharedString::from(b.added_at.as_str()),
                })
                .collect();
            ss.set_approved_browsers(ModelRc::new(VecModel::from(browsers)));
            ss.set_safari(SharedString::from(view.safari.as_str()));
            // (the window is drawn when it is open, after the values are in)
            ss.set_open(true);
        }
        None => {
            if ss.get_open() {
                ss.set_open(false);
            }
            inner.settings_typing.set(None);
            inner.key_rejected.set(false);
            ss.set_capturing(false);
            ss.set_key_rejected(false);
            ss.set_error(SharedString::new());
            ss.set_approved_browsers(ModelRc::new(VecModel::from(Vec::new())));
        }
    }
    match state.about.as_deref() {
        Some(about) => {
            let version = format!(
                "{} {}",
                state.catalog.get(TextKey::AboutVersion),
                about.version
            );
            ss.set_about_version(SharedString::from(version.as_str()));
            ss.set_about_details(strings(&about.details));
            ss.set_about_open(true);
        }
        None => {
            if ss.get_about_open() {
                ss.set_about_open(false);
                // the keyboard goes back to the settings, to the button that opened the screen
                ss.set_about_closed(ss.get_about_closed().wrapping_add(1));
            }
        }
    }
}

/// Connects the settings window, its About screen and the button that opens it.
pub(super) fn connect(ui: &WindowUi, inner: &Rc<Inner>) {
    fn send(inner: &Inner, action: Option<Action>) {
        if let Some(action) = action {
            inner.actions.send(action);
        }
    }
    {
        let inner = Rc::clone(inner);
        ui.on_open_settings(move || send(&inner, Some(settings::open())));
    }
    let ss = ui.global::<SettingsState>();
    {
        let inner = Rc::clone(inner);
        ss.on_bool_changed(move |code, on| send(&inner, settings::bool_changed(code, on)));
    }
    {
        let inner = Rc::clone(inner);
        ss.on_number_changed(move |code, value| {
            send(&inner, settings::number_changed(code, value))
        });
    }
    {
        let inner = Rc::clone(inner);
        ss.on_choice_changed(move |code, index| {
            send(&inner, settings::choice_changed(code, index))
        });
    }
    {
        let inner = Rc::clone(inner);
        ss.on_box_focus(move |code, focused| {
            let Some(which) = NumberBox::from_code(code) else {
                return;
            };
            if focused {
                inner.settings_typing.set(Some(which));
            } else if inner.settings_typing.get() == Some(which) {
                inner.settings_typing.set(None);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ss.on_begin_capture(move || {
            inner.key_rejected.set(false);
            if let Some(ui) = weak.upgrade() {
                ui.global::<SettingsState>().set_key_rejected(false);
            }
            send(&inner, Some(settings::begin_capture()));
        });
    }
    {
        let inner = Rc::clone(inner);
        ss.on_cancel_capture(move || send(&inner, Some(settings::cancel_capture())));
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ss.on_shortcut_key(move |text, control, shift, alt, meta| {
            let text = settings::recorded_text(&text, inner.bare_key.take());
            match settings::capture_key(System::CURRENT, &text, control, shift, alt, meta) {
                Capture::Ignore => {}
                Capture::Cancel => send(&inner, Some(settings::cancel_capture())),
                Capture::Rejected => {
                    inner.key_rejected.set(true);
                    if let Some(ui) = weak.upgrade() {
                        ui.global::<SettingsState>().set_key_rejected(true);
                    }
                }
                Capture::Chord(chord) => {
                    inner.key_rejected.set(false);
                    if let Some(ui) = weak.upgrade() {
                        ui.global::<SettingsState>().set_key_rejected(false);
                    }
                    send(&inner, Some(settings::chord_action(chord)));
                }
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ss.on_close(move || send(&inner, Some(settings::close(Surface::Settings))));
    }
    {
        let inner = Rc::clone(inner);
        ss.on_open_about(move || send(&inner, Some(settings::open_about())));
    }
    {
        let inner = Rc::clone(inner);
        ss.on_about_close(move || send(&inner, Some(settings::close(Surface::About))));
    }
    {
        let inner = Rc::clone(inner);
        ss.on_remove_browser(move |id| {
            send(&inner, Some(settings::remove_browser(id.to_string())));
        });
    }
    {
        let inner = Rc::clone(inner);
        ss.on_open_safari_settings(move || send(&inner, Some(settings::open_safari_settings())));
    }
}
