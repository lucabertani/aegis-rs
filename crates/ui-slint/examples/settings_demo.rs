//! The settings window and the About screen with a small fake app: the real GUI
//! (`aegis_ui_slint::Gui`) driven by something that stands in for `aegis-app`. It opens no file and
//! writes nothing. Changes are applied at once, like the real app (D58/142): the numbers are
//! checked against their bounds, a shortcut needs Ctrl, Alt or Win, and Ctrl+Alt+Shift+F12 is
//! "taken by another program" so that the error can be seen.
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example settings_demo
//! cargo run --release -p aegis-ui-slint --example settings_demo -- --light --italian --about
//! ```
//!
//! Options: `--light`, `--italian`, `--about` (open the About screen too), `--main` (stay on the main
//! window; `Ctrl+,` or its button opens the settings), `--capture` (start recording the shortcut).
//!
//! The texts of this file are demo texts: this is an example, not the library.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_ui_api::{
    AboutScreen, Action, ActionSink, AppAction, Appearance, Bounds, Catalog, DatabaseHeader,
    EntryList, GroupTree, Key, KeyChord, Language, Lifecycle, MainWindow, Modifiers, Pane,
    Revision, RowView, SettingChange, SettingsAction, SettingsValues, SettingsWindow, Snapshot,
    StateUpdate, Surface, TextKey, Theme, UiUpdate, UpdateSink,
};
use aegis_ui_slint::Gui;

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::AppAbout => ("About", "Informazioni"),
        TextKey::AppLock => ("Lock the database", "Blocca il database"),
        TextKey::AppSaveDatabase => ("Save the database", "Salva il database"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::MainSearchPlaceholder => ("Search", "Cerca"),
        TextKey::MainGroups => ("Groups", "Gruppi"),
        TextKey::MainEntries => ("Entries", "Voci"),
        TextKey::MainDetails => ("Details", "Dettagli"),
        TextKey::MainNoSelection => ("Nothing selected", "Nessuna selezione"),
        TextKey::FieldTitle => ("Title", "Titolo"),
        TextKey::FieldUsername => ("User name", "Nome utente"),
        TextKey::Close => ("Close", "Chiudi"),
        TextKey::SettingsTitle => ("Settings", "Impostazioni"),
        TextKey::SettingsStartAtLogin => ("Start with Windows", "Avvia con Windows"),
        TextKey::SettingsStartMinimized => ("Start minimized", "Avvia ridotto a icona"),
        TextKey::SettingsCloseMinimizes => (
            "Close button minimizes",
            "Il pulsante di chiusura riduce a icona",
        ),
        TextKey::SettingsMinimizeToTray => ("Minimize to the tray", "Riduci nell'area di notifica"),
        TextKey::SettingsGlobalShortcut => ("Global shortcut", "Scorciatoia globale"),
        TextKey::SettingsRecordShortcut => ("Record shortcut", "Registra la scorciatoia"),
        TextKey::SettingsRecording => ("Press the new shortcut…", "Premi la nuova scorciatoia…"),
        TextKey::SettingsShortcutKeyHint => (
            "Use a letter, a digit or a named key such as Space, an arrow or F1, with Ctrl, Alt or the Windows key.",
            "Usa una lettera, una cifra o un tasto con nome come Spazio, una freccia o F1, insieme a Ctrl, Alt o al tasto Windows.",
        ),
        TextKey::SettingsAutoLockMinutes => ("Lock after (minutes)", "Blocca dopo (minuti)"),
        TextKey::SettingsClipboardClearSeconds => (
            "Clear clipboard after (seconds)",
            "Svuota gli appunti dopo (secondi)",
        ),
        TextKey::SettingsLanguage => ("Language", "Lingua"),
        TextKey::SettingsTheme => ("Theme", "Tema"),
        TextKey::SettingsSaveAutomatically => {
            ("Save after every change", "Salva dopo ogni modifica")
        }
        TextKey::SettingsKeyCustody => ("Start already unlocked", "Avvia già sbloccato"),
        TextKey::SettingsKeyCustodyHint => (
            "Keeps the key of the database Aegis opens at start, protected by your Windows account, so that Aegis starts unlocked. Anyone using your Windows session can then open the database.",
            "Conserva la chiave del database che Aegis apre all'avvio, protetta dall'account di Windows, così Aegis parte già sbloccato. Chiunque usi la tua sessione di Windows può allora aprire il database.",
        ),
        TextKey::SettingsHelloUnlock => ("Unlock with Windows Hello", "Sblocca con Windows Hello"),
        TextKey::SettingsHelloUnlockHint => (
            "After a lock, Windows Hello confirms the unlock. It works only if this PC has Windows Hello set up.",
            "Dopo un blocco, Windows Hello conferma lo sblocco. Funziona solo se questo PC ha Windows Hello configurato.",
        ),
        TextKey::SettingsSectionStartup => ("Startup and window", "Avvio e finestra"),
        TextKey::SettingsSectionSecurity => ("Locking and security", "Blocco e sicurezza"),
        TextKey::SettingsSectionDatabase => ("Database", "Database"),
        TextKey::SettingsSectionAppearance => ("Appearance", "Aspetto"),
        TextKey::ThemeDark => ("Dark", "Scuro"),
        TextKey::ThemeLight => ("Light", "Chiaro"),
        TextKey::LanguageItalian => ("Italiano", "Italiano"),
        TextKey::LanguageEnglish => ("English", "English"),
        TextKey::AboutTitle => ("About Aegis", "Informazioni su Aegis"),
        TextKey::AboutVersion => ("Version", "Versione"),
        TextKey::AboutFramework => ("Interface", "Interfaccia"),
        TextKey::AboutSlintNotice => (
            "The interface is built with Slint, used under the Slint Royalty-Free License.",
            "L'interfaccia è costruita con Slint, usato con la licenza Slint Royalty-Free.",
        ),
        _ => return key.id().to_owned(),
    };
    if italian { it } else { en }.to_owned()
}

struct Demo {
    values: SettingsValues,
    open: bool,
    about: bool,
    capturing: bool,
    error: Option<String>,
}

impl Demo {
    fn italian(&self) -> bool {
        self.values.language == Language::Italian
    }

    fn say(&self, en: &str, it: &str) -> String {
        if self.italian() { it } else { en }.to_owned()
    }

    fn chord_text(&self, chord: &KeyChord) -> String {
        let mut parts = Vec::new();
        if chord.modifiers.ctrl {
            parts.push("Ctrl".to_owned());
        }
        if chord.modifiers.alt {
            parts.push("Alt".to_owned());
        }
        if chord.modifiers.shift {
            parts.push("Shift".to_owned());
        }
        if chord.modifiers.logo {
            parts.push("Win".to_owned());
        }
        parts.push(match chord.key {
            Key::Char(c) => c.to_uppercase().collect(),
            Key::Space => self.say("Space", "Spazio"),
            Key::F(n) => format!("F{n}"),
            other => format!("{other:?}"),
        });
        parts.join("+")
    }

    fn window(&self) -> SettingsWindow {
        SettingsWindow {
            values: self.values,
            auto_lock_minutes: Bounds { min: 1, max: 999 },
            clipboard_clear_seconds: Bounds { min: 5, max: 999 },
            global_shortcut_text: self.chord_text(&self.values.global_shortcut),
            capturing_shortcut: self.capturing,
            approved_browsers: Vec::new(),
            safari_extension: None,
            error: self.error.clone(),
        }
    }

    fn catalog(&self) -> Arc<Catalog> {
        let italian = self.italian();
        Arc::new(Catalog::build(self.values.language, |key| {
            text_of(key, italian)
        }))
    }

    fn appearance(&self) -> Appearance {
        Appearance {
            theme: self.values.theme,
            language: self.values.language,
        }
    }

    fn about(&self) -> AboutScreen {
        AboutScreen {
            version: "0.1.0".to_owned(),
            details: vec![self.say(
                "A personal password manager for KeePass databases.",
                "Un gestore personale di password per database KeePass.",
            )],
        }
    }

    fn main_window(&self) -> MainWindow {
        MainWindow {
            header: DatabaseHeader {
                name: "Family".to_owned(),
                path: String::new(),
                unsaved: false,
                read_only: false,
            },
            groups: GroupTree::default(),
            selected_group: None,
            search_query: String::new(),
            list: EntryList {
                rows: RowView::empty(Revision::new(0)),
                selected: None,
            },
            detail: None,
            focus: Pane::Entries,
            columns: Default::default(),
            groups_width: 200,
        }
    }

    fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot::new(self.catalog(), self.appearance(), Lifecycle::Unlocked);
        snapshot.main = Some(Box::new(self.main_window()));
        snapshot.settings = self.open.then(|| Box::new(self.window()));
        snapshot.about = self.about.then(|| Box::new(self.about()));
        snapshot
    }

    /// Applies a change the way the app does: refuses what is out of range.
    fn apply(&mut self, change: SettingChange) {
        self.error = None;
        match change {
            SettingChange::StartAtLogin(on) => self.values.start_at_login = on,
            SettingChange::StartMinimized(on) => self.values.start_minimized = on,
            SettingChange::CloseMinimizes(on) => self.values.close_minimizes = on,
            SettingChange::MinimizeToTray(on) => self.values.minimize_to_tray = on,
            SettingChange::SaveAutomatically(on) => self.values.save_automatically = on,
            SettingChange::KeyCustody(on) => self.values.key_custody = on,
            SettingChange::HelloUnlock(on) => self.values.hello_unlock = on,
            SettingChange::AutoLockMinutes(m) if (1..=999).contains(&m) => {
                self.values.auto_lock_minutes = m;
            }
            SettingChange::AutoLockMinutes(_) => {
                self.error = Some(self.say(
                    "Enter a number of minutes from 1 to 999.",
                    "Inserisci un numero di minuti da 1 a 999.",
                ));
            }
            SettingChange::ClipboardClearSeconds(s) if (5..=999).contains(&s) => {
                self.values.clipboard_clear_seconds = s;
            }
            SettingChange::ClipboardClearSeconds(_) => {
                self.error = Some(self.say(
                    "Enter a number of seconds from 5 to 999.",
                    "Inserisci un numero di secondi da 5 a 999.",
                ));
            }
            SettingChange::Language(l) => self.values.language = l,
            SettingChange::Theme(t) => self.values.theme = t,
            SettingChange::GlobalShortcut(chord) => {
                let m = chord.modifiers;
                if !(m.ctrl || m.alt || m.logo) {
                    self.error = Some(self.say(
                        "The shortcut must include Ctrl, Alt or the Windows key.",
                        "La scorciatoia deve includere Ctrl, Alt o il tasto Windows.",
                    ));
                } else if chord.key == Key::F(12) && m.ctrl && m.alt && m.shift {
                    self.error = Some(self.say(
                        "The global shortcut is already in use by another program.",
                        "La scorciatoia globale è già in uso da un altro programma.",
                    ));
                } else {
                    self.values.global_shortcut = chord;
                    self.capturing = false;
                }
            }
        }
    }
}

struct Shared {
    demo: Mutex<Demo>,
    gui: Arc<dyn UpdateSink>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Demo> {
        self.demo.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct FakeApp(Arc<Shared>);

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        let shared = &self.0;
        let mut demo = shared.lock();
        match action {
            Action::App(AppAction::Ready) => {
                shared
                    .gui
                    .send(UiUpdate::Snapshot(Box::new(demo.snapshot())));
            }
            Action::App(AppAction::Quit) => std::process::exit(0),
            Action::App(AppAction::CloseRequested(Surface::Settings)) => {
                demo.open = false;
                demo.capturing = false;
                demo.error = None;
                shared
                    .gui
                    .send(UiUpdate::State(StateUpdate::Settings(None)));
            }
            Action::App(AppAction::CloseRequested(Surface::About)) => {
                demo.about = false;
                shared.gui.send(UiUpdate::State(StateUpdate::About(None)));
            }
            Action::App(AppAction::CloseRequested(_)) => std::process::exit(0),
            Action::App(AppAction::OpenSettings) => {
                if !demo.open {
                    demo.open = true;
                    let window = Some(Box::new(demo.window()));
                    shared
                        .gui
                        .send(UiUpdate::State(StateUpdate::Settings(window)));
                }
            }
            Action::App(AppAction::OpenAbout) => {
                if !demo.about {
                    demo.about = true;
                    let about = Some(Box::new(demo.about()));
                    shared.gui.send(UiUpdate::State(StateUpdate::About(about)));
                }
            }
            Action::Settings(SettingsAction::BeginShortcutCapture) => demo.capturing = true,
            Action::Settings(SettingsAction::CancelShortcutCapture) => demo.capturing = false,
            Action::Settings(SettingsAction::Set(change)) => {
                let language_or_theme =
                    matches!(change, SettingChange::Language(_) | SettingChange::Theme(_));
                demo.apply(change);
                if language_or_theme {
                    // a resync: every label changes
                    shared
                        .gui
                        .send(UiUpdate::Snapshot(Box::new(demo.snapshot())));
                    return;
                }
            }
            _ => return,
        }
        if demo.open {
            let window = Some(Box::new(demo.window()));
            shared
                .gui
                .send(UiUpdate::State(StateUpdate::Settings(window)));
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let gui = Gui::new()?;
    let demo = Demo {
        values: SettingsValues {
            start_at_login: true,
            start_minimized: false,
            close_minimizes: true,
            minimize_to_tray: true,
            global_shortcut: KeyChord {
                modifiers: Modifiers {
                    ctrl: true,
                    alt: false,
                    shift: true,
                    logo: false,
                },
                key: Key::Space,
            },
            auto_lock_minutes: 15,
            clipboard_clear_seconds: 15,
            language: if has("--italian") {
                Language::Italian
            } else {
                Language::English
            },
            theme: if has("--light") {
                Theme::Light
            } else {
                Theme::Dark
            },
            save_automatically: false,
            key_custody: false,
            hello_unlock: true,
        },
        open: !has("--main"),
        about: has("--about"),
        capturing: has("--capture"),
        error: None,
    };
    let app = Arc::new(FakeApp(Arc::new(Shared {
        demo: Mutex::new(demo),
        gui: gui.update_sink(),
    })));
    gui.run(app)?;
    Ok(())
}
