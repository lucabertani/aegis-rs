//! The database settings window with a small fake app: the real GUI (`aegis_ui_slint::Gui`)
//! driven by something that stands in for `aegis-app`, so that the window of step 4.10 can be tried
//! by hand (and photographed) without opening any file. It opens no file and writes nothing.
//!
//! The fake app answers the way the real one does: every edit goes to a draft that the window
//! draws back, a new password is compared with its confirmation, "Apply" closes the window and
//! marks the database as unsaved, "Cancel" discards the draft, the boxes that hold a password are
//! emptied (`ClearSecretInputs`) after a password is sent.
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example dbsettings_demo
//! cargo run --release -p aegis-ui-slint --example dbsettings_demo -- --open --italian --light
//! ```
//!
//! Options: `--open` (the window is open at the start), `--light`, `--italian`, `--key-file` (the
//! master key has a key file besides the password), `--custody` (the database was opened from key
//! custody: changes of the master key and of the encryption are refused with the app's message),
//! `--locked` (the window gets `credentials_locked`: master password, key file and encryption are
//! disabled in advance, D94/330), `--error` (the window starts with an error), `--dirty` (it starts with a change made),
//! `--history-unlimited` (no history limit), `--browser-group` (the entries saved from the browser go
//! to `Email/Work`, step 6.20). The button with the key opens the window, as does
//! `Ctrl+Shift+D`.
//!
//! The texts of this file are the app's own (copied for the keys the window draws), the rest of
//! the catalogue shows its identifiers: this is an example, not the library.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, Bounds, Catalog, CipherChoice, CryptoForm,
    CryptoLimits, DatabaseHeader, DatabaseSettings, DatabaseSettingsAction, EntryList, GroupId,
    GroupNode, GroupTree, IconRef, KdfChoice, KeyFileChoice, Language, Lifecycle, MainWindow,
    Notice, NoticeKind, Pane, Revision, RowView, Snapshot, StateUpdate, Surface, TextKey, Theme,
    Transient, UiUpdate, UpdateSink,
};
use aegis_ui_slint::Gui;

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::Ok => ("OK", "OK"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::Apply => ("Apply", "Applica"),
        TextKey::Reveal => ("Show", "Mostra"),
        TextKey::Conceal => ("Hide", "Nascondi"),
        TextKey::Browse => ("Browse…", "Sfoglia…"),
        TextKey::AppLock => ("Lock", "Blocca"),
        TextKey::AppSaveDatabase => ("Save database", "Salva il database"),
        TextKey::AppDatabaseSettings => ("Database settings", "Impostazioni del database"),
        TextKey::UnlockPassword => ("Password", "Password"),
        TextKey::UnlockKeyFile => ("Key file", "File chiave"),
        TextKey::UnlockNoKeyFile => ("No key file", "Nessun file chiave"),
        TextKey::CreateConfirmPassword => ("Repeat password", "Ripeti la password"),
        TextKey::CreateKeyFileGenerate => ("Create a new key file", "Crea un nuovo file chiave"),
        TextKey::CryptoTitle => ("Encryption", "Cifratura"),
        TextKey::CryptoCipher => ("Cipher", "Cifrario"),
        TextKey::CryptoCipherAes256 => ("AES-256", "AES-256"),
        TextKey::CryptoCipherTwofish => ("Twofish", "Twofish"),
        TextKey::CryptoCipherChaCha20 => ("ChaCha20", "ChaCha20"),
        TextKey::CryptoKdf => ("Key derivation", "Derivazione della chiave"),
        TextKey::CryptoKdfAes => ("AES-KDF", "AES-KDF"),
        TextKey::CryptoKdfArgon2d => ("Argon2d", "Argon2d"),
        TextKey::CryptoKdfArgon2id => ("Argon2id", "Argon2id"),
        TextKey::CryptoAesRounds => ("Rounds", "Giri"),
        TextKey::CryptoIterations => ("Iterations", "Iterazioni"),
        TextKey::CryptoMemoryMib => ("Memory (MiB)", "Memoria (MiB)"),
        TextKey::CryptoParallelism => ("Parallelism", "Parallelismo"),
        TextKey::CryptoCompression => ("Compress the database", "Comprimi il database"),
        TextKey::CryptoAdvanced => ("Advanced settings", "Impostazioni avanzate"),
        TextKey::DbTitle => ("Database settings", "Impostazioni del database"),
        TextKey::DbName => ("Name", "Nome"),
        TextKey::DbDescription => ("Description", "Descrizione"),
        TextKey::DbDefaultUsername => ("Default user name", "Nome utente predefinito"),
        TextKey::DbBrowserGroup => (
            "Group for entries saved from the browser",
            "Gruppo per le voci salvate dal browser",
        ),
        TextKey::DbRecycleBinEnabled => ("Use the recycle bin", "Usa il cestino"),
        TextKey::DbHistoryMaxItems => ("Versions kept per entry", "Versioni conservate per voce"),
        TextKey::DbHistoryMaxSizeMib => (
            "History size per entry (MiB)",
            "Dimensione della cronologia per voce (MiB)",
        ),
        TextKey::DbUnlimited => ("Unlimited", "Illimitata"),
        TextKey::DbCredentials => ("Master key", "Chiave principale"),
        TextKey::DbChangePassword => ("Change password", "Cambia la password"),
        TextKey::DbRemovePassword => ("Remove password", "Rimuovi la password"),
        TextKey::DbChangeKeyFile => ("Change key file", "Cambia il file chiave"),
        TextKey::DbRemoveKeyFile => ("Remove key file", "Rimuovi il file chiave"),
        TextKey::DbEncryption => ("Encryption", "Cifratura"),
        TextKey::DbFormat => ("Format", "Formato"),
        TextKey::DbPasswordSet => ("A password is set", "La password è impostata"),
        TextKey::DbPasswordNone => ("No password", "Nessuna password"),
        TextKey::DbKeyFileSet => ("A key file is set", "Il file chiave è impostato"),
        TextKey::DbPasswordPending => (
            "The new password is used after \"Apply\"",
            "La nuova password sarà usata dopo \"Applica\"",
        ),
        TextKey::DbKeyFilePending => (
            "The new key file is used after \"Apply\"",
            "Il nuovo file chiave sarà usato dopo \"Applica\"",
        ),
        TextKey::DbCredentialsLocked => (
            "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password.",
            "Per cambiare la master password, il file chiave o le impostazioni di cifratura, blocca il database e sbloccalo con la master password.",
        ),
        TextKey::MainGroups => ("Groups", "Gruppi"),
        TextKey::MainEntries => ("Entries", "Voci"),
        TextKey::MainDetails => ("Details", "Dettagli"),
        TextKey::MainSearchPlaceholder => ("Search", "Cerca"),
        TextKey::MainClearSearch => ("Clear the search", "Cancella la ricerca"),
        TextKey::MainNoSelection => ("Select an entry", "Seleziona una voce"),
        TextKey::MainNoEntries => ("No entries", "Nessuna voce"),
        TextKey::MainUnsaved => ("Unsaved changes", "Modifiche non salvate"),
        TextKey::MainReadOnly => ("Read-only file", "File di sola lettura"),
        TextKey::FieldTitle => ("Title", "Titolo"),
        TextKey::MainNewEntry => ("New entry", "Nuova voce"),
        TextKey::MainEditEntry => ("Edit entry", "Modifica la voce"),
        _ => return key.id().to_owned(),
    };
    if italian { it } else { en }.to_owned()
}

fn limits() -> CryptoLimits {
    CryptoLimits {
        aes_rounds: Bounds {
            min: 1,
            max: 1_000_000_000,
        },
        argon2_iterations: Bounds {
            min: 1,
            max: 1_000_000_000,
        },
        argon2_memory_mib: Bounds { min: 1, max: 4096 },
        argon2_parallelism: Bounds { min: 1, max: 128 },
    }
}

struct Options {
    open: bool,
    light: bool,
    italian: bool,
    key_file: bool,
    custody: bool,
    locked: bool,
    error: bool,
    dirty: bool,
    unlimited: bool,
    browser_group: bool,
}

struct Demo {
    options: Options,
    /// The window as the database has it.
    original: DatabaseSettings,
    /// The draft, while the window is open.
    draft: Option<DatabaseSettings>,
    /// The master key changed in the draft.
    key_changed: bool,
    unsaved: bool,
}

impl Demo {
    fn new(options: Options) -> Self {
        let original = DatabaseSettings {
            name: "Family".to_owned(),
            description: "Shared passwords of the house".to_owned(),
            default_username: "luca".to_owned(),
            browser_groups: vec![
                "Family".to_owned(),
                "Email".to_owned(),
                "Email/Work".to_owned(),
                "Shopping".to_owned(),
            ],
            browser_group: if options.browser_group { 2 } else { 0 },
            recycle_bin_enabled: true,
            history_max_items: (!options.unlimited).then_some(10),
            history_max_size_mib: (!options.unlimited).then_some(6),
            crypto: CryptoForm {
                cipher: CipherChoice::Aes256,
                kdf: KdfChoice::Argon2d,
                aes_rounds: 100_000,
                argon2_iterations: 10,
                argon2_memory_mib: 64,
                argon2_parallelism: 4,
                compression: true,
            },
            crypto_limits: limits(),
            has_password: true,
            has_key_file: options.key_file,
            credentials_locked: options.locked,
            format: "KDBX 4.1".to_owned(),
            dirty: false,
            busy: false,
            error: None,
        };
        Self {
            options,
            original,
            draft: None,
            key_changed: false,
            unsaved: false,
        }
    }

    fn say(&self, en: &str, it: &str) -> String {
        if self.options.italian { it } else { en }.to_owned()
    }

    fn open(&mut self) {
        let mut draft = self.original.clone();
        if self.options.error {
            draft.error = Some(self.say(
                "The two passwords are different.",
                "Le due password sono diverse.",
            ));
        }
        if self.options.dirty {
            draft.name = "Family and friends".to_owned();
            draft.dirty = true;
        }
        self.draft = Some(draft);
        self.key_changed = false;
    }

    fn refresh_dirty(&mut self) {
        if let Some(draft) = self.draft.as_mut() {
            let mut same = draft.clone();
            same.dirty = false;
            same.error = None;
            same.has_password = self.original.has_password;
            same.has_key_file = self.original.has_key_file;
            let mut base = self.original.clone();
            base.error = None;
            draft.dirty = same != base || self.key_changed;
        }
    }

    fn snapshot(&self) -> Snapshot {
        let italian = self.options.italian;
        let mut snapshot = Snapshot::new(
            Arc::new(Catalog::build(
                if italian {
                    Language::Italian
                } else {
                    Language::English
                },
                |key| text_of(key, italian),
            )),
            Appearance {
                theme: if self.options.light {
                    Theme::Light
                } else {
                    Theme::Dark
                },
                language: if italian {
                    Language::Italian
                } else {
                    Language::English
                },
            },
            Lifecycle::Unlocked,
        );
        snapshot.main = Some(Box::new(MainWindow {
            header: self.header(),
            groups: tree(),
            selected_group: Some(gid(1)),
            search_query: String::new(),
            list: EntryList {
                rows: RowView::empty(Revision::new(1)),
                selected: None,
            },
            detail: None,
            focus: Pane::Entries,
            columns: Default::default(),
            groups_width: 200,
        }));
        snapshot.database_settings = self.draft.clone().map(Box::new);
        snapshot
    }

    fn header(&self) -> DatabaseHeader {
        DatabaseHeader {
            name: self
                .draft
                .as_ref()
                .map_or_else(|| self.original.name.clone(), |d| d.name.clone()),
            path: "C:\\demo\\Family.kdbx".to_owned(),
            unsaved: self.unsaved,
            read_only: false,
        }
    }
}

fn gid(n: u64) -> GroupId {
    GroupId::from_bytes([n as u8 + 1; 16])
}

fn tree() -> GroupTree {
    let node = |n: u64, depth: u16, name: &str, icon: u8| GroupNode {
        id: gid(n),
        depth,
        name: name.to_owned(),
        icon: Some(IconRef::Standard(icon)),
        entry_count: 0,
        has_children: n == 0,
        expanded: n == 0,
        is_recycle_bin: false,
        in_recycle_bin: false,
    };
    GroupTree {
        nodes: Arc::from(vec![
            node(0, 0, "Family", 48),
            node(1, 1, "Email", 19),
            node(2, 1, "Shopping", 48),
        ]),
    }
}

struct FakeApp {
    state: Mutex<Demo>,
    gui: Arc<dyn UpdateSink>,
}

impl FakeApp {
    fn lock(&self) -> MutexGuard<'_, Demo> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self, change: StateUpdate) {
        self.gui.send(UiUpdate::State(change));
    }

    fn push(&self, demo: &mut Demo) {
        demo.refresh_dirty();
        self.state(StateUpdate::DatabaseSettings(
            demo.draft.clone().map(Box::new),
        ));
    }

    fn clear_inputs(&self) {
        self.gui
            .send(UiUpdate::Transient(Transient::ClearSecretInputs));
    }

    fn close(&self, demo: &mut Demo) {
        demo.draft = None;
        self.clear_inputs();
        self.state(StateUpdate::DatabaseSettings(None));
    }

    fn settings(&self, action: DatabaseSettingsAction) {
        let mut demo = self.lock();
        if demo.draft.is_none() {
            return;
        }
        let custody_refused = demo.options.custody
            && match &action {
                DatabaseSettingsAction::ChangePassword { .. }
                | DatabaseSettingsAction::RemovePassword
                | DatabaseSettingsAction::ChangeKeyFile(_)
                | DatabaseSettingsAction::RemoveKeyFile
                | DatabaseSettingsAction::BrowseKeyFile => true,
                DatabaseSettingsAction::SetCrypto(form) => *form != demo.original.crypto,
                _ => false,
            };
        if custody_refused {
            if matches!(action, DatabaseSettingsAction::ChangePassword { .. }) {
                self.clear_inputs();
            }
            let message = demo.say(
                "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password.",
                "Per cambiare la password principale, il file chiave o le impostazioni di cifratura, blocca il database e sbloccalo con la password principale.",
            );
            if let Some(draft) = demo.draft.as_mut() {
                // the edit is refused: the draft keeps what it had
                draft.error = Some(message);
            }
            self.push(&mut demo);
            return;
        }
        let keep_one = demo.say(
            "The master key needs a password or a key file.",
            "La chiave principale richiede una password o un file chiave.",
        );
        let differ = demo.say(
            "The two passwords are different.",
            "Le due password sono diverse.",
        );
        let mut key_changed = demo.key_changed;
        match action {
            DatabaseSettingsAction::Apply => {
                let changed = demo.draft.as_ref().is_some_and(|d| d.dirty);
                if let Some(draft) = demo.draft.take() {
                    demo.original = DatabaseSettings {
                        dirty: false,
                        error: None,
                        ..draft
                    };
                }
                demo.unsaved |= changed;
                self.close(&mut demo);
                self.state(StateUpdate::Header(demo.header()));
                let text = demo.say("Settings applied.", "Impostazioni applicate.");
                self.state(StateUpdate::Notice(Some(Notice {
                    kind: NoticeKind::Success,
                    text,
                })));
                return;
            }
            DatabaseSettingsAction::Cancel => {
                self.close(&mut demo);
                return;
            }
            other => {
                let Some(draft) = demo.draft.as_mut() else {
                    return;
                };
                draft.error = None;
                match other {
                    DatabaseSettingsAction::SetName(text) => draft.name = text,
                    DatabaseSettingsAction::SetDescription(text) => draft.description = text,
                    DatabaseSettingsAction::SetDefaultUsername(text) => {
                        draft.default_username = text;
                    }
                    DatabaseSettingsAction::SetBrowserGroup(position) => {
                        if position < draft.browser_groups.len() {
                            draft.browser_group = position;
                        }
                    }
                    DatabaseSettingsAction::SetRecycleBinEnabled(on) => {
                        draft.recycle_bin_enabled = on;
                    }
                    DatabaseSettingsAction::SetHistoryMaxItems(items) => {
                        draft.history_max_items = items;
                    }
                    DatabaseSettingsAction::SetHistoryMaxSizeMib(size) => {
                        draft.history_max_size_mib = size;
                    }
                    DatabaseSettingsAction::SetCrypto(form) => draft.crypto = form,
                    DatabaseSettingsAction::ChangePassword {
                        password,
                        confirmation,
                    } => {
                        if password.as_str() != confirmation.as_str() {
                            draft.error = Some(differ);
                        } else {
                            draft.has_password = true;
                            key_changed = true;
                        }
                        self.clear_inputs();
                    }
                    DatabaseSettingsAction::RemovePassword => {
                        if draft.has_key_file {
                            draft.has_password = false;
                            key_changed = true;
                        } else {
                            draft.error = Some(keep_one);
                        }
                    }
                    DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::None)
                    | DatabaseSettingsAction::RemoveKeyFile => {
                        if draft.has_password {
                            draft.has_key_file = false;
                            key_changed = true;
                        } else {
                            draft.error = Some(keep_one);
                        }
                    }
                    DatabaseSettingsAction::ChangeKeyFile(_) => {
                        draft.has_key_file = true;
                        key_changed = true;
                    }
                    DatabaseSettingsAction::BrowseKeyFile => {
                        // the picker: the demo picks a made-up file
                        draft.has_key_file = true;
                        key_changed = true;
                    }
                    DatabaseSettingsAction::Apply | DatabaseSettingsAction::Cancel => {}
                }
            }
        }
        demo.key_changed = key_changed;
        self.push(&mut demo);
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        match action {
            Action::App(AppAction::Ready) => {
                let mut demo = self.lock();
                if demo.options.open {
                    demo.open();
                    demo.refresh_dirty();
                }
                let snapshot = demo.snapshot();
                drop(demo);
                self.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
            }
            Action::App(AppAction::OpenDatabaseSettings) => {
                let mut demo = self.lock();
                if demo.draft.is_none() {
                    demo.open();
                    self.push(&mut demo);
                }
            }
            Action::App(AppAction::CloseRequested(Surface::DatabaseSettings)) => {
                let mut demo = self.lock();
                self.close(&mut demo);
            }
            Action::App(AppAction::CloseRequested(_) | AppAction::Quit | AppAction::Lock) => {
                std::process::exit(0)
            }
            Action::DatabaseSettings(action) => self.settings(action),
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let demo = Demo::new(Options {
        open: has("--open"),
        light: has("--light"),
        italian: has("--italian"),
        key_file: has("--key-file"),
        custody: has("--custody"),
        locked: has("--locked"),
        error: has("--error"),
        dirty: has("--dirty"),
        unlimited: has("--history-unlimited"),
        browser_group: has("--browser-group"),
    });
    let gui = Gui::new()?;
    let app = Arc::new(FakeApp {
        state: Mutex::new(demo),
        gui: gui.update_sink(),
    });
    gui.run(app)?;
    Ok(())
}
