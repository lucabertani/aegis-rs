//! The unlock screen and the "new database" form with a small fake app: the real GUI
//! (`aegis_ui_slint::Gui`) driven by something that stands in for `aegis-app`, so that the two
//! screens can be tried by hand (and photographed) without opening any file.
//!
//! It opens no file and writes nothing. The fake app answers the way the real one does: a password
//! sent with `Submit` makes the screen busy for a moment, the boxes are emptied
//! (`ClearSecretInputs`), and then either the main window appears (a made-up empty database) or the
//! screen shows an error. Run:
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example unlock_demo
//! cargo run --release -p aegis-ui-slint --example unlock_demo -- --create --italian --light
//! ```
//!
//! The password that unlocks is `demo`; any other is refused with an error. A new database is
//! "created" when it has a location and the two passwords (or a key file) agree. The lock button
//! of the main window comes back here.
//!
//! Options: `--light`, `--italian`, `--create` (the new database form), `--busy` (the screen is busy
//! and stays so), `--error` (an error is shown), `--hello` (offers "Unlock with Windows"),
//! `--key-file` (a key file is chosen).
//!
//! The texts of this file are demo texts: this is an example, not the library.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, Bounds, Catalog, CipherChoice, CreateForm,
    CryptoForm, CryptoLimits, DatabaseHeader, EntryList, GroupTree, KdfChoice, KeyFileChoice,
    Language, Lifecycle, MainWindow, Pane, Revision, RowView, Snapshot, StateUpdate, TextKey,
    Theme, Transient, UiUpdate, UnlockAction, UnlockScreen, UpdateSink,
};
use aegis_ui_slint::Gui;

const DATABASE: &str = "C:\\Users\\demo\\Documents\\Family.kdbx";
const KEY_FILE: &str = "C:\\Users\\demo\\Documents\\family.keyx";
const NEW_DATABASE: &str = "C:\\Users\\demo\\Documents\\New.kdbx";
const NEW_KEY_FILE: &str = "C:\\Users\\demo\\Documents\\New.keyx";

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::Reveal => ("Show", "Mostra"),
        TextKey::Conceal => ("Hide", "Nascondi"),
        TextKey::Browse => ("Browse\u{2026}", "Sfoglia\u{2026}"),
        TextKey::AppLock => ("Lock the database", "Blocca il database"),
        TextKey::AppSaveDatabase => ("Save the database", "Salva il database"),
        TextKey::UnlockTitle => ("Unlock database", "Sblocca il database"),
        TextKey::UnlockDatabaseFile => ("Database file", "File del database"),
        TextKey::UnlockPassword => ("Password", "Password"),
        TextKey::UnlockKeyFile => ("Key file", "File chiave"),
        TextKey::UnlockNoKeyFile => ("No key file", "Nessun file chiave"),
        TextKey::UnlockSubmit => ("Unlock", "Sblocca"),
        TextKey::UnlockWithSystem => ("Unlock with Windows", "Sblocca con Windows"),
        TextKey::UnlockOpenOther => ("Open another database", "Apri un altro database"),
        TextKey::UnlockCreateNew => ("New database", "Nuovo database"),
        TextKey::UnlockBusy => ("Unlocking\u{2026}", "Sblocco in corso\u{2026}"),
        TextKey::CreateTitle => ("New database", "Nuovo database"),
        TextKey::CreateLocation => ("Location", "Posizione"),
        TextKey::CreatePassword => ("Password", "Password"),
        TextKey::CreateConfirmPassword => ("Repeat password", "Ripeti la password"),
        TextKey::CreateKeyFileNone => ("No key file", "Nessun file chiave"),
        TextKey::CreateKeyFileExisting => {
            ("Use an existing key file", "Usa un file chiave esistente")
        }
        TextKey::CreateKeyFileGenerate => ("Create a new key file", "Crea un nuovo file chiave"),
        TextKey::CreateSubmit => ("Create", "Crea"),
        TextKey::CreateBusy => ("Creating\u{2026}", "Creazione in corso\u{2026}"),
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
        TextKey::DbRemoveKeyFile => ("Remove key file", "Togli il file chiave"),
        _ => {
            // the rest is not drawn by these screens
            return key.id().to_owned();
        }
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

/// The defaults of a new database (D45).
fn default_crypto() -> CryptoForm {
    CryptoForm {
        cipher: CipherChoice::Aes256,
        kdf: KdfChoice::Argon2d,
        aes_rounds: 100_000,
        argon2_iterations: 10,
        argon2_memory_mib: 64,
        argon2_parallelism: 4,
        compression: true,
    }
}

struct Demo {
    italian: bool,
    dark: bool,
    hello: bool,
    path: String,
    key_file: Option<String>,
    busy: bool,
    error: Option<String>,
    create: Option<CreateForm>,
    /// Counts the requests, so that an answer that is no longer wanted is dropped.
    ticket: u64,
}

impl Demo {
    fn say(&self, en: &str, it: &str) -> String {
        if self.italian { it } else { en }.to_owned()
    }

    fn screen(&self) -> UnlockScreen {
        UnlockScreen {
            database_path: self.path.clone(),
            key_file_path: self.key_file.clone(),
            system_unlock_available: self.hello,
            busy: self.busy,
            error: self.error.clone(),
            create: self.create.clone().map(Box::new),
        }
    }

    fn catalog(&self) -> Arc<Catalog> {
        let italian = self.italian;
        let language = if italian {
            Language::Italian
        } else {
            Language::English
        };
        Arc::new(Catalog::build(language, |key| text_of(key, italian)))
    }

    fn appearance(&self) -> Appearance {
        Appearance {
            theme: if self.dark { Theme::Dark } else { Theme::Light },
            language: if self.italian {
                Language::Italian
            } else {
                Language::English
            },
        }
    }

    fn new_form(&self) -> CreateForm {
        CreateForm {
            path: String::new(),
            key_file: KeyFileChoice::None,
            crypto: default_crypto(),
            crypto_limits: limits(),
            busy: false,
            error: None,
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

    fn push_screen(&self, demo: &Demo) {
        self.gui
            .send(UiUpdate::State(StateUpdate::Unlock(Some(Box::new(
                demo.screen(),
            )))));
    }

    /// The made-up database that "opens".
    fn open_database(&self, demo: &mut Demo, name: &str) {
        demo.busy = false;
        demo.error = None;
        demo.create = None;
        let main = MainWindow {
            header: DatabaseHeader {
                name: name.to_owned(),
                path: demo.path.clone(),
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
        };
        self.gui.send(UiUpdate::Batch(vec![
            StateUpdate::Lifecycle(Lifecycle::Unlocked),
            StateUpdate::Unlock(None),
            StateUpdate::Main(Some(Box::new(main))),
        ]));
    }

    /// The screen is busy; after a moment the request ends with `outcome`.
    fn start_job(self: &Arc<Self>, demo: &mut Demo, outcome: Outcome) {
        demo.ticket += 1;
        let ticket = demo.ticket;
        if let Some(form) = demo.create.as_mut() {
            form.busy = true;
            form.error = None;
        } else {
            demo.busy = true;
            demo.error = None;
        }
        self.push_screen(demo);
        let shared = Arc::clone(self);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(1200));
            let mut demo = shared.lock();
            if demo.ticket != ticket {
                return;
            }
            match outcome {
                Outcome::Opens(name) => shared.open_database(&mut demo, &name),
                Outcome::Fails(message) => {
                    if let Some(form) = demo.create.as_mut() {
                        form.busy = false;
                        form.error = Some(message);
                    } else {
                        demo.busy = false;
                        demo.error = Some(message);
                    }
                    shared.push_screen(&demo);
                }
            }
        });
    }

    fn clear_secret_boxes(&self) {
        self.gui
            .send(UiUpdate::Transient(Transient::ClearSecretInputs));
    }
}

enum Outcome {
    Opens(String),
    Fails(String),
}

struct FakeApp(Arc<Shared>);

impl FakeApp {
    fn unlock(&self, action: UnlockAction) {
        let shared = &self.0;
        let mut demo = shared.lock();
        // while a request runs the app takes nothing, and empties the box of a password
        let busy = demo.busy || demo.create.as_ref().is_some_and(|c| c.busy);
        if busy {
            if matches!(
                action,
                UnlockAction::Submit { .. } | UnlockAction::CreateSubmit { .. }
            ) {
                shared.clear_secret_boxes();
            }
            return;
        }
        match action {
            UnlockAction::SetDatabasePath(path) => {
                demo.path = path;
                demo.error = None;
            }
            UnlockAction::BrowseDatabase => {
                demo.path = DATABASE.to_owned();
                demo.error = None;
            }
            UnlockAction::SetKeyFilePath(path) => {
                demo.key_file = (!path.is_empty()).then_some(path);
                demo.error = None;
            }
            UnlockAction::BrowseKeyFile => demo.key_file = Some(KEY_FILE.to_owned()),
            UnlockAction::ClearKeyFile => demo.key_file = None,
            UnlockAction::Submit { password } => {
                shared.clear_secret_boxes();
                let outcome = if demo.path.trim().is_empty() {
                    Outcome::Fails(demo.say(
                        "Choose a database to open.",
                        "Scegli il database da aprire.",
                    ))
                } else if password.as_ref().is_some_and(|p| p.as_str() == "demo") {
                    Outcome::Opens("Family".to_owned())
                } else {
                    Outcome::Fails(demo.say(
                        "Wrong password or key file (in this demo the password is \"demo\").",
                        "Password o file chiave errati (in questa demo la password \u{e8} \"demo\").",
                    ))
                };
                shared.start_job(&mut demo, outcome);
                return;
            }
            UnlockAction::UnlockWithSystem => {
                let outcome = Outcome::Opens("Family".to_owned());
                shared.start_job(&mut demo, outcome);
                return;
            }
            UnlockAction::StartCreate => demo.create = Some(demo.new_form()),
            UnlockAction::CancelCreate => demo.create = None,
            UnlockAction::CreateSetPath(path) => {
                if let Some(form) = demo.create.as_mut() {
                    form.path = path;
                    form.error = None;
                }
            }
            UnlockAction::CreateBrowsePath => {
                if let Some(form) = demo.create.as_mut() {
                    form.path = NEW_DATABASE.to_owned();
                    form.error = None;
                }
            }
            UnlockAction::CreateSetKeyFile(choice) => {
                if let Some(form) = demo.create.as_mut() {
                    form.key_file = choice;
                    form.error = None;
                }
            }
            UnlockAction::CreateBrowseKeyFile => {
                if let Some(form) = demo.create.as_mut() {
                    form.key_file = match &form.key_file {
                        KeyFileChoice::Generate(_) => {
                            KeyFileChoice::Generate(NEW_KEY_FILE.to_owned())
                        }
                        _ => KeyFileChoice::Existing(KEY_FILE.to_owned()),
                    };
                }
            }
            UnlockAction::CreateSetCrypto(form) => {
                if let Some(create) = demo.create.as_mut() {
                    create.crypto = form;
                    create.error = None;
                }
            }
            UnlockAction::CreateSubmit {
                password,
                confirmation,
            } => {
                shared.clear_secret_boxes();
                let Some(form) = demo.create.clone() else {
                    return;
                };
                let typed = password.as_ref().map_or("", |p| p.as_str());
                let again = confirmation.as_ref().map_or("", |p| p.as_str());
                let problem = if form.path.trim().is_empty() {
                    Some(demo.say(
                        "Choose where to create the database.",
                        "Scegli dove creare il database.",
                    ))
                } else if typed != again {
                    Some(demo.say("The two passwords differ.", "Le due password sono diverse."))
                } else if typed.is_empty() && form.key_file == KeyFileChoice::None {
                    Some(demo.say(
                        "Give a password or a key file.",
                        "Indica una password o un file chiave.",
                    ))
                } else {
                    None
                };
                let outcome = match problem {
                    Some(message) => Outcome::Fails(message),
                    None => {
                        demo.path = form.path.clone();
                        Outcome::Opens("New".to_owned())
                    }
                };
                shared.start_job(&mut demo, outcome);
                return;
            }
        }
        shared.push_screen(&demo);
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        match action {
            Action::App(AppAction::Ready) => {
                let demo = self.0.lock();
                let mut snapshot =
                    Snapshot::new(demo.catalog(), demo.appearance(), Lifecycle::Locked);
                snapshot.unlock = Some(Box::new(demo.screen()));
                self.0.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
            }
            Action::App(AppAction::CloseRequested(_) | AppAction::Quit) => {
                // there is no tray here: closing the window ends the demo
                std::process::exit(0);
            }
            Action::App(AppAction::Lock) => {
                let mut demo = self.0.lock();
                demo.busy = false;
                demo.error = None;
                demo.create = None;
                self.0.gui.send(UiUpdate::Batch(vec![
                    StateUpdate::Lifecycle(Lifecycle::Locked),
                    StateUpdate::Main(None),
                    StateUpdate::Unlock(Some(Box::new(demo.screen()))),
                ]));
            }
            Action::Unlock(action) => self.unlock(action),
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let gui = Gui::new()?;
    let mut demo = Demo {
        italian: has("--italian"),
        dark: !has("--light"),
        hello: has("--hello"),
        path: DATABASE.to_owned(),
        key_file: has("--key-file").then(|| KEY_FILE.to_owned()),
        busy: false,
        error: None,
        create: None,
        ticket: 0,
    };
    if has("--create") {
        demo.create = Some(demo.new_form());
    }
    let error = Some(demo.say(
        "Wrong password or key file (in this demo the password is \"demo\").",
        "Password o file chiave errati (in questa demo la password \u{e8} \"demo\").",
    ));
    if has("--error") {
        match demo.create.as_mut() {
            Some(form) => form.error = error,
            None => demo.error = error,
        }
    }
    if has("--busy") {
        match demo.create.as_mut() {
            Some(form) => form.busy = true,
            None => demo.busy = true,
        }
    }
    let app = Arc::new(FakeApp(Arc::new(Shared {
        demo: Mutex::new(demo),
        gui: gui.update_sink(),
    })));
    gui.run(app)?;
    Ok(())
}
