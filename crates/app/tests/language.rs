//! The language (D28, D60/153): changed from the settings in both directions, it follows into the
//! labels, into a message already on screen, and into the names the app gives to what it creates
//! (the root group of a new database, the recycle bin made by a deletion), and it is kept in the
//! settings file.

mod common;

use std::path::Path;

use aegis_app::AppConfig;
use aegis_core::vault::{EntryFields, Vault};
use aegis_ui_api::{
    Action, AppAction, CipherChoice, Credential, CryptoForm, Delivery, KdfChoice, Language,
    Lifecycle, MainAction, SecretText, SettingChange, SettingsAction, Surface, TextKey,
    UnlockAction,
};
use common::{
    FakeLocale, FakeSettingsStore, Harness, PASSWORD, change_on_disk, read_db, standard_db,
};

/// Changes the language from the settings window, as the user does (the window opens on any
/// screen).
fn switch(h: &Harness, language: Language) {
    if !h.is_open(Surface::Settings) {
        h.send(Action::App(AppAction::OpenSettings));
    }
    h.send(Action::Settings(SettingsAction::Set(
        SettingChange::Language(language),
    )));
}

fn notice_text(h: &Harness) -> String {
    h.ui.notice().expect("a notice is on screen").text
}

fn label(h: &Harness, key: TextKey) -> String {
    h.snapshot().catalog.get(key).to_owned()
}

/// The names of the groups in the tree of the open database, in display order.
fn group_names(h: &Harness) -> Vec<String> {
    h.snapshot()
        .main
        .expect("the main window")
        .groups
        .nodes
        .iter()
        .map(|node| node.name.clone())
        .collect()
}

fn copy_password(h: &Harness, title: &str) {
    h.send(Action::Deliver {
        entry: h.entry(title),
        credential: Credential::Password,
        delivery: Delivery::Copy,
    });
}

fn fast_form(form: CryptoForm) -> CryptoForm {
    CryptoForm {
        cipher: CipherChoice::Aes256,
        kdf: KdfChoice::AesKdf,
        aes_rounds: 1,
        ..form
    }
}

/// Creates a database at `target` from the unlock screen, with the names of the current language.
fn create_db(h: &Harness, target: &Path) {
    h.send(Action::Unlock(UnlockAction::StartCreate));
    let form = h
        .snapshot()
        .unlock
        .expect("unlock screen")
        .create
        .expect("create form");
    h.send(Action::Unlock(UnlockAction::CreateSetCrypto(fast_form(
        form.crypto,
    ))));
    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        target.display().to_string(),
    )));
    let password = || Some(SecretText::copy_of(PASSWORD));
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: password(),
        confirmation: password(),
    }));
    h.run_jobs();
    assert_eq!(
        h.ui.lifecycle(),
        Some(Lifecycle::Unlocked),
        "the database was not created"
    );
}

/// Adds an entry to the root group of the database at `path`, while it is locked.
fn put_entry(path: &Path, title: &str) {
    change_on_disk(path, |vault: &mut Vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title(title))
            .expect("entry");
    });
}

/// The name of the recycle bin group the file holds, if it holds one.
fn bin_name(path: &Path) -> Option<String> {
    let file = read_db(path);
    let vault = file.vault();
    let bin = vault.metadata().recycle_bin()?;
    Some(vault.group(bin).expect("the bin group").name().to_owned())
}

#[test]
fn the_language_switches_both_ways_for_labels_messages_and_the_saved_choice() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));

    // English, and a notice on screen
    copy_password(&h, "Bank");
    assert_eq!(label(&h, TextKey::AppLock), "Lock");
    assert_eq!(notice_text(&h), "Password copied, cleared in 15 s.");

    // to Italian: the labels change, and the notice already shown is written again in Italian
    switch(&h, Language::Italian);
    assert_eq!(h.snapshot().catalog.language(), Language::Italian);
    assert_eq!(label(&h, TextKey::AppLock), "Blocca");
    assert_eq!(
        notice_text(&h),
        "Password copiata, verrà cancellata tra 15 s."
    );
    assert_eq!(store.value("language").as_deref(), Some("it"));

    // and back to English
    switch(&h, Language::English);
    assert_eq!(h.snapshot().catalog.language(), Language::English);
    assert_eq!(label(&h, TextKey::AppLock), "Lock");
    assert_eq!(notice_text(&h), "Password copied, cleared in 15 s.");
    assert_eq!(store.value("language").as_deref(), Some("en"));

    // the saved choice wins over the language of the system at the next start
    let again = Harness::with_parts(
        AppConfig::default(),
        store.clone(),
        FakeLocale::tag("it-IT"),
    );
    again.start();
    assert_eq!(again.snapshot().catalog.language(), Language::English);
    assert_eq!(again.snapshot().appearance.language, Language::English);
}

#[test]
fn new_root_and_recycle_bin_names_follow_the_language_and_existing_names_stay() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();

    // Italian: a new database has "Radice" as its root group
    switch(&h, Language::Italian);
    assert_eq!(label(&h, TextKey::UnlockCreateNew), "Nuovo database");
    let it_path = h.dir.join("it.kdbx");
    create_db(&h, &it_path);
    assert_eq!(group_names(&h), ["Radice"]);
    assert_eq!(read_db(&it_path).vault().root().name(), "Radice");

    // the recycle bin is made by the first deletion, with the name of the language then
    h.send(Action::App(AppAction::Lock));
    put_entry(&it_path, "Prova");
    h.unlock(&it_path, PASSWORD);
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Prova"))));
    assert_eq!(group_names(&h), ["Radice", "Cestino"]);
    h.send(Action::App(AppAction::Save));
    assert_eq!(bin_name(&it_path).as_deref(), Some("Cestino"));

    // English: a new database has "Root" and its bin "Recycle Bin"
    h.send(Action::App(AppAction::Lock));
    switch(&h, Language::English);
    assert_eq!(label(&h, TextKey::UnlockCreateNew), "New database");
    let en_path = h.dir.join("en.kdbx");
    create_db(&h, &en_path);
    assert_eq!(group_names(&h), ["Root"]);
    assert_eq!(read_db(&en_path).vault().root().name(), "Root");
    h.send(Action::App(AppAction::Lock));
    put_entry(&en_path, "Test");
    h.unlock(&en_path, PASSWORD);
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Test"))));
    assert_eq!(group_names(&h), ["Root", "Recycle Bin"]);
    h.send(Action::App(AppAction::Save));
    assert_eq!(bin_name(&en_path).as_deref(), Some("Recycle Bin"));

    // the names already in the Italian file stay Italian when it is opened in English (D49)
    h.send(Action::App(AppAction::Lock));
    h.unlock(&it_path, PASSWORD);
    assert_eq!(group_names(&h), ["Radice", "Cestino"]);
    assert_eq!(store.value("language").as_deref(), Some("en"));
}

#[test]
fn file_dialogs_get_their_title_and_file_type_names_in_the_current_language() {
    use aegis_platform::PickRequest;

    let h = Harness::new();
    h.start();

    // English first: the browse button of the unlock screen asks for a database
    h.send(Action::Unlock(UnlockAction::BrowseDatabase));
    h.send(Action::Unlock(UnlockAction::BrowseKeyFile));
    // then Italian: the same requests, the other language, with no other call in between
    switch(&h, Language::Italian);
    h.send(Action::App(AppAction::CloseRequested(Surface::Settings)));
    h.send(Action::Unlock(UnlockAction::BrowseDatabase));
    h.send(Action::Unlock(UnlockAction::BrowseKeyFile));

    let asked = h.picker.asked_with_texts();
    assert_eq!(asked.len(), 4);
    let (request, english) = &asked[0];
    assert_eq!(*request, PickRequest::OpenDatabase);
    assert_eq!(english.title, "Open database");
    assert_eq!(english.database_filter, "KeePass databases (*.kdbx)");
    assert_eq!(english.all_files_filter, "All files (*.*)");
    assert_eq!(asked[1].0, PickRequest::OpenKeyFile);
    assert_eq!(asked[1].1.title, "Choose the key file");
    assert_eq!(asked[1].1.key_file_filter, "Key files (*.keyx, *.key)");

    let (request, italian) = &asked[2];
    assert_eq!(*request, PickRequest::OpenDatabase);
    assert_eq!(italian.title, "Apri database");
    assert_eq!(italian.database_filter, "Database KeePass (*.kdbx)");
    assert_eq!(italian.all_files_filter, "Tutti i file (*.*)");
    assert_eq!(asked[3].1.title, "Scegli il file chiave");
    assert_eq!(asked[3].1.key_file_filter, "File chiave (*.keyx, *.key)");
    assert_eq!(italian.png_filter, "Immagini PNG (*.png)");
}
