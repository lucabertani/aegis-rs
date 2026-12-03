//! The save queue and what a save can report: coalescing, read-only files, files held by another
//! program, files changed on disk, saves that follow a change of master key or encryption.

mod common;

use std::path::{Path, PathBuf};

use aegis_app::{AppConfig, Event};
use aegis_core::vault::EntryFields;
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, CryptoForm, DatabaseSettingsAction, DialogKind, KdfChoice,
    KeyFileChoice, Lifecycle, MainAction, NoticeKind, SecretText, Surface, UnlockAction,
};
use common::{Harness, PASSWORD, change_on_disk, read_db, standard_db};

fn open_standard_with(config: AppConfig) -> (Harness, PathBuf) {
    let h = Harness::with_config(config);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn autosave_config() -> AppConfig {
    let mut settings = aegis_app::Settings::default();
    settings.values.save_automatically = true;
    AppConfig {
        settings,
        ..AppConfig::default()
    }
}

fn open_standard() -> (Harness, PathBuf) {
    open_standard_with(AppConfig::default())
}

fn unsaved(h: &Harness) -> bool {
    h.snapshot().main.expect("main").header.unsaved
}

fn titles_in_file(path: &Path) -> Vec<String> {
    let file = read_db(path);
    let mut titles: Vec<String> = file
        .vault()
        .entries()
        .map(|e| e.title().to_owned())
        .collect();
    titles.sort();
    titles
}

fn counts(h: &Harness) -> (u32, u32) {
    h.app(|a| a.save_counts())
}

fn delete(h: &Harness, title: &str) {
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry(title))));
}

fn save(h: &Harness) {
    h.send(Action::App(AppAction::Save));
}

fn readonly(path: &Path, on: bool) {
    let mut permissions = std::fs::metadata(path).expect("metadata").permissions();
    permissions.set_readonly(on);
    std::fs::set_permissions(path, permissions).expect("permissions");
}

#[test]
fn changes_wait_for_a_save_command_and_a_save_with_nothing_to_do_only_says_so() {
    let (h, path) = open_standard();
    save(&h);
    assert_eq!(counts(&h), (0, 0), "nothing to save: no save");
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);

    delete(&h, "Bank");
    assert!(unsaved(&h));
    assert_eq!(counts(&h), (0, 0));
    assert!(
        titles_in_file(&path).contains(&"Bank".to_owned()),
        "the file is untouched"
    );

    save(&h);
    assert_eq!(counts(&h), (1, 1));
    assert!(!unsaved(&h));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    // the bin keeps the entry, so the file still has it, now in the bin
    let file = read_db(&path);
    let bank = file
        .vault()
        .entries()
        .find(|e| e.title() == "Bank")
        .unwrap();
    assert!(bank.in_recycle_bin());
}

#[test]
fn many_requests_before_the_queue_runs_make_one_save_with_the_latest_state() {
    let (h, path) = open_standard_with(autosave_config());
    // three edits and two explicit saves handled before the queue is pumped
    let bank = h.entry("Bank");
    let shop = h.entry("Shop");
    h.app(|app| {
        // each deletion asks first; the answers are part of the requests before the pump
        for entry in [bank, shop] {
            app.handle(Action::Main(MainAction::DeleteEntry(entry)));
            let dialog = h.ui.top_dialog().expect("the deletion asks first");
            let choice = dialog
                .choices
                .iter()
                .find(|c| c.role == ChoiceRole::Destructive)
                .expect("a destructive choice");
            app.handle(Action::Dialog {
                dialog: dialog.id,
                choice: choice.id,
            });
        }
        app.handle(Action::App(AppAction::Save));
        app.handle(Action::App(AppAction::Save));
        assert_eq!(
            app.save_counts(),
            (0, 0),
            "requests do not save by themselves"
        );
        app.pump();
        assert_eq!(app.save_counts(), (1, 1), "one save for all the requests");
        app.pump();
        assert_eq!(app.save_counts(), (1, 1), "and nothing more is pending");
    });
    h.check_sync();
    assert!(!unsaved(&h));
    let file = read_db(&path);
    assert!(
        file.vault()
            .entries()
            .filter(|e| e.title() == "Bank" || e.title() == "Shop")
            .all(|e| e.in_recycle_bin()),
        "the saved file has both deletions"
    );
}

#[test]
fn with_autosave_every_change_is_saved_without_a_command() {
    let (h, path) = open_standard_with(autosave_config());
    delete(&h, "Bank");
    assert_eq!(counts(&h), (1, 1));
    assert!(!unsaved(&h));
    delete(&h, "Shop");
    assert_eq!(counts(&h), (2, 2));
    let file = read_db(&path);
    assert_eq!(
        file.vault()
            .entries()
            .filter(|e| e.in_recycle_bin())
            .count(),
        2
    );
}

#[test]
fn a_read_only_file_is_refused_with_an_explanation_and_saves_again_once_writable() {
    let (h, path) = open_standard();
    let before = std::fs::read(&path).unwrap();
    readonly(&path, true);
    delete(&h, "Bank");
    save(&h);
    let dialog = h.ui.top_dialog().expect("an explanation");
    assert_eq!(dialog.kind, DialogKind::ReadOnlyFile);
    assert_eq!(counts(&h), (0, 0), "no write was even tried");
    assert!(h.snapshot().main.unwrap().header.read_only);
    assert!(unsaved(&h));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();

    readonly(&path, false);
    save(&h);
    assert_eq!(counts(&h), (1, 1));
    assert!(!h.snapshot().main.unwrap().header.read_only);
    assert!(!unsaved(&h));
}

#[test]
fn a_database_opened_from_a_read_only_file_says_so_in_its_header() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    readonly(&path, true);
    h.open(&path);
    assert!(h.snapshot().main.unwrap().header.read_only);
}

#[cfg(windows)]
mod locked {
    use std::os::windows::fs::OpenOptionsExt;

    use super::*;

    /// Another program that has the file open and does not allow it to be replaced.
    fn hold(path: &Path) -> std::fs::File {
        // FILE_SHARE_READ | FILE_SHARE_WRITE, but not FILE_SHARE_DELETE
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1 | 2)
            .open(path)
            .expect("hold the file")
    }

    #[test]
    fn a_file_held_by_another_program_is_retried_a_few_times_and_then_reported() {
        let (h, path) = open_standard();
        delete(&h, "Bank");
        let held = hold(&path);
        save(&h);
        // first attempt failed, nothing shown yet, a retry is due in a second
        assert_eq!(counts(&h), (1, 0));
        assert!(h.ui.dialogs().is_empty());
        let wake = h.app(|a| a.next_wakeup()).expect("a retry is due");
        assert!(wake.as_millis() <= 1000);
        h.advance_ms(900);
        assert_eq!(counts(&h), (1, 0), "not yet");
        for expected in 2..=4 {
            h.advance_ms(1100);
            assert_eq!(counts(&h).0, expected);
        }
        let dialog =
            h.ui.top_dialog()
                .expect("after a few tries the user is told");
        assert_eq!(dialog.kind, DialogKind::Error);
        // the retries stopped: more time passing brings no more attempts
        h.advance(10);
        assert_eq!(counts(&h).0, 4, "the retries stopped");
        assert_eq!(h.ui.dialogs().len(), 1);
        assert!(unsaved(&h));

        // the other program lets go; the user says try again
        drop(held);
        assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
        h.check_sync();
        assert_eq!(counts(&h), (5, 1));
        assert!(!unsaved(&h));
        assert!(h.ui.dialogs().is_empty());
    }

    #[test]
    fn the_retry_succeeds_silently_when_the_file_is_free_again_in_time() {
        let (h, path) = open_standard();
        delete(&h, "Bank");
        let held = hold(&path);
        save(&h);
        assert_eq!(counts(&h), (1, 0));
        drop(held);
        h.advance(1);
        assert_eq!(counts(&h), (2, 1));
        assert!(h.ui.dialogs().is_empty());
        assert!(!unsaved(&h));
    }
}

#[test]
fn a_file_changed_on_disk_is_not_overwritten_unless_the_user_says_so() {
    let (h, path) = open_standard();
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title("External"))
            .unwrap();
    });
    delete(&h, "Bank");
    save(&h);
    assert_eq!(counts(&h), (1, 0));
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.kind, DialogKind::FileChangedOnDisk);
    assert_eq!(dialog.choices.len(), 3);
    // the safe answer is the default
    let cancel = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Cancel)
        .unwrap();
    assert_eq!(dialog.default_choice, Some(cancel.id));
    assert!(h.ui.dismiss_top_dialog());
    assert!(unsaved(&h));
    assert!(titles_in_file(&path).contains(&"External".to_owned()));

    // overwrite: our state replaces the file
    save(&h);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(!unsaved(&h));
    assert!(!titles_in_file(&path).contains(&"External".to_owned()));
    assert_eq!(counts(&h), (3, 1));
}

#[test]
fn reload_after_the_question_drops_my_changes_and_shows_the_file() {
    let (h, path) = open_standard();
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title("External"))
            .unwrap();
    });
    delete(&h, "Bank");
    save(&h);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Neutral));
    // the key derivation of the reload runs in the background
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
    assert!(!unsaved(&h));
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
}

#[test]
fn checking_the_file_reloads_it_when_there_are_no_local_changes_and_asks_when_there_are() {
    let (h, path) = open_standard();
    // unchanged
    h.event(Event::CheckFileNow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);
    assert!(h.ui.dialogs().is_empty());

    // changed, no local changes: read again at once (D7)
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title("External"))
            .unwrap();
    });
    h.event(Event::CheckFileNow);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);

    // changed, with local changes: ask
    delete(&h, "Shop");
    change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title("External 2"))
            .unwrap();
    });
    h.event(Event::CheckFileNow);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.dismiss_top_dialog());
    assert!(unsaved(&h));
}

#[test]
fn a_file_that_disappeared_or_no_longer_opens_is_reported_and_a_changed_password_locks() {
    let (h, path) = open_standard();
    let copy = h.dir.join("copy.kdbx");
    std::fs::copy(&path, &copy).unwrap();
    std::fs::remove_file(&path).unwrap();
    h.event(Event::CheckFileNow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    std::fs::rename(&copy, &path).unwrap();

    // the password was changed by another program: reading it again fails, the unlock screen
    // says why
    change_on_disk(&path, |vault| vault.set_password("a different password"));
    h.event(Event::CheckFileNow);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(h.snapshot().unlock.unwrap().error.is_some());
}

#[test]
fn leaving_with_unsaved_changes_asks_and_each_answer_does_what_it_says() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    // lock: cancel keeps everything
    h.send(Action::App(AppAction::Lock));
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.kind, DialogKind::UnsavedChanges);
    assert_eq!(dialog.choices.len(), 3);
    assert!(h.ui.dismiss_top_dialog());
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(unsaved(&h));

    // discard and lock
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let file = read_db(&path);
    assert!(
        !file
            .vault()
            .entries()
            .find(|e| e.title() == "Bank")
            .unwrap()
            .in_recycle_bin()
    );
    drop(file);

    // save and lock
    h.unlock(&path, PASSWORD);
    delete(&h, "Bank");
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let file = read_db(&path);
    assert!(
        file.vault()
            .entries()
            .find(|e| e.title() == "Bank")
            .unwrap()
            .in_recycle_bin()
    );
    drop(file);

    // quit: save and quit
    h.unlock(&path, PASSWORD);
    delete(&h, "Shop");
    h.send(Action::App(AppAction::Quit));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();
    assert!(h.app(|a| a.should_quit()));
    let file = read_db(&path);
    assert!(
        file.vault()
            .entries()
            .find(|e| e.title() == "Shop")
            .unwrap()
            .in_recycle_bin()
    );
}

#[test]
fn save_and_lock_stays_unlocked_when_the_save_fails() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    readonly(&path, true);
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();
    assert_eq!(
        h.ui.lifecycle(),
        Some(Lifecycle::Unlocked),
        "nothing was lost"
    );
    assert_eq!(h.ui.top_dialog().unwrap().kind, DialogKind::ReadOnlyFile);
}

#[test]
fn an_automatic_lock_saves_first_and_says_so_when_it_could_not() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    h.event(Event::ScreenLocked);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let file = read_db(&path);
    assert!(
        file.vault()
            .entries()
            .find(|e| e.title() == "Bank")
            .unwrap()
            .in_recycle_bin(),
        "the changes were saved before locking"
    );
    drop(file);
    assert!(h.ui.notice().is_none());

    // a file that cannot be written: locked all the same, with a warning
    h.unlock(&path, PASSWORD);
    delete(&h, "Shop");
    readonly(&path, true);
    h.event(Event::InactivityTimeout);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
}

// ---- database settings: the saves D46 asks for ---------------------------------------------

fn open_db_settings(h: &Harness) {
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert!(h.is_open(Surface::DatabaseSettings));
}

fn dbs(action: DatabaseSettingsAction) -> Action {
    Action::DatabaseSettings(action)
}

fn pw(text: &str) -> SecretText {
    SecretText::copy_of(text)
}

#[test]
fn changing_the_master_password_saves_at_once_and_the_new_password_opens_the_file() {
    let (h, path) = open_standard();
    open_db_settings(&h);
    // a mismatch is refused and nothing changes
    h.send(dbs(DatabaseSettingsAction::ChangePassword {
        password: pw("new-password"),
        confirmation: pw("other"),
    }));
    let window = h.snapshot().database_settings.unwrap();
    assert!(window.error.is_some());
    assert!(!window.dirty);

    h.send(dbs(DatabaseSettingsAction::ChangePassword {
        password: pw("new-password"),
        confirmation: pw("new-password"),
    }));
    let window = h.snapshot().database_settings.unwrap();
    assert!(window.dirty && window.error.is_none());
    assert!(window.has_password);
    assert!(h.ui.secret_inputs_cleared() >= 2);
    assert_eq!(counts(&h), (0, 0), "nothing is applied before Apply");

    h.send(dbs(DatabaseSettingsAction::Apply));
    assert!(!h.is_open(Surface::DatabaseSettings));
    assert_eq!(counts(&h), (1, 1), "saved at once (D46)");
    assert!(!unsaved(&h));
    assert!(
        aegis_core::vault::VaultFile::open(
            &path,
            aegis_core::vault::Credentials::new().with_password("new-password")
        )
        .is_ok()
    );
    assert!(
        aegis_core::vault::VaultFile::open(
            &path,
            aegis_core::vault::Credentials::new().with_password(PASSWORD)
        )
        .is_err()
    );
    assert!(!h.sent_log().contains("new-password"));

    // reading the file again (D7) uses the new password without asking
    change_on_disk_with(&path, "new-password");
    h.event(Event::CheckFileNow);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
}

fn change_on_disk_with(path: &Path, password: &str) {
    let mut db = aegis_core::vault::VaultFile::open(
        path,
        aegis_core::vault::Credentials::new().with_password(password),
    )
    .expect("open");
    let root = db.vault().root().id();
    db.vault_mut()
        .create_entry(root, &EntryFields::new().title("External"))
        .unwrap();
    db.save(aegis_core::vault::SaveOptions::default()).unwrap();
}

#[test]
fn changing_the_encryption_saves_at_once_and_other_settings_only_mark_unsaved_changes() {
    let (h, path) = open_standard();
    open_db_settings(&h);
    let window = h.snapshot().database_settings.unwrap();
    assert_eq!(window.crypto.kdf, KdfChoice::AesKdf);
    assert_eq!(window.format, "KDBX 4.1");
    assert!(window.has_password && !window.has_key_file);

    // a name only: unsaved, no save
    h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
    h.send(dbs(DatabaseSettingsAction::SetDescription(
        "about it".into(),
    )));
    h.send(dbs(DatabaseSettingsAction::Apply));
    assert_eq!(counts(&h), (0, 0));
    assert!(unsaved(&h));
    assert_eq!(h.snapshot().main.unwrap().header.name, "Renamed");
    save(&h);
    let file = read_db(&path);
    assert_eq!(file.vault().metadata().name(), Some("Renamed"));
    assert_eq!(file.vault().metadata().description(), Some("about it"));
    drop(file);

    // the encryption: saved at once
    open_db_settings(&h);
    let window = h.snapshot().database_settings.unwrap();
    let crypto = CryptoForm {
        aes_rounds: 2,
        ..window.crypto
    };
    // out of range is refused with a message, nothing changes
    h.send(dbs(DatabaseSettingsAction::SetCrypto(CryptoForm {
        aes_rounds: 0,
        ..window.crypto
    })));
    h.send(dbs(DatabaseSettingsAction::Apply));
    assert!(h.is_open(Surface::DatabaseSettings));
    assert!(h.snapshot().database_settings.unwrap().error.is_some());
    assert_eq!(counts(&h).0, 1);
    h.send(dbs(DatabaseSettingsAction::SetCrypto(crypto)));
    h.send(dbs(DatabaseSettingsAction::Apply));
    assert_eq!(counts(&h), (2, 2));
    assert!(!unsaved(&h));
    let file = read_db(&path);
    assert!(matches!(
        file.vault().crypto_settings().kdf,
        aegis_core::vault::Kdf::AesKdf { rounds: 2 }
    ));
    drop(file);

    // cancel drops the draft
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetName("Never".into())));
    h.send(dbs(DatabaseSettingsAction::Cancel));
    assert!(!h.is_open(Surface::DatabaseSettings));
    assert_eq!(h.snapshot().main.unwrap().header.name, "Renamed");
}

#[test]
fn the_master_key_always_keeps_a_password_or_a_key_file() {
    let (h, path) = open_standard();
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::RemovePassword));
    let window = h.snapshot().database_settings.unwrap();
    assert!(window.has_password, "the only credential cannot be removed");
    assert!(window.error.is_some());
    // removing a key file that is not there changes nothing
    h.send(dbs(DatabaseSettingsAction::RemoveKeyFile));
    let window = h.snapshot().database_settings.unwrap();
    assert!(window.error.is_none() && !window.dirty);

    // add a generated key file, then the password may go
    let key = h.dir.join("added.key");
    h.send(dbs(DatabaseSettingsAction::ChangeKeyFile(
        KeyFileChoice::Generate(key.display().to_string()),
    )));
    assert!(h.snapshot().database_settings.unwrap().has_key_file);
    h.send_confirmed(dbs(DatabaseSettingsAction::RemovePassword));
    let window = h.snapshot().database_settings.unwrap();
    assert!(!window.has_password && window.has_key_file && window.error.is_none());
    h.send(dbs(DatabaseSettingsAction::Apply));
    assert!(key.exists());
    assert_eq!(counts(&h), (1, 1));
    // the file now opens with the key file alone
    let opened = aegis_core::vault::VaultFile::open(
        &path,
        aegis_core::vault::Credentials::new()
            .with_key_file_path(&key)
            .unwrap(),
    );
    assert!(opened.is_ok());
    // and the app can lock and unlock with it
    h.send(Action::App(AppAction::Lock));
    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        key.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: None }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn choosing_an_existing_key_file_that_is_not_there_says_it_was_not_found() {
    let (h, _) = open_standard();
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::ChangeKeyFile(
        KeyFileChoice::Existing(h.dir.join("absent.key").display().to_string()),
    )));
    h.send(dbs(DatabaseSettingsAction::Apply));
    let window = h.snapshot().database_settings.unwrap();
    assert_eq!(window.error.as_deref(), Some("The key file was not found."));
}

#[test]
fn the_settings_window_stays_in_step_with_the_database_and_is_closed_by_a_lock() {
    let (h, _) = open_standard();
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetHistoryMaxItems(Some(3))));
    h.send(dbs(DatabaseSettingsAction::SetHistoryMaxSizeMib(None)));
    h.send(dbs(DatabaseSettingsAction::SetRecycleBinEnabled(false)));
    h.send(dbs(DatabaseSettingsAction::Apply));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    assert_eq!(window.history_max_items, Some(3));
    assert_eq!(window.history_max_size_mib, None);
    assert!(!window.recycle_bin_enabled);
    // with the bin off, "delete" is final and asks first (D58/146)
    h.send(Action::App(AppAction::CloseRequested(
        Surface::DatabaseSettings,
    )));
    h.send(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert_eq!(h.ui.top_dialog().unwrap().kind, DialogKind::Confirm);
    assert!(h.ui.dismiss_top_dialog());

    open_db_settings(&h);
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.top_dialog().is_some());
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(!h.is_open(Surface::DatabaseSettings));
}
