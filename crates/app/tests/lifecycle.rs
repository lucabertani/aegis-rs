//! Start, create, open, lock, tray: the state machine seen through the fake GUI.

mod common;

use aegis_app::{AppConfig, Event, Settings, State};
use aegis_core::vault::{Credentials, KeyFile, VaultFile};
use aegis_ui_api::{
    Action, AppAction, CipherChoice, CryptoForm, KdfChoice, KeyFileChoice, Lifecycle, SecretText,
    Surface, UnlockAction,
};
use common::{Harness, PASSWORD, fast_crypto, standard_db};

fn fast_form(form: CryptoForm) -> CryptoForm {
    CryptoForm {
        cipher: CipherChoice::Aes256,
        kdf: KdfChoice::AesKdf,
        aes_rounds: 1,
        ..form
    }
}

fn pw(text: &str) -> Option<SecretText> {
    Some(SecretText::copy_of(text))
}

#[test]
fn nothing_is_sent_until_the_gui_is_ready_then_the_unlock_screen_with_no_database() {
    let h = Harness::new();
    assert!(!h.ui.has_state());
    assert_eq!(h.app(|a| a.state()), State::NoDatabase);
    h.start();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(h.is_open(Surface::Unlock));
    assert!(!h.is_open(Surface::Main));
    let unlock = h.snapshot().unlock.expect("unlock screen");
    assert_eq!(unlock.database_path, "");
    assert!(!unlock.busy);
    assert!(unlock.error.is_none());
    assert!(unlock.create.is_none());
    // a second Ready changes nothing
    h.start();
    assert_eq!(h.ui.release_count(), 0);
}

#[test]
fn the_configured_database_is_proposed() {
    let h = Harness::with_config(AppConfig {
        initial_database: Some("some/where.kdbx".into()),
        ..AppConfig::default()
    });
    assert_eq!(h.app(|a| a.state()), State::Locked);
    h.start();
    let unlock = h.snapshot().unlock.expect("unlock screen");
    assert!(unlock.database_path.ends_with("where.kdbx"));
}

#[test]
fn wrong_credentials_are_refused_then_the_right_ones_open_the_database() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));

    h.send(Action::Unlock(UnlockAction::Submit {
        password: pw("not the password"),
    }));
    // the derivation is a background job: the screen is busy and a second submit is ignored
    assert!(h.snapshot().unlock.expect("unlock").busy);
    assert_eq!(h.spawner.pending(), 1);
    h.send(Action::Unlock(UnlockAction::Submit {
        password: pw(PASSWORD),
    }));
    assert_eq!(
        h.spawner.pending(),
        1,
        "a submit while busy must be ignored"
    );
    h.run_jobs();
    let unlock = h.snapshot().unlock.expect("still the unlock screen");
    assert!(!unlock.busy);
    assert!(unlock.error.is_some());
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(h.app(|a| a.state()), State::Locked);
    // the password box was emptied after each submit
    assert!(h.ui.secret_inputs_cleared() >= 2);

    h.send(Action::Unlock(UnlockAction::Submit {
        password: pw(PASSWORD),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(h.is_open(Surface::Main));
    assert!(!h.is_open(Surface::Unlock));
    assert_eq!(h.app(|a| a.state()), State::Unlocked);
    let main = h.snapshot().main.expect("main window");
    assert_eq!(main.header.name, "Fixture");
    assert!(!main.header.unsaved);
    assert!(!main.header.read_only);
}

#[test]
fn unlock_screen_refuses_incomplete_input_and_unusable_files() {
    let h = Harness::new();
    h.start();
    // no path
    h.send(Action::Unlock(UnlockAction::Submit { password: pw("x") }));
    let no_path = h.snapshot().unlock.expect("unlock").error;
    assert!(no_path.is_some());
    assert_eq!(h.spawner.pending(), 0);

    // a path but no credentials at all
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        h.dir.join("a.kdbx").display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: None }));
    let no_credentials = h.snapshot().unlock.expect("unlock").error;
    assert!(no_credentials.is_some());
    assert_ne!(no_credentials, no_path);
    assert_eq!(h.spawner.pending(), 0);

    // a file that does not exist
    h.send(Action::Unlock(UnlockAction::Submit { password: pw("x") }));
    h.run_jobs();
    let missing = h.snapshot().unlock.expect("unlock").error;
    assert!(missing.is_some());

    // a file that is not a database
    let junk = h.dir.join("junk.kdbx");
    std::fs::write(&junk, b"this is not a keepass file at all, just some text").expect("write");
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        junk.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: pw("x") }));
    h.run_jobs();
    let junk_error = h.snapshot().unlock.expect("unlock").error;
    assert!(junk_error.is_some());
    assert_ne!(junk_error, missing);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn a_key_file_alone_unlocks_and_a_missing_key_file_is_reported() {
    let h = Harness::new();
    let key = KeyFile::generate().expect("key");
    let key_path = h.dir.join("db.key");
    key.write_new(&key_path).expect("write key");
    let db_path = h.dir.join("keyed.kdbx");
    VaultFile::create(
        &db_path,
        "Keyed",
        Credentials::new()
            .with_key_file_path(&key_path)
            .expect("key"),
        &fast_crypto(),
        &aegis_core::vault::CreateOptions::new(),
    )
    .expect("create");

    h.start();
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        db_path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        h.dir.join("absent.key").display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: None }));
    h.run_jobs();
    assert_eq!(
        h.snapshot().unlock.expect("unlock").error.as_deref(),
        Some("The key file was not found.")
    );

    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        key_path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: None }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));

    // clearing the key file on the unlock screen
    h.lock_and_check();
    h.send(Action::Unlock(UnlockAction::ClearKeyFile));
    assert!(h.snapshot().unlock.expect("unlock").key_file_path.is_none());
}

impl Harness {
    fn lock_and_check(&self) {
        self.send(Action::App(AppAction::Lock));
        assert_eq!(self.ui.lifecycle(), Some(Lifecycle::Locked));
    }
}

#[test]
fn browse_buttons_use_the_file_picker_and_a_cancelled_dialog_changes_nothing() {
    let h = Harness::new();
    h.start();
    h.send(Action::Unlock(UnlockAction::BrowseDatabase));
    let request = h.answer_pick(Some("D:/somewhere/chosen.kdbx"));
    assert_eq!(request, aegis_platform::PickRequest::OpenDatabase);
    assert!(
        h.snapshot()
            .unlock
            .expect("unlock")
            .database_path
            .ends_with("chosen.kdbx")
    );
    h.send(Action::Unlock(UnlockAction::BrowseKeyFile));
    h.answer_pick(Some("D:/somewhere/k.key"));
    assert!(h.snapshot().unlock.expect("unlock").key_file_path.is_some());
    h.send(Action::Unlock(UnlockAction::BrowseDatabase));
    h.answer_pick(None);
    assert!(
        h.snapshot()
            .unlock
            .expect("unlock")
            .database_path
            .ends_with("chosen.kdbx")
    );
    // an answer nobody asked for is ignored
    h.event(Event::Picked(aegis_platform::Picked {
        token: 9999,
        path: Some("x".into()),
    }));
}

#[test]
fn creating_a_database_validates_the_form_then_creates_and_opens_it() {
    let h = Harness::new();
    h.start();
    let target = h.dir.join("created.kdbx");
    h.send(Action::Unlock(UnlockAction::StartCreate));
    let form = h.snapshot().unlock.expect("unlock").create.expect("form");
    // the defaults of D45
    assert_eq!(form.crypto.kdf, KdfChoice::Argon2d);
    assert_eq!(form.crypto.argon2_iterations, 10);
    assert_eq!(form.crypto.argon2_memory_mib, 64);
    assert_eq!(form.crypto.argon2_parallelism, 4);
    h.send(Action::Unlock(UnlockAction::CreateSetCrypto(fast_form(
        form.crypto,
    ))));

    // no path
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: pw("new-pw"),
        confirmation: pw("new-pw"),
    }));
    assert!(h.snapshot().unlock.unwrap().create.unwrap().error.is_some());

    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        target.display().to_string(),
    )));
    // passwords differ
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: pw("new-pw"),
        confirmation: pw("other"),
    }));
    assert!(h.snapshot().unlock.unwrap().create.unwrap().error.is_some());
    assert_eq!(h.spawner.pending(), 0);
    // neither password nor key file
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: None,
        confirmation: None,
    }));
    assert!(h.snapshot().unlock.unwrap().create.unwrap().error.is_some());
    assert_eq!(h.spawner.pending(), 0);
    assert!(!target.exists());

    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: pw("new-pw"),
        confirmation: pw("new-pw"),
    }));
    assert!(h.snapshot().unlock.unwrap().create.unwrap().busy);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(target.exists());
    let main = h.snapshot().main.expect("main");
    assert_eq!(main.header.name, "created");
    assert!(
        !main.header.unsaved,
        "a created database is already on disk"
    );
    assert!(h.ui.notice().is_some());
    // the group tree has just the root
    assert_eq!(main.groups.nodes.len(), 1);
    assert_eq!(main.groups.nodes[0].name, "Root");
    drop(main);

    // the file opens with the core and has the chosen encryption
    let file = VaultFile::open(&target, Credentials::new().with_password("new-pw")).expect("open");
    assert!(matches!(
        file.vault().crypto_settings().kdf,
        aegis_core::vault::Kdf::AesKdf { rounds: 1 }
    ));
}

#[test]
fn creating_over_an_existing_file_is_refused_and_leaves_it_alone() {
    let h = Harness::new();
    let (existing, _) = standard_db(&h.dir, "existing.kdbx");
    let before = std::fs::read(&existing).expect("read");
    h.start();
    h.send(Action::Unlock(UnlockAction::StartCreate));
    let form = h.snapshot().unlock.unwrap().create.unwrap();
    h.send(Action::Unlock(UnlockAction::CreateSetCrypto(fast_form(
        form.crypto,
    ))));
    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        existing.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: pw("x"),
        confirmation: pw("x"),
    }));
    h.run_jobs();
    let form = h.snapshot().unlock.unwrap().create.unwrap();
    assert!(form.error.is_some());
    assert!(!form.busy);
    assert_eq!(std::fs::read(&existing).expect("read"), before);
    // and back to the unlock form
    h.send(Action::Unlock(UnlockAction::CancelCreate));
    assert!(h.snapshot().unlock.unwrap().create.is_none());
}

#[test]
fn creating_with_a_generated_key_file_writes_both_files() {
    let h = Harness::new();
    h.start();
    let target = h.dir.join("with-key.kdbx");
    let key_path = h.dir.join("new.key");
    h.send(Action::Unlock(UnlockAction::StartCreate));
    let form = h.snapshot().unlock.unwrap().create.unwrap();
    h.send(Action::Unlock(UnlockAction::CreateSetCrypto(fast_form(
        form.crypto,
    ))));
    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        target.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSetKeyFile(
        KeyFileChoice::Generate(key_path.display().to_string()),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: None,
        confirmation: None,
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(key_path.exists());
    let opened = VaultFile::open(
        &target,
        Credentials::new()
            .with_key_file_path(&key_path)
            .expect("key"),
    );
    assert!(
        opened.is_ok(),
        "the new database opens with its key file alone"
    );
}

#[test]
fn locking_wipes_the_state_and_shows_the_unlock_screen_with_the_path_kept() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    h.ui.take_events();

    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(h.app(|a| a.state()), State::Locked);
    assert!(h.is_open(Surface::Unlock));
    assert!(!h.is_open(Surface::Main));
    assert!(h.ui.main_rows().is_empty());
    let unlock = h.snapshot().unlock.expect("unlock");
    assert!(unlock.database_path.ends_with("std.kdbx"));
    // everything secret was hidden and the password boxes emptied
    let events = h.ui.take_events();
    assert!(events.contains(&aegis_ui_null::TransientEvent::ConcealedAll));
    assert!(events.contains(&aegis_ui_null::TransientEvent::SecretInputsCleared));
    // no row of the locked database is left in the snapshot
    assert!(!format!("{:?}", h.snapshot()).contains("Bank"));

    // unlock again
    h.send(Action::Unlock(UnlockAction::Submit {
        password: pw(PASSWORD),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn going_to_the_tray_releases_the_gui_and_coming_back_rebuilds_it_without_revealed_values() {
    let mut settings = Settings::default();
    settings.values.minimize_to_tray = true;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    let bank = h.entry("Bank");
    h.send(Action::Main(aegis_ui_api::MainAction::SelectEntry(Some(
        bank,
    ))));
    h.send(Action::Reveal(aegis_ui_api::RevealTarget::EntryPassword(
        bank,
    )));
    assert_eq!(
        h.ui.revealed_text(aegis_ui_api::RevealTarget::EntryPassword(bank)),
        Some("bank-secret".to_owned())
    );

    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());
    assert_eq!(h.ui.release_count(), 1);
    assert!(!h.ui.has_state());
    assert!(!h.app(|a| a.is_shown()));
    assert!(!h.app(|a| a.gui_is_built()));
    assert_eq!(h.ui.revealed_count(), 0);
    // the database stays unlocked in the tray (D5)
    assert_eq!(h.app(|a| a.state()), State::Unlocked);

    // nothing is sent to a GUI that has no windows, and a reveal asked for it is dropped
    h.send(Action::Reveal(aegis_ui_api::RevealTarget::EntryPassword(
        bank,
    )));
    assert!(!h.ui.has_state());
    assert_eq!(h.ui.revealed_count(), 0);

    h.event(Event::ShowMainWindow);
    assert!(!h.ui.is_released());
    assert!(h.is_open(Surface::Main));
    assert_eq!(h.ui.revealed_count(), 0);
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    assert!(
        h.ui.events()
            .contains(&aegis_ui_null::TransientEvent::Raised(Surface::Main))
    );
    // the selection survived, the revealed value did not come back
    assert_eq!(h.ui.selected_entry(), Some(bank));
}

#[test]
fn minimize_does_nothing_when_the_setting_is_off_and_close_follows_its_own_setting() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.is_open(Surface::Main));
    assert_eq!(h.ui.release_count(), 0);

    let mut settings = Settings::default();
    settings.values.close_minimizes = true;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send(Action::App(AppAction::CloseRequested(Surface::Main)));
    assert!(h.ui.is_released());
    assert!(!h.app(|a| a.should_quit()));
}

#[test]
fn closing_without_the_minimize_setting_quits_and_the_gui_is_released() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send(Action::App(AppAction::CloseRequested(Surface::Main)));
    assert!(h.app(|a| a.should_quit()));
    assert!(h.ui.is_released());
}

#[test]
fn starting_minimized_shows_nothing_until_asked() {
    let mut settings = Settings::default();
    settings.values.start_minimized = true;
    let h = Harness::with_settings(settings);
    h.ui.ready();
    assert!(!h.ui.has_state());
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Unlock));
    // asking again while shown just raises the window
    h.ui.take_events();
    h.event(Event::ShowMainWindow);
    assert!(
        h.ui.events()
            .contains(&aegis_ui_null::TransientEvent::Raised(Surface::Unlock))
    );
}

#[test]
fn the_tray_menu_can_hide_and_lock_events_lock() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
    // the screen is locked by the system while in the tray: the database locks (D11)
    h.event(Event::ScreenLocked);
    assert_eq!(h.app(|a| a.state()), State::Locked);
    assert!(h.ui.is_released(), "no window appears by itself");
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Unlock));

    // suspend locks too
    h.unlock(&path, PASSWORD);
    assert_eq!(h.app(|a| a.state()), State::Unlocked);
    h.event(Event::Suspending);
    assert_eq!(h.app(|a| a.state()), State::Locked);
}

#[test]
fn quitting_discards_secrets_and_stops_the_app() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h.send(Action::App(AppAction::Quit));
    assert!(h.app(|a| a.should_quit()));
    assert!(h.ui.is_released());
    // inputs after quitting are harmless
    h.send(Action::App(AppAction::Lock));
}

#[test]
fn an_empty_password_counts_as_no_password() {
    let h = Harness::new();
    h.start();
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        h.dir.join("x.kdbx").display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit { password: pw("") }));
    assert!(h.snapshot().unlock.unwrap().error.is_some());
    assert_eq!(h.spawner.pending(), 0);
    h.send(Action::Unlock(UnlockAction::StartCreate));
    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        h.dir.join("y.kdbx").display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: pw(""),
        confirmation: pw(""),
    }));
    assert!(h.snapshot().unlock.unwrap().create.unwrap().error.is_some());
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn unlocking_with_the_system_is_not_available_yet() {
    let h = Harness::new();
    h.start();
    assert!(!h.snapshot().unlock.unwrap().system_unlock_available);
    h.send(Action::Unlock(UnlockAction::UnlockWithSystem));
    assert!(h.snapshot().unlock.unwrap().error.is_some());
}

#[test]
fn passwords_and_secrets_never_show_in_debug_output_or_in_anything_sent() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    let action = Action::Unlock(UnlockAction::Submit {
        password: pw(PASSWORD),
    });
    assert!(!format!("{action:?}").contains(PASSWORD));
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    h.send(action);
    // the job result holds the credentials: its Debug shows which job it is and nothing else
    let jobs = h.spawner.take_all();
    assert_eq!(jobs.len(), 1);
    for job in jobs {
        let event = job();
        assert!(!format!("{event:?}").contains(PASSWORD));
        h.event(event);
    }
    let bank = h.entry("Bank");
    h.send(Action::Reveal(aegis_ui_api::RevealTarget::EntryPassword(
        bank,
    )));
    assert!(!format!("{:?}", h.ui).contains("bank-secret"));
    let log = h.sent_log();
    for secret in [
        PASSWORD,
        "bank-secret",
        "mail-secret",
        "shop-secret",
        "pin-4821x",
    ] {
        assert!(
            !log.contains(secret),
            "{secret:?} was sent in a readable form"
        );
    }
    assert!(!format!("{:?}", h.snapshot()).contains("bank-secret"));
}
