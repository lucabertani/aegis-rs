//! Unlock with Windows Hello after a lock (step 3.6; D11, D76/246-249). Fakes only: the verifier
//! never shows anything (its answers are given by the test, through the event the executable
//! uses), the memory protection is a reversible transformation, the databases are generated.

mod common;

use std::path::Path;

use aegis_app::{Event, KEY_CUSTODY_FILE_NAME, SETTINGS_FILE_NAME};
use aegis_core::vault::{Credentials, VaultFile};
use aegis_platform::{TrayAction, Verification, VerificationOutcome, VerifierAvailability};
use aegis_ui_api::{
    Action, AppAction, DatabaseSettingsAction, Lifecycle, MainAction, SecretText, SettingChange,
    SettingsAction, Surface, UnlockAction,
};
use common::{
    FakeKeyProtector, FakeSettingsStore, Harness, PASSWORD, TestDir, change_on_disk, per_system,
    standard_db,
};

// macOS writes "Aegis is trying to" before it
const PROMPT: &str = per_system("Unlock the Aegis database", "unlock your database");
const FAILED: &str = per_system(
    "Windows Hello did not confirm. Try again or enter the master password.",
    "Touch ID, Apple Watch or your Mac password did not confirm. Try again or enter the master password.",
);
const UNAVAILABLE: &str = per_system(
    "Windows Hello is not available. Enter the master password.",
    "Touch ID, Apple Watch or your Mac password is not available. Enter the master password.",
);
const NOT_AVAILABLE: &str = per_system(
    "Unlocking with Windows is not available.",
    "Unlocking with Touch ID, Apple Watch or your Mac password is not available.",
);
const CHANGED_ELSEWHERE: &str =
    "The database was changed by another program. Enter the master password to open it again.";
const NEEDS_PASSWORD: &str = "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password.";

// ---- helpers ---------------------------------------------------------------------------------

/// An app with Windows Hello available and `std.kdbx` unlocked with the master password.
fn opened() -> (Harness, std::path::PathBuf) {
    let h = Harness::new();
    h.verifier.set_availability(VerifierAvailability::Available);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn set(h: &Harness, change: SettingChange) {
    if !h.is_open(Surface::Settings) {
        h.send(Action::App(AppAction::OpenSettings));
    }
    h.send(Action::Settings(SettingsAction::Set(change)));
}

fn lock(h: &Harness) {
    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

fn offered(h: &Harness) -> bool {
    h.snapshot()
        .unlock
        .expect("the unlock screen")
        .system_unlock_available
}

fn busy(h: &Harness) -> bool {
    h.snapshot().unlock.expect("the unlock screen").busy
}

fn unlock_error(h: &Harness) -> Option<String> {
    h.snapshot().unlock.expect("the unlock screen").error
}

fn press(h: &Harness) {
    h.send(Action::Unlock(UnlockAction::UnlockWithSystem));
}

/// Presses the button, is verified, and the open from the kept key runs.
fn hello_unlock(h: &Harness) {
    press(h);
    assert!(busy(h), "waiting for Windows Hello");
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 1, "the open from the kept key");
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

fn file_key_of(path: &Path) -> Vec<u8> {
    let file = VaultFile::open(path, Credentials::new().with_password(PASSWORD)).expect("open");
    file.file_key().expect("a key").expose_bytes().to_vec()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// The key is in none of what the app sent to the GUI, as raw bytes or as their `Debug` text.
fn assert_key_not_sent(h: &Harness, key: &[u8]) {
    let log = h.sent_log();
    assert!(!contains(log.as_bytes(), key));
    let listed = format!("{:?}", &key[..12]);
    let inner = listed.trim_start_matches('[').trim_end_matches(']');
    assert!(!log.contains(inner), "the key's bytes were sent");
    for piece in key.chunks(8) {
        assert!(!contains(log.as_bytes(), piece));
    }
}

// ---- the main path ---------------------------------------------------------------------------

#[test]
fn after_a_lock_hello_is_offered_and_verified_opens_without_the_password() {
    let (h, path) = opened();
    let key = file_key_of(&path);
    lock(&h);
    assert!(offered(&h));
    assert_eq!(h.memory.protects(), 1);
    assert_eq!(h.memory.unprotects(), 0, "not used before the user asks");
    assert_eq!(
        h.verifier.requests().len(),
        0,
        "no prompt by itself (D76/248)"
    );
    assert_eq!(unlock_error(&h), None);

    h.advance(60);
    press(&h);
    let requests = h.verifier.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].1, PROMPT);
    assert_eq!(
        requests[0].2, None,
        "no window yet: the platform's foreground window"
    );
    assert!(busy(&h));
    assert_eq!(h.spawner.pending(), 0, "nothing opens before the answer");

    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.memory.unprotects(), 1);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.notice(), None);
    // an unlock for the inactivity lock: the count starts again now
    h.advance(14 * 60);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    h.advance(2 * 60);
    assert_eq!(
        h.ui.lifecycle(),
        Some(Lifecycle::Locked),
        "locked by inactivity"
    );
    // the inactivity lock kept the key again (the vault opened from it still has it)
    assert!(offered(&h));
    assert_key_not_sent(&h, &key);
}

#[test]
fn the_hello_unlock_counts_as_activity_like_a_password_unlock() {
    let (h, _path) = opened();
    lock(&h);
    h.advance(10 * 60);
    let before = h.app(|a| a.last_activity_ms());
    hello_unlock(&h);
    let after = h.app(|a| a.last_activity_ms());
    assert!(after >= before);
    // the full time is available again from the unlock
    h.advance(14 * 60);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn cancelled_stays_locked_without_a_message_and_can_be_tried_again() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    h.answer_verification(VerificationOutcome::Cancelled);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!busy(&h));
    assert_eq!(unlock_error(&h), None);
    assert_eq!(h.ui.notice(), None);
    assert_eq!(h.spawner.pending(), 0);
    assert!(offered(&h), "the key is kept");
    hello_unlock(&h);
}

#[test]
fn a_failure_stays_locked_with_a_message_and_keeps_the_key() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    h.answer_verification(VerificationOutcome::Failed("device busy".into()));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!busy(&h));
    assert_eq!(unlock_error(&h).as_deref(), Some(FAILED));
    assert!(offered(&h));
    assert!(!h.sent_log().contains("device busy"), "no technical detail");
    hello_unlock(&h);
}

#[test]
fn hello_no_longer_usable_drops_the_key_and_asks_the_password() {
    let (h, path) = opened();
    lock(&h);
    press(&h);
    h.answer_verification(VerificationOutcome::Unavailable("not set up".into()));
    assert_eq!(unlock_error(&h).as_deref(), Some(UNAVAILABLE));
    assert!(!offered(&h));
    press(&h);
    assert_eq!(h.verifier.requests().len(), 1, "no second request");
    assert_eq!(unlock_error(&h).as_deref(), Some(NOT_AVAILABLE));
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn a_request_the_platform_refuses_is_a_failure_message() {
    let (h, _path) = opened();
    lock(&h);
    h.verifier.set_refusing(true);
    press(&h);
    assert!(!busy(&h));
    assert_eq!(unlock_error(&h).as_deref(), Some(FAILED));
    assert!(offered(&h));
    h.verifier.set_refusing(false);
    hello_unlock(&h);
}

// ---- when nothing is kept ----------------------------------------------------------------------

#[test]
fn on_by_default_and_with_the_setting_off_nothing_is_kept_or_offered() {
    let h = Harness::new();
    assert!(h.app(|a| a.settings().values.hello_unlock), "D76/247");
    h.verifier.set_availability(VerifierAvailability::Available);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    set(&h, SettingChange::HelloUnlock(false));
    h.send(Action::App(AppAction::CloseRequested(Surface::Settings)));
    lock(&h);
    assert!(!offered(&h));
    assert_eq!(h.memory.protects(), 0, "nothing kept");
    assert_eq!(h.verifier.availability_queries(), 0);
    press(&h);
    assert!(h.verifier.requests().is_empty());
    assert_eq!(unlock_error(&h).as_deref(), Some(NOT_AVAILABLE));
    h.app(|a| a.pump());
    assert_eq!(h.settings.value("hello_unlock").as_deref(), Some("false"));
}

#[test]
fn turning_the_setting_off_while_locked_drops_the_kept_key() {
    let (h, _path) = opened();
    lock(&h);
    assert!(offered(&h));
    set(&h, SettingChange::HelloUnlock(false));
    assert!(!offered(&h));
    // on again: the key is gone, it comes back only from the next lock
    set(&h, SettingChange::HelloUnlock(true));
    assert!(!offered(&h));
    press(&h);
    assert!(h.verifier.requests().is_empty());
    assert_eq!(unlock_error(&h).as_deref(), Some(NOT_AVAILABLE));
}

#[test]
fn turning_the_setting_off_while_asking_makes_a_late_verified_useless() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    set(&h, SettingChange::HelloUnlock(false));
    assert!(!busy(&h));
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn without_windows_hello_nothing_is_kept_or_offered() {
    for availability in [
        VerifierAvailability::NotConfigured,
        VerifierAvailability::DeviceNotPresent,
        VerifierAvailability::DisabledByPolicy,
        VerifierAvailability::DeviceBusy,
        VerifierAvailability::Unknown,
    ] {
        let h = Harness::new();
        h.verifier.set_availability(availability);
        let (path, _) = standard_db(&h.dir, "std.kdbx");
        h.open(&path);
        lock(&h);
        assert!(!offered(&h), "{availability:?}");
        assert_eq!(h.memory.protects(), 0, "{availability:?}");
        press(&h);
        assert!(h.verifier.requests().is_empty());
    }
}

#[test]
fn a_protection_that_fails_keeps_nothing() {
    let (h, _path) = opened();
    h.memory.set_failing_protect(true);
    lock(&h);
    assert!(!offered(&h));
}

#[test]
fn an_unprotection_that_fails_drops_the_key_with_a_message() {
    let (h, _path) = opened();
    lock(&h);
    h.memory.set_failing_unprotect(true);
    press(&h);
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(unlock_error(&h).as_deref(), Some(FAILED));
    assert!(!offered(&h));
}

// ---- every lock path -------------------------------------------------------------------------

#[test]
fn every_lock_path_keeps_the_key() {
    let (h, _path) = opened();
    for case in 0..7 {
        match case {
            0 => h.send(Action::App(AppAction::Lock)),
            1 => h.event(Event::Tray(TrayAction::Lock)),
            2 => h.event(Event::ScreenLocked),
            3 => h.event(Event::Suspending),
            4 => h.event(Event::InactivityTimeout),
            5 => h.advance(16 * 60),
            _ => h.ui.lock_database(),
        }
        assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked), "case {case}");
        assert!(offered(&h), "case {case}");
        hello_unlock(&h);
    }
    // "save and lock" too
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    h.send(Action::App(AppAction::Lock));
    let dialog = h.ui.dialogs().last().cloned().expect("unsaved changes");
    let save_and_lock = dialog.choices[0].id;
    h.send(Action::Dialog {
        dialog: dialog.id,
        choice: save_and_lock,
    });
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(offered(&h));
    // the key kept is the one of the file as that save wrote it
    hello_unlock(&h);
    assert!(
        h.ui.find_main_row("Shop")
            .is_none_or(|row| row.in_recycle_bin)
    );
}

#[test]
fn a_restart_offers_nothing_and_nothing_is_on_disk() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = Harness::with_custody(store.clone(), protector.clone());
    h.verifier.set_availability(VerifierAvailability::Available);
    h.start();
    h.unlock(&path, PASSWORD);
    let key = file_key_of(&path);
    lock(&h);
    assert!(offered(&h));
    h.app(|a| a.pump());
    drop(h);
    let again = Harness::with_custody(store.clone(), protector);
    again
        .verifier
        .set_availability(VerifierAvailability::Available);
    again.start();
    assert_eq!(again.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!offered(&again), "the key was only in memory");
    assert_eq!(store.custody(), None, "custody off: no custody file either");
    let settings = store.bytes().expect("the settings file was written");
    assert!(!contains(&settings, &key));
    for piece in key.chunks(8) {
        assert!(!contains(&settings, piece));
    }
    // and with the real store, every file of the folder
    let folder = TestDir::new();
    let real = Harness::with_store(
        aegis_app::AppConfig::default(),
        Box::new(aegis_app::StdSettingsStore::new(folder.path())),
    );
    real.verifier
        .set_availability(VerifierAvailability::Available);
    real.start();
    real.unlock(&path, PASSWORD);
    let key = file_key_of(&path);
    lock(&real);
    real.app(|a| a.pump());
    assert!(offered(&real));
    let mut names = Vec::new();
    for file in std::fs::read_dir(folder.path()).unwrap().flatten() {
        let bytes = std::fs::read(file.path()).unwrap();
        assert!(!contains(&bytes, &key), "{:?}", file.file_name());
        for piece in key.chunks(8) {
            assert!(!contains(&bytes, piece), "{:?}", file.file_name());
        }
        names.push(file.file_name().to_string_lossy().into_owned());
    }
    assert_eq!(names, [SETTINGS_FILE_NAME]);
    assert!(!names.iter().any(|n| n == KEY_CUSTODY_FILE_NAME));
}

// ---- stale keys ------------------------------------------------------------------------------

#[test]
fn a_file_changed_elsewhere_while_locked_drops_the_key_and_asks_the_password() {
    let (h, path) = opened();
    lock(&h);
    change_on_disk(&path, |vault| {
        vault.set_name("changed elsewhere").unwrap();
    });
    press(&h);
    h.answer_verification(VerificationOutcome::Verified);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(unlock_error(&h).as_deref(), Some(CHANGED_ELSEWHERE));
    assert!(!offered(&h), "the stale key is gone");
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    lock(&h);
    assert!(offered(&h), "the next lock keeps the new key");
    hello_unlock(&h);
}

#[test]
fn opened_with_hello_a_change_by_another_program_locks_and_keeps_nothing() {
    let (h, path) = opened();
    lock(&h);
    hello_unlock(&h);
    change_on_disk(&path, |vault| {
        vault.set_name("Elsewhere").unwrap();
    });
    // the poll notices and reads the file again with the file key, which no longer opens it
    h.advance(6);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(unlock_error(&h).as_deref(), Some(CHANGED_ELSEWHERE));
    assert!(!offered(&h), "the key that failed is not kept");
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn a_master_password_changed_elsewhere_locks_and_keeps_nothing() {
    let (h, path) = opened();
    let mut db = VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).unwrap();
    db.vault_mut()
        .set_credentials(Credentials::new().with_password("elsewhere"))
        .unwrap();
    db.save(aegis_core::vault::SaveOptions::default()).unwrap();
    drop(db);
    h.advance(6);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!offered(&h));
}

#[test]
fn a_missing_file_drops_the_key_with_the_open_error() {
    let (h, path) = opened();
    lock(&h);
    std::fs::remove_file(&path).unwrap();
    press(&h);
    h.answer_verification(VerificationOutcome::Verified);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(unlock_error(&h).is_some());
    assert!(!offered(&h));
}

#[test]
fn after_a_new_master_password_the_kept_key_opens_the_new_file() {
    let (h, path) = opened();
    let old_key = file_key_of(&path);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
    ));
    h.send(Action::DatabaseSettings(DatabaseSettingsAction::Apply));
    assert_eq!(h.app(|a| a.save_counts()), (1, 1), "saved at once (D46)");
    // the file now opens only with the new password
    assert!(VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).is_err());
    lock(&h);
    assert!(offered(&h));
    hello_unlock(&h);
    // what opened is the new file, and the old key opens nothing
    assert!(
        VaultFile::open_with_file_key(&path, aegis_core::vault::FileKey::from_bytes(&old_key))
            .is_err()
    );
    lock(&h);
    h.unlock(&path, "new-password");
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn a_new_master_password_not_written_yet_keeps_nothing() {
    let (h, path) = opened();
    // the file is read-only: the change applies in memory but cannot be saved
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions.clone()).unwrap();
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
    ));
    h.send(Action::DatabaseSettings(DatabaseSettingsAction::Apply));
    assert!(h.app(|a| a.has_unsaved_changes()));
    h.event(Event::ScreenLocked);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!offered(&h), "when in doubt nothing is kept");
    // writable again, for the password unlock and the removal of the test folder
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).unwrap();
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn another_database_on_the_unlock_screen_is_not_offered_and_drops_the_key() {
    let (h, path) = opened();
    let (other, _) = standard_db(&h.dir, "other.kdbx");
    lock(&h);
    assert!(offered(&h));
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        other.display().to_string(),
    )));
    assert!(!offered(&h));
    press(&h);
    assert!(h.verifier.requests().is_empty());
    // back to the first one: the key went with the change
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    assert!(!offered(&h));
    // the same through the file picker
    h.unlock(&path, PASSWORD);
    lock(&h);
    assert!(offered(&h));
    h.send(Action::Unlock(UnlockAction::BrowseDatabase));
    h.answer_pick(Some(&other.display().to_string()));
    assert!(!offered(&h));
}

#[test]
fn unlocking_another_database_with_the_password_drops_the_key_of_the_first() {
    let (h, path) = opened();
    let (other, _) = standard_db(&h.dir, "other.kdbx");
    lock(&h);
    h.unlock(&other, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    lock(&h);
    assert!(offered(&h), "for the other one");
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    assert!(!offered(&h));
}

// ---- a database opened with Windows Hello ------------------------------------------------------

#[test]
fn opened_with_hello_edits_save_lock_again_and_refuse_master_key_changes() {
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = Harness::with_custody(store.clone(), protector.clone());
    h.verifier.set_availability(VerifierAvailability::Available);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    set(&h, SettingChange::KeyCustody(true));
    h.send(Action::App(AppAction::CloseRequested(Surface::Settings)));
    let custody = store.custody().expect("written by the password unlock");
    let custody_saves = store.custody_saves();
    lock(&h);
    hello_unlock(&h);

    // the D75/240 refusals
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    assert!(
        window.has_password && !window.has_key_file,
        "the kept flags"
    );
    assert!(window.credentials_locked, "D94/330");
    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
    ));
    let window = h.snapshot().database_settings.unwrap();
    assert_eq!(window.error.as_deref(), Some(NEEDS_PASSWORD));
    h.send(Action::DatabaseSettings(DatabaseSettingsAction::Cancel));

    // edit and save
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    h.send(Action::App(AppAction::Save));
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    let file = VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).unwrap();
    assert!(
        file.vault()
            .entries()
            .all(|e| e.title() != "Shop" || e.in_recycle_bin())
    );
    drop(file);
    // the custody file is not written from a vault opened from a key
    assert_eq!(store.custody_saves(), custody_saves);
    assert_eq!(store.custody().unwrap(), custody);

    // lock and Windows Hello again: the same key still opens the saved file
    lock(&h);
    assert!(offered(&h));
    hello_unlock(&h);
    assert!(
        h.ui.find_main_row("Shop")
            .is_none_or(|row| row.in_recycle_bin)
    );
}

#[test]
fn started_from_custody_then_locked_hello_opens_it() {
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    drop({
        let h = Harness::with_custody(store.clone(), protector.clone());
        h.start();
        h.unlock(&path, PASSWORD);
        set(&h, SettingChange::KeyCustody(true));
        h.app(|a| a.pump());
        h
    });
    let h = Harness::with_custody(store.clone(), protector.clone());
    h.verifier.set_availability(VerifierAvailability::Available);
    h.start();
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked), "from custody");
    lock(&h);
    assert!(offered(&h), "the key of the custody-opened vault");
    hello_unlock(&h);
    assert_eq!(protector.unprotects(), 1, "custody used once, at the start");
}

// ---- races -----------------------------------------------------------------------------------

#[test]
fn a_lock_event_while_asking_makes_a_late_verified_useless() {
    let (h, _path) = opened();
    lock(&h);
    for event in [
        Event::ScreenLocked,
        Event::Suspending,
        Event::InactivityTimeout,
    ] {
        press(&h);
        assert!(busy(&h));
        h.event(event);
        assert!(!busy(&h));
        h.answer_verification(VerificationOutcome::Verified);
        assert_eq!(h.spawner.pending(), 0, "nothing opens");
        assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
        assert!(offered(&h), "the key stays for the next attempt");
    }
    hello_unlock(&h);
}

#[test]
fn a_lock_event_while_opening_from_the_kept_key_wins() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 1);
    h.event(Event::ScreenLocked);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!busy(&h));
    assert_eq!(unlock_error(&h), None);
    assert!(offered(&h));
    hello_unlock(&h);
}

#[test]
fn a_password_typed_while_asking_wins_and_a_late_verified_changes_nothing() {
    let (h, path) = opened();
    lock(&h);
    press(&h);
    assert!(busy(&h));
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(PASSWORD)),
    }));
    assert_eq!(h.spawner.pending(), 1, "the password unlock runs");
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    // and after a later lock a late answer of the old request still does nothing
    lock(&h);
    h.event(Event::SystemVerification(Verification {
        token: h.verifier.requests()[0].0,
        outcome: VerificationOutcome::Verified,
    }));
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let _ = path;
}

#[test]
fn a_wrong_password_typed_while_asking_still_never_lets_hello_unlock_late() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of("wrong")),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    h.answer_verification(VerificationOutcome::Verified);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn pressing_twice_asks_once() {
    let (h, _path) = opened();
    lock(&h);
    press(&h);
    press(&h);
    assert_eq!(h.verifier.requests().len(), 1);
    h.answer_verification(VerificationOutcome::Verified);
    press(&h);
    assert_eq!(h.verifier.requests().len(), 1, "busy opening");
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn an_answer_with_another_token_is_ignored() {
    let (h, _path) = opened();
    lock(&h);
    // nothing asked
    h.event(Event::SystemVerification(Verification {
        token: 9_999,
        outcome: VerificationOutcome::Verified,
    }));
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    // something asked, a different token answers
    press(&h);
    let asked = h.verifier.requests()[0].0;
    h.event(Event::SystemVerification(Verification {
        token: asked + 1_000,
        outcome: VerificationOutcome::Verified,
    }));
    assert_eq!(h.spawner.pending(), 0);
    assert!(busy(&h), "still waiting for the real answer");
    h.answer_verification(VerificationOutcome::Verified);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn quitting_while_locked_with_a_kept_key_leaves_nothing() {
    let (h, _path) = opened();
    lock(&h);
    assert!(offered(&h));
    h.send(Action::App(AppAction::Quit));
    assert!(h.app(|a| a.should_quit()));
    assert_eq!(h.settings.custody(), None);
}

#[test]
fn the_kept_key_is_never_in_a_notice_a_view_or_the_settings() {
    let (h, path) = opened();
    let key = file_key_of(&path);
    lock(&h);
    press(&h);
    h.answer_verification(VerificationOutcome::Failed("x".into()));
    press(&h);
    h.answer_verification(VerificationOutcome::Verified);
    h.run_jobs();
    lock(&h);
    h.app(|a| a.pump());
    assert_key_not_sent(&h, &key);
    if let Some(settings) = h.settings.bytes() {
        assert!(!contains(&settings, &key));
    }
    assert!(!format!("{:?}", h.snapshot()).contains(&format!("{:?}", &key[..12])));
}
