//! Key custody, the start already unlocked (step 3.5b; D10, D38, D74, D75): when the key is
//! written, when it is used, when it is deleted, and what the database settings allow on a
//! database opened from it. Fakes only: the protector is a reversible transformation, the
//! settings folder is in memory (or a temporary folder), the databases are generated.

mod common;

use std::path::{Path, PathBuf};

use aegis_app::{AppConfig, Event, KEY_CUSTODY_FILE_NAME, SETTINGS_FILE_NAME, StdSettingsStore};
use aegis_core::vault::{CreateOptions, Credentials, KeyFile, VaultFile};
use aegis_ui_api::{
    Action, AppAction, CryptoForm, DatabaseSettingsAction, KeyFileChoice, Lifecycle, MainAction,
    NoticeKind, SecretText, SettingChange, SettingsAction, Surface, UnlockAction,
};
use common::{
    FAKE_BLOB_PREFIX, FakeKeyProtector, FakeSettingsStore, Harness, PASSWORD, TestDir,
    change_on_disk, fast_crypto, per_system, standard_db,
};

const NEEDS_PASSWORD: &str = "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password.";
const KEY_FILE_WARNING: &str = per_system(
    "Start already unlocked is on. This database uses a key file: at start it will open without the key file too, for anyone using your Windows account.",
    "Start already unlocked is on. This database uses a key file: at start it will open without the key file too, for anyone using your Mac account.",
);
const RELOAD_NEEDS_PASSWORD: &str =
    "The database was changed by another program. Enter the master password to open it again.";

// ---- helpers ---------------------------------------------------------------------------------

/// A program start on what the earlier runs left: the settings folder and the protector.
fn start(store: &FakeSettingsStore, protector: &FakeKeyProtector) -> Harness {
    let h = Harness::with_custody(store.clone(), protector.clone());
    h.start();
    h
}

/// The first run: the database at `path` unlocked with the master password.
fn first_run(store: &FakeSettingsStore, protector: &FakeKeyProtector, path: &Path) -> Harness {
    let h = start(store, protector);
    h.unlock(path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    h
}

fn set(h: &Harness, change: SettingChange) {
    if !h.is_open(Surface::Settings) {
        h.send(Action::App(AppAction::OpenSettings));
    }
    h.send(Action::Settings(SettingsAction::Set(change)));
}

fn dbs(h: &Harness, action: DatabaseSettingsAction) {
    h.send(Action::DatabaseSettings(action));
}

fn save(h: &Harness) {
    h.send(Action::App(AppAction::Save));
}

fn unlock_error(h: &Harness) -> Option<String> {
    h.snapshot().unlock.expect("the unlock screen").error
}

fn notice_text(h: &Harness) -> Option<String> {
    h.ui.notice().map(|n| n.text)
}

/// The file key of the file at `path` as it is on disk now.
fn file_key_of(path: &Path, credentials: Credentials) -> Vec<u8> {
    let file = VaultFile::open(path, credentials).expect("open");
    file.file_key().expect("a key").expose_bytes().to_vec()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// A custody file written by hand, in the documented format (`custody` module).
fn custody_bytes(magic: &[u8], version: u16, path: &str, flags: u8, blob: &[u8]) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend_from_slice(&version.to_le_bytes());
    out.push(flags);
    out.extend_from_slice(&u32::try_from(path.len()).unwrap().to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&u32::try_from(blob.len()).unwrap().to_le_bytes());
    out.extend_from_slice(blob);
    out
}

/// A settings file that remembers `path` with key custody on.
fn settings_with(path: &Path, custody: bool) -> FakeSettingsStore {
    // a bare value is read as it stands (no quotes, no escapes)
    FakeSettingsStore::with_text(&format!(
        "key_custody = {custody}\nlast_database = {}\n",
        path.display()
    ))
}

fn keyed_db(dir: &TestDir, name: &str) -> (PathBuf, PathBuf) {
    let key_path = dir.join(&format!("{name}.key"));
    KeyFile::generate().unwrap().write_new(&key_path).unwrap();
    let path = dir.join(&format!("{name}.kdbx"));
    VaultFile::create(
        &path,
        "Keyed",
        Credentials::new()
            .with_password(PASSWORD)
            .with_key_file_path(&key_path)
            .unwrap(),
        &fast_crypto(),
        &CreateOptions::new(),
    )
    .unwrap();
    (path, key_path)
}

fn unlock_keyed(h: &Harness, path: &Path, key_path: &Path) {
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        key_path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(PASSWORD)),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}

/// The start opened the database from the kept key: no prompt, no notice, no error.
fn assert_opened_from_custody(h: &Harness) {
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(
        h.snapshot().unlock.unwrap().busy,
        "opening in the background"
    );
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.notice(), None);
    assert!(h.ui.dialogs().is_empty());
}

/// The start shows the ordinary unlock screen: nothing running, no message.
fn assert_asks_password(h: &Harness) {
    assert_eq!(h.spawner.pending(), 0, "nothing opens by itself");
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let screen = h.snapshot().unlock.unwrap();
    assert!(!screen.busy);
    assert_eq!(screen.error, None);
    assert_eq!(h.ui.notice(), None);
}

// ---- the setting -----------------------------------------------------------------------------

#[test]
fn off_by_default_nothing_is_written_and_the_start_asks_the_password() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    assert!(!h.app(|a| a.settings().values.key_custody), "D74/234");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert_eq!(store.custody(), None);
    assert_eq!(protector.protects(), 0);
    assert_eq!(store.value("key_custody").as_deref(), Some("false"));
    drop(h);
    let again = start(&store, &protector);
    assert_asks_password(&again);
    assert_eq!(protector.unprotects(), 0);
}

#[test]
fn turned_on_while_unlocked_the_key_is_kept_and_the_next_start_opens_with_no_prompt() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    assert!(store.custody().is_some(), "written at once (D75/242)");
    assert_eq!(store.value("key_custody").as_deref(), Some("true"));
    // a database without a key file: no warning
    assert_ne!(notice_text(&h).as_deref(), Some(KEY_FILE_WARNING));
    drop(h);

    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
    assert_eq!(protector.unprotects(), 1);
    assert!(again.ui.main_titles().contains(&"Bank".to_owned()));
    // the key of a vault opened from it is the same: nothing is written again
    assert_eq!(store.custody_saves(), 1);
    // and the next start still opens
    drop(again);
    assert_opened_from_custody(&start(&store, &protector));
}

#[test]
fn turned_on_while_locked_the_key_is_kept_from_the_next_unlock_with_the_password() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(
        store.custody(),
        None,
        "no database unlocked: nothing to keep"
    );
    assert_eq!(protector.protects(), 0);
    h.unlock(&path, PASSWORD);
    assert!(store.custody().is_some());
    drop(h);
    assert_opened_from_custody(&start(&store, &protector));
}

#[test]
fn turned_off_the_kept_key_is_deleted_and_the_start_asks_the_password() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    assert!(store.custody().is_some());
    set(&h, SettingChange::KeyCustody(false));
    assert_eq!(store.custody(), None);
    // with the setting off, saves write nothing
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert_eq!(store.custody(), None);
    drop(h);
    let again = start(&store, &protector);
    assert_asks_password(&again);
    assert_eq!(protector.unprotects(), 0);
}

#[test]
fn a_kept_key_left_while_the_setting_is_off_is_deleted_at_the_start_and_not_used() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    let kept = store.custody().unwrap();
    set(&h, SettingChange::KeyCustody(false));
    drop(h);
    // a deletion that failed in that run, say
    store.set_custody(Some(&kept));
    let again = start(&store, &protector);
    assert_asks_password(&again);
    assert_eq!(protector.unprotects(), 0);
    assert_eq!(store.custody(), None);
}

#[test]
fn turning_off_tells_when_the_kept_key_cannot_be_deleted() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    store.set_failing_custody_remove(true);
    set(&h, SettingChange::KeyCustody(false));
    let notice = h.ui.notice().expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert!(
        notice
            .text
            .starts_with("The key kept for the start already unlocked could not be deleted"),
        "{}",
        notice.text
    );
    assert!(!h.app(|a| a.settings().values.key_custody));
    // the next start, with the setting off, tries again
    store.set_failing_custody_remove(false);
    drop(h);
    let again = start(&store, &protector);
    assert_asks_password(&again);
    assert_eq!(store.custody(), None);
}

// ---- what is in the file ---------------------------------------------------------------------

#[test]
fn the_kept_file_holds_neither_the_password_nor_the_raw_key() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    let kept = store.custody().unwrap();
    let key = file_key_of(&path, Credentials::new().with_password(PASSWORD));
    assert_eq!(key.len(), 32);
    assert!(!contains(&kept, &key), "the raw file key");
    for piece in key.chunks(8) {
        assert!(!contains(&kept, piece), "a piece of the raw file key");
    }
    assert!(!contains(&kept, PASSWORD.as_bytes()), "the password");
    // what it does hold: the documented header, the path, the flags and the protected key
    let path_text = path.display().to_string();
    assert_eq!(
        kept,
        custody_bytes(
            b"AEGIS-KC",
            1,
            &path_text,
            0b01,
            &FakeKeyProtector::blob_of(&key)
        )
    );
    // the settings file holds neither either, only the switch
    let settings = store.bytes().unwrap();
    assert!(!contains(&settings, &key));
    assert!(!contains(&settings, PASSWORD.as_bytes()));
    assert!(!contains(&settings, FAKE_BLOB_PREFIX));
    // nor what the app sent to the GUI
    let log = h.sent_log();
    assert!(!log.contains(PASSWORD));
    assert!(!log.contains(&format!("{key:?}")));
}

#[test]
fn with_the_real_store_the_file_is_next_to_the_settings_and_holds_no_raw_key() {
    let folder = TestDir::new();
    let (path, _) = standard_db(&folder, "std.kdbx");
    let settings_dir = folder.join("Aegis");
    let h = Harness::with_store(
        AppConfig::default(),
        Box::new(StdSettingsStore::new(&settings_dir)),
    );
    h.start();
    h.unlock(&path, PASSWORD);
    set(&h, SettingChange::KeyCustody(true));
    let kept = std::fs::read(settings_dir.join(KEY_CUSTODY_FILE_NAME)).expect("the file");
    let key = file_key_of(&path, Credentials::new().with_password(PASSWORD));
    assert!(!contains(&kept, &key));
    assert!(!contains(&kept, PASSWORD.as_bytes()));
    assert!(kept.starts_with(b"AEGIS-KC"));
    let settings = std::fs::read(settings_dir.join(SETTINGS_FILE_NAME)).unwrap();
    assert!(!contains(&settings, &key));
    set(&h, SettingChange::KeyCustody(false));
    assert!(!settings_dir.join(KEY_CUSTODY_FILE_NAME).exists());
}

// ---- the start -------------------------------------------------------------------------------

#[test]
fn a_kept_key_for_another_path_is_never_tried_and_is_deleted() {
    let dir = TestDir::new();
    let (proposed, _) = standard_db(&dir, "proposed.kdbx");
    let (other, _) = standard_db(&dir, "other.kdbx");
    // a valid kept key, but of the other database
    let key = file_key_of(&other, Credentials::new().with_password(PASSWORD));
    let store = settings_with(&proposed, true);
    store.set_custody(Some(&custody_bytes(
        b"AEGIS-KC",
        1,
        &other.display().to_string(),
        0b01,
        &FakeKeyProtector::blob_of(&key),
    )));
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    assert_asks_password(&h);
    assert_eq!(protector.unprotects(), 0, "not even unprotected");
    assert_eq!(store.custody(), None);
    assert_eq!(
        h.snapshot().unlock.unwrap().database_path,
        proposed.display().to_string()
    );
}

#[test]
fn unlocking_another_database_moves_the_kept_key_to_it() {
    let dir = TestDir::new();
    let (first, _) = standard_db(&dir, "first.kdbx");
    let (second, _) = standard_db(&dir, "second.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &first);
    set(&h, SettingChange::KeyCustody(true));
    h.ui.lock_database();
    h.unlock(&second, PASSWORD);
    drop(h);
    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
    assert_eq!(
        again.snapshot().main.unwrap().header.path,
        second.display().to_string()
    );
}

#[test]
fn a_stale_key_shows_the_unlock_screen_silently_and_is_renewed_after_the_password() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    drop(h);
    // another program saves the file: a new key derivation seed, so a new file key
    change_on_disk(&path, |vault| {
        vault.set_name("Changed elsewhere").unwrap();
    });
    let again = start(&store, &protector);
    assert_eq!(again.spawner.pending(), 1, "the kept key is tried");
    again.run_jobs();
    assert_asks_password(&again);
    assert_eq!(store.custody(), None, "the stale key is deleted");
    // the master password once, and the key is renewed in silence (D74/237)
    again.unlock(&path, PASSWORD);
    assert_eq!(again.ui.notice(), None);
    assert!(store.custody().is_some());
    drop(again);
    let third = start(&store, &protector);
    assert_opened_from_custody(&third);
    assert_eq!(
        third.snapshot().main.unwrap().header.name,
        "Changed elsewhere"
    );
}

#[test]
fn a_missing_database_file_shows_the_unlock_screen_silently() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    drop(h);
    std::fs::remove_file(&path).unwrap();
    let again = start(&store, &protector);
    again.run_jobs();
    assert_asks_password(&again);
    assert_eq!(store.custody(), None);
}

#[test]
fn a_damaged_or_unknown_custody_file_counts_as_absent_and_is_deleted() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let key = file_key_of(&path, Credentials::new().with_password(PASSWORD));
    let text = path.display().to_string();
    let blob = FakeKeyProtector::blob_of(&key);
    let good = custody_bytes(b"AEGIS-KC", 1, &text, 0b01, &blob);
    let mut truncated = good.clone();
    truncated.truncate(good.len() - 3);
    let mut longer = good.clone();
    longer.extend_from_slice(b"extra");
    for bad in [
        custody_bytes(b"AEGIS-KC", 2, &text, 0b01, &blob),
        custody_bytes(b"AEGIS-KC", 0, &text, 0b01, &blob),
        custody_bytes(b"SOMETHIN", 1, &text, 0b01, &blob),
        custody_bytes(b"AEGIS-KC", 1, &text, 0b1000, &blob),
        truncated,
        longer,
        Vec::new(),
        b"garbage".to_vec(),
    ] {
        let store = settings_with(&path, true);
        store.set_custody(Some(&bad));
        let protector = FakeKeyProtector::default();
        let h = start(&store, &protector);
        assert_asks_password(&h);
        assert_eq!(protector.unprotects(), 0);
        assert_eq!(store.custody(), None);
    }
    // and the well-formed one, written by hand, does open: the format is the documented one
    let store = settings_with(&path, true);
    store.set_custody(Some(&good));
    assert_opened_from_custody(&start(&store, &FakeKeyProtector::default()));
}

#[test]
fn a_kdbx3_database_is_never_opened_from_a_kept_key() {
    let dir = TestDir::new();
    let path = dir.join("v3.kdbx");
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/xc-ref-keyfile.kdbx");
    std::fs::copy(&source, &path).expect("copy the KDBX 3.1 fixture");
    let store = settings_with(&path, true);
    store.set_custody(Some(&custody_bytes(
        b"AEGIS-KC",
        1,
        &path.display().to_string(),
        0b11,
        &FakeKeyProtector::blob_of(&[7; 32]),
    )));
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    h.run_jobs();
    assert_asks_password(&h);
    assert_eq!(store.custody(), None);
    // the ordinary unlock says what it always said about a KDBX 3 file
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let error = unlock_error(&h).expect("an error");
    assert!(
        error.contains("KDBX 3") || error.contains("version"),
        "{error}"
    );
    assert_eq!(store.custody(), None);
}

#[test]
fn a_protector_that_cannot_unprotect_shows_the_unlock_screen_and_deletes_the_file() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    drop(h);
    // another Windows account, another computer
    protector.set_failing_unprotect(true);
    let again = start(&store, &protector);
    assert_asks_password(&again);
    assert_eq!(store.custody(), None);
    protector.set_failing_unprotect(false);
    again.unlock(&path, PASSWORD);
    assert!(store.custody().is_some(), "renewed after the password");
}

#[test]
fn a_failing_protector_or_disk_on_write_is_silent_and_leaves_no_file() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    protector.set_failing_protect(true);
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(store.custody(), None);
    assert_eq!(h.ui.notice(), None, "no notice (D75/241)");
    assert!(
        h.app(|a| a.settings().values.key_custody),
        "the setting stays on"
    );
    protector.set_failing_protect(false);
    // a later save writes it
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert!(store.custody().is_some());
    // a failure after a save removes the key that has just gone stale
    store.set_failing_custody_save(true);
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    save(&h);
    assert_eq!(store.custody(), None);
    assert_eq!(notice_text(&h).as_deref(), Some("Database saved."));
    store.set_failing_custody_save(false);
    drop(h);
    let again = start(&store, &protector);
    assert_asks_password(&again);
}

#[test]
fn after_a_save_with_the_password_the_kept_key_opens_the_new_file() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    let before = store.custody().unwrap();
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    let after = store.custody().unwrap();
    assert_ne!(before, after, "a new key at every save");
    assert_eq!(store.custody_saves(), 2);
    drop(h);
    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
    assert!(!again.snapshot().main.unwrap().header.unsaved);
}

// ---- locking ---------------------------------------------------------------------------------

#[test]
fn after_any_lock_the_master_password_is_asked_though_the_key_is_kept() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    drop({
        let h = first_run(&store, &protector, &path);
        set(&h, SettingChange::KeyCustody(true));
        h
    });
    let h = start(&store, &protector);
    assert_opened_from_custody(&h);
    for lock in 0..3 {
        match lock {
            0 => h.ui.lock_database(),
            1 => h.event(aegis_app::Event::ScreenLocked),
            _ => h.event(aegis_app::Event::Suspending),
        }
        assert_asks_password(&h);
        assert!(store.custody().is_some(), "kept for the next start");
        assert_eq!(protector.unprotects(), 1, "never used again in this run");
        h.unlock(&path, PASSWORD);
        assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    }
    // the inactivity lock too
    h.advance(16 * 60);
    assert_asks_password(&h);
    assert_eq!(protector.unprotects(), 1);
}

#[test]
fn a_lock_while_the_start_is_opening_from_the_key_wins() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    drop({
        let h = first_run(&store, &protector, &path);
        set(&h, SettingChange::KeyCustody(true));
        h
    });
    let h = start(&store, &protector);
    assert_eq!(h.spawner.pending(), 1);
    h.event(aegis_app::Event::ScreenLocked);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let screen = h.snapshot().unlock.unwrap();
    assert!(!screen.busy);
    assert_eq!(screen.error, None);
    assert!(store.custody().is_some(), "still good for the next start");
}

// ---- master key changes (D38) ----------------------------------------------------------------

#[test]
fn a_new_master_password_deletes_the_kept_key_until_the_next_unlock_with_it() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    let saves = store.custody_saves();
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    dbs(
        &h,
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
    );
    dbs(&h, DatabaseSettingsAction::Apply);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1), "saved at once (D46)");
    assert_eq!(store.custody(), None, "deleted (D38)");
    assert_eq!(
        store.custody_saves(),
        saves,
        "not written again by that save"
    );
    // nor by later saves in the same unlock
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert_eq!(store.custody(), None);
    // nor by turning the setting off and on again
    set(&h, SettingChange::KeyCustody(false));
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(store.custody(), None);
    drop(h);
    let again = start(&store, &protector);
    assert_asks_password(&again);
    again.unlock(&path, "new-password");
    assert_eq!(again.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(store.custody().is_some(), "back after the unlock with it");
    drop(again);
    assert_opened_from_custody(&start(&store, &protector));
}

#[test]
fn a_new_key_file_deletes_the_kept_key_too() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let key_target = dir.join("new.key");
    dbs(
        &h,
        DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::Generate(
            key_target.display().to_string(),
        )),
    );
    dbs(&h, DatabaseSettingsAction::Apply);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    assert_eq!(store.custody(), None);
}

#[test]
fn other_database_settings_keep_the_kept_key_fresh() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = first_run(&store, &protector, &path);
    set(&h, SettingChange::KeyCustody(true));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    // the encryption settings, with the password in memory: saved at once, key rewritten
    dbs(
        &h,
        DatabaseSettingsAction::SetCrypto(CryptoForm {
            aes_rounds: 2,
            ..window.crypto
        }),
    );
    dbs(&h, DatabaseSettingsAction::Apply);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    assert_eq!(store.custody_saves(), 2);
    drop(h);
    assert_opened_from_custody(&start(&store, &protector));
}

// ---- a database opened from the kept key -----------------------------------------------------

fn opened_from_custody(dir: &TestDir) -> (Harness, PathBuf, FakeSettingsStore, FakeKeyProtector) {
    let (path, _) = standard_db(dir, "std.kdbx");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    drop({
        let h = first_run(&store, &protector, &path);
        set(&h, SettingChange::KeyCustody(true));
        h
    });
    let h = start(&store, &protector);
    assert_opened_from_custody(&h);
    (h, path, store, protector)
}

#[test]
fn opened_from_the_key_the_database_can_be_edited_and_saved_and_still_opens_next_time() {
    let dir = TestDir::new();
    let (h, path, store, protector) = opened_from_custody(&dir);
    let kept = store.custody().unwrap();
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    assert_eq!(notice_text(&h).as_deref(), Some("Database saved."));
    assert_eq!(store.custody().unwrap(), kept, "the same key (D75/239)");
    // the master password still opens the saved file
    let file = VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).unwrap();
    assert!(
        file.vault()
            .entries()
            .all(|e| e.title() != "Shop" || e.in_recycle_bin())
    );
    drop(file);
    drop(h);
    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
}

#[test]
fn opened_from_the_key_master_key_and_encryption_changes_are_refused_with_a_message() {
    let dir = TestDir::new();
    let (h, path, store, _protector) = opened_from_custody(&dir);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    // what the master key is made of comes from the custody file
    assert!(window.has_password && !window.has_key_file);
    assert!(
        window.credentials_locked,
        "the GUI disables them in advance"
    );
    let changed_crypto = CryptoForm {
        aes_rounds: 2,
        ..window.crypto
    };
    let cleared = h.ui.secret_inputs_cleared();
    let refused = vec![
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
        DatabaseSettingsAction::RemovePassword,
        DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::Generate(
            dir.join("x.key").display().to_string(),
        )),
        DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::None),
        DatabaseSettingsAction::RemoveKeyFile,
        DatabaseSettingsAction::BrowseKeyFile,
        DatabaseSettingsAction::SetCrypto(changed_crypto),
    ];
    for action in refused {
        let label = format!("{action:?}");
        dbs(&h, action);
        let window = h.snapshot().database_settings.unwrap();
        assert_eq!(window.error.as_deref(), Some(NEEDS_PASSWORD), "{label}");
        assert!(!window.dirty, "{label}");
        assert!(window.has_password && !window.has_key_file, "{label}");
    }
    assert!(h.picker.pending().is_empty(), "no file dialog");
    assert!(!dir.join("x.key").exists(), "no key file generated");
    assert!(
        h.ui.secret_inputs_cleared() > cleared,
        "password boxes emptied"
    );
    // Apply with nothing changed: nothing written, the file as it was
    let before = std::fs::read(&path).unwrap();
    dbs(&h, DatabaseSettingsAction::Apply);
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert!(store.custody().is_some());
    // the other settings work
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    dbs(&h, DatabaseSettingsAction::SetName("Renamed".into()));
    dbs(&h, DatabaseSettingsAction::Apply);
    assert!(!h.is_open(Surface::DatabaseSettings));
    save(&h);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    // the old password still opens it and the encryption settings are the old ones
    let file = VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).unwrap();
    assert_eq!(file.vault().metadata().name(), Some("Renamed"));
    assert!(matches!(
        file.vault().crypto_settings().kdf,
        aegis_core::vault::Kdf::AesKdf { rounds: 1 }
    ));
}

#[test]
fn credentials_locked_follows_how_the_database_was_opened_and_returns_false_with_the_password() {
    let dir = TestDir::new();
    let (h, path, _store, _protector) = opened_from_custody(&dir);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert!(h.snapshot().database_settings.unwrap().credentials_locked);
    dbs(&h, DatabaseSettingsAction::Cancel);
    // lock and unlock with the master password: the controls are back (D94/330)
    h.ui.lock_database();
    h.unlock(&path, PASSWORD);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    assert!(!window.credentials_locked);
    assert!(window.error.is_none());
}

#[test]
fn opened_from_the_key_a_change_by_another_program_asks_the_master_password() {
    let dir = TestDir::new();
    let (h, path, store, _protector) = opened_from_custody(&dir);
    change_on_disk(&path, |vault| {
        vault.set_name("Elsewhere").unwrap();
    });
    // the poll notices and reads the file again with the kept key, which no longer opens it
    h.advance(6);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(unlock_error(&h).as_deref(), Some(RELOAD_NEEDS_PASSWORD));
    assert_eq!(store.custody(), None, "stale: deleted");
    h.unlock(&path, PASSWORD);
    assert_eq!(h.snapshot().main.unwrap().header.name, "Elsewhere");
    assert!(store.custody().is_some());
}

#[test]
fn opened_from_the_key_a_change_by_this_program_is_read_again_with_the_key() {
    let dir = TestDir::new();
    let (h, path, store, protector) = opened_from_custody(&dir);
    // another Aegis of the same account, opened from the same kept key, saves the file: the
    // same key derivation seed, so the kept key still opens it
    let key = file_key_of(&path, Credentials::new().with_password(PASSWORD));
    let mut other =
        VaultFile::open_with_file_key(&path, aegis_core::vault::FileKey::from_bytes(&key)).unwrap();
    other.vault_mut().set_name("Same key").unwrap();
    other
        .save(aegis_core::vault::SaveOptions::default())
        .unwrap();
    drop(other);
    h.advance(6);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.snapshot().main.unwrap().header.name, "Same key");
    assert!(store.custody().is_some());
    drop(h);
    assert_opened_from_custody(&start(&store, &protector));
}

// ---- key files (D74/236) ---------------------------------------------------------------------

#[test]
fn turning_it_on_for_a_database_with_a_key_file_warns() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    unlock_keyed(&h, &path, &key_path);
    set(&h, SettingChange::KeyCustody(true));
    let notice = h.ui.notice().expect("the warning");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert_eq!(notice.text, KEY_FILE_WARNING);
    // not again at the saves that rewrite the key
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    dbs(&h, DatabaseSettingsAction::SetName("Renamed".into()));
    dbs(&h, DatabaseSettingsAction::Apply);
    save(&h);
    assert_eq!(store.custody_saves(), 2);
    assert_eq!(notice_text(&h).as_deref(), Some("Database saved."));
    drop(h);
    // the next start opens without the key file, and the window knows there is one
    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
    again.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = again.snapshot().database_settings.unwrap();
    assert!(window.has_password && window.has_key_file);
    // the key file is still proposed after a lock
    again.ui.lock_database();
    assert_eq!(
        again.snapshot().unlock.unwrap().key_file_path,
        Some(key_path.display().to_string())
    );
}

#[test]
fn turned_on_while_locked_the_key_file_warning_comes_with_the_first_kept_key() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(h.ui.notice(), None);
    unlock_keyed(&h, &path, &key_path);
    assert_eq!(notice_text(&h).as_deref(), Some(KEY_FILE_WARNING));
    assert!(store.custody().is_some());
    // the next unlock with the password does not warn again
    h.ui.lock_database();
    unlock_keyed(&h, &path, &key_path);
    assert_eq!(h.ui.notice(), None);
}

// ---- the warning survives a restart (D76/243) ------------------------------------------------

const WARNING_KEY: &str = "key_custody_warning_due";

#[test]
fn the_pending_warning_survives_a_restart_and_is_shown_once() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("true"));
    drop(h);

    let again = start(&store, &protector);
    assert_eq!(again.ui.notice(), None);
    unlock_keyed(&again, &path, &key_path);
    assert_eq!(notice_text(&again).as_deref(), Some(KEY_FILE_WARNING));
    assert!(store.custody().is_some());
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("false"));
    drop(again);

    // the start opens from the kept key and the next unlock with the password stays quiet
    let third = start(&store, &protector);
    assert_opened_from_custody(&third);
    third.ui.lock_database();
    unlock_keyed(&third, &path, &key_path);
    assert_eq!(third.ui.notice(), None);
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("false"));
}

#[test]
fn the_pending_warning_is_settled_by_a_key_written_for_a_database_without_a_key_file() {
    let dir = TestDir::new();
    let (plain, _) = standard_db(&dir, "std.kdbx");
    let (keyed, key_path) = keyed_db(&dir, "keyed");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    set(&h, SettingChange::KeyCustody(true));
    drop(h);

    let again = start(&store, &protector);
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("true"));
    again.unlock(&plain, PASSWORD);
    assert_ne!(notice_text(&again).as_deref(), Some(KEY_FILE_WARNING));
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("false"));
    // it was not due any more for a later database with a key file
    again.ui.lock_database();
    unlock_keyed(&again, &keyed, &key_path);
    assert_eq!(again.ui.notice(), None);
}

#[test]
fn turning_the_switch_off_clears_the_pending_warning_in_the_file() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let store = FakeSettingsStore::default();
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    assert_eq!(store.value(WARNING_KEY), None, "nothing written yet");
    set(&h, SettingChange::KeyCustody(true));
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("true"));
    set(&h, SettingChange::KeyCustody(false));
    assert_eq!(store.value(WARNING_KEY).as_deref(), Some("false"));
    drop(h);
    // after a restart nothing is due: switched on again later it warns afresh, not before
    let again = start(&store, &protector);
    unlock_keyed(&again, &path, &key_path);
    assert_eq!(again.ui.notice(), None);
    assert!(store.custody().is_none());
}

#[test]
fn an_old_settings_file_without_the_flag_has_no_warning_due() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let store = settings_with(&path, true);
    let protector = FakeKeyProtector::default();
    let h = start(&store, &protector);
    unlock_keyed(&h, &path, &key_path);
    assert_eq!(h.ui.notice(), None);
    assert!(store.custody().is_some());
    // the flag is not a setting of the window
    let flag_in_window = format!("{:?}", h.snapshot().settings);
    assert!(!flag_in_window.to_lowercase().contains("warning_due"));
}

// ---- the tray at low memory (step 4.8) -------------------------------------------------------

#[test]
fn opened_from_the_key_and_parked_in_the_tray_it_comes_back_with_the_same_rules() {
    let dir = TestDir::new();
    let (h, path, store, protector) = opened_from_custody(&dir);
    h.event(Event::HideToTray);
    assert!(h.app(|a| a.is_parked()));
    h.event(Event::ShowMainWindow);
    assert!(!h.app(|a| a.is_parked()));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    // still what the custody file says, and still refused
    assert!(window.has_password && !window.has_key_file);
    dbs(
        &h,
        DatabaseSettingsAction::ChangePassword {
            password: SecretText::copy_of("new-password"),
            confirmation: SecretText::copy_of("new-password"),
        },
    );
    let window = h.snapshot().database_settings.unwrap();
    assert_eq!(window.error.as_deref(), Some(NEEDS_PASSWORD));
    h.send(Action::App(AppAction::CloseRequested(
        Surface::DatabaseSettings,
    )));
    // a save keeps the kept key good (the same key derivation salt)
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    save(&h);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    drop(h);
    let again = start(&store, &protector);
    assert_opened_from_custody(&again);
    let file = VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).unwrap();
    assert!(
        file.vault()
            .entries()
            .any(|e| e.title() == "Shop" && e.in_recycle_bin())
    );
}

#[test]
fn a_password_and_key_file_database_parked_in_the_tray_saves_with_both_again() {
    let dir = TestDir::new();
    let (path, key_path) = keyed_db(&dir, "keyed");
    let h = Harness::new();
    h.start();
    unlock_keyed(&h, &path, &key_path);
    h.event(Event::HideToTray);
    assert!(h.app(|a| a.is_parked()));
    h.event(Event::ShowMainWindow);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let window = h.snapshot().database_settings.unwrap();
    assert!(window.has_password && window.has_key_file);
    dbs(&h, DatabaseSettingsAction::SetName("Renamed".into()));
    dbs(&h, DatabaseSettingsAction::Apply);
    save(&h);
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    let both = Credentials::new()
        .with_password(PASSWORD)
        .with_key_file_path(&key_path)
        .unwrap();
    let file = VaultFile::open(&path, both).unwrap();
    assert_eq!(file.vault().metadata().name(), Some("Renamed"));
    assert!(VaultFile::open(&path, Credentials::new().with_password(PASSWORD)).is_err());
}
