//! Tests of step 4.8: a database parked as its file's bytes and its key, and reopened without the
//! key derivation. Databases are created in fresh directories under the system temp directory;
//! no real database is involved.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use super::file::tests::{TestDir, password, same_content};
use super::*;

const PW: &str = "park-test-pw";

fn fast() -> CryptoSettings {
    CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 1_000 },
        ..CryptoSettings::default()
    }
}

fn new_file(dir: &TestDir, name: &str, credentials: Credentials) -> VaultFile {
    let path = dir.0.join(name);
    let mut file = VaultFile::create(
        &path,
        "park",
        credentials,
        &fast(),
        &CreateOptions::default(),
    )
    .unwrap();
    let root = file.vault().root().id();
    file.vault_mut()
        .create_entry(
            root,
            &EntryFields::new()
                .title("park entry")
                .password("entry-secret"),
        )
        .unwrap();
    let id = file.vault().entries().next().unwrap().id();
    file.vault_mut()
        .add_attachment(
            id,
            "a.bin",
            &[7; 4096],
        )
        .unwrap();
    file.save(SaveOptions::default()).unwrap();
    file
}

fn entry_password(vault: &Vault) -> String {
    let entry = vault
        .entries()
        .find(|e| e.title() == "park entry")
        .expect("entry");
    entry.password().expect("password").as_str().to_owned()
}

#[test]
fn a_parked_vault_comes_back_as_it_was() {
    let dir = TestDir::new("park-round-trip");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let (parked, key) = file.park().unwrap();
    assert_eq!(parked.path(), file.path());
    assert_eq!(parked.len() as u64, fs::metadata(file.path()).unwrap().len());
    let back = parked.reopen(key).unwrap();
    assert!(same_content(file.vault(), back.vault()));
    assert_eq!(back.path(), file.path());
    assert!(!back.has_unsaved_changes());
    assert!(back.vault().has_password());
    assert!(!back.vault().has_key_file());
    assert!(!back.vault().is_file_key_only());
    assert_eq!(entry_password(back.vault()), "entry-secret");
    assert_eq!(
        back.file_key().unwrap().expose_bytes(),
        file.file_key().unwrap().expose_bytes()
    );
}

#[test]
fn a_reopened_vault_knows_its_file_and_saves_with_its_password() {
    let dir = TestDir::new("park-save");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let before = file.file_key().unwrap();
    let (parked, key) = file.park().unwrap();
    drop(file);
    let mut back = parked.reopen(key).unwrap();
    assert_eq!(back.disk_state(Check::Full), DiskState::Unchanged);
    let root = back.vault().root().id();
    back.vault_mut()
        .create_entry(root, &EntryFields::new().title("after"))
        .unwrap();
    // the save checks the file against the parked fingerprint: unchanged, so it goes through
    back.save(SaveOptions::default()).unwrap();
    // a vault with its password draws a new KDF salt: a new file key
    assert_ne!(
        back.file_key().unwrap().expose_bytes(),
        before.expose_bytes()
    );
    let again = VaultFile::open(back.path(), password(PW)).unwrap();
    assert!(again.vault().entries().any(|e| e.title() == "after"));
}

#[test]
fn password_and_key_file_both_come_back() {
    let dir = TestDir::new("park-key-file");
    let key_file = KeyFile::generate().unwrap();
    let credentials = password(PW).with_key_file(key_file.as_bytes());
    let file = new_file(&dir, "db.kdbx", credentials);
    let (parked, key) = file.park().unwrap();
    let mut back = parked.reopen(key).unwrap();
    assert!(back.vault().has_password());
    assert!(back.vault().has_key_file());
    back.vault_mut().set_name("renamed").unwrap();
    back.save(SaveOptions::default()).unwrap();
    // saved with both parts of the master key
    assert!(matches!(
        VaultFile::open(back.path(), password(PW)),
        Err(Error::InvalidCredentials)
    ));
    let opened =
        VaultFile::open(back.path(), password(PW).with_key_file(key_file.as_bytes())).unwrap();
    assert_eq!(opened.vault().metadata().name(), Some("renamed"));
}

#[test]
fn a_vault_opened_with_its_file_key_comes_back_as_such() {
    let dir = TestDir::new("park-file-key");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let key = file.file_key().unwrap();
    let path = file.path().to_path_buf();
    drop(file);
    let from_key = VaultFile::open_with_file_key(&path, key).unwrap();
    let (parked, key) = from_key.park().unwrap();
    let back = parked.reopen(key).unwrap();
    assert!(back.vault().is_file_key_only());
    assert!(!back.vault().has_password());
    assert!(same_content(from_key.vault(), back.vault()));
}

#[test]
fn what_cannot_be_parked_is_refused() {
    let dir = TestDir::new("park-refused");
    // unsaved changes
    let mut file = new_file(&dir, "db.kdbx", password(PW));
    file.vault_mut().set_name("changed").unwrap();
    assert_eq!(file.park().unwrap_err(), ParkRefusal::UnsavedChanges);
    file.save(SaveOptions::default()).unwrap();
    assert!(file.park().is_ok());
    // a new database not saved yet
    let vault = Vault::create("new", password(PW), &fast(), &CreateOptions::default()).unwrap();
    let new = VaultFile::new(vault, &dir.0.join("new.kdbx"));
    assert_eq!(new.park().unwrap_err(), ParkRefusal::UnsavedChanges);
    // a vault bound to a path it has not read or written
    let data = fs::read(file.path()).unwrap();
    let vault = Vault::open(&data, password(PW)).unwrap();
    let unbound = VaultFile::new(vault, &dir.0.join("copy.kdbx"));
    assert_eq!(unbound.park().unwrap_err(), ParkRefusal::NotWritten);
    // a file changed by another program
    let mut other = VaultFile::open(file.path(), password(PW)).unwrap();
    other.vault_mut().set_name("elsewhere").unwrap();
    other.save(SaveOptions::default()).unwrap();
    assert_eq!(
        file.park().unwrap_err(),
        ParkRefusal::FileChanged(DiskState::Changed)
    );
    // a file gone
    let gone = new_file(&dir, "gone.kdbx", password(PW));
    fs::remove_file(gone.path()).unwrap();
    assert_eq!(
        gone.park().unwrap_err(),
        ParkRefusal::FileChanged(DiskState::Missing)
    );
    // a vault that needs its master key
    let full = new_file(&dir, "partial.kdbx", password(PW));
    let key = full.file_key().unwrap();
    let mut partial = VaultFile::open_with_file_key(full.path(), key).unwrap();
    partial.vault_mut().set_password("new");
    assert!(partial.vault().needs_credentials());
    assert!(partial.park().is_err());
}

#[test]
fn the_bytes_kept_open_even_when_the_file_changed_or_went() {
    let dir = TestDir::new("park-changed");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let (mut parked, key) = file.park().unwrap();
    let copy = ParkedKey::from_bytes(key.expose_bytes());
    assert_eq!(parked.disk_state(Check::Quick), DiskState::Unchanged);
    let mut other = VaultFile::open(file.path(), password(PW)).unwrap();
    other.vault_mut().set_name("elsewhere").unwrap();
    other.save(SaveOptions::default()).unwrap();
    assert_eq!(parked.disk_state(Check::Full), DiskState::Changed);
    let mut back = parked.reopen(key).unwrap();
    assert_eq!(back.vault().metadata().name(), Some("park"));
    // the reopened handle sees the change, and its save refuses to overwrite it
    assert_eq!(back.disk_state(Check::Full), DiskState::Changed);
    back.vault_mut().set_name("mine").unwrap();
    assert!(matches!(
        back.save(SaveOptions::default()),
        Err(Error::ChangedOnDisk(DiskState::Changed))
    ));
    fs::remove_file(file.path()).unwrap();
    assert_eq!(parked.disk_state(Check::Quick), DiskState::Missing);
    assert!(parked.reopen(copy).is_ok());
}

#[test]
fn a_wrong_or_damaged_key_opens_nothing() {
    let dir = TestDir::new("park-wrong");
    let a = new_file(&dir, "a.kdbx", password(PW));
    let b = new_file(&dir, "b.kdbx", password(PW));
    let (parked_a, key_a) = a.park().unwrap();
    let (_, key_b) = b.park().unwrap();
    assert!(matches!(
        parked_a.reopen(key_b),
        Err(Error::InvalidCredentials)
    ));
    let good = key_a.expose_bytes().to_vec();
    // every truncation, bytes left over, an unknown kind, undefined flags
    for len in 0..good.len() {
        assert!(
            matches!(
                parked_a.reopen(ParkedKey::from_bytes(&good[..len])),
                Err(Error::InvalidCredentials)
            ),
            "{len}"
        );
    }
    let mut longer = good.clone();
    longer.push(0);
    let mut kind = good.clone();
    kind[0] = 9;
    let mut flags = good.clone();
    flags[1 + 4 + FileKey::LEN] = 0b100;
    for bad in [longer, kind, flags] {
        assert!(matches!(
            parked_a.reopen(ParkedKey::from_bytes(&bad)),
            Err(Error::InvalidCredentials)
        ));
    }
    assert!(parked_a.reopen(key_a).is_ok());
}

#[test]
fn nothing_secret_is_shown() {
    let dir = TestDir::new("park-debug");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let (parked, key) = file.park().unwrap();
    assert!(String::from_utf8_lossy(key.expose_bytes()).contains(PW));
    assert_eq!(format!("{key:?}"), "ParkedKey(<redacted>)");
    let shown = format!("{parked:?}");
    assert!(!shown.contains(PW), "{shown}");
    assert!(shown.contains("len"), "{shown}");
}
