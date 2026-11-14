//! Tests of step 3.5a: the file key (key custody, decisions D38, D74). Databases are created in
//! fresh directories under the system temp directory or taken from `testdata/`; no real
//! database is involved.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, path::Path};

use sha2::{Digest, Sha256};

use super::file::tests::{TestDir, XC_PW, password, same_content, testdata};
use super::*;

const PW: &str = "custody-test-pw";

/// Default settings with a light KDF, so that the tests stay fast.
fn fast() -> CryptoSettings {
    CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 1_000 },
        ..CryptoSettings::default()
    }
}

/// A new database at `dir/name` with one entry, saved, protected by `credentials`.
fn new_file(dir: &TestDir, name: &str, credentials: Credentials) -> VaultFile {
    let path = dir.0.join(name);
    let mut file = VaultFile::create(
        &path,
        "custody",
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
                .title("custody entry")
                .password("entry-secret"),
        )
        .unwrap();
    file.save(SaveOptions::default()).unwrap();
    file
}

fn expect_invalid(result: Result<Vault, Error>, what: &str) {
    match result {
        Err(Error::InvalidCredentials) => {}
        other => panic!("{what}: expected InvalidCredentials, got {other:?}"),
    }
}

/// The value of the outer header field `id` of a KDBX 4 file.
fn header_field(data: &[u8], id: u8) -> Vec<u8> {
    let mut pos = 12;
    loop {
        let kind = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        let body = &data[pos + 5..pos + 5 + len];
        if kind == id {
            return body.to_vec();
        }
        assert_ne!(kind, 0, "no header field {id}");
        pos += 5 + len;
    }
}

const MASTER_SEED: u8 = 4;
const ENCRYPTION_IV: u8 = 7;
/// The KDF parameters, the KDF seed included.
const KDF_PARAMETERS: u8 = 11;

/// The KDF parameters of a KDBX 4 file as (name, value) pairs, sorted by name (a KDBX variant
/// dictionary: version u16, then type u8, name length u32, name, value length u32, value, up to
/// type 0). Writers differ in the order of the entries.
fn kdf_parameters(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    let field = header_field(data, KDF_PARAMETERS);
    let u32_at = |pos: usize| u32::from_le_bytes(field[pos..pos + 4].try_into().unwrap()) as usize;
    let mut pos = 2;
    let mut out = Vec::new();
    while field[pos] != 0 {
        let name_len = u32_at(pos + 1);
        let name = String::from_utf8(field[pos + 5..pos + 5 + name_len].to_vec()).unwrap();
        let value_at = pos + 5 + name_len;
        let value_len = u32_at(value_at);
        out.push((name, field[value_at + 4..value_at + 4 + value_len].to_vec()));
        pos = value_at + 4 + value_len;
    }
    out.sort();
    out
}

/// The KDF seed ("S", AES-KDF and Argon2 alike) of a KDBX 4 file.
fn kdf_seed(data: &[u8]) -> Vec<u8> {
    kdf_parameters(data)
        .into_iter()
        .find(|(name, _)| name == "S")
        .expect("a KDF seed")
        .1
}

/// The (inner-stream encrypted, base64) protected values of the XML of a file.
fn protected_values(data: &[u8], pw: &str) -> Vec<String> {
    let key = keepass::DatabaseKey::new().with_password(pw);
    let xml = keepass::Database::get_xml(&mut &data[..], key).unwrap();
    let xml = String::from_utf8(xml).unwrap();
    xml.split("<Value Protected=\"True\">")
        .skip(1)
        .map(|rest| rest.split('<').next().unwrap().to_owned())
        .collect()
}

fn entry_password(vault: &Vault) -> String {
    let entry = vault
        .entries()
        .find(|e| e.title() == "custody entry")
        .expect("entry");
    entry.password().expect("password").as_str().to_owned()
}

// ---- the key and its round trip ---------------------------------------------------------------

#[test]
fn file_key_round_trip_with_password() {
    let dir = TestDir::new("fk-password");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let data = fs::read(file.path()).unwrap();

    let vault = Vault::open(&data, password(PW)).unwrap();
    let key = vault.file_key().expect("an opened vault has a file key");
    assert_eq!(key.expose_bytes().len(), FileKey::LEN);
    // the handle that wrote the file recorded the same key
    assert_eq!(file.file_key().unwrap().expose_bytes(), key.expose_bytes());

    // not the password, its hash, or the composite key (SHA-256 of the password's SHA-256)
    let pw_hash = Sha256::digest(PW.as_bytes());
    let composite = Sha256::digest(pw_hash);
    assert_ne!(key.expose_bytes(), PW.as_bytes());
    assert_ne!(key.expose_bytes(), pw_hash.as_slice());
    assert_ne!(key.expose_bytes(), composite.as_slice());

    let reopened = Vault::open_with_file_key(&data, key).unwrap();
    assert!(same_content(&vault, &reopened));
    assert_eq!(entry_password(&reopened), "entry-secret");
    assert!(reopened.is_file_key_only());
    assert!(!reopened.needs_credentials());
    assert!(!reopened.has_password() && !reopened.has_key_file());
    assert!(!vault.is_file_key_only());
    // the key of the reopened vault is the one it was opened with
    assert_eq!(
        reopened.file_key().unwrap().expose_bytes(),
        vault.file_key().unwrap().expose_bytes()
    );

    // the path and reader variants
    let by_path = Vault::open_path_with_file_key(file.path(), vault.file_key().unwrap()).unwrap();
    assert!(same_content(&vault, &by_path));
    let mut by_file =
        VaultFile::open_with_file_key(file.path(), vault.file_key().unwrap()).unwrap();
    assert!(same_content(&vault, by_file.vault()));
    assert_eq!(by_file.disk_state(Check::Full), DiskState::Unchanged);
}

#[test]
fn file_key_round_trip_with_key_file_and_with_both() {
    let dir = TestDir::new("fk-keyfile");
    let key_file = KeyFile::generate().unwrap();
    let cases = [
        (
            "key file only",
            Credentials::new().with_key_file(key_file.as_bytes()),
        ),
        (
            "password and key file",
            password(PW).with_key_file(key_file.as_bytes()),
        ),
    ];
    for (n, (label, credentials)) in cases.into_iter().enumerate() {
        let file = new_file(&dir, &format!("db{n}.kdbx"), credentials);
        let data = fs::read(file.path()).unwrap();
        let key = file.file_key().expect(label);
        assert_ne!(key.expose_bytes(), key_file.as_bytes(), "{label}");
        let reopened = Vault::open_with_file_key(&data, key).expect(label);
        assert!(same_content(file.vault(), &reopened), "{label}");
        assert_eq!(entry_password(&reopened), "entry-secret", "{label}");
    }
}

#[test]
fn a_new_database_has_a_file_key_only_once_written() {
    let vault = Vault::create("new", password(PW), &fast(), &CreateOptions::default()).unwrap();
    assert!(vault.file_key().is_none());
    let mut vault = vault;
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    assert!(
        vault.file_key().is_none(),
        "save_to writes to any writer, not to the vault's file"
    );
}

#[test]
fn save_to_does_not_change_the_file_key() {
    let dir = TestDir::new("fk-save-to");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let data = fs::read(file.path()).unwrap();
    let mut vault = Vault::open(&data, password(PW)).unwrap();
    let before = vault.file_key().unwrap();
    let mut copy = Vec::new();
    vault.save_to(&mut copy).unwrap();
    assert_eq!(
        vault.file_key().unwrap().expose_bytes(),
        before.expose_bytes()
    );
    // the copy has a new KDF seed, so the old key does not open it; the file still opens
    expect_invalid(
        Vault::open_with_file_key(&copy, vault.file_key().unwrap()),
        "copy",
    );
    Vault::open_with_file_key(&data, before).unwrap();
}

// ---- wrong keys -------------------------------------------------------------------------------

#[test]
fn wrong_file_keys_are_refused_like_a_wrong_password() {
    let dir = TestDir::new("fk-wrong");
    let a = new_file(&dir, "a.kdbx", password(PW));
    // same password and same KDF parameters, another database (another KDF seed)
    let b = new_file(&dir, "b.kdbx", password(PW));
    assert_eq!(a.vault().crypto_settings(), b.vault().crypto_settings());
    let data = fs::read(a.path()).unwrap();

    let mut random = [0u8; FileKey::LEN];
    getrandom::fill(&mut random).unwrap();
    expect_invalid(
        Vault::open_with_file_key(&data, FileKey::from_bytes(&random)),
        "random bytes",
    );
    let good = a.file_key().unwrap();
    for len in [0, 1, 31, 33, 64] {
        let mut bytes = good.expose_bytes().to_vec();
        bytes.resize(len, 0);
        expect_invalid(
            Vault::open_with_file_key(&data, FileKey::from_bytes(&bytes)),
            &format!("length {len}"),
        );
    }
    let mut flipped = good.expose_bytes().to_vec();
    flipped[0] ^= 1;
    expect_invalid(
        Vault::open_with_file_key(&data, FileKey::from_bytes(&flipped)),
        "one bit off",
    );
    let other = b.file_key().unwrap();
    assert_ne!(other.expose_bytes(), good.expose_bytes());
    expect_invalid(
        Vault::open_with_file_key(&data, other),
        "key of another database with the same password",
    );
    Vault::open_with_file_key(&data, good).expect("the right key still opens");
}

#[test]
fn a_damaged_header_is_reported_before_the_key() {
    let dir = TestDir::new("fk-damaged");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let mut data = fs::read(file.path()).unwrap();
    let key = file.file_key().unwrap();
    // inside the master seed field (the header hash no longer matches)
    let seed_at = data
        .windows(header_field(&data, MASTER_SEED).len())
        .position(|w| w == header_field(&data, MASTER_SEED).as_slice())
        .unwrap();
    data[seed_at] ^= 0xff;
    match Vault::open_with_file_key(&data, key) {
        Err(Error::Corrupt(_)) => {}
        other => panic!("expected Corrupt, got {other:?}"),
    }
    match Vault::open_with_file_key(&data[..100], FileKey::from_bytes(&[0; 32])) {
        Err(Error::Corrupt(_)) => {}
        other => panic!("truncated: expected Corrupt, got {other:?}"),
    }
}

#[test]
fn kdbx3_and_other_formats_are_refused_before_the_key() {
    // `xc-ref-keyfile.kdbx` is KDBX 3.1 (KeePassXC's CLI default)
    let v3 = fs::read(testdata("xc-ref-keyfile.kdbx")).unwrap();
    match Vault::open_with_file_key(&v3, FileKey::from_bytes(&[0; 32])) {
        Err(Error::UnsupportedVersion(FileFormat::Kdbx(KdbxVersion { major: 3, .. }))) => {}
        other => panic!("expected UnsupportedVersion, got {other:?}"),
    }
    match Vault::open_with_file_key(b"not a database at all", FileKey::from_bytes(&[0; 32])) {
        Err(Error::NotKeePass) => {}
        other => panic!("expected NotKeePass, got {other:?}"),
    }
}

// ---- saves with the password/key file ---------------------------------------------------------

#[test]
fn every_save_with_credentials_makes_a_new_file_key() {
    let dir = TestDir::new("fk-resave");
    let mut file = new_file(&dir, "db.kdbx", password(PW));
    let before_data = fs::read(file.path()).unwrap();
    let before = file.file_key().unwrap();

    let returned = file.save_returning_key(SaveOptions::default()).unwrap();
    let after_data = fs::read(file.path()).unwrap();
    assert_ne!(returned.expose_bytes(), before.expose_bytes());
    assert_eq!(
        file.file_key().unwrap().expose_bytes(),
        returned.expose_bytes()
    );
    assert_ne!(
        kdf_seed(&before_data),
        kdf_seed(&after_data),
        "the KDF seed is new"
    );

    // the key from before the save does not open the new file (it still opens the old bytes)
    expect_invalid(
        Vault::open_with_file_key(&after_data, FileKey::from_bytes(before.expose_bytes())),
        "stale key",
    );
    Vault::open_with_file_key(&before_data, before).unwrap();
    let reopened = Vault::open_with_file_key(&after_data, returned).unwrap();
    assert!(same_content(file.vault(), &reopened));

    // save_as too
    let other = dir.0.join("copy.kdbx");
    let copy_key = file
        .save_as_returning_key(&other, SaveOptions::default())
        .unwrap();
    let copy = fs::read(&other).unwrap();
    Vault::open_with_file_key(&copy, copy_key).unwrap();
    expect_invalid(
        Vault::open_with_file_key(&copy, FileKey::from_bytes(&[7; 32])),
        "random key on the copy",
    );
}

#[test]
fn a_failed_save_keeps_the_file_key() {
    let dir = TestDir::new("fk-failed");
    let mut file = new_file(&dir, "db.kdbx", password(PW));
    let before = file.file_key().unwrap();
    // another program rewrote the file: the save is refused
    fs::write(file.path(), b"changed by someone else").unwrap();
    assert!(matches!(
        file.save_returning_key(SaveOptions::default()),
        Err(Error::ChangedOnDisk(_))
    ));
    assert_eq!(
        file.file_key().unwrap().expose_bytes(),
        before.expose_bytes()
    );
}

#[test]
fn a_password_change_makes_the_old_file_key_useless() {
    let dir = TestDir::new("fk-newpw");
    let mut file = new_file(&dir, "db.kdbx", password(PW));
    let old = file.file_key().unwrap();
    file.vault_mut().set_password("another-pw");
    // until the save, the file on disk still opens with the old key
    assert_eq!(file.file_key().unwrap().expose_bytes(), old.expose_bytes());
    let new = file.save_returning_key(SaveOptions::default()).unwrap();
    let data = fs::read(file.path()).unwrap();
    expect_invalid(Vault::open_with_file_key(&data, old), "old key");
    expect_invalid(Vault::open(&data, password(PW)), "old password");
    Vault::open(&data, password("another-pw")).unwrap();
    Vault::open_with_file_key(&data, new).unwrap();

    // set_credentials with a key file
    let key_file = KeyFile::generate().unwrap();
    let old = file.file_key().unwrap();
    file.vault_mut()
        .set_credentials(Credentials::new().with_key_file(key_file.as_bytes()))
        .unwrap();
    let new = file.save_returning_key(SaveOptions::default()).unwrap();
    let data = fs::read(file.path()).unwrap();
    expect_invalid(Vault::open_with_file_key(&data, old), "old key");
    Vault::open_with_file_key(&data, new).unwrap();
    Vault::open(&data, Credentials::new().with_key_file(key_file.as_bytes())).unwrap();
}

#[test]
fn a_kdf_change_makes_the_old_file_key_useless() {
    let dir = TestDir::new("fk-newkdf");
    let mut file = new_file(&dir, "db.kdbx", password(PW));
    let old = file.file_key().unwrap();
    let settings = CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 2_000 },
        ..fast()
    };
    file.vault_mut().set_crypto_settings(&settings).unwrap();
    let new = file.save_returning_key(SaveOptions::default()).unwrap();
    let data = fs::read(file.path()).unwrap();
    expect_invalid(Vault::open_with_file_key(&data, old), "old key");
    let reopened = Vault::open_with_file_key(&data, new).unwrap();
    assert_eq!(reopened.crypto_settings(), &settings);
    Vault::open(&data, password(PW)).unwrap();
}

// ---- vaults opened with a file key ------------------------------------------------------------

#[test]
fn a_vault_opened_with_a_file_key_saves_with_the_same_kdf_seed_and_fresh_keys() {
    let dir = TestDir::new("fk-save");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let path = created.path().to_path_buf();
    let key = created.file_key().unwrap();
    drop(created);
    let first = fs::read(&path).unwrap();

    let mut file = VaultFile::open_with_file_key(&path, key).unwrap();
    let key = file.file_key().unwrap();
    let root = file.vault().root().id();
    file.vault_mut()
        .create_entry(
            root,
            &EntryFields::new().title("added").password("added-pw"),
        )
        .unwrap();
    assert!(file.has_unsaved_changes());
    let returned = file.save_returning_key(SaveOptions::default()).unwrap();
    assert!(!file.has_unsaved_changes());
    assert_eq!(returned.expose_bytes(), key.expose_bytes(), "same file key");
    let second = fs::read(&path).unwrap();

    // a KDBX 4.1 file that the ordinary open path accepts, with the real password
    assert_eq!(
        detect_format(&second).unwrap(),
        FileFormat::Kdbx(KdbxVersion::V4_1)
    );
    let by_password = Vault::open(&second, password(PW)).unwrap();
    assert!(same_content(file.vault(), &by_password));
    assert!(by_password.entries().any(|e| e.title() == "added"));
    let by_key = Vault::open_with_file_key(&second, returned).unwrap();
    assert!(same_content(file.vault(), &by_key));

    // same KDF parameters and seed (the same bytes: the same writer); new master seed and IV
    assert_eq!(
        header_field(&first, KDF_PARAMETERS),
        header_field(&second, KDF_PARAMETERS)
    );
    assert_eq!(kdf_seed(&first), kdf_seed(&second));
    assert_eq!(kdf_seed(&first).len(), 32);
    assert_ne!(
        header_field(&first, MASTER_SEED),
        header_field(&second, MASTER_SEED)
    );
    assert_ne!(
        header_field(&first, ENCRYPTION_IV),
        header_field(&second, ENCRYPTION_IV)
    );

    // saving again without a change: the XML is the same apart from the protected values, which
    // differ because the inner stream key is new
    let mut file = file;
    file.save(SaveOptions::default()).unwrap();
    let third = fs::read(&path).unwrap();
    assert_ne!(
        header_field(&second, MASTER_SEED),
        header_field(&third, MASTER_SEED)
    );
    let (p2, p3) = (protected_values(&second, PW), protected_values(&third, PW));
    assert_eq!(p2.len(), p3.len());
    assert!(!p2.is_empty());
    assert!(
        p2.iter().zip(&p3).all(|(a, b)| a != b),
        "every protected value is encrypted with a new inner stream key"
    );
    Vault::open_with_file_key(&third, key).unwrap();
}

#[test]
fn a_vault_opened_with_a_file_key_saves_with_verification_off_too() {
    let dir = TestDir::new("fk-noverify");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let key = created.file_key().unwrap();
    let path = created.path().to_path_buf();
    drop(created);
    let mut file = VaultFile::open_with_file_key(&path, key).unwrap();
    file.vault_mut().set_name("renamed").unwrap();
    file.save(SaveOptions {
        verify: false,
        ..SaveOptions::default()
    })
    .unwrap();
    let vault = Vault::open_path(&path, password(PW)).unwrap();
    assert_eq!(vault.metadata().name(), Some("renamed"));
}

#[test]
fn a_vault_opened_with_a_file_key_cannot_change_the_kdf_but_can_change_the_cipher() {
    let dir = TestDir::new("fk-settings");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let key = created.file_key().unwrap();
    let path = created.path().to_path_buf();
    drop(created);
    let mut file = VaultFile::open_with_file_key(&path, key).unwrap();
    let before = file.vault().crypto_settings().clone();

    for kdf in [
        Kdf::AesKdf { rounds: 2_000 },
        Kdf::Argon2id(Argon2Params {
            iterations: 2,
            memory_bytes: 8 * 1024 * 1024,
            parallelism: 2,
            version: Argon2Params::VERSION_13,
        }),
    ] {
        let settings = CryptoSettings { kdf, ..fast() };
        match file.vault_mut().set_crypto_settings(&settings) {
            Err(Error::CredentialsRequired) => {}
            other => panic!("expected CredentialsRequired, got {other:?}"),
        }
        assert_eq!(file.vault().crypto_settings(), &before);
        assert!(!file.has_unsaved_changes());
    }

    // the same KDF with another cipher is fine and saves with the same file key
    let settings = CryptoSettings {
        cipher: Cipher::ChaCha20,
        ..before.clone()
    };
    file.vault_mut().set_crypto_settings(&settings).unwrap();
    let key = file.file_key().unwrap();
    let returned = file.save_returning_key(SaveOptions::default()).unwrap();
    assert_eq!(returned.expose_bytes(), key.expose_bytes());
    let data = fs::read(&path).unwrap();
    assert_eq!(
        Vault::open(&data, password(PW)).unwrap().crypto_settings(),
        &settings
    );
    Vault::open_with_file_key(&data, returned).unwrap();
}

#[test]
fn a_vault_opened_with_a_file_key_needs_credentials_to_change_the_master_key() {
    let dir = TestDir::new("fk-rekey");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let key = created.file_key().unwrap();
    let path = created.path().to_path_buf();
    drop(created);
    let on_disk = fs::read(&path).unwrap();
    let mut file = VaultFile::open_with_file_key(&path, key).unwrap();

    // removals: refused, nothing changed
    assert!(matches!(
        file.vault_mut().remove_password(),
        Err(Error::CredentialsRequired)
    ));
    assert!(matches!(
        file.vault_mut().remove_key_file(),
        Err(Error::CredentialsRequired)
    ));
    assert!(!file.has_unsaved_changes());
    assert!(!file.vault().needs_credentials());

    // a partial change: the vault cannot build the new master key, so it refuses to save
    file.vault_mut().set_password("partial-pw");
    assert!(file.vault().needs_credentials());
    assert!(file.vault().is_file_key_only());
    assert!(file.has_unsaved_changes());
    match file.save(SaveOptions::default()) {
        Err(Error::CredentialsRequired) => {}
        other => panic!("expected CredentialsRequired, got {other:?}"),
    }
    let mut out = Vec::new();
    assert!(matches!(
        file.vault_mut().save_to(&mut out),
        Err(Error::CredentialsRequired)
    ));
    assert!(out.is_empty(), "nothing written");
    assert_eq!(fs::read(&path).unwrap(), on_disk, "the file is untouched");
    assert_eq!(dir.names(), ["db.kdbx"], "no temporary file left");
    file.vault_mut().set_key_file(KeyFile::generate().unwrap());
    assert!(file.vault().needs_credentials());
    // the stored key still opens the file on disk
    Vault::open_with_file_key(&on_disk, file.file_key().unwrap()).unwrap();

    // the whole new master key: an ordinary vault again
    let old_key = file.file_key().unwrap();
    file.vault_mut()
        .set_credentials(password("full-new-pw"))
        .unwrap();
    assert!(!file.vault().is_file_key_only());
    assert!(!file.vault().needs_credentials());
    assert!(file.vault().has_password() && !file.vault().has_key_file());
    let new_key = file.save_returning_key(SaveOptions::default()).unwrap();
    assert_ne!(new_key.expose_bytes(), old_key.expose_bytes());
    let data = fs::read(&path).unwrap();
    expect_invalid(Vault::open_with_file_key(&data, old_key), "old file key");
    expect_invalid(Vault::open(&data, password(PW)), "old password");
    expect_invalid(
        Vault::open(&data, password("partial-pw")),
        "partial password",
    );
    let reopened = Vault::open(&data, password("full-new-pw")).unwrap();
    assert!(same_content(file.vault(), &reopened));
    Vault::open_with_file_key(&data, new_key).unwrap();

    // and now every save makes a new key again
    let again = file.save_returning_key(SaveOptions::default()).unwrap();
    assert_ne!(again.expose_bytes(), file_key_bytes(&data));
}

fn file_key_bytes(data: &[u8]) -> Vec<u8> {
    Vault::open(data, password("full-new-pw"))
        .unwrap()
        .file_key()
        .unwrap()
        .expose_bytes()
        .to_vec()
}

#[test]
fn set_credentials_on_a_file_key_vault_then_a_kdf_change_works() {
    let dir = TestDir::new("fk-rekey-kdf");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let key = created.file_key().unwrap();
    let path = created.path().to_path_buf();
    drop(created);
    let mut file = VaultFile::open_with_file_key(&path, key).unwrap();
    file.vault_mut().set_credentials(password(PW)).unwrap();
    let settings = CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 3_000 },
        ..fast()
    };
    file.vault_mut().set_crypto_settings(&settings).unwrap();
    let old = Vault::open_path(&path, password(PW))
        .unwrap()
        .file_key()
        .unwrap();
    let new = file.save_returning_key(SaveOptions::default()).unwrap();
    let data = fs::read(&path).unwrap();
    expect_invalid(Vault::open_with_file_key(&data, old), "old key");
    assert_eq!(
        Vault::open_with_file_key(&data, new)
            .unwrap()
            .crypto_settings(),
        &settings
    );
}

#[test]
fn debug_output_shows_no_key() {
    let dir = TestDir::new("fk-debug");
    let file = new_file(&dir, "db.kdbx", password(PW));
    let key = file.file_key().unwrap();
    assert_eq!(format!("{key:?}"), "FileKey(<redacted>)");
    let data = fs::read(file.path()).unwrap();
    let hex: String = key
        .expose_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let bytes_shown = format!("{:?}", key.expose_bytes());
    let vault = Vault::open_with_file_key(&data, key).unwrap();
    let shown = format!("{vault:?}");
    assert!(shown.contains("FileKey(<redacted>)"), "{shown}");
    assert!(
        !shown.contains(&hex) && !shown.contains(&bytes_shown),
        "{shown}"
    );
    for err in [Error::CredentialsRequired, Error::InvalidCredentials] {
        let text = format!("{err} {err:?}");
        assert!(!text.contains(&hex) && !text.contains(&bytes_shown));
    }
}

// ---- files written by KeePassXC ---------------------------------------------------------------

/// KeePassXC 2.8.0 wrote these (`testdata/README.md`): KDBX 4.0 with AES-KDF and KDBX 4.1 with
/// Argon2id. The file key got with the password opens them; a vault opened with it saves a file
/// that the password opens (as Aegis reads it; KeePassXC itself was not run on it).
#[test]
fn keepassxc_files_open_with_their_file_key() {
    let dir = TestDir::new("fk-xc");
    for name in ["xc-ref-v40.kdbx", "xc-ref-argon2.kdbx"] {
        let path = dir.copy(name);
        let data = fs::read(&path).unwrap();
        let by_password = Vault::open(&data, password(XC_PW)).expect(name);
        let key = by_password.file_key().unwrap();
        let by_key = Vault::open_with_file_key(&data, key).expect(name);
        assert!(same_content(&by_password, &by_key), "{name}");
        assert_eq!(by_key.format_version(), by_password.format_version());

        let mut file =
            VaultFile::open_with_file_key(&path, by_password.file_key().unwrap()).expect(name);
        file.vault_mut()
            .set_description("saved with the file key")
            .unwrap();
        let returned = file.save_returning_key(SaveOptions::default()).expect(name);
        let saved = fs::read(&path).unwrap();
        // the same KDF parameters and seed (KeePassXC writes the entries in another order)
        assert_eq!(kdf_parameters(&data), kdf_parameters(&saved), "{name}");
        assert_ne!(
            header_field(&data, MASTER_SEED),
            header_field(&saved, MASTER_SEED),
            "{name}"
        );
        let reread = Vault::open(&saved, password(XC_PW)).expect(name);
        assert_eq!(reread.format_version(), KdbxVersion::V4_1);
        assert_eq!(
            reread.metadata().description(),
            Some("saved with the file key")
        );
        assert!(same_content(file.vault(), &reread), "{name}");
        Vault::open_with_file_key(&saved, returned).expect(name);
    }
}

#[test]
fn the_stored_key_survives_only_until_the_file_changes() {
    // what a caller of key custody sees, end to end with one handle: open with the password,
    // store the key; reopen with it; save with credentials -> must store the new key
    let dir = TestDir::new("fk-flow");
    let created = new_file(&dir, "db.kdbx", password(PW));
    let path = created.path().to_path_buf();
    drop(created);
    let mut file = VaultFile::open(&path, password(PW)).unwrap();
    let stored = file.file_key().unwrap().expose_bytes().to_vec();
    file.vault_mut().set_name("v2").unwrap();
    let stored_after = file
        .save_returning_key(SaveOptions::default())
        .unwrap()
        .expose_bytes()
        .to_vec();
    drop(file);
    expect_invalid(
        Vault::open_path_with_file_key(&path, FileKey::from_bytes(&stored)),
        "key stored before the save",
    );
    let vault = Vault::open_path_with_file_key(&path, FileKey::from_bytes(&stored_after)).unwrap();
    assert_eq!(vault.metadata().name(), Some("v2"));
    assert!(Path::new(&path).exists());
}
