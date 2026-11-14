//! Tests of step 1.3: creating a database, changing its master key, changing its encryption
//! settings; and that KeePassXC (`keepassxc-cli`, when installed) opens every resulting file.
//! Files are written only to fresh directories under the system temp directory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Instant,
};

use super::file::tests::{
    FAST, FAST_PW, FaultyFs, Limit, TestDir, XC_PW, credentials_for, keepassxc_cli, password,
    same_content, testdata,
};
use super::*;

const MIB: u64 = 1024 * 1024;

/// Light Argon2 parameters, so that the tests stay fast.
const LIGHT_ARGON2: Argon2Params = Argon2Params {
    iterations: 2,
    memory_bytes: 8 * MIB,
    parallelism: 2,
    version: Argon2Params::VERSION_13,
};

/// Default settings with a light KDF.
fn light(kdf: Kdf) -> CryptoSettings {
    CryptoSettings {
        kdf,
        ..CryptoSettings::default()
    }
}

fn fast_settings() -> CryptoSettings {
    light(Kdf::AesKdf { rounds: 1_000 })
}

fn save(vault: &mut Vault) -> Vec<u8> {
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    out
}

fn assert_rejected(data: &[u8], credentials: Credentials, what: &str) {
    match Vault::open(data, credentials) {
        Err(Error::InvalidCredentials) => {}
        other => panic!("{what}: expected InvalidCredentials, got {other:?}"),
    }
}

/// The backend databases are equal apart from the encryption settings and their change time.
fn same_data(a: &Vault, b: &Vault) -> bool {
    let mut b_db = b.db.clone();
    b_db.config = a.db.config.clone();
    b_db.meta.settings_changed = a.db.meta.settings_changed;
    // every save sets the generator to Aegis
    b_db.meta.generator = a.db.meta.generator.clone();
    a.db == b_db
}

/// The three ways to protect a database, each with the credentials that open it and a set of
/// credentials that must not.
struct KeyCase {
    label: &'static str,
    open: fn(&KeyFile) -> Credentials,
    wrong: Vec<fn(&KeyFile) -> Credentials>,
}

fn key_cases() -> Vec<KeyCase> {
    vec![
        KeyCase {
            label: "password only",
            open: |_| password("new-master"),
            wrong: vec![
                |_| password("new-master "),
                |_| password(""),
                |k| password("new-master").with_key_file(k.as_bytes()),
                |k| Credentials::new().with_key_file(k.as_bytes()),
            ],
        },
        KeyCase {
            label: "key file only",
            open: |k| Credentials::new().with_key_file(k.as_bytes()),
            wrong: vec![
                |k| password("").with_key_file(k.as_bytes()),
                |_| Credentials::new().with_key_file(b"other key file"),
                |_| password("new-master"),
            ],
        },
        KeyCase {
            label: "password and key file",
            open: |k| password("new-master").with_key_file(k.as_bytes()),
            wrong: vec![
                |_| password("new-master"),
                |k| Credentials::new().with_key_file(k.as_bytes()),
                |k| password("other").with_key_file(k.as_bytes()),
            ],
        },
    ]
}

// ---- creation --------------------------------------------------------------------------------

fn check_new_database(vault: &Vault, name: &str) {
    let meta = vault.metadata();
    assert_eq!(meta.name(), Some(name));
    assert_eq!(meta.generator(), Some("Aegis"));
    assert!(meta.recycle_bin_enabled());
    assert_eq!(meta.recycle_bin(), None, "created on the first deletion");
    assert_eq!(vault.group_count(), 1);
    assert_eq!(vault.entry_count(), 0);
    let root = vault.root();
    assert_eq!(root.name(), "Root");
    assert_eq!(root.icon(), Some(IconRef::Standard(48)));
    assert_eq!(root.parent(), None);
    assert_eq!(vault.format_version(), KdbxVersion::V4_1);
    assert!(!vault.save_upgrades_format());
    let m = &vault.db.meta;
    assert_eq!(m.history_max_items, Some(10));
    assert_eq!(m.history_max_size, Some(6 * 1024 * 1024));
    assert_eq!(m.maintenance_history_days, Some(365));
    assert_eq!(
        (m.master_key_change_rec, m.master_key_change_force),
        (Some(-1), Some(-1))
    );
    assert!(m.master_key_changed.is_some() && m.settings_changed.is_some());
    let protection = m.memory_protection.as_ref().expect("memory protection");
    assert!(protection.protect_password && !protection.protect_title);
}

#[test]
fn create_save_reopen_with_every_kind_of_key() {
    let key_file = KeyFile::generate().unwrap();
    for case in key_cases() {
        let mut vault = Vault::create(
            "Nuovo db",
            (case.open)(&key_file),
            &fast_settings(),
            &CreateOptions::default(),
        )
        .unwrap();
        assert_eq!(*vault.crypto_settings(), fast_settings());
        check_new_database(&vault, "Nuovo db");
        assert_eq!(
            (vault.has_password(), vault.has_key_file()),
            match case.label {
                "password only" => (true, false),
                "key file only" => (false, true),
                _ => (true, true),
            }
        );
        let data = save(&mut vault);
        assert_eq!(
            detect_format(&data).unwrap(),
            FileFormat::Kdbx(KdbxVersion::V4_1)
        );
        vault.verify_written(&data).unwrap();
        let reopened = Vault::open(&data, (case.open)(&key_file))
            .unwrap_or_else(|e| panic!("{}: {e:?}", case.label));
        check_new_database(&reopened, "Nuovo db");
        assert!(same_content(&vault, &reopened), "{}", case.label);
        assert_eq!(*reopened.crypto_settings(), fast_settings());
        for wrong in &case.wrong {
            assert_rejected(&data, wrong(&key_file), case.label);
        }
    }
}

#[test]
fn create_with_an_empty_password_and_unicode_name() {
    let mut vault = Vault::create(
        "",
        password(""),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    assert_eq!(vault.metadata().name(), Some(""));
    let data = save(&mut vault);
    Vault::open(&data, password("")).unwrap();
    assert_rejected(&data, password(" "), "empty password");

    let name = "Cassaforte àèìòù € 🔐 <&>";
    let mut vault = Vault::create(
        name,
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let data = save(&mut vault);
    let reopened = Vault::open(&data, password("pw")).unwrap();
    assert_eq!(reopened.metadata().name(), Some(name));
}

#[test]
fn create_refuses_empty_credentials_and_invalid_settings() {
    assert!(matches!(
        Vault::create(
            "x",
            Credentials::new(),
            &fast_settings(),
            &CreateOptions::default()
        ),
        Err(Error::NoCredentials)
    ));
    let invalid = light(Kdf::AesKdf { rounds: 0 });
    match Vault::create("x", password("pw"), &invalid, &CreateOptions::default()) {
        Err(Error::InvalidSettings(SettingError::AesRounds(0))) => {}
        other => panic!("expected InvalidSettings, got {other:?}"),
    }
    let none = CryptoSettings {
        inner_stream: InnerStream::None,
        ..fast_settings()
    };
    assert!(matches!(
        Vault::create("x", password("pw"), &none, &CreateOptions::default()),
        Err(Error::InvalidSettings(SettingError::InnerStreamNone))
    ));
}

/// The real defaults (Argon2d, 64 MiB, 10 iterations, 4 lanes): create, save, reopen, timed.
#[test]
fn default_settings_round_trip() {
    let t = Instant::now();
    let mut vault = Vault::create(
        "defaults",
        password("pw"),
        &CryptoSettings::default(),
        &CreateOptions::default(),
    )
    .unwrap();
    let data = save(&mut vault);
    let saved = t.elapsed();
    let t = Instant::now();
    let reopened = Vault::open(&data, password("pw")).unwrap();
    let opened = t.elapsed();
    assert_eq!(*reopened.crypto_settings(), CryptoSettings::NEW_DATABASE);
    println!("default settings: save {saved:?}, open {opened:?}");
}

#[test]
fn vault_file_create_writes_a_new_file_and_never_replaces_one() {
    let dir = TestDir::new("create");
    let path = dir.0.join("new.kdbx");
    let mut file = VaultFile::create(
        &path,
        "on disk",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
    assert_eq!(dir.names(), ["new.kdbx"], "no temporary file left");
    let reopened = Vault::open_path(&path, password("pw")).unwrap();
    check_new_database(&reopened, "on disk");
    assert!(same_content(file.vault(), &reopened));
    drop(file);

    // something already there: refused, untouched
    let before = fs::read(&path).unwrap();
    match VaultFile::create(
        &path,
        "again",
        password("other"),
        &fast_settings(),
        &CreateOptions::default(),
    ) {
        Err(Error::AlreadyExists) => {}
        other => panic!("expected AlreadyExists, got {other:?}"),
    }
    assert_eq!(fs::read(&path).unwrap(), before);
    let other = dir.0.join("not-a-db.txt");
    fs::write(&other, b"hello").unwrap();
    assert!(
        VaultFile::create(
            &other,
            "x",
            password("pw"),
            &fast_settings(),
            &CreateOptions::default()
        )
        .is_err()
    );
    assert_eq!(fs::read(&other).unwrap(), b"hello");
    // a directory at the path
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    assert!(
        VaultFile::create(
            &sub,
            "x",
            password("pw"),
            &fast_settings(),
            &CreateOptions::default()
        )
        .is_err()
    );
    // invalid arguments: nothing written
    let none = dir.0.join("none.kdbx");
    assert!(matches!(
        VaultFile::create(
            &none,
            "x",
            Credentials::new(),
            &fast_settings(),
            &CreateOptions::default()
        ),
        Err(Error::NoCredentials)
    ));
    assert!(matches!(
        VaultFile::create(
            &none,
            "x",
            password("pw"),
            &light(Kdf::AesKdf { rounds: 0 }),
            &CreateOptions::default(),
        ),
        Err(Error::InvalidSettings(_))
    ));
    assert!(!none.exists());
    assert_eq!(dir.names(), ["new.kdbx", "not-a-db.txt", "sub"]);
}

/// The interruption tests of step 1.2, on the first save of a new database: nothing is ever
/// left at the target path, and no temporary file either.
#[test]
fn interrupted_first_save_leaves_nothing_behind() {
    let dir = TestDir::new("create-cut");
    let path = dir.0.join("new.kdbx");
    let mut sample = Vec::new();
    Vault::create(
        "cut",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap()
    .write_to(&mut sample)
    .unwrap();
    let len = sample.len();
    let mut cases: Vec<(String, FaultyFs)> = [0, 1, 12, 100, 200, 250, 300]
        .into_iter()
        .chain((1..20).map(|i| i * (len - 64) / 20))
        .map(|cut| {
            (
                format!("write cut at {cut} of about {len}"),
                FaultyFs {
                    write_limit: Some(Limit::Bytes(cut)),
                    ..FaultyFs::default()
                },
            )
        })
        .collect();
    for k in [32, 1] {
        cases.push((
            format!("write cut {k} bytes before the end"),
            FaultyFs {
                write_limit: Some(Limit::BeforeEnd(k)),
                ..FaultyFs::default()
            },
        ));
    }
    type Inject = fn(&mut FaultyFs);
    let steps: [(&str, Inject); 8] = [
        ("create temp", |f| f.fail_create = true),
        ("flush", |f| f.fail_flush = true),
        ("sync", |f| f.fail_sync = true),
        ("read back", |f| f.fail_read_back = true),
        ("read back corrupted", |f| f.corrupt_read_back = true),
        ("stat of temp", |f| f.fail_temp_stat = true),
        ("rename", |f| f.fail_rename = true),
        ("rename and cleanup", |f| {
            f.fail_rename = true;
            f.fail_remove = true;
        }),
    ];
    for (what, set) in steps {
        let mut fs = FaultyFs::default();
        set(&mut fs);
        cases.push((what.to_owned(), fs));
    }
    for (what, fs) in cases {
        let leaves_temp = fs.fail_remove;
        let result = VaultFile::create_with(
            &fs,
            &path,
            "cut",
            password("pw"),
            &fast_settings(),
            &CreateOptions::default(),
        );
        assert!(result.is_err(), "{what}: expected an error");
        assert!(!path.exists(), "{what}: something was left at the target");
        let names = dir.names();
        if leaves_temp {
            // a crash after writing: only a temporary file, removed by the next save
            assert_eq!(names.len(), 1, "{what}: {names:?}");
            assert!(names[0].ends_with(".tmp"), "{what}: {names:?}");
        } else {
            assert!(names.is_empty(), "{what}: files left: {names:?}");
        }
    }
    // the next create succeeds and cleans up the leftover
    VaultFile::create(
        &path,
        "cut",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    assert_eq!(dir.names(), ["new.kdbx"]);
    Vault::open_path(&path, password("pw")).unwrap();
}

// ---- changing the master key ----------------------------------------------------------------

/// Sets `MasterKeyChanged` to a fixed old time, to see that a change moves it.
fn age_master_key(vault: &mut Vault) -> Option<chrono::NaiveDateTime> {
    let old = chrono::DateTime::from_timestamp(1_000_000_000, 0).map(|t| t.naive_utc());
    vault.db.meta.master_key_changed = old;
    old
}

#[test]
fn change_password_and_key_file_in_every_direction() {
    let original = fs::read(testdata(FAST)).unwrap();
    let key_a = KeyFile::generate().unwrap();
    let key_b = KeyFile::from_bytes(b"a bare key file: any bytes work\n");
    let pw = |p: &str| password(p);
    let with_key = |p: Option<&str>, key: &KeyFile| {
        let creds = p.map_or_else(Credentials::new, password);
        creds.with_key_file(key.as_bytes())
    };

    let mut vault = Vault::open(&original, pw(FAST_PW)).unwrap();
    let content = vault.db.clone();

    // each step: (what, change, credentials that open the result, credentials that no longer do)
    type Step<'a> = (
        &'a str,
        Box<dyn Fn(&mut Vault) -> Result<(), Error> + 'a>,
        Credentials,
        Vec<Credentials>,
    );
    let steps: Vec<Step<'_>> = vec![
        (
            "replace the password",
            Box::new(|v| {
                v.set_password("second password");
                Ok(())
            }),
            pw("second password"),
            vec![pw(FAST_PW)],
        ),
        (
            "add a key file",
            Box::new(|v| {
                v.set_key_file(KeyFile::from_bytes(key_a.as_bytes()));
                Ok(())
            }),
            with_key(Some("second password"), &key_a),
            vec![pw("second password"), with_key(None, &key_a)],
        ),
        (
            "replace the key file",
            Box::new(|v| {
                v.set_key_file(KeyFile::from_bytes(key_b.as_bytes()));
                Ok(())
            }),
            with_key(Some("second password"), &key_b),
            vec![with_key(Some("second password"), &key_a)],
        ),
        (
            "remove the password",
            Box::new(Vault::remove_password),
            with_key(None, &key_b),
            vec![
                with_key(Some("second password"), &key_b),
                pw("second password"),
            ],
        ),
        (
            "add a password again",
            Box::new(|v| {
                v.set_password("third");
                Ok(())
            }),
            with_key(Some("third"), &key_b),
            vec![with_key(None, &key_b)],
        ),
        (
            "remove the key file",
            Box::new(Vault::remove_key_file),
            pw("third"),
            vec![with_key(Some("third"), &key_b), with_key(None, &key_b)],
        ),
        (
            "replace everything",
            Box::new(|v| v.set_credentials(with_key(Some("fourth"), &key_a))),
            with_key(Some("fourth"), &key_a),
            vec![pw("third")],
        ),
        (
            "back to a password only",
            Box::new(|v| v.set_credentials(pw(FAST_PW))),
            pw(FAST_PW),
            vec![
                with_key(Some("fourth"), &key_a),
                with_key(Some(FAST_PW), &key_a),
            ],
        ),
    ];
    for (what, change, opens, rejected) in steps {
        let old = age_master_key(&mut vault);
        change(&mut vault).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert_ne!(
            vault.db.meta.master_key_changed, old,
            "{what}: time recorded"
        );
        let data = save(&mut vault);
        let reopened = Vault::open(&data, opens).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        assert!(same_content(&vault, &reopened), "{what}");
        for creds in rejected {
            assert_rejected(&data, creds, what);
        }
    }
    // the entries and everything else came through unchanged
    let mut expected = content;
    expected.meta.master_key_changed = vault.db.meta.master_key_changed;
    expected.config.version = vault.db.config.version.clone();
    expected.meta.generator = vault.db.meta.generator.clone(); // set by the saves
    assert!(vault.db == expected);
}

#[test]
fn a_change_that_would_leave_no_key_is_refused() {
    let mut vault = Vault::create(
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let old = age_master_key(&mut vault);
    assert!(matches!(vault.remove_password(), Err(Error::NoCredentials)));
    assert!(matches!(
        vault.set_credentials(Credentials::new()),
        Err(Error::NoCredentials)
    ));
    // removing a key file that is not there is allowed while a password remains
    vault.remove_key_file().unwrap();
    assert_eq!(vault.db.meta.master_key_changed, old, "nothing changed");
    assert!(vault.has_password() && !vault.has_key_file());
    let data = save(&mut vault);
    Vault::open(&data, password("pw")).unwrap();

    let key = KeyFile::generate().unwrap();
    let mut vault = Vault::create(
        "x",
        Credentials::new().with_key_file(key.as_bytes()),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    assert!(matches!(vault.remove_key_file(), Err(Error::NoCredentials)));
    vault.remove_password().unwrap();
    assert!(vault.has_key_file() && !vault.has_password());
    let data = save(&mut vault);
    Vault::open(&data, Credentials::new().with_key(key)).unwrap();
}

#[test]
fn changed_credentials_on_a_file_after_save_and_reopen() {
    let dir = TestDir::new("rekey");
    let path = dir.copy(FAST);
    let mut file = VaultFile::open(&path, password(FAST_PW)).unwrap();
    let key_path = dir.0.join("new.keyx");
    let key = KeyFile::generate().unwrap();
    key.write_new(&key_path).unwrap();
    file.vault_mut().set_password("rekeyed");
    file.vault_mut().set_key_file(key);
    // the file still has the old key until the save
    Vault::open_path(&path, password(FAST_PW)).unwrap();
    // the save verifies with the new key
    file.save(SaveOptions::default()).unwrap();
    assert!(matches!(
        Vault::open_path(&path, password(FAST_PW)),
        Err(Error::InvalidCredentials)
    ));
    let new_key = || password("rekeyed").with_key_file_path(&key_path).unwrap();
    let reopened = VaultFile::open(&path, new_key()).unwrap();
    assert!(same_content(file.vault(), reopened.vault()));
    assert_eq!(dir.names(), [FAST, "new.keyx"]);
}

// ---- changing the encryption settings -------------------------------------------------------

fn all_settings() -> Vec<CryptoSettings> {
    let kdfs = [
        Kdf::AesKdf { rounds: 1_000 },
        Kdf::Argon2d(LIGHT_ARGON2),
        Kdf::Argon2id(LIGHT_ARGON2),
        Kdf::Argon2id(Argon2Params {
            iterations: 1,
            memory_bytes: MIB,
            parallelism: 1,
            version: Argon2Params::VERSION_13,
        }),
    ];
    let mut out = Vec::new();
    for cipher in [Cipher::Aes256, Cipher::ChaCha20, Cipher::Twofish] {
        for kdf in kdfs {
            out.push(CryptoSettings {
                cipher,
                kdf,
                ..CryptoSettings::default()
            });
        }
    }
    out.push(CryptoSettings {
        compression: Compression::None,
        ..fast_settings()
    });
    out.push(CryptoSettings {
        inner_stream: InnerStream::Salsa20,
        ..fast_settings()
    });
    out
}

/// Every cipher x KDF (plus no compression and the Salsa20 inner stream) on `name`: the
/// settings take effect, survive a save and reopen, and nothing else of the database changes.
fn settings_round_trip(name: &str) {
    settings_round_trip_with(name, all_settings());
}

fn settings_round_trip_with(name: &str, all: Vec<CryptoSettings>) {
    let original = fs::read(testdata(name)).unwrap();
    let pristine = Vault::open(&original, credentials_for(name)).unwrap();
    for settings in all {
        // a copy of the opened vault (opening again would rerun the file's slow KDF)
        let mut vault = Vault {
            db: pristine.db.clone(),
            key: MasterKey::Credentials(credentials_for(name)),
            file_key: None,
            version: pristine.version,
            crypto: pristine.crypto.clone(),
            unsaved: false,
            recycle_bin_name: pristine.recycle_bin_name.clone(),
        };
        vault.db.meta.settings_changed = None;
        vault.set_crypto_settings(&settings).unwrap();
        assert_eq!(*vault.crypto_settings(), settings);
        assert!(vault.db.meta.settings_changed.is_some(), "time recorded");
        let data = save(&mut vault);
        let reopened = Vault::open(&data, credentials_for(name))
            .unwrap_or_else(|e| panic!("{name} {settings:?}: {e:?}"));
        assert_eq!(*reopened.crypto_settings(), settings, "{name}");
        assert!(same_content(&vault, &reopened), "{name} {settings:?}");
        assert!(
            same_data(&pristine, &reopened),
            "{name} {settings:?}: data changed"
        );
    }
}

#[test]
fn settings_round_trip_aegis_unknown() {
    settings_round_trip(FAST);
}

#[test]
fn settings_round_trip_xc_ref_shared() {
    settings_round_trip("xc-ref-shared.kdbx");
}

/// 499 entries, history, 2.3 MiB of attachments, recycle bin: one setting per cipher and one
/// per KDF (every combination would take minutes in a debug build).
#[test]
fn settings_round_trip_medium_aes() {
    let some: Vec<CryptoSettings> = all_settings()
        .into_iter()
        .filter(|s| {
            matches!(
                (s.cipher, s.kdf),
                (Cipher::ChaCha20, Kdf::Argon2id(_)) | (Cipher::Twofish, Kdf::Argon2d(_))
            ) || s.compression == Compression::None
        })
        .collect();
    assert!(some.len() >= 4);
    settings_round_trip_with("medium-aes.kdbx", some);
}

#[test]
fn settings_round_trip_small_keyfile() {
    settings_round_trip("small-keyfile.kdbx");
}

#[test]
fn invalid_or_unchanged_settings_change_nothing() {
    let mut vault = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
    let before = vault.db.clone();
    let current = vault.crypto_settings().clone();
    for bad in [
        light(Kdf::AesKdf { rounds: 0 }),
        light(Kdf::Argon2d(Argon2Params {
            memory_bytes: 4 * 1024 * 1024 * MIB,
            ..LIGHT_ARGON2
        })),
        light(Kdf::Argon2id(Argon2Params {
            parallelism: 0,
            ..LIGHT_ARGON2
        })),
        light(Kdf::Argon2id(Argon2Params {
            version: 0x14,
            ..LIGHT_ARGON2
        })),
        light(Kdf::Argon2d(Argon2Params {
            version: Argon2Params::VERSION_10,
            ..LIGHT_ARGON2
        })),
        CryptoSettings {
            inner_stream: InnerStream::None,
            ..current.clone()
        },
    ] {
        assert!(matches!(
            vault.set_crypto_settings(&bad),
            Err(Error::InvalidSettings(_))
        ));
        assert!(vault.db == before, "{bad:?}");
        assert_eq!(*vault.crypto_settings(), current);
    }
    // the current settings again: nothing changes, not even the time
    vault.set_crypto_settings(&current).unwrap();
    assert!(vault.db == before);
}

#[test]
fn settings_change_on_a_file_after_save_and_reopen() {
    let dir = TestDir::new("resettings");
    let path = dir.copy("xc-ref-aes.kdbx");
    let mut file = VaultFile::open(&path, password(XC_PW)).unwrap();
    let settings = CryptoSettings {
        cipher: Cipher::ChaCha20,
        compression: Compression::None,
        ..light(Kdf::Argon2id(LIGHT_ARGON2))
    };
    file.vault_mut().set_crypto_settings(&settings).unwrap();
    file.save(SaveOptions::default()).unwrap();
    let reopened = VaultFile::open(&path, password(XC_PW)).unwrap();
    assert_eq!(*reopened.vault().crypto_settings(), settings);
    assert!(same_content(file.vault(), reopened.vault()));
}

// ---- KeePassXC ------------------------------------------------------------------------------

/// Runs `keepassxc-cli` with `stdin`; returns (success, stdout + stderr).
pub(super) fn xc(cli: &Path, args: &[&OsStr], stdin: &str) -> (bool, String) {
    use std::io::Write;
    let mut child = Command::new(cli)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

/// How `keepassxc-cli` is given a key: (extra arguments, stdin).
fn xc_key(password: Option<&str>, key_file: Option<&Path>) -> (Vec<std::ffi::OsString>, String) {
    let mut args = Vec::new();
    if let Some(key) = key_file {
        args.push("-k".into());
        args.push(key.as_os_str().to_owned());
    }
    if password.is_none() {
        args.push("--no-password".into());
    }
    (
        args,
        password.map_or_else(String::new, |p| format!("{p}\n")),
    )
}

/// `keepassxc-cli <command> -q <key args> <db> [extra]`.
fn xc_run(
    cli: &Path,
    command: &str,
    db: &Path,
    password: Option<&str>,
    key_file: Option<&Path>,
    extra: &[&str],
) -> (bool, String) {
    let (key_args, stdin) = xc_key(password, key_file);
    let mut args: Vec<&OsStr> = vec![command.as_ref(), "-q".as_ref()];
    args.extend(key_args.iter().map(|a| a.as_os_str()));
    args.push(db.as_os_str());
    args.extend(extra.iter().map(|a| OsStr::new(*a)));
    xc(cli, &args, &stdin)
}

/// `db-info` succeeds with this key and reports these cipher and KDF lines.
fn xc_info(
    cli: &Path,
    db: &Path,
    password: Option<&str>,
    key_file: Option<&Path>,
) -> (String, String) {
    let (ok, out) = xc_run(cli, "db-info", db, password, key_file, &[]);
    assert!(ok, "keepassxc-cli db-info {}: {out}", db.display());
    let line = |prefix: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(prefix))
            .unwrap_or_else(|| panic!("no {prefix:?} in {out}"))
            .trim()
            .to_owned()
    };
    (line("Cipher:"), line("KDF:"))
}

fn expected_cipher(cipher: Cipher) -> &'static str {
    match cipher {
        Cipher::Aes256 => "AES 256-bit",
        Cipher::Twofish => "Twofish 256-bit",
        Cipher::ChaCha20 => "ChaCha20 256-bit",
    }
}

fn expected_kdf(kdf: &Kdf) -> String {
    match kdf {
        Kdf::AesKdf { rounds } => format!("AES ({rounds} rounds)"),
        Kdf::Argon2d(p) => format!(
            "Argon2d ({} rounds, {} KB)",
            p.iterations,
            p.memory_bytes / 1024
        ),
        Kdf::Argon2id(p) => format!(
            "Argon2id ({} rounds, {} KB)",
            p.iterations,
            p.memory_bytes / 1024
        ),
    }
}

#[test]
fn keepassxc_cli_opens_created_and_changed_databases() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-create");
    let key_path: PathBuf = dir.0.join("generated.keyx");
    KeyFile::generate().unwrap().write_new(&key_path).unwrap();
    let key = || KeyFile::from_path(&key_path).unwrap();

    // 1. new databases, default settings, every kind of key
    let kinds: [(&str, Option<&str>, bool); 3] = [
        ("pw", Some("xc-new-pw"), false),
        ("kf", None, true),
        ("pwkf", Some("xc-new-pw"), true),
    ];
    for (label, pw, with_kf) in kinds {
        let path = dir.0.join(format!("new-{label}.kdbx"));
        let mut creds = pw.map_or_else(Credentials::new, password);
        if with_kf {
            creds = creds.with_key(key());
        }
        VaultFile::create(
            &path,
            &format!("Aegis {label}"),
            creds,
            &CryptoSettings::default(),
            &CreateOptions::default(),
        )
        .unwrap();
        let kf = with_kf.then_some(key_path.as_path());
        let (cipher, kdf) = xc_info(&cli, &path, pw, kf);
        println!("new-{label}: Cipher: {cipher} | KDF: {kdf}");
        assert_eq!(cipher, "AES 256-bit");
        assert_eq!(kdf, "Argon2d (10 rounds, 65536 KB)");
        let (ok, out) = xc_run(&cli, "db-info", &path, pw, kf, &[]);
        assert!(ok && out.contains(&format!("Name: Aegis {label}")), "{out}");
        assert!(out.contains("Recycle bin is enabled."), "{out}");
        // KeePassXC can add to it, and Aegis reads what KeePassXC wrote
        let (ok, out) = xc_run(
            &cli,
            "add",
            &path,
            pw,
            kf,
            &["-u", "xc-user", "added by keepassxc"],
        );
        assert!(ok, "keepassxc-cli add: {out}");
        let mut creds = pw.map_or_else(Credentials::new, password);
        if with_kf {
            creds = creds.with_key(key());
        }
        let back = Vault::open_path(&path, creds).unwrap();
        assert_eq!(back.entries().next().map(|e| e.username()), Some("xc-user"));
        assert_eq!(back.root().name(), "Root");
        // the wrong key is refused by KeePassXC too
        let (ok, _) = xc_run(&cli, "db-info", &path, Some("wrong"), kf, &[]);
        assert!(!ok, "new-{label}: wrong password accepted");
    }

    // 2. a database with content after each change of credentials
    let path = dir.copy(FAST);
    let mut file = VaultFile::open(&path, password(FAST_PW)).unwrap();
    let show = |pw: Option<&str>, kf: Option<&Path>| {
        let (ok, out) = xc_run(&cli, "show", &path, pw, kf, &["-s", "e1"]);
        assert!(ok, "keepassxc-cli show: {out}");
        assert!(out.contains("Password: secret"), "{out}");
    };
    let rejects = |pw: Option<&str>, kf: Option<&Path>| {
        let (ok, _) = xc_run(&cli, "db-info", &path, pw, kf, &[]);
        assert!(!ok, "old key still accepted: {pw:?} {kf:?}");
    };
    show(Some(FAST_PW), None);
    file.vault_mut().set_password("xc-changed");
    file.save(SaveOptions::default()).unwrap();
    show(Some("xc-changed"), None);
    rejects(Some(FAST_PW), None);
    file.vault_mut().set_key_file(key());
    file.save(SaveOptions::default()).unwrap();
    show(Some("xc-changed"), Some(&key_path));
    rejects(Some("xc-changed"), None);
    file.vault_mut().remove_password().unwrap();
    file.save(SaveOptions::default()).unwrap();
    show(None, Some(&key_path));
    rejects(Some("xc-changed"), Some(&key_path));
    file.vault_mut().set_password("xc-final");
    file.vault_mut().remove_key_file().unwrap();
    file.save(SaveOptions::default()).unwrap();
    show(Some("xc-final"), None);
    rejects(None, Some(&key_path));
    println!("credential changes: keepassxc-cli opens each result, refuses each old key");

    // 3. every cipher x KDF, compression off, Salsa20 inner stream
    for settings in all_settings() {
        file.vault_mut().set_crypto_settings(&settings).unwrap();
        file.save(SaveOptions::default()).unwrap();
        let (cipher, kdf) = xc_info(&cli, &path, Some("xc-final"), None);
        println!("{settings:?}: Cipher: {cipher} | KDF: {kdf}");
        assert_eq!(cipher, expected_cipher(settings.cipher));
        assert_eq!(kdf, expected_kdf(&settings.kdf));
        show(Some("xc-final"), None);
    }
}

/// Times of the default settings in a release build.
/// `cargo test -p aegis-core --release -- --ignored new_database_timings --nocapture`
#[test]
#[ignore = "timing report"]
fn new_database_timings() {
    for (label, settings) in [
        (
            "defaults (Argon2d 64 MiB, 10 it, 4 lanes)",
            CryptoSettings::default(),
        ),
        (
            "Argon2id 64 MiB, 10 it, 4 lanes",
            light(Kdf::Argon2id(Argon2Params::NEW_DATABASE)),
        ),
    ] {
        let t = Instant::now();
        let mut vault = Vault::create(
            "timing",
            password("pw"),
            &settings,
            &CreateOptions::default(),
        )
        .unwrap();
        let data = save(&mut vault);
        let save_time = t.elapsed();
        let t = Instant::now();
        Vault::open(&data, password("pw")).unwrap();
        println!("{label}: save {save_time:?}, open {:?}", t.elapsed());
    }
}
