//! Tests of step 1.11: a database reached through a symbolic link, the file-exists error, the
//! root group name, the generator written at every save, the Argon2 memory ceiling, and the check
//! code of key files. (The TOTP part has its tests in `totp.rs` and `interop_tests.rs`.)
//!
//! Files are written only to fresh directories under the system temp directory.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{cell::RefCell, fs, path::Path};

use super::create_tests::xc;
use super::edit_tests::{fast_settings, root};
use super::file::tests::{
    FAST, FAST_PW, FaultyFs, TestDir, credentials_for, keepassxc_cli, password, testdata,
};
use super::*;

// ---- symbolic links -------------------------------------------------------------------------

/// Makes `link` a symbolic link to `target`. False when the system does not allow it (Windows
/// needs a privilege or the developer mode), in which case the test skips itself.
fn symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(target, link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(target, link);
    #[cfg(not(any(unix, windows)))]
    let made: std::io::Result<()> = Err(std::io::Error::other("no symbolic links"));
    match made {
        Ok(()) => true,
        Err(err) => {
            println!("cannot create a symbolic link here ({err}): skipped");
            false
        }
    }
}

fn is_link(path: &Path) -> bool {
    fs::symlink_metadata(path).unwrap().file_type().is_symlink()
}

/// A directory holding a link `links/db.kdbx` and the file it points to, `real/db.kdbx`, a copy of
/// `testdata/aegis-unknown.kdbx`. `None` (skipped) when links cannot be created. `how` makes
/// the link from the absolute path of the file, or gives the text of the link.
fn linked(label: &str, how: impl Fn(&Path) -> std::path::PathBuf) -> Option<(TestDir, Linked)> {
    let dir = TestDir::new(label);
    let (real_dir, link_dir) = (dir.0.join("real"), dir.0.join("links"));
    fs::create_dir(&real_dir).unwrap();
    fs::create_dir(&link_dir).unwrap();
    let real = real_dir.join("db.kdbx");
    fs::copy(testdata(FAST), &real).unwrap();
    let link = link_dir.join("db.kdbx");
    if !symlink(&how(&real), &link) {
        return None;
    }
    assert!(is_link(&link));
    Some((
        dir,
        Linked {
            real,
            link,
            original: fs::read(testdata(FAST)).unwrap(),
        },
    ))
}

struct Linked {
    real: std::path::PathBuf,
    link: std::path::PathBuf,
    original: Vec<u8>,
}

/// Adds a group, so that the vault differs from the file.
fn change(file: &mut VaultFile, name: &str) -> GroupId {
    let parent = root(file.vault());
    file.vault_mut().create_group(parent, name).unwrap()
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn saving_through_a_symbolic_link_replaces_the_file_it_points_to() {
    // absolute link, then a link relative to its own directory, then a chain of two links
    type Make = fn(&Path) -> std::path::PathBuf;
    let cases: [(&str, Make); 2] = [
        ("absolute", |real| real.to_path_buf()),
        ("relative", |_| Path::new("..").join("real").join("db.kdbx")),
    ];
    for (label, how) in cases {
        let Some((dir, l)) = linked(label, how) else {
            return;
        };
        let link_target = fs::read_link(&l.link).unwrap();
        let mut file = VaultFile::open(&l.link, credentials_for(FAST)).unwrap();
        assert_eq!(file.path(), l.link);
        change(&mut file, "through a link");
        file.save(SaveOptions::default()).unwrap();

        // the link is still a link, to the same place; the file it points to is the new one
        assert!(is_link(&l.link), "{label}: the link was replaced by a file");
        assert_eq!(fs::read_link(&l.link).unwrap(), link_target, "{label}");
        let saved = fs::read(&l.real).unwrap();
        assert_ne!(saved, l.original, "{label}: the file was not written");
        let reopened = Vault::open(&saved, credentials_for(FAST)).unwrap();
        assert!(reopened.groups().any(|g| g.name() == "through a link"));
        assert_eq!(
            file.path(),
            l.link,
            "{label}: the handle keeps the link's path"
        );
        // nothing else was created, in either directory
        assert_eq!(names(&dir.0.join("real")), ["db.kdbx"], "{label}");
        assert_eq!(names(&dir.0.join("links")), ["db.kdbx"], "{label}");
        assert_eq!(
            file.disk_state(Check::Full),
            DiskState::Unchanged,
            "{label}"
        );
        assert!(!file.has_unsaved_changes(), "{label}");

        // a second save, and a change made to the file behind the link is noticed through it
        change(&mut file, "second");
        file.save(SaveOptions::default()).unwrap();
        assert!(is_link(&l.link), "{label}");
        fs::write(&l.real, &l.original).unwrap();
        assert_eq!(file.disk_state(Check::Full), DiskState::Changed, "{label}");
        assert!(matches!(
            file.save(SaveOptions::default()),
            Err(Error::ChangedOnDisk(DiskState::Changed))
        ));
        assert!(is_link(&l.link) && fs::read(&l.real).unwrap() == l.original);
    }
}

#[test]
fn saving_through_a_chain_of_links_and_save_as_to_a_link() {
    let Some((dir, l)) = linked("chain", |real| real.to_path_buf()) else {
        return;
    };
    // links/outer.kdbx -> links/db.kdbx -> real/db.kdbx
    let outer = dir.0.join("links").join("outer.kdbx");
    assert!(symlink(Path::new("db.kdbx"), &outer));
    let mut file = VaultFile::open(&outer, credentials_for(FAST)).unwrap();
    change(&mut file, "chain");
    file.save(SaveOptions::default()).unwrap();
    assert!(is_link(&outer) && is_link(&l.link));
    assert_ne!(fs::read(&l.real).unwrap(), l.original);
    assert_eq!(names(&dir.0.join("real")), ["db.kdbx"]);

    // "save as" a path that is a link writes through it as well
    let mut other = VaultFile::open(&l.real, credentials_for(FAST)).unwrap();
    change(&mut other, "save as");
    other
        .save_as(
            &outer,
            SaveOptions {
                overwrite_external_changes: true,
                ..SaveOptions::default()
            },
        )
        .unwrap();
    assert!(is_link(&outer));
    assert_eq!(other.path(), outer);
    let reopened = Vault::open_path(&l.real, credentials_for(FAST)).unwrap();
    assert!(reopened.groups().any(|g| g.name() == "save as"));
}

#[test]
fn a_failed_save_through_a_link_leaves_link_and_file_alone() {
    let Some((dir, l)) = linked("fail", |real| real.to_path_buf()) else {
        return;
    };
    let mut file = VaultFile::open(&l.link, credentials_for(FAST)).unwrap();
    change(&mut file, "never saved");
    let fs = FaultyFs {
        fail_rename: true,
        ..FaultyFs::default()
    };
    assert!(matches!(
        file.save_with(&fs, SaveOptions::default()),
        Err(Error::Replace(_))
    ));
    assert!(is_link(&l.link));
    assert_eq!(fs::read(&l.real).unwrap(), l.original);
    assert_eq!(
        names(&dir.0.join("real")),
        ["db.kdbx"],
        "temporary file removed"
    );
    assert!(file.has_unsaved_changes());
}

#[test]
fn a_dangling_link_is_created_through_and_a_loop_is_an_error() {
    let dir = TestDir::new("dangling");
    let real = dir.0.join("not-yet.kdbx");
    let link = dir.0.join("link.kdbx");
    if !symlink(&real, &link) {
        return;
    }
    let vault = Vault::create(
        "dangling",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let mut file = VaultFile::new(vault, &link);
    file.save(SaveOptions::default()).unwrap();
    assert!(is_link(&link), "still a link");
    assert!(real.is_file(), "the file the link points to was created");
    Vault::open_path(&link, password("pw")).unwrap();
    assert_eq!(names(&dir.0), ["link.kdbx", "not-yet.kdbx"]);

    // two links that point at each other
    let (a, b) = (dir.0.join("a.kdbx"), dir.0.join("b.kdbx"));
    if !symlink(Path::new("b.kdbx"), &a) || !symlink(Path::new("a.kdbx"), &b) {
        return;
    }
    let vault = Vault::create(
        "loop",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let mut file = VaultFile::new(vault, &a);
    match file.save(SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    }) {
        Err(Error::Write(err)) => assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput),
        other => panic!("expected Error::Write, got {other:?}"),
    }
    assert!(is_link(&a) && is_link(&b));
}

// ---- the file exists ------------------------------------------------------------------------

#[test]
fn creating_over_anything_is_the_already_exists_error() {
    let dir = TestDir::new("exists");
    let create = |path: &Path| {
        VaultFile::create(
            path,
            "x",
            password("pw"),
            &fast_settings(),
            &CreateOptions::default(),
        )
    };
    // a database, another kind of file, a directory
    let db = dir.0.join("db.kdbx");
    create(&db).unwrap();
    let before = fs::read(&db).unwrap();
    assert!(matches!(create(&db), Err(Error::AlreadyExists)));
    assert_eq!(fs::read(&db).unwrap(), before, "untouched");
    let text = dir.0.join("text.txt");
    fs::write(&text, b"hello").unwrap();
    assert!(matches!(create(&text), Err(Error::AlreadyExists)));
    assert_eq!(fs::read(&text).unwrap(), b"hello");
    let sub = dir.0.join("sub");
    fs::create_dir(&sub).unwrap();
    assert!(matches!(create(&sub), Err(Error::AlreadyExists)));
    // a link, working or dangling: it is "something" there too, and nothing is written through it
    let (link, dangling) = (dir.0.join("link.kdbx"), dir.0.join("dangling.kdbx"));
    if symlink(&db, &link) {
        assert!(matches!(create(&link), Err(Error::AlreadyExists)));
        assert_eq!(fs::read(&db).unwrap(), before);
    }
    let missing = dir.0.join("missing.kdbx");
    if symlink(&missing, &dangling) {
        assert!(matches!(create(&dangling), Err(Error::AlreadyExists)));
        assert!(!missing.exists());
    }
    assert!(!names(&dir.0).iter().any(|n| n.ends_with(".tmp")));
    // the error is checked before anything else about the file; invalid arguments still win
    assert!(matches!(
        VaultFile::create(
            &db,
            "x",
            Credentials::new(),
            &fast_settings(),
            &CreateOptions::default()
        ),
        Err(Error::NoCredentials)
    ));
    // the message says so
    assert!(Error::AlreadyExists.to_string().contains("already exists"));
}

#[test]
fn a_file_that_appears_while_creating_is_not_overwritten() {
    let dir = TestDir::new("exists-race");
    let path = dir.0.join("new.kdbx");
    let appears = path.clone();
    let fs = FaultyFs {
        on_temp_stat: RefCell::new(Some(Box::new(move || {
            fs::write(&appears, b"someone was faster").unwrap();
        }))),
        ..FaultyFs::default()
    };
    let result = VaultFile::create_with(
        &fs,
        &path,
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::default(),
    );
    assert!(matches!(result, Err(Error::AlreadyExists)), "{result:?}");
    assert_eq!(fs::read(&path).unwrap(), b"someone was faster");
    assert_eq!(names(&dir.0), ["new.kdbx"], "temporary file removed");
}

// ---- the root group's name ------------------------------------------------------------------

#[test]
fn the_root_group_is_named_by_the_options() {
    let make = |options: &CreateOptions| {
        Vault::create("db", password("pw"), &fast_settings(), options).unwrap()
    };
    assert_eq!(make(&CreateOptions::default()).root().name(), "Root");
    assert_eq!(make(&CreateOptions::new()).root().name(), "Root");
    assert_eq!(CreateOptions::default().root_group_name, "Root");
    for name in [
        "Radice",
        "",
        "  spaced  ",
        "Wurzel: äöü € 🔐 <&>",
        "a\tb\nc",
    ] {
        let mut vault = make(&CreateOptions::new().root_group_name(name));
        assert_eq!(vault.root().name(), name);
        assert_eq!(
            vault.metadata().name(),
            Some("db"),
            "the database name is separate"
        );
        assert_eq!(vault.root().icon(), Some(IconRef::Standard(48)));
        // it survives a save and a reopen (an empty or blank name too)
        let mut out = Vec::new();
        vault.save_to(&mut out).unwrap();
        let back = Vault::open(&out, password("pw")).unwrap();
        assert_eq!(back.root().name(), name, "{name:?}");
    }
    // the options are plain data
    let options = CreateOptions::new().root_group_name("Radice");
    assert_eq!(options.clone(), options);
    assert!(format!("{options:?}").contains("Radice"));

    // what an XML file cannot carry is refused, before anything is created
    for bad in ["a\u{0}b", "\u{1}", "x\u{b}", "\u{fffe}", "\u{ffff}"] {
        let options = CreateOptions::new().root_group_name(bad);
        match Vault::create("db", password("pw"), &fast_settings(), &options) {
            Err(Error::InvalidText { field }) => assert_eq!(field, "root group name"),
            other => panic!("{bad:?}: expected InvalidText, got {other:?}"),
        }
    }
    let dir = TestDir::new("root-name");
    let path = dir.0.join("bad.kdbx");
    let options = CreateOptions::new().root_group_name("\u{1}");
    assert!(matches!(
        VaultFile::create(&path, "db", password("pw"), &fast_settings(), &options),
        Err(Error::InvalidText { .. })
    ));
    assert!(!path.exists());
}

#[test]
fn a_file_created_with_a_root_name_opens_in_keepassxc() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("root-name-xc");
    let path = dir.0.join("radice.kdbx");
    let options = CreateOptions::new().root_group_name("Radice àè €");
    let mut file =
        VaultFile::create(&path, "db", password("pw"), &fast_settings(), &options).unwrap();
    let group = root(file.vault());
    file.vault_mut().create_group(group, "Figlio").unwrap();
    file.save(SaveOptions::default()).unwrap();
    let (ok, xml) = xc(
        &cli,
        &[
            "export".as_ref(),
            "-q".as_ref(),
            "-f".as_ref(),
            "xml".as_ref(),
            path.as_os_str(),
        ],
        "pw\n",
    );
    assert!(ok, "{xml}");
    assert!(xml.contains("<Name>Radice àè €</Name>"), "{xml}");
    assert!(xml.contains("<Name>Figlio</Name>"));
    assert!(xml.contains("<Generator>Aegis</Generator>"));
    let (ok, listing) = xc(
        &cli,
        &["ls".as_ref(), "-q".as_ref(), path.as_os_str()],
        "pw\n",
    );
    assert!(ok && listing.contains("Figlio/"), "{listing}");
}

// ---- the generator ----------------------------------------------------------------------------

fn generator(vault: &Vault) -> Option<String> {
    vault.metadata().generator().map(str::to_owned)
}

/// A cheap database in `dir` whose generator is `KeePassXC`, as if that program had written it
/// (the file is made with the backend directly; password `pw`).
fn foreign_database(dir: &TestDir, name: &str) -> std::path::PathBuf {
    use keepass::config::{DatabaseConfig, KdfConfig};

    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    db.meta.generator = Some("KeePassXC".to_owned());
    db.root_mut().edit(|root| root.name = "Foreign".to_owned());
    let mut out = Vec::new();
    db.save(&mut out, keepass::DatabaseKey::new().with_password("pw"))
        .unwrap();
    let path = dir.0.join(name);
    fs::write(&path, out).unwrap();
    path
}

/// Both vaults hold exactly the same database, the format version aside.
fn same_content_exact(a: &Vault, b: &Vault) -> bool {
    let mut b_db = b.db.clone();
    b_db.config.version = a.db.config.version.clone();
    a.db == b_db
}

#[test]
fn every_save_records_aegis_as_the_generator() {
    let dir = TestDir::new("generator");
    // a file written by another program says so until Aegis saves it
    for name in ["first.kdbx", "second.kdbx"] {
        let path = foreign_database(&dir, name);
        let mut file = VaultFile::open(&path, password("pw")).unwrap();
        assert_eq!(
            generator(file.vault()).as_deref(),
            Some("KeePassXC"),
            "{name}"
        );
        file.save(SaveOptions::default()).unwrap();
        assert_eq!(generator(file.vault()).as_deref(), Some("Aegis"), "{name}");
        let reopened = Vault::open_path(&path, password("pw")).unwrap();
        assert_eq!(generator(&reopened).as_deref(), Some("Aegis"), "{name}");
        // the verification of the save compared the written file with the vault, generator
        // included, and the vault is what the file holds
        assert!(same_content_exact(file.vault(), &reopened), "{name}");
        assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
        // a later save, after the generator was changed in memory, writes Aegis again
        file.vault_mut().db.meta.generator = Some("Somebody else".to_owned());
        file.save(SaveOptions::default()).unwrap();
        assert_eq!(generator(file.vault()).as_deref(), Some("Aegis"), "{name}");
    }

    // a file with no generator gets one; a save to a writer and "save as" do the same
    let path = foreign_database(&dir, "none.kdbx");
    let mut vault = Vault::open_path(&path, password("pw")).unwrap();
    vault.db.meta.generator = None;
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    assert_eq!(generator(&vault).as_deref(), Some("Aegis"));
    let back = Vault::open(&out, password("pw")).unwrap();
    assert_eq!(generator(&back).as_deref(), Some("Aegis"));
    let mut file = VaultFile::open(&foreign_database(&dir, "as.kdbx"), password("pw")).unwrap();
    let other = dir.0.join("copy.kdbx");
    file.save_as(&other, SaveOptions::default()).unwrap();
    assert_eq!(generator(file.vault()).as_deref(), Some("Aegis"));
    let back = Vault::open_path(&other, password("pw")).unwrap();
    assert_eq!(generator(&back).as_deref(), Some("Aegis"));
}

/// A writer that always fails.
struct Failing;

impl std::io::Write for Failing {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("full"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_save_leaves_the_generator_as_it_was() {
    let dir = TestDir::new("generator-fail");
    let path = foreign_database(&dir, "foreign.kdbx");
    let original = fs::read(&path).unwrap();
    let mut file = VaultFile::open(&path, password("pw")).unwrap();
    for fs_with in [
        FaultyFs {
            fail_rename: true,
            ..FaultyFs::default()
        },
        FaultyFs {
            corrupt_read_back: true,
            ..FaultyFs::default()
        },
        FaultyFs {
            fail_create: true,
            ..FaultyFs::default()
        },
    ] {
        assert!(file.save_with(&fs_with, SaveOptions::default()).is_err());
        assert_eq!(generator(file.vault()).as_deref(), Some("KeePassXC"));
        assert!(!file.has_unsaved_changes());
        assert_eq!(fs::read(&path).unwrap(), original);
    }
    // "save as" that fails: the same
    let fs_with = FaultyFs {
        fail_rename: true,
        ..FaultyFs::default()
    };
    let elsewhere = dir.0.join("other.kdbx");
    assert!(
        file.save_as_with(&fs_with, &elsewhere, SaveOptions::default())
            .is_err()
    );
    assert_eq!(generator(file.vault()).as_deref(), Some("KeePassXC"));
    // and for a writer that fails
    let mut vault = Vault::open_path(&path, password("pw")).unwrap();
    assert!(vault.save_to(&mut Failing).is_err());
    assert_eq!(generator(&vault).as_deref(), Some("KeePassXC"));
    // then it works
    file.save(SaveOptions::default()).unwrap();
    assert_eq!(generator(file.vault()).as_deref(), Some("Aegis"));
}

#[test]
fn keepassxc_reads_the_generator_of_a_saved_file() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("generator-xc");
    let path = foreign_database(&dir, "foreign.kdbx");
    let export = |path: &Path| {
        let (ok, xml) = xc(
            &cli,
            &[
                "export".as_ref(),
                "-q".as_ref(),
                "-f".as_ref(),
                "xml".as_ref(),
                path.as_os_str(),
            ],
            "pw\n",
        );
        assert!(ok, "{xml}");
        xml
    };
    assert!(export(&path).contains("<Generator>KeePassXC</Generator>"));
    VaultFile::open(&path, password("pw"))
        .unwrap()
        .save(SaveOptions::default())
        .unwrap();
    let xml = export(&path);
    assert!(xml.contains("<Generator>Aegis</Generator>"), "{xml}");
    assert!(!xml.contains("<Generator>KeePassXC</Generator>"));
}

// ---- the ceiling of the Argon2 memory ------------------------------------------------------

#[test]
fn new_settings_cannot_ask_for_more_than_4_gib_of_argon2_memory() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let with_memory = |memory_bytes: u64| CryptoSettings {
        kdf: Kdf::Argon2id(Argon2Params {
            iterations: 1,
            memory_bytes,
            parallelism: 1,
            version: Argon2Params::VERSION_13,
        }),
        ..CryptoSettings::default()
    };
    assert_eq!(*Argon2Params::MEMORY_BYTES.end(), 4 * GIB);
    with_memory(4 * GIB).validate().unwrap();
    for too_much in [4 * GIB + 1024, 5 * GIB, 1024 * GIB, u64::MAX / 1024 * 1024] {
        let settings = with_memory(too_much);
        assert_eq!(
            settings.validate(),
            Err(SettingError::Argon2Memory(too_much))
        );
        // creating a database and changing the settings of an open one both refuse it, and
        // neither allocates anything
        assert!(matches!(
            Vault::create("x", password("pw"), &settings, &CreateOptions::default()),
            Err(Error::InvalidSettings(SettingError::Argon2Memory(m))) if m == too_much
        ));
        let mut vault = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
        let before = vault.crypto_settings().clone();
        assert!(matches!(
            vault.set_crypto_settings(&settings),
            Err(Error::InvalidSettings(SettingError::Argon2Memory(m))) if m == too_much
        ));
        assert_eq!(*vault.crypto_settings(), before, "unchanged");
        assert!(!vault.has_unsaved_changes());
    }
    // the message names the new ceiling
    assert!(
        SettingError::Argon2Memory(5 * GIB)
            .to_string()
            .contains("4096 MiB")
    );
}

// ---- the check code of key files --------------------------------------------------------------

/// A version 2.0 key file, as KeePassXC writes it, with `attributes` on the `Data` element.
fn key_file_with(attributes: &str) -> Vec<u8> {
    // the key and check code of `testdata/spike.keyx`, written by KeePassXC
    let original = fs::read(testdata("spike.keyx")).unwrap();
    let text = String::from_utf8(original).unwrap();
    assert!(text.contains("<Data Hash=\"D994ABFB\">"));
    text.replace(" Hash=\"D994ABFB\"", attributes).into_bytes()
}

fn database_with_key(key: &[u8]) -> Vec<u8> {
    let mut vault = Vault::create(
        "keyed",
        Credentials::new().with_key_file(key),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    out
}

#[test]
fn a_key_file_with_a_wrong_check_code_is_a_corrupt_key_file_not_a_wrong_password() {
    let good = key_file_with(" Hash=\"D994ABFB\"");
    let data = database_with_key(&good);
    // the same key written as KeePassXC accepts it: any case, spaces, stray characters
    for accepted in [
        " Hash=\"d994abfb\"",
        " Hash=\" D994ABFB \"",
        " Hash=\"D9 94 AB FB\"",
        " Hash=\"xD994ABFBx\"",
    ] {
        let key = key_file_with(accepted);
        Vault::open(&data, Credentials::new().with_key_file(&key))
            .unwrap_or_else(|e| panic!("{accepted}: {e:?}"));
    }
    // refused as corrupt, with a message of its own, before the key derivation
    for refused in [
        " Hash=\"00000000\"",
        " Hash=\"D994ABFC\"",
        " Hash=\"D994ABFB00\"",
        " Hash=\"D994ABF\"",
        " Hash=\"\"",
        "",
        " hash=\"D994ABFB\"",
    ] {
        let key = key_file_with(refused);
        match Vault::open(&data, Credentials::new().with_key_file(&key)) {
            Err(Error::CorruptKeyFile) => {}
            other => panic!("{refused:?}: expected CorruptKeyFile, got {other:?}"),
        }
        // also next to a password
        match Vault::open(&data, password("pw").with_key_file(&key)) {
            Err(Error::CorruptKeyFile) => {}
            other => panic!("{refused:?}: expected CorruptKeyFile, got {other:?}"),
        }
    }
    let message = Error::CorruptKeyFile.to_string();
    assert!(
        message.contains("key file") && message.contains("damaged"),
        "{message}"
    );
    assert_ne!(message, Error::InvalidCredentials.to_string());

    // what is not a checked key file is as before: a bare file is hashed, a wrong key file is a
    // wrong key file
    assert!(matches!(
        Vault::open(
            &data,
            Credentials::new().with_key_file(b"some other bare file")
        ),
        Err(Error::InvalidCredentials)
    ));
    let bare = database_with_key(b"any bytes at all");
    Vault::open(&bare, Credentials::new().with_key_file(b"any bytes at all")).unwrap();
    // a version 1.0 file or a 2.0 file whose data is not hex has no check code to verify
    for text in [
        "<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=</Data></Key></KeyFile>",
        "<KeyFile><Meta><Version>2.0</Version></Meta><Key><Data>not hex</Data></Key></KeyFile>",
    ] {
        let data = database_with_key(text.as_bytes());
        Vault::open(&data, Credentials::new().with_key_file(text.as_bytes())).unwrap();
    }
}

#[test]
fn saving_with_a_corrupt_key_file_fails_the_same_way() {
    let good = key_file_with(" Hash=\"D994ABFB\"");
    let bad = key_file_with(" Hash=\"00000000\"");
    let dir = TestDir::new("key-corrupt");
    let path = dir.0.join("keyed.kdbx");
    let credentials = || Credentials::new().with_key_file(&good);
    let mut file = VaultFile::create(
        &path,
        "keyed",
        credentials(),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let before = fs::read(&path).unwrap();

    // the key file of an open vault is replaced by a damaged one: it is only used when saving
    file.vault_mut().set_key_file(KeyFile::from_bytes(&bad));
    assert!(matches!(
        file.save(SaveOptions::default()),
        Err(Error::CorruptKeyFile)
    ));
    assert_eq!(fs::read(&path).unwrap(), before, "the file is untouched");
    assert_eq!(names(&dir.0), ["keyed.kdbx"], "no temporary file");
    let mut out = Vec::new();
    assert!(matches!(
        file.vault_mut().save_to(&mut out),
        Err(Error::CorruptKeyFile)
    ));
    assert!(file.has_unsaved_changes());
    // the right key file saves again
    file.vault_mut().set_key_file(KeyFile::from_bytes(&good));
    file.save(SaveOptions::default()).unwrap();
    Vault::open_path(&path, credentials()).unwrap();

    // a new database with a damaged key file is not created
    let other = dir.0.join("other.kdbx");
    let result = VaultFile::create(
        &other,
        "x",
        Credentials::new().with_key_file(&bad),
        &fast_settings(),
        &CreateOptions::default(),
    );
    assert!(matches!(result, Err(Error::CorruptKeyFile)), "{result:?}");
    assert!(!other.exists());
}

#[test]
fn keepassxc_refuses_the_same_key_files() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("key-xc");
    let good = key_file_with(" Hash=\"D994ABFB\"");
    let data = database_with_key(&good);
    let db = dir.0.join("keyed.kdbx");
    fs::write(&db, &data).unwrap();
    let opens = |key: &[u8]| {
        let key_path = dir.0.join("key.keyx");
        fs::write(&key_path, key).unwrap();
        let args = [
            "ls".as_ref(),
            "-q".as_ref(),
            "--no-password".as_ref(),
            "-k".as_ref(),
            key_path.as_os_str(),
            db.as_os_str(),
        ];
        xc(&cli, &args, "\n").0
    };
    // each of these is one row of `a_key_file_with_a_wrong_check_code_is_...`
    for accepted in [
        " Hash=\"D994ABFB\"",
        " Hash=\"d994abfb\"",
        " Hash=\" D994ABFB \"",
        " Hash=\"D9 94 AB FB\"",
        " Hash=\"xD994ABFBx\"",
    ] {
        assert!(
            opens(&key_file_with(accepted)),
            "KeePassXC refuses {accepted:?}"
        );
        assert!(
            Vault::open(
                &data,
                Credentials::new().with_key_file(&key_file_with(accepted))
            )
            .is_ok(),
            "Aegis refuses {accepted:?}"
        );
    }
    for refused in [
        " Hash=\"00000000\"",
        " Hash=\"D994ABFC\"",
        " Hash=\"D994ABFB00\"",
        " Hash=\"D994ABF\"",
        " Hash=\"\"",
        "",
        " hash=\"D994ABFB\"",
    ] {
        assert!(
            !opens(&key_file_with(refused)),
            "KeePassXC accepts {refused:?}"
        );
        assert!(matches!(
            Vault::open(
                &data,
                Credentials::new().with_key_file(&key_file_with(refused))
            ),
            Err(Error::CorruptKeyFile)
        ));
    }
}
