//! Aegis: round trip over every `.kdbx` in the repository's `testdata/`: open, save, reopen,
//! compare. Credentials come from `testdata/README.md`; a new file without an entry in
//! [credentials] fails the test on purpose.
//!
//! With `AEGIS_RT_OUT=<dir>` set, the rewritten files are also written there (for checking them
//! with `keepassxc-cli`).

#![cfg(feature = "save_kdbx4")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::{Path, PathBuf};

use keepass::{config::DatabaseVersion, Database, DatabaseKey};

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// (password, uses `spike.keyx`) of each test database
fn credentials(name: &str) -> Option<(&'static str, bool)> {
    Some(match name {
        "small-argon2id.kdbx" | "small-aes.kdbx" | "medium-argon2id.kdbx" | "medium-aes.kdbx"
        | "large-argon2id.kdbx" | "large-aes.kdbx" => ("spike-test-pw-1", false),
        "small-keyfile.kdbx" => ("spike-test-pw-keyfile", true),
        "xc-ref-v40.kdbx" | "xc-ref-aes.kdbx" | "xc-ref-argon2.kdbx" | "xc-ref-shared.kdbx" => ("spike-ref-pw", false),
        "xc-ref-keyfile.kdbx" => ("spike-ref-kf", true),
        "aegis-unknown.kdbx" => ("aegis-unknown-pw", false),
        _ => return None,
    })
}

fn key(dir: &Path, password: &str, keyfile: bool) -> DatabaseKey {
    let key = DatabaseKey::new().with_password(password);
    if keyfile {
        key.with_keyfile(&mut std::fs::File::open(dir.join("spike.keyx")).unwrap())
            .unwrap()
    } else {
        key
    }
}

/// Every `.kdbx` in testdata/ has credentials and a test below.
#[test]
fn every_testdata_database_is_covered() {
    let mut names: Vec<String> = std::fs::read_dir(testdata())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".kdbx"))
        .collect();
    names.sort();
    assert_eq!(names, COVERED, "add the new file to COVERED and credentials()");
    for name in &names {
        assert!(credentials(name).is_some(), "{}", name);
    }
}

const COVERED: &[&str] = &[
    "aegis-unknown.kdbx",
    "large-aes.kdbx",
    "large-argon2id.kdbx",
    "medium-aes.kdbx",
    "medium-argon2id.kdbx",
    "small-aes.kdbx",
    "small-argon2id.kdbx",
    "small-keyfile.kdbx",
    "xc-ref-aes.kdbx",
    "xc-ref-argon2.kdbx",
    "xc-ref-keyfile.kdbx",
    "xc-ref-shared.kdbx",
    "xc-ref-v40.kdbx",
];

macro_rules! round_trip_tests {
    ($($test:ident => $file:expr,)*) => {
        $(
            #[test]
            fn $test() {
                round_trip($file);
            }
        )*
    };
}

round_trip_tests! {
    rt_aegis_unknown => "aegis-unknown.kdbx",
    rt_large_aes => "large-aes.kdbx",
    rt_large_argon2id => "large-argon2id.kdbx",
    rt_medium_aes => "medium-aes.kdbx",
    rt_medium_argon2id => "medium-argon2id.kdbx",
    rt_small_aes => "small-aes.kdbx",
    rt_small_argon2id => "small-argon2id.kdbx",
    rt_small_keyfile => "small-keyfile.kdbx",
    rt_xc_ref_aes => "xc-ref-aes.kdbx",
    rt_xc_ref_argon2 => "xc-ref-argon2.kdbx",
    rt_xc_ref_keyfile => "xc-ref-keyfile.kdbx",
    rt_xc_ref_shared => "xc-ref-shared.kdbx",
    rt_xc_ref_v40 => "xc-ref-v40.kdbx",
}

fn round_trip(name: &str) {
    let dir = testdata();
    let out_dir = std::env::var_os("AEGIS_RT_OUT").map(PathBuf::from);
    {
        let (password, keyfile) =
            credentials(name).unwrap_or_else(|| panic!("{}: add its credentials to credentials()", name));
        let data = std::fs::read(dir.join(name)).unwrap();
        let db = Database::parse(&data, key(&dir, password, keyfile)).unwrap_or_else(|e| panic!("{}: open: {}", name, e));

        let mut to_save = db.clone();
        if matches!(db.config.version, DatabaseVersion::KDB3(_)) {
            // KDBX 3 is only written when the caller asks for the conversion explicitly
            assert!(to_save.save_version().is_err(), "{}", name);
            to_save.config.version = DatabaseVersion::KDB4(1);
        }
        let mut saved = Vec::new();
        to_save
            .save(&mut saved, key(&dir, password, keyfile))
            .unwrap_or_else(|e| panic!("{}: save: {}", name, e));

        let mut again =
            Database::parse(&saved, key(&dir, password, keyfile)).unwrap_or_else(|e| panic!("{}: reopen: {}", name, e));
        assert_eq!(again.config.version, DatabaseVersion::KDB4(1), "{name}: written as 4.1");
        again.config.version = db.config.version.clone();
        assert!(again == db, "{}: database changed by the round trip", name);

        if let Some(out_dir) = &out_dir {
            std::fs::create_dir_all(out_dir).unwrap();
            std::fs::write(out_dir.join(name), &saved).unwrap();
        }
        println!("{name}: {} entries, {:?} -> KDBX4.1, equal", db.num_entries(), db.config.version);
    }
}

/// Aegis API: the format upgrade done by `save` is visible before saving.
#[test]
fn save_reports_the_format_upgrade() {
    let dir = testdata();
    let data = std::fs::read(dir.join("xc-ref-v40.kdbx")).unwrap();
    let db = Database::parse(&data, key(&dir, "spike-ref-pw", false)).unwrap();
    assert_eq!(db.config.version, DatabaseVersion::KDB4(0));
    assert!(db.save_upgrades_format());
    assert_eq!(db.save_version().unwrap(), DatabaseVersion::KDB4(1));

    let fresh = Database::new();
    assert!(!fresh.save_upgrades_format());
    assert_eq!(fresh.save_version().unwrap(), DatabaseVersion::KDB4(1));

    let mut future = Database::new();
    future.config.version = DatabaseVersion::KDB4(2);
    assert!(future.save_version().is_err(), "an unknown 4.x is not written as 4.1");
    assert!(future.save(&mut Vec::new(), DatabaseKey::new().with_password("x")).is_err());

    let mut kdbx3 = Database::new();
    kdbx3.config.version = DatabaseVersion::KDB3(1);
    assert!(!kdbx3.save_upgrades_format());
    assert!(kdbx3.save_version().is_err());
}
