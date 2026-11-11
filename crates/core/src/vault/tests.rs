//! Tests over the databases in `testdata/` (passwords in `testdata/README.md`) and over
//! databases generated here with the vendored backend for the cipher/KDF combinations that
//! `testdata/` lacks.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::PathBuf;

use keepass::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    db::{Value, fields},
};

use super::*;

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(testdata(name)).expect("test database exists")
}

fn password(pw: &str) -> Credentials {
    Credentials::new().with_password(pw)
}

fn open(name: &str, credentials: Credentials) -> Result<Vault, Error> {
    Vault::open_path(&testdata(name), credentials)
}

/// `aegis-unknown.kdbx` is the fastest file to decrypt (AES-KDF, 10,000 rounds).
const FAST: &str = "aegis-unknown.kdbx";
const FAST_PW: &str = "aegis-unknown-pw";
const XC_PW: &str = "spike-ref-pw";

fn entry_by_title<'a>(vault: &'a Vault, title: &str) -> EntryView<'a> {
    vault
        .entries()
        .find(|e| e.title() == title)
        .unwrap_or_else(|| panic!("no entry titled {title:?}"))
}

fn id(last: u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[15] = last;
    bytes
}

/// Checks shared by every `xc-ref-*` file: the content imported from `xc-seed.xml`.
fn check_seed_content(vault: &Vault) {
    let totp = vault.entry(EntryId::from_bytes(id(2))).expect("TOTP entry");
    assert_eq!(totp.title(), "TOTP entry");
    assert_eq!(totp.username(), "totp-user");
    assert_eq!(totp.url(), "https://totp.example.com");
    assert_eq!(totp.notes(), "line1\nline2 with unicode: àèìòù €");
    assert_eq!(totp.tags(), ["alpha", "beta", "spike"]);
    assert!(totp.has_totp());
    assert_eq!(totp.icon(), Some(IconRef::Standard(0)));
    assert_eq!(
        totp.password().expect("password").as_str(),
        "totp-secret-pw"
    );
    let custom: Vec<FieldInfo<'_>> = totp.custom_fields().collect();
    let expected = [
        ("Custom plain", false),
        ("Custom secret", true),
        ("Empty field", false),
        ("otp", true),
    ];
    assert_eq!(custom.len(), expected.len(), "{custom:?}");
    for (field, (name, protected)) in custom.iter().zip(expected) {
        assert_eq!((field.name, field.protected), (name, protected));
    }
    assert_eq!(
        totp.unprotected_field("Custom plain"),
        Some("plain custom value")
    );
    assert_eq!(totp.unprotected_field("Empty field"), Some(""));
    assert_eq!(
        totp.unprotected_field("Custom secret"),
        None,
        "protected value not listed"
    );
    assert_eq!(totp.unprotected_field("missing"), None);
    assert_eq!(
        totp.field_secret("Custom secret").expect("field").as_str(),
        "protected custom value"
    );
    assert!(
        totp.field_secret("otp")
            .expect("otp")
            .as_str()
            .starts_with("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP")
    );
    let times = totp.times();
    // 2026-01-01T10:00:00Z, 2026-02-01T10:00:00Z, 2027-03-04T05:06:07Z
    assert_eq!(
        times.created,
        Some(Timestamp::from_unix_seconds(1_767_261_600))
    );
    assert_eq!(
        times.expiry,
        Some(Timestamp::from_unix_seconds(1_804_136_767))
    );
    assert_eq!(times.usage_count, Some(7));

    let icon = vault
        .entry(EntryId::from_bytes(id(3)))
        .expect("custom icon entry");
    assert_eq!(icon.title(), "Custom icon entry");
    assert_eq!(icon.username(), "icon-user");
    assert_eq!(icon.tags(), ["icon"]);
    assert!(!icon.has_totp());
    assert_eq!(icon.history_count(), 1);
    assert_eq!(icon.times().expiry, None, "Expires=False");
    match icon.icon() {
        Some(IconRef::Custom(custom)) => {
            assert_eq!(custom.to_string(), "abcdef12-3456-7890-abcd-ef1234567890");
        }
        other => panic!("expected a custom icon, got {other:?}"),
    }
    assert_eq!(icon.custom_fields().count(), 0);

    let deep = vault.entry(EntryId::from_bytes(id(6))).expect("deep entry");
    assert_eq!(deep.title(), "Deep entry");
    assert_eq!(deep.password().expect("password").as_str(), "deep-pw");
    assert_eq!(deep.url(), "", "absent field reads as empty");
    let level2 = vault.group(deep.group()).expect("group of the deep entry");
    assert_eq!(level2.name(), "Nested level 2");
    assert_eq!(level2.icon(), Some(IconRef::Standard(6)));
    let level1 = vault
        .group(level2.parent().expect("parent"))
        .expect("level 1");
    assert_eq!(level1.name(), "Nested level 1");
    assert_eq!(level1.notes(), Some("nested notes"));
    assert_eq!(level1.id(), GroupId::from_bytes(id(4)));
}

/// Checks of the `keepassxc-cli` edits in `xc-ref-aes`, `xc-ref-argon2`, `xc-ref-shared`.
fn check_cli_edits(vault: &Vault) {
    let cli = entry_by_title(vault, "CLI entry v3");
    assert_eq!(cli.username(), "xcuser2");
    assert_eq!(cli.url(), "https://xc.example.com");
    assert_eq!(cli.notes(), "second edit");
    assert_eq!(cli.password().expect("password").as_str(), "xc-pw-3");
    assert!(cli.tags().is_empty());
    // `add`, two `edit`s and two `attachment-import`s: KeePassXC keeps a history version
    // before each of the four changes
    assert_eq!(cli.history_count(), 4);
    let attachments: Vec<(&str, usize)> = cli.attachments().map(|a| (a.name, a.size)).collect();
    assert_eq!(
        attachments,
        [("random100k.bin", 102_400), ("small.txt", 29)]
    );
    let projects = vault.group(cli.group()).expect("Projects");
    assert_eq!(projects.name(), "Projects");
    assert_eq!(
        vault
            .group(projects.parent().expect("Work"))
            .expect("Work")
            .name(),
        "Work"
    );

    let bin = vault.metadata().recycle_bin().expect("recycle bin");
    let deleted = entry_by_title(vault, "To be deleted");
    assert_eq!(deleted.group(), bin);
    assert_eq!(vault.group(bin).expect("bin group").name(), "Recycle Bin");
    assert!(vault.metadata().recycle_bin_enabled());
}

#[test]
fn xc_ref_aes_kdf_content() {
    let vault = open("xc-ref-aes.kdbx", password(XC_PW)).expect("opens");
    assert_eq!(vault.format_version(), KdbxVersion::V4_1);
    assert!(!vault.save_upgrades_format());
    assert_eq!(
        *vault.crypto_settings(),
        CryptoSettings {
            cipher: Cipher::Aes256,
            inner_stream: InnerStream::ChaCha20,
            compression: Compression::Gzip,
            kdf: Kdf::AesKdf { rounds: 18_750_000 },
        }
    );
    let meta = vault.metadata();
    assert_eq!(meta.name(), Some("Aegis KDBX spike reference"));
    assert_eq!(meta.description(), Some("Throwaway test data"));
    assert_eq!(meta.default_username(), Some("spike-user"));
    assert_eq!(meta.generator(), Some("KeePassXC"));
    assert_eq!(vault.entry_count(), 5);
    assert_eq!(vault.group_count(), 6);
    check_seed_content(&vault);
    check_cli_edits(&vault);

    // tree order: root, its children in file order, each subtree before the next sibling
    let names: Vec<&str> = vault.groups().map(|g| g.name()).collect();
    assert_eq!(
        names,
        [
            "Root",
            "Nested level 1",
            "Nested level 2",
            "Work",
            "Projects",
            "Recycle Bin"
        ]
    );
    let root = vault.root();
    assert_eq!(root.id(), GroupId::from_bytes(id(1)));
    assert_eq!(root.parent(), None);
    assert_eq!(root.notes(), Some("root notes"));
    assert_eq!(root.icon(), Some(IconRef::Standard(48)));
    assert_eq!(root.child_count(), 3);
    assert_eq!(root.entry_count(), 2);
    let child_names: Vec<&str> = root.children().map(|g| g.name()).collect();
    assert_eq!(child_names, ["Nested level 1", "Work", "Recycle Bin"]);
    let root_entries: Vec<&str> = root.entries().map(|e| e.title()).collect();
    assert_eq!(root_entries, ["TOTP entry", "Custom icon entry"]);
    let all: Vec<&str> = vault.entries().map(|e| e.title()).collect();
    assert_eq!(
        all,
        [
            "TOTP entry",
            "Custom icon entry",
            "Deep entry",
            "CLI entry v3",
            "To be deleted"
        ]
    );
    // every group's entries point back at it, every child at its parent
    for group in vault.groups() {
        for entry in group.entries() {
            assert_eq!(entry.group(), group.id());
        }
        for child in group.children() {
            assert_eq!(child.parent(), Some(group.id()));
        }
    }
}

#[test]
fn xc_ref_argon2id_content() {
    let vault = open("xc-ref-argon2.kdbx", password(XC_PW)).expect("opens");
    assert_eq!(vault.format_version(), KdbxVersion::V4_1);
    assert_eq!(
        vault.crypto_settings().kdf,
        Kdf::Argon2id(Argon2Params {
            iterations: 2,
            memory_bytes: 64 * 1024 * 1024,
            parallelism: 2,
            version: 0x13,
        })
    );
    check_seed_content(&vault);
    check_cli_edits(&vault);
}

#[test]
fn xc_ref_shared_attachment_content() {
    let vault = open("xc-ref-shared.kdbx", password(XC_PW)).expect("opens");
    check_seed_content(&vault);
    check_cli_edits(&vault);
    let totp = vault.entry(EntryId::from_bytes(id(2))).expect("TOTP entry");
    let attachments: Vec<(&str, usize)> = totp.attachments().map(|a| (a.name, a.size)).collect();
    assert_eq!(
        attachments,
        [("shared.txt", 29)],
        "the binary shared with small.txt"
    );
    assert_eq!(totp.history_count(), 1);
}

#[test]
fn kdbx_4_0_opens_and_reports_the_upgrade() {
    let vault = open("xc-ref-v40.kdbx", password(XC_PW)).expect("opens");
    assert_eq!(vault.format_version(), KdbxVersion::V4_0);
    assert!(vault.save_upgrades_format());
    assert_eq!(
        vault.crypto_settings().kdf,
        Kdf::AesKdf { rounds: 19_354_838 }
    );
    check_seed_content(&vault);
    assert_eq!(vault.entry_count(), 3);
    assert_eq!(vault.metadata().recycle_bin(), None);
}

#[test]
fn kdbx_3_1_is_rejected_before_checking_the_key() {
    let expected = FileFormat::Kdbx(KdbxVersion { major: 3, minor: 1 });
    let right = password("spike-ref-kf")
        .with_key_file_path(&testdata("spike.keyx"))
        .expect("key file");
    for credentials in [right, Credentials::new(), password("wrong")] {
        match open("xc-ref-keyfile.kdbx", credentials) {
            Err(Error::UnsupportedVersion(format)) => assert_eq!(format, expected),
            other => panic!("expected UnsupportedVersion, got {other:?}"),
        }
    }
    assert_eq!(
        detect_format(&read("xc-ref-keyfile.kdbx")).expect("format"),
        expected
    );
}

#[test]
fn other_formats_are_rejected() {
    let fast = read(FAST);
    let header = |sig2: u32, minor: u16, major: u16| {
        let mut data = fast.clone();
        data[4..8].copy_from_slice(&sig2.to_le_bytes());
        data[8..10].copy_from_slice(&minor.to_le_bytes());
        data[10..12].copy_from_slice(&major.to_le_bytes());
        data
    };
    let cases = [
        (header(0xb54b_fb65, 3, 0), FileFormat::Kdb),
        (header(0xb54b_fb66, 0, 2), FileFormat::KdbxPreRelease),
        (
            header(0xb54b_fb67, 2, 4),
            FileFormat::Kdbx(KdbxVersion { major: 4, minor: 2 }),
        ),
        (
            header(0xb54b_fb67, 0, 5),
            FileFormat::Kdbx(KdbxVersion { major: 5, minor: 0 }),
        ),
        (
            header(0xb54b_fb67, 1, 2),
            FileFormat::Kdbx(KdbxVersion { major: 2, minor: 1 }),
        ),
    ];
    for (data, format) in cases {
        assert_eq!(detect_format(&data).expect("detected"), format);
        match Vault::open(&data, password(FAST_PW)) {
            Err(Error::UnsupportedVersion(got)) => assert_eq!(got, format),
            other => panic!("{format}: expected UnsupportedVersion, got {other:?}"),
        }
    }
    // KeePass signature with an unknown second signature: not a KeePass database
    assert!(matches!(
        Vault::open(&header(0x1234_5678, 1, 4), password(FAST_PW)),
        Err(Error::NotKeePass)
    ));
}

#[test]
fn not_keepass_files() {
    for data in [
        &b"hello, this is not a database"[..],
        b"\x03\xd9\xa2\x00",
        b"PK\x03\x04",
    ] {
        assert!(
            matches!(Vault::open(data, password("x")), Err(Error::NotKeePass)),
            "{data:?}"
        );
    }
}

#[test]
fn aegis_unknown_elements_file_opens() {
    let vault = open(FAST, password(FAST_PW)).expect("opens");
    assert_eq!(vault.metadata().name(), Some("unknown elements"));
    let names: Vec<&str> = vault.groups().map(|g| g.name()).collect();
    assert_eq!(names, ["Root", "Child"]);
    let entry = entry_by_title(&vault, "e1");
    assert_eq!(entry.password().expect("password").as_str(), "secret");
    assert_eq!(entry.history_count(), 1);
    assert_eq!(entry.times().created, None);
    assert_eq!(entry.icon(), None);
    assert_eq!(vault.root().icon(), None);
}

#[test]
fn wrong_password_is_invalid_credentials() {
    for credentials in [
        password("not the password"),
        password(""),
        password(FAST_PW).with_key_file(b"an unexpected key file"),
        Credentials::new().with_key_file(b"key file instead of password"),
    ] {
        match Vault::open(&read(FAST), credentials) {
            Err(Error::InvalidCredentials) => {}
            other => panic!("expected InvalidCredentials, got {other:?}"),
        }
    }
}

#[test]
fn empty_credentials_are_refused() {
    assert!(matches!(
        Vault::open(&read(FAST), Credentials::new()),
        Err(Error::NoCredentials)
    ));
}

#[test]
fn password_and_key_file() {
    let key_file = testdata("spike.keyx");
    let creds = password("spike-test-pw-keyfile")
        .with_key_file_path(&key_file)
        .expect("key file");
    let vault = open("small-keyfile.kdbx", creds).expect("opens");
    assert_eq!(vault.entry_count(), 50);
    assert!(matches!(vault.crypto_settings().kdf, Kdf::Argon2id(_)));
    let first = vault.entries().next().expect("an entry");
    assert!(first.password().is_some());
    drop(vault);

    // either part alone is wrong
    assert!(matches!(
        open("small-keyfile.kdbx", password("spike-test-pw-keyfile")),
        Err(Error::InvalidCredentials)
    ));
    let only_key = Credentials::new()
        .with_key_file_path(&key_file)
        .expect("key file");
    assert!(matches!(
        open("small-keyfile.kdbx", only_key),
        Err(Error::InvalidCredentials)
    ));
}

#[test]
fn crate_generated_files_with_aes_kdf_and_argon2id() {
    for (name, kdf_is_aes) in [("small-aes.kdbx", true), ("small-argon2id.kdbx", false)] {
        let vault = open(name, password("spike-test-pw-1")).expect("opens");
        assert_eq!(vault.entry_count(), 50, "{name}");
        assert_eq!(
            matches!(vault.crypto_settings().kdf, Kdf::AesKdf { .. }),
            kdf_is_aes
        );
        // every 25th entry has an otp field, every 10th a protected PIN
        assert_eq!(
            vault.entries().filter(|e| e.has_totp()).count(),
            2,
            "{name}"
        );
        let pins = vault
            .entries()
            .filter(|e| e.custom_fields().any(|f| f.name == "PIN" && f.protected))
            .count();
        assert_eq!(pins, 5, "{name}");
    }
}

#[test]
fn medium_file_with_attachments_history_and_recycle_bin() {
    let vault = open("medium-aes.kdbx", password("spike-test-pw-1")).expect("opens");
    assert_eq!(vault.entry_count(), 499);
    let mut attachments: Vec<(String, usize)> = vault
        .entries()
        .flat_map(|e| e.attachments().map(|a| (a.name.to_owned(), a.size)))
        .collect();
    attachments.sort();
    assert_eq!(
        attachments,
        [
            ("big.bin".to_owned(), 2 * 1024 * 1024),
            ("doc0.bin".to_owned(), 100 * 1024),
            ("doc1.bin".to_owned(), 100 * 1024),
            ("doc2.bin".to_owned(), 100 * 1024),
        ]
    );
    assert_eq!(
        vault.entries().filter(|e| e.history_count() == 3).count(),
        50
    );
    let bin = vault.metadata().recycle_bin().expect("recycle bin");
    assert_eq!(vault.group(bin).expect("bin").entry_count(), 5);
}

#[test]
fn truncated_and_corrupted_files_are_corrupt() {
    let data = read(FAST);
    let len = data.len();
    let mut cases: Vec<(String, Vec<u8>)> = [0, 3, 4, 11, 12, 40, 200, len / 2, len - 1]
        .into_iter()
        .map(|cut| (format!("truncated to {cut}"), data[..cut].to_vec()))
        .collect();
    // a byte of the outer header: the header hash no longer matches
    let mut header = data.clone();
    header[20] ^= 0x01;
    cases.push(("header byte flipped".into(), header));
    // a byte of the encrypted payload: the HMAC of its block no longer matches
    let mut payload = data.clone();
    payload[len - 40] ^= 0x01;
    cases.push(("payload byte flipped".into(), payload));
    for (what, bytes) in cases {
        match Vault::open(&bytes, password(FAST_PW)) {
            Err(Error::Corrupt(detail)) => assert!(!detail.to_string().is_empty(), "{what}"),
            other => panic!("{what}: expected Corrupt, got {other:?}"),
        }
    }
}

#[test]
fn io_errors_are_reported() {
    match open("does-not-exist.kdbx", password("x")) {
        Err(Error::Io(err)) => assert_eq!(err.kind(), std::io::ErrorKind::NotFound),
        other => panic!("expected Io, got {other:?}"),
    }
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("unplugged"))
        }
    }
    assert!(matches!(
        Vault::open_reader(&mut Failing, password("x")),
        Err(Error::Io(_))
    ));
}

#[test]
fn open_from_reader_and_slice_agree() {
    let data = read(FAST);
    let from_reader = Vault::open_reader(&mut data.as_slice(), password(FAST_PW)).expect("opens");
    let from_slice = Vault::open(&data, password(FAST_PW)).expect("opens");
    let ids = |v: &Vault| v.entries().map(|e| e.id()).collect::<Vec<_>>();
    assert_eq!(ids(&from_reader), ids(&from_slice));
    from_reader.lock();
}

#[test]
fn lookups_with_unknown_ids_are_none() {
    let vault = open(FAST, password(FAST_PW)).expect("opens");
    assert!(vault.entry(EntryId::from_bytes([0xee; 16])).is_none());
    assert!(vault.group(GroupId::from_bytes([0xee; 16])).is_none());
    // an entry id is not a group id
    let entry = vault.entries().next().expect("entry");
    assert!(
        vault
            .group(GroupId::from_bytes(*entry.id().as_bytes()))
            .is_none()
    );
    assert_eq!(
        vault.entry(entry.id()).expect("by id").title(),
        entry.title()
    );
}

#[test]
fn identifiers_print_as_uuids() {
    let gid = GroupId::from_bytes(id(1));
    assert_eq!(gid.to_string(), "00000000-0000-0000-0000-000000000001");
    assert_eq!(
        format!("{gid:?}"),
        "GroupId(00000000-0000-0000-0000-000000000001)"
    );
    assert_eq!(GroupId::from_bytes(*gid.as_bytes()), gid);
    let eid = EntryId::from_bytes([0xab; 16]);
    assert_eq!(eid.to_string(), "abababab-abab-abab-abab-abababababab");
    assert_eq!(EntryId::from_kp(eid.to_kp()), eid);
}

#[test]
fn debug_output_does_not_leak_secrets() {
    let vault = open(FAST, password(FAST_PW)).expect("opens");
    let shown = format!("{vault:?}");
    assert!(!shown.contains(FAST_PW), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
    let entry = entry_by_title(&vault, "e1");
    let shown = format!("{entry:?} {:?} {:?}", entry.password(), vault.metadata());
    assert!(!shown.contains("\"secret\""), "{shown}");
}

// ---- databases generated with the vendored backend ------------------------------------------
//
// `testdata/` only has AES-256 outer encryption and ChaCha20 inner encryption, and no key-file-only
// database. These cover the rest; see "Generated at test time" in `testdata/README.md`.

/// A small KDBX 4.1 database with `config`, saved with `key`.
fn generated(config: DatabaseConfig, key: keepass::DatabaseKey) -> Vec<u8> {
    let mut db = keepass::Database::with_config(config);
    db.meta.database_name = Some("generated".into());
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "gen entry");
        e.set_unprotected(fields::USERNAME, "gen-user");
        e.set_protected(fields::PASSWORD, "gen-pw");
        e.set_protected("PIN", "1234");
        e.tags.push("gen".into());
        e.add_attachment("a.txt", Value::unprotected(b"hello".to_vec()));
    });
    let mut out = Vec::new();
    db.save(&mut out, key).expect("save");
    out
}

/// A config with light KDF parameters, so the tests stay fast.
fn config(outer: OuterCipherConfig, inner: InnerCipherConfig, kdf: KdfConfig) -> DatabaseConfig {
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = outer;
    config.inner_cipher_config = inner;
    config.kdf_config = kdf;
    config
}

/// Argon2d (`KdfConfig::Argon2`, the backend's default) or Argon2id with 8 MiB, 2 passes,
/// 2 lanes. The version value comes from the default config (the backend's `argon2` crate is
/// not a dependency of this one).
fn argon2(id: bool) -> KdfConfig {
    let KdfConfig::Argon2 { version, .. } = DatabaseConfig::default().kdf_config else {
        panic!("the backend's default KDF is Argon2d");
    };
    let (iterations, memory, parallelism) = (2, 8 * 1024 * 1024, 2);
    if id {
        KdfConfig::Argon2id {
            iterations,
            memory,
            parallelism,
            version,
        }
    } else {
        KdfConfig::Argon2 {
            iterations,
            memory,
            parallelism,
            version,
        }
    }
}

fn check_generated(vault: &Vault) {
    assert_eq!(vault.metadata().name(), Some("generated"));
    let entry = entry_by_title(vault, "gen entry");
    assert_eq!(entry.username(), "gen-user");
    assert_eq!(entry.tags(), ["gen"]);
    assert_eq!(entry.password().expect("password").as_str(), "gen-pw");
    assert_eq!(entry.field_secret("PIN").expect("pin").as_str(), "1234");
    let attachments: Vec<(&str, usize)> = entry.attachments().map(|a| (a.name, a.size)).collect();
    assert_eq!(attachments, [("a.txt", 5)]);
}

#[test]
fn ciphers_and_kdfs_not_in_testdata() {
    let cases = [
        (
            config(
                OuterCipherConfig::ChaCha20,
                InnerCipherConfig::Salsa20,
                argon2(false),
            ),
            (Cipher::ChaCha20, InnerStream::Salsa20),
        ),
        (
            config(
                OuterCipherConfig::Twofish,
                InnerCipherConfig::ChaCha20,
                argon2(true),
            ),
            (Cipher::Twofish, InnerStream::ChaCha20),
        ),
        (
            config(
                OuterCipherConfig::Twofish,
                InnerCipherConfig::Plain,
                KdfConfig::Aes { rounds: 1_000 },
            ),
            (Cipher::Twofish, InnerStream::None),
        ),
        (
            config(
                OuterCipherConfig::ChaCha20,
                InnerCipherConfig::ChaCha20,
                KdfConfig::Aes { rounds: 1_000 },
            ),
            (Cipher::ChaCha20, InnerStream::ChaCha20),
        ),
    ];
    for (config, (cipher, inner_stream)) in cases {
        let kdf = config.kdf_config.clone();
        let data = generated(
            config,
            keepass::DatabaseKey::new().with_password("gen-master"),
        );
        let vault = Vault::open(&data, password("gen-master")).expect("opens");
        let settings = vault.crypto_settings();
        assert_eq!(
            (settings.cipher, settings.inner_stream),
            (cipher, inner_stream)
        );
        assert_eq!(settings.compression, Compression::Gzip);
        match (kdf, settings.kdf) {
            (KdfConfig::Aes { rounds }, Kdf::AesKdf { rounds: got }) => assert_eq!(rounds, got),
            (KdfConfig::Argon2 { .. }, Kdf::Argon2d(p))
            | (KdfConfig::Argon2id { .. }, Kdf::Argon2id(p)) => {
                assert_eq!(
                    p,
                    Argon2Params {
                        iterations: 2,
                        memory_bytes: 8 * 1024 * 1024,
                        parallelism: 2,
                        version: 0x13,
                    }
                );
            }
            (expected, got) => panic!("KDF {expected:?} read back as {got:?}"),
        }
        check_generated(&vault);
        assert!(matches!(
            Vault::open(&data, password("wrong")),
            Err(Error::InvalidCredentials)
        ));
    }
}

#[test]
fn uncompressed_database() {
    let mut config = config(
        OuterCipherConfig::AES256,
        InnerCipherConfig::ChaCha20,
        KdfConfig::Aes { rounds: 1_000 },
    );
    config.compression_config = CompressionConfig::None;
    let data = generated(
        config,
        keepass::DatabaseKey::new().with_password("gen-master"),
    );
    let vault = Vault::open(&data, password("gen-master")).expect("opens");
    assert_eq!(vault.crypto_settings().compression, Compression::None);
    check_generated(&vault);
}

#[test]
fn key_file_only() {
    let fast = || {
        config(
            OuterCipherConfig::AES256,
            InnerCipherConfig::ChaCha20,
            KdfConfig::Aes { rounds: 1_000 },
        )
    };
    // a KeePassXC XML key file (v2) and a "bare" key file (any content, hashed)
    let xml_key = read("spike.keyx");
    let bare_key = b"any bytes at all can be a key file\n".to_vec();
    for key_file in [xml_key, bare_key] {
        let key = keepass::DatabaseKey::new()
            .with_keyfile(&mut key_file.as_slice())
            .expect("key");
        let data = generated(fast(), key);
        let creds = Credentials::new()
            .with_key_file_from(&mut key_file.as_slice())
            .expect("read");
        let vault = Vault::open(&data, creds).expect("opens with the key file alone");
        check_generated(&vault);
        // adding a password makes it a different key
        assert!(matches!(
            Vault::open(
                &data,
                Credentials::new()
                    .with_key_file(&key_file)
                    .with_password("")
            ),
            Err(Error::InvalidCredentials)
        ));
        assert!(matches!(
            Vault::open(
                &data,
                Credentials::new().with_key_file(b"a different key file")
            ),
            Err(Error::InvalidCredentials)
        ));
    }
}

#[test]
fn empty_password_is_a_password() {
    let fast = config(
        OuterCipherConfig::AES256,
        InnerCipherConfig::ChaCha20,
        KdfConfig::Aes { rounds: 1_000 },
    );
    let data = generated(fast, keepass::DatabaseKey::new().with_password(""));
    check_generated(&Vault::open(&data, password("")).expect("opens"));
}
