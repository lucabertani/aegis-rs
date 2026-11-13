//! Tests of step 1.12: the recycle bin name passed by the app (D49), Steam codes of 6 characters
//! without `digits` (D51), Argon2 memory above the ceiling kept when it is the file's own (D53),
//! malformed XML key files (D53), the 256 KB ceiling of custom icons (D55) and the TOTP fields
//! that the custom field functions refuse (D56). (An `http` entry offered on `https` pages, D50,
//! is tested in `urlmatch/tests.rs`.)

#![allow(clippy::unwrap_used, clippy::expect_used)]

use keepass::config::KdfConfig;

use super::edit_tests::{fast_settings, new_vault as edit_vault, reopen, root};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::otp_interop_tests::{add_entry, all_disagreements, new_vault, raw, write};
use super::*;
use crate::totp::{Encoder, TotpConfig};

// ---- D49: the name of the recycle bin ---------------------------------------------------------

fn entry_named(vault: &mut Vault, title: &str) -> EntryId {
    let group = root(vault);
    vault
        .create_entry(group, &EntryFields::new().title(title))
        .unwrap()
}

fn bin_name(vault: &Vault) -> String {
    let bin = vault.metadata().recycle_bin().expect("a recycle bin");
    vault.group(bin).unwrap().name().to_owned()
}

#[test]
fn the_recycle_bin_is_called_recycle_bin_unless_the_app_says_otherwise() {
    let mut vault = edit_vault();
    assert_eq!(vault.recycle_bin_name(), "Recycle Bin");
    let a = entry_named(&mut vault, "a");
    assert_eq!(vault.delete_entry(a), Ok(Deletion::Recycled));
    assert_eq!(bin_name(&vault), "Recycle Bin");
    assert_eq!(CreateOptions::default().recycle_bin_name, "Recycle Bin");
}

#[test]
fn the_app_passes_the_name_of_the_recycle_bin() {
    // at creation
    let mut vault = Vault::create(
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::new()
            .root_group_name("Radice")
            .recycle_bin_name("Cestino"),
    )
    .unwrap();
    assert_eq!(vault.recycle_bin_name(), "Cestino");
    let a = entry_named(&mut vault, "a");
    assert_eq!(vault.delete_entry(a), Ok(Deletion::Recycled));
    assert_eq!(bin_name(&vault), "Cestino");
    // and the file holds it
    let mut back = reopen_with_password(&mut vault);
    assert_eq!(bin_name(&back), "Cestino");
    // the name is not stored apart from the bin: a reopened vault is back to the default
    assert_eq!(back.recycle_bin_name(), "Recycle Bin");
    // after an open: the app sets it
    back.set_recycle_bin_name("Papierkorb").unwrap();
    assert_eq!(back.recycle_bin_name(), "Papierkorb");
    assert!(
        !back.has_unsaved_changes(),
        "a name that is not stored is no change"
    );
}

fn reopen_with_password(vault: &mut Vault) -> Vault {
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    Vault::open(&out, password("pw")).unwrap()
}

#[test]
fn the_name_applies_to_a_bin_created_by_a_deleted_group_too() {
    let mut vault = edit_vault();
    vault.set_recycle_bin_name("Корзина").unwrap();
    let group = vault.create_group(root(&vault), "g").unwrap();
    assert_eq!(vault.delete_group(group), Ok(Deletion::Recycled));
    assert_eq!(bin_name(&vault), "Корзина");
    let back = reopen(&mut vault);
    assert_eq!(bin_name(&back), "Корзина");
}

#[test]
fn an_existing_recycle_bin_is_never_renamed() {
    let mut vault = edit_vault();
    let (a, b) = (entry_named(&mut vault, "a"), entry_named(&mut vault, "b"));
    assert_eq!(vault.delete_entry(a), Ok(Deletion::Recycled));
    let bin = vault.metadata().recycle_bin().unwrap();
    vault.set_recycle_bin_name("Cestino").unwrap();
    assert_eq!(vault.delete_entry(b), Ok(Deletion::Recycled));
    assert_eq!(vault.metadata().recycle_bin(), Some(bin), "the same bin");
    assert_eq!(bin_name(&vault), "Recycle Bin", "not renamed");
    assert_eq!(vault.groups().filter(|g| g.name() == "Cestino").count(), 0);
    // also in a file written by another program: the bin of the file keeps its name
    let mut back = reopen(&mut vault);
    back.set_recycle_bin_name("Cestino").unwrap();
    let c = entry_named(&mut back, "c");
    assert_eq!(back.delete_entry(c), Ok(Deletion::Recycled));
    assert_eq!(bin_name(&back), "Recycle Bin");
}

#[test]
fn a_name_xml_cannot_carry_is_refused_and_changes_nothing() {
    let mut vault = edit_vault();
    vault.set_recycle_bin_name("Cestino").unwrap();
    for bad in ["a\u{0}b", "x\u{1}", "\u{fffe}", "tab\u{8}"] {
        assert_eq!(
            vault.set_recycle_bin_name(bad),
            Err(EditError::InvalidText {
                field: "recycle bin name"
            }),
            "{bad:?}"
        );
        assert_eq!(vault.recycle_bin_name(), "Cestino", "kept");
    }
    // tab, line feed and any text XML can carry are fine, the empty string too (as for the root)
    vault.set_recycle_bin_name("a\tb").unwrap();
    assert_eq!(vault.recycle_bin_name(), "a\tb");
    // creating a database refuses it as it refuses a bad root name, and creates nothing
    let result = Vault::create(
        "x",
        password("pw"),
        &fast_settings(),
        &CreateOptions::new().recycle_bin_name("a\u{0}b"),
    );
    assert!(
        matches!(
            result,
            Err(Error::InvalidText {
                field: "recycle bin name"
            })
        ),
        "{:?}",
        result.err()
    );
    let message = Error::InvalidText {
        field: "recycle bin name",
    }
    .to_string();
    assert!(message.contains("recycle bin name"), "{message}");
}

// ---- D51: Steam without `digits` --------------------------------------------------------------

#[test]
fn steam_without_digits_gives_six_characters() {
    let secret = "JBSWY3DPEHPK3PXP";
    let mut vault = edit_vault();
    let id = entry_named(&mut vault, "steam");
    vault
        .set_totp_from_text(
            id,
            &format!("otpauth://totp/Steam:me?secret={secret}&encoder=steam"),
        )
        .unwrap();
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!(config.encoder(), Encoder::Steam);
    assert_eq!(config.digits(), 6);
    assert_eq!(config.code_at(1_700_000_000).len(), 6);
    // a URI that says `digits` keeps it (KeePassXC itself writes digits=5)
    vault
        .set_totp_from_text(
            id,
            &format!("otpauth://totp/Steam:me?secret={secret}&encoder=steam&digits=5"),
        )
        .unwrap();
    assert_eq!(vault.entry(id).unwrap().totp().unwrap().digits(), 5);
    // what Aegis writes for a Steam TOTP it makes itself is still 5, as KeePassXC writes it
    let mut made = TotpConfig::from_base32(secret).unwrap();
    made.set_encoder(Encoder::Steam);
    assert_eq!(made.digits(), 5);
    // the legacy `step;S` is 5 characters in KeePassXC (checked with `keepassxc-cli`)
    raw(&mut vault, id, "otp", "", true);
    vault.remove_totp(id).unwrap();
    raw(&mut vault, id, "TOTP Seed", secret, true);
    raw(&mut vault, id, "TOTP Settings", "30;S", false);
    let config = vault.entry(id).unwrap().totp().unwrap();
    assert_eq!((config.encoder(), config.digits()), (Encoder::Steam, 5));
}

#[test]
fn keepassxc_steam_without_digits_agrees_with_aegis() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let secret = "JBSWY3DPEHPK3PXP";
    let uri = format!("otpauth://totp/x?secret={secret}&encoder=steam");
    let mut vault = new_vault();
    let mut titles = Vec::new();
    type Fields = Vec<(&'static str, String, bool)>;
    let cases: Vec<(&str, Fields)> = vec![
        ("uri-otp", vec![("otp", uri.clone(), true)]),
        (
            "uri-settings",
            vec![
                ("TOTP Seed", secret.to_owned(), true),
                ("TOTP Settings", uri.clone(), false),
            ],
        ),
        (
            "legacy-30-S",
            vec![
                ("TOTP Seed", secret.to_owned(), true),
                ("TOTP Settings", "30;S".to_owned(), false),
            ],
        ),
        (
            "uri-digits5",
            vec![("otp", format!("{uri}&digits=5"), true)],
        ),
        (
            "uri-digits6",
            vec![("otp", format!("{uri}&digits=6"), true)],
        ),
        (
            "uri-digits-empty",
            vec![("otp", format!("{uri}&digits="), true)],
        ),
        (
            "uri-digits-8",
            vec![("otp", format!("{uri}&digits=8"), true)],
        ),
    ];
    for (title, fields) in cases {
        let id = add_entry(&mut vault, title, "user");
        for (name, text, protected) in fields {
            raw(&mut vault, id, name, &text, protected);
        }
        titles.push(title.to_owned());
    }
    let dir = TestDir::new("steam-digits");
    let path = write(&mut vault, &dir, "steam.kdbx");
    let problems = all_disagreements(&cli, &path, &vault, &titles);
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

// ---- D53: Argon2 memory above the ceiling, when it is the file's own -------------------------

const GIB: u64 = 1024 * 1024 * 1024;

fn argon2id(iterations: u64, memory_bytes: u64) -> Kdf {
    Kdf::Argon2id(Argon2Params {
        iterations,
        memory_bytes,
        parallelism: 1,
        version: Argon2Params::VERSION_13,
    })
}

/// A vault whose file asks for `memory_bytes` of Argon2 memory, as one made by another program
/// would (no key derivation is run: nothing is saved).
fn vault_with_file_memory(memory_bytes: u64) -> Vault {
    let mut vault = edit_vault();
    let KdfConfig::Argon2 { version, .. } = keepass::config::DatabaseConfig::default().kdf_config
    else {
        unreachable!("the default KDF is Argon2d");
    };
    vault.db.config.kdf_config = KdfConfig::Argon2id {
        iterations: 1,
        memory: memory_bytes,
        parallelism: 1,
        version,
    };
    vault.crypto = CryptoSettings::from_config(&vault.db.config).unwrap();
    assert_eq!(vault.crypto.kdf, argon2id(1, memory_bytes));
    vault.mark_saved();
    vault
}

fn settings_with(kdf: Kdf) -> CryptoSettings {
    CryptoSettings {
        kdf,
        ..CryptoSettings::default()
    }
}

#[test]
fn other_settings_can_change_while_the_files_own_large_memory_stays() {
    let memory = 6 * GIB;
    let mut vault = vault_with_file_memory(memory);
    let unchanged = vault.crypto_settings().clone();
    assert_eq!(
        unchanged.validate(),
        Err(SettingError::Argon2Memory(memory)),
        "as a new setting it is still refused"
    );
    // read back unchanged: accepted, changes nothing
    vault.set_crypto_settings(&unchanged).unwrap();
    assert!(!vault.has_unsaved_changes());
    // another cipher, same memory
    let mut wanted = unchanged.clone();
    wanted.cipher = Cipher::Twofish;
    vault.set_crypto_settings(&wanted).unwrap();
    assert_eq!(*vault.crypto_settings(), wanted);
    assert!(vault.has_unsaved_changes());
    assert!(vault.db.meta.settings_changed.is_some());
    // other iterations, other KDF type, same memory
    vault
        .set_crypto_settings(&settings_with(argon2id(7, memory)))
        .unwrap();
    assert_eq!(vault.crypto_settings().kdf, argon2id(7, memory));
    let KdfConfig::Argon2id { iterations, .. } = vault.db.config.kdf_config else {
        panic!("Argon2id expected");
    };
    assert_eq!(iterations, 7);
    let argon2d = |iterations, memory_bytes| {
        let Kdf::Argon2id(params) = argon2id(iterations, memory_bytes) else {
            unreachable!()
        };
        Kdf::Argon2d(params)
    };
    vault
        .set_crypto_settings(&settings_with(argon2d(3, memory)))
        .unwrap();
    assert_eq!(vault.crypto_settings().kdf, argon2d(3, memory));
    // a validated pair directly
    wanted.validate_replacing(Some(&unchanged)).unwrap();
    assert_eq!(wanted.validate_replacing(None), wanted.validate());
}

#[test]
fn a_new_value_above_the_ceiling_is_still_refused() {
    let memory = 6 * GIB;
    let mut vault = vault_with_file_memory(memory);
    let before = vault.crypto_settings().clone();
    let config_before = vault.db.config.clone();
    for other in [
        memory + 1024,
        memory - 1024,
        4 * GIB + 1024,
        5 * GIB,
        1024 * GIB,
    ] {
        let result = vault.set_crypto_settings(&settings_with(argon2id(1, other)));
        assert!(
            matches!(
                result,
                Err(Error::InvalidSettings(SettingError::Argon2Memory(m))) if m == other
            ),
            "{other}: {result:?}"
        );
        assert_eq!(*vault.crypto_settings(), before, "unchanged");
        assert!(
            vault.db.config == config_before,
            "the database is unchanged"
        );
        assert!(!vault.has_unsaved_changes());
    }
    // at or below the ceiling is fine, and then the large value is no longer the file's own
    vault
        .set_crypto_settings(&settings_with(argon2id(1, 4 * GIB)))
        .unwrap();
    assert!(
        vault
            .set_crypto_settings(&settings_with(argon2id(1, memory)))
            .is_err()
    );
    // the other limits still apply to the inherited value
    let mut vault = vault_with_file_memory(memory);
    let bad = settings_with(Kdf::Argon2id(Argon2Params {
        iterations: 0,
        memory_bytes: memory,
        parallelism: 1,
        version: Argon2Params::VERSION_13,
    }));
    assert!(matches!(
        vault.set_crypto_settings(&bad),
        Err(Error::InvalidSettings(SettingError::Argon2Iterations(0)))
    ));
    let bad = settings_with(Kdf::Argon2id(Argon2Params {
        iterations: 1,
        memory_bytes: memory,
        parallelism: 0,
        version: Argon2Params::VERSION_13,
    }));
    assert!(matches!(
        vault.set_crypto_settings(&bad),
        Err(Error::InvalidSettings(SettingError::Argon2Parallelism(0)))
    ));
}

#[test]
fn a_file_that_does_not_have_the_large_memory_cannot_get_it() {
    // AES-KDF file: nothing to inherit
    let mut vault = edit_vault();
    vault.mark_saved();
    let result = vault.set_crypto_settings(&settings_with(argon2id(1, 6 * GIB)));
    assert!(matches!(
        result,
        Err(Error::InvalidSettings(SettingError::Argon2Memory(_)))
    ));
    assert!(!vault.has_unsaved_changes());
    // a file with a normal memory: no
    let mut vault = vault_with_file_memory(GIB);
    assert!(
        vault
            .set_crypto_settings(&settings_with(argon2id(1, 5 * GIB)))
            .is_err()
    );
    // creating a database never inherits
    assert!(matches!(
        Vault::create(
            "x",
            password("pw"),
            &settings_with(argon2id(1, 6 * GIB)),
            &CreateOptions::default()
        ),
        Err(Error::InvalidSettings(SettingError::Argon2Memory(_)))
    ));
}

// ---- D53: malformed version 2.0 key files -----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// A corrupt key file: `Error::CorruptKeyFile`, "Failed to load key file" in KeePassXC.
    Refused,
    /// Opens a database made with the valid key file.
    Same,
    /// The whole file is hashed: a key of its own, so the credentials are wrong.
    Hashed,
}

pub(super) const HEX: &str =
    "36057B1C 35037FD9 62257893 C0A22403 EE3F8FBB 504D9981 08B821CB 00D28F89";

pub(super) fn valid_key_file() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n  <Meta>\n    <Version>2.0</Version>\n  </Meta>\n  <Key>\n    <Data Hash=\"A65F0C2D\">\n      {HEX}\n    </Data>\n  </Key>\n</KeyFile>\n"
    )
}

/// Malformed key files and what both programs do with them (each was tried with
/// `keepassxc-cli`, see `keepassxc_treats_malformed_key_files_the_same_way`).
fn key_file_cases() -> Vec<(&'static str, Vec<u8>, Outcome)> {
    let valid = valid_key_file();
    let change = |from: &str, to: &str| {
        assert!(valid.contains(from), "{from}");
        valid.replace(from, to).into_bytes()
    };
    let data_tag = format!(" Hash=\"A65F0C2D\">\n      {HEX}\n    </Data>\n  </Key>\n</KeyFile>\n");
    vec![
        ("valid", valid.clone().into_bytes(), Outcome::Same),
        // refused as corrupt
        ("not hex", change(HEX, "not hex at all"), Outcome::Refused),
        (
            "a stray letter",
            change("36057B1C", "36057B1CZ"),
            Outcome::Refused,
        ),
        ("empty data", change(HEX, ""), Outcome::Refused),
        ("white space only", change(HEX, "  "), Outcome::Refused),
        (
            "self-closing data",
            change(&format!(">\n      {HEX}\n    </Data>"), "/>"),
            Outcome::Refused,
        ),
        (
            "unescaped ampersand",
            change("36057B1C", "3605&7B1C"),
            Outcome::Refused,
        ),
        (
            "unknown entity",
            change("36057B1C", "3605&foo;7B1C"),
            Outcome::Refused,
        ),
        (
            "element inside the data",
            change("36057B1C", "3605<b/>7B1C"),
            Outcome::Refused,
        ),
        (
            "text cut inside the key",
            change(
                "08B821CB 00D28F89\n    </Data>\n  </Key>\n</KeyFile>\n",
                "08B8",
            ),
            Outcome::Refused,
        ),
        (
            "a second data that is not hex",
            change("</Data>", "</Data><Data>zz</Data>"),
            Outcome::Refused,
        ),
        (
            "a second key that is not hex",
            change(
                "</KeyFile>",
                "<Key><Data Hash=\"00000000\">zz</Data></Key></KeyFile>",
            ),
            Outcome::Refused,
        ),
        (
            "version given after the key",
            valid
                .replace("<Meta>\n    <Version>2.0</Version>\n  </Meta>", "")
                .replace("</Key>", "</Key><Meta><Version>2.0</Version></Meta>")
                .into_bytes(),
            Outcome::Refused,
        ),
        // read like KeePassXC reads them
        (
            "character reference to a digit",
            change("36057B1C", "3605&#55;B1C"),
            Outcome::Same,
        ),
        (
            "character reference to a space",
            change("36057B1C", "36057B1C&#32;"),
            Outcome::Same,
        ),
        (
            "CDATA",
            change("36057B1C 35037FD9", "<![CDATA[36057B1C 35037FD9]]>"),
            Outcome::Same,
        ),
        (
            "the same data twice",
            change(
                "</Data>",
                &format!("</Data><Data Hash=\"A65F0C2D\">{HEX}</Data>"),
            ),
            Outcome::Same,
        ),
        (
            "a comment after the file",
            {
                let mut bytes = valid.clone().into_bytes();
                bytes.extend_from_slice(b"<!-- c -->");
                bytes
            },
            Outcome::Same,
        ),
        // an XML error outside the key text: the whole file is hashed
        (
            "attribute without quotes",
            change("\"A65F0C2D\"", "A65F0C2D"),
            Outcome::Hashed,
        ),
        (
            "end tag that does not match",
            change("</Key>", "</Keyy>"),
            Outcome::Hashed,
        ),
        (
            "cut in the data tag",
            change(&data_tag, " Ha"),
            Outcome::Hashed,
        ),
        (
            "a wrong root element",
            change("KeyFile", "KeyFil"),
            Outcome::Hashed,
        ),
    ]
}

pub(super) fn database_made_with(key_file: &[u8]) -> Result<Vec<u8>, Error> {
    let mut vault = Vault::create(
        "keyed",
        Credentials::new().with_key_file(key_file),
        &fast_settings(),
        &CreateOptions::default(),
    )?;
    let mut out = Vec::new();
    vault.save_to(&mut out)?;
    Ok(out)
}

#[test]
fn malformed_key_files_are_corrupt_key_files() {
    let data = database_made_with(valid_key_file().as_bytes()).unwrap();
    for (label, key, outcome) in key_file_cases() {
        let opened = Vault::open(&data, Credentials::new().with_key_file(&key));
        let next_to_a_password = Vault::open(&data, password("pw").with_key_file(&key));
        let made = database_made_with(&key);
        match outcome {
            Outcome::Refused => {
                assert!(
                    matches!(opened, Err(Error::CorruptKeyFile)),
                    "{label}: {:?}",
                    opened.err()
                );
                assert!(
                    matches!(next_to_a_password, Err(Error::CorruptKeyFile)),
                    "{label}: {:?}",
                    next_to_a_password.err()
                );
                // saving with it fails the same way, and nothing is written
                assert!(
                    matches!(made, Err(Error::CorruptKeyFile)),
                    "{label}: {:?}",
                    made.err()
                );
            }
            Outcome::Same => {
                opened.unwrap_or_else(|e| panic!("{label}: {e:?}"));
                made.unwrap_or_else(|e| panic!("{label}: {e:?}"));
            }
            Outcome::Hashed => {
                assert!(
                    matches!(opened, Err(Error::InvalidCredentials)),
                    "{label}: {:?}",
                    opened.err()
                );
                // a database made with that file is opened by that file, hashed
                let own = made.unwrap_or_else(|e| panic!("{label}: {e:?}"));
                Vault::open(&own, Credentials::new().with_key_file(&key))
                    .unwrap_or_else(|e| panic!("{label}: {e:?}"));
            }
        }
    }
}

#[test]
fn a_vault_whose_key_file_became_malformed_does_not_save() {
    let good = valid_key_file();
    let mut vault = Vault::create(
        "keyed",
        Credentials::new().with_key_file(good.as_bytes()),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    vault.set_key_file(KeyFile::from_bytes(
        good.replace(HEX, "not hex at all").as_bytes(),
    ));
    let mut out = Vec::new();
    assert!(matches!(
        vault.save_to(&mut out),
        Err(Error::CorruptKeyFile)
    ));
    assert!(vault.has_unsaved_changes());
    vault.set_key_file(KeyFile::from_bytes(good.as_bytes()));
    vault.save_to(&mut out).unwrap();
}

#[test]
fn keepassxc_treats_malformed_key_files_the_same_way() {
    use super::create_tests::xc;
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("key-malformed");
    let data = database_made_with(valid_key_file().as_bytes()).unwrap();
    let db = dir.0.join("keyed.kdbx");
    std::fs::write(&db, &data).unwrap();
    let key_path = dir.0.join("key.keyx");
    for (label, key, outcome) in key_file_cases() {
        std::fs::write(&key_path, &key).unwrap();
        let args = [
            "ls".as_ref(),
            "--no-password".as_ref(),
            "-k".as_ref(),
            key_path.as_os_str(),
            db.as_os_str(),
        ];
        let (ok, text) = xc(&cli, &args, "\n");
        let seen = if ok {
            Outcome::Same
        } else if text.contains("Failed to load key file") {
            Outcome::Refused
        } else if text.contains("Invalid credentials") {
            Outcome::Hashed
        } else {
            panic!("{label}: unexpected output {text:?}");
        };
        assert_eq!(seen, outcome, "{label}: KeePassXC says {text:?}");
    }
}

// ---- D55: the size of custom icons ------------------------------------------------------------

fn png_of(len: usize) -> Vec<u8> {
    let mut data = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    data.resize(len, 0x5A);
    data
}

#[test]
fn a_custom_icon_over_256_kb_is_refused_and_changes_nothing() {
    assert_eq!(MAX_CUSTOM_ICON_BYTES, 256 * 1024);
    let mut vault = edit_vault();
    let small = vault.add_custom_icon(&png_of(100), Some("small")).unwrap();
    let saved = reopen(&mut vault);
    vault.mark_saved();
    let before = vault.db.clone();
    for len in [
        MAX_CUSTOM_ICON_BYTES + 1,
        MAX_CUSTOM_ICON_BYTES + 5000,
        10_000_000,
    ] {
        assert_eq!(
            vault.add_custom_icon(&png_of(len), Some("big")),
            Err(EditError::IconTooLarge),
            "{len}"
        );
        assert!(vault.db == before, "nothing changed");
        assert!(!vault.has_unsaved_changes());
    }
    assert_eq!(vault.custom_icons().count(), 1);
    assert_eq!(saved.custom_icons().count(), 1);
    // exactly 256 KB is fine, and so is asking again for an icon already there
    let exact = vault
        .add_custom_icon(&png_of(MAX_CUSTOM_ICON_BYTES), None)
        .unwrap();
    assert_ne!(exact, small);
    assert_eq!(
        vault.add_custom_icon(&png_of(MAX_CUSTOM_ICON_BYTES), None),
        Ok(exact)
    );
    // what is not a PNG is still refused for that reason first
    assert_eq!(
        vault.add_custom_icon(&vec![0u8; MAX_CUSTOM_ICON_BYTES + 1], None),
        Err(EditError::InvalidIconData)
    );
    assert!(
        EditError::IconTooLarge.to_string().contains("256 KB"),
        "{}",
        EditError::IconTooLarge
    );
}

#[test]
fn an_icon_over_the_ceiling_that_a_file_holds_is_kept() {
    let big = png_of(MAX_CUSTOM_ICON_BYTES * 2);
    let mut vault = edit_vault();
    // as another program would have put it in the file
    let key = vault
        .db
        .add_custom_icon(big.clone(), Some("big".to_owned()), None);
    let id = CustomIconId::from_bytes(key.uuid().into_bytes());
    let entry = entry_named(&mut vault, "uses it");
    vault.db.rebuild_custom_icon_refs();
    vault.set_entry_icon(entry, IconRef::Custom(id)).unwrap();
    // it is read, kept by a save, and used, but a new one of that size is refused
    let back = super::edit_tests::assert_round_trip(&mut vault);
    assert_eq!(back.custom_icon(id).unwrap().data(), big.as_slice());
    assert_eq!(back.entry(entry).unwrap().icon(), Some(IconRef::Custom(id)));
    let mut back = back;
    assert_eq!(
        back.add_custom_icon(&big, None),
        Err(EditError::IconTooLarge)
    );
    assert_eq!(back.custom_icons().count(), 1);
    // and other changes of the database go on as usual
    back.set_entry_icon(entry, IconRef::Standard(3)).unwrap();
    assert!(back.delete_custom_icon(id).is_ok());
}

// ---- D56: the custom field functions leave the TOTP fields alone ------------------------------

const TOTP_NAMES: [&str; 12] = [
    "otp",
    "OTP",
    "Otp",
    "TOTP Seed",
    "totp seed",
    "TOTP Settings",
    "TOTP SETTINGS",
    "TimeOtp-Secret-Base32",
    "TimeOtp-Algorithm",
    "TimeOtp-Length",
    "TimeOtp-Period",
    "timeotp-anything",
];

fn entry_with_totp_fields() -> (Vault, EntryId) {
    let mut vault = edit_vault();
    let id = entry_named(&mut vault, "t");
    vault.add_custom_field(id, "plain", "v", false).unwrap();
    vault.add_custom_field(id, "secret", "s", true).unwrap();
    for name in TOTP_NAMES {
        raw(&mut vault, id, name, &format!("value of {name}"), false);
    }
    vault.mark_saved();
    (vault, id)
}

#[test]
fn custom_field_functions_refuse_the_totp_fields() {
    let (mut vault, id) = entry_with_totp_fields();
    let before = vault.db.clone();
    let refused = EditError::TotpFieldName;
    let history = vault.entry(id).unwrap().history().count();
    for name in TOTP_NAMES.iter().copied().chain(["TimeOtp-new"]) {
        assert_eq!(
            vault.add_custom_field(id, name, "x", false),
            Err(refused),
            "add {name}"
        );
        assert_eq!(
            vault.add_custom_field(id, name, "x", true),
            Err(refused),
            "add {name}"
        );
        assert_eq!(
            vault.set_custom_field_value(id, name, "x"),
            Err(refused),
            "set {name}"
        );
        assert_eq!(
            vault.delete_custom_field(id, name),
            Err(refused),
            "delete {name}"
        );
        assert_eq!(
            vault.set_custom_field_protected(id, name, true),
            Err(refused),
            "protect {name}"
        );
        assert_eq!(
            vault.set_custom_field_protected(id, name, false),
            Err(refused),
            "unprotect {name}"
        );
        // renaming from such a name and to such a name
        assert_eq!(
            vault.rename_custom_field(id, name, "other"),
            Err(refused),
            "from {name}"
        );
        assert_eq!(
            vault.rename_custom_field(id, "plain", name),
            Err(refused),
            "to {name}"
        );
        assert_eq!(
            vault.rename_custom_field(id, "secret", name),
            Err(refused),
            "to {name}"
        );
        // nothing changed: not the fields, not the history, not the flag
        assert!(vault.db == before, "{name}: the database changed");
        assert!(!vault.has_unsaved_changes(), "{name}");
    }
    assert_eq!(vault.entry(id).unwrap().history().count(), history);
    // also for an entry that has no such field
    let other = entry_named(&mut vault, "no totp");
    for name in ["otp", "TOTP Seed", "TimeOtp-Length"] {
        assert_eq!(
            vault.add_custom_field(other, name, "x", false),
            Err(refused)
        );
        assert_eq!(vault.delete_custom_field(other, name), Err(refused));
        assert_eq!(vault.set_custom_field_value(other, name, "x"), Err(refused));
    }
    assert!(!vault.entry(other).unwrap().has_totp());
    // an empty name is still an empty name, a standard field still a standard field
    assert_eq!(
        vault.add_custom_field(id, "", "x", false),
        Err(EditError::EmptyFieldName)
    );
    assert_eq!(
        vault.add_custom_field(id, "Title", "x", false),
        Err(EditError::StandardFieldName)
    );
}

#[test]
fn other_names_are_still_custom_fields_and_the_totp_has_its_own_functions() {
    let (mut vault, id) = entry_with_totp_fields();
    // names that only look like them
    for name in [
        "otpx",
        "xotp",
        "TOTP",
        "TOTP Seeds",
        "TimeOtp",
        "Time Otp-1",
        "my otp",
    ] {
        vault.add_custom_field(id, name, "v", false).unwrap();
        assert!(vault.set_custom_field_value(id, name, "w").unwrap());
        assert!(vault.set_custom_field_protected(id, name, true).unwrap());
        vault
            .rename_custom_field(id, name, &format!("{name}!"))
            .unwrap();
        vault.delete_custom_field(id, &format!("{name}!")).unwrap();
    }
    // the TOTP is edited with its own functions, which are not affected
    let secret = "JBSWY3DPEHPK3PXP";
    assert!(
        vault
            .set_totp(id, &TotpConfig::from_base32(secret).unwrap())
            .unwrap()
    );
    assert!(vault.entry(id).unwrap().has_totp());
    assert!(vault.remove_totp(id).unwrap());
    assert!(!vault.entry(id).unwrap().has_totp());
    // the fields were listed all along, as totp fields
    let (vault, id) = entry_with_totp_fields();
    let listed: Vec<&str> = vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .filter(|f| f.is_totp())
        .map(|f| f.name)
        .collect();
    // `TimeOtp-anything` is refused too, but only the four known plug-in fields are listed as TOTP
    assert_eq!(listed.len(), 11, "{listed:?}");
}
