//! Tests of step 1.5: custom fields, tags, expiry, notes, icons, the database settings, and the
//! stable order of what is written to the file. The comparisons with KeePassXC are in
//! `step15_interop_tests.rs`.
//!
//! Vaults are made in memory with a cheap key derivation; round trips go through the real
//! encryption (`save_to` and `Vault::open`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use keepass::db::{CustomDataItem, CustomDataValue, MemoryProtection};

use super::edit_tests::{
    PW, age_entry, assert_round_trip, fast_settings, new_vault, now_seconds, root,
};
use super::file::tests::{TestDir, credentials_for, password, same_content, testdata};
use super::*;

/// The first bytes of a PNG file: enough for the core, which never decodes an image.
const PNG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// A made-up PNG-looking image, different for each `seed`.
fn png(seed: u8) -> Vec<u8> {
    let mut data = PNG.to_vec();
    data.extend_from_slice(&[
        0,
        0,
        0,
        13,
        b'I',
        b'H',
        b'D',
        b'R',
        seed,
        seed.wrapping_mul(7),
    ]);
    data
}

/// A vault with one entry `t` (password `p0`), its times set to long ago.
fn one_entry() -> (Vault, EntryId) {
    let mut vault = new_vault();
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new()
                .title("t")
                .username("u")
                .password("p0")
                .notes("n"),
        )
        .unwrap();
    age_entry(&mut vault, id, 1_000);
    (vault, id)
}

fn modified(vault: &Vault, id: EntryId) -> i64 {
    vault
        .entry(id)
        .unwrap()
        .times()
        .modified
        .unwrap()
        .unix_seconds()
}

fn history_len(vault: &Vault, id: EntryId) -> usize {
    vault.entry(id).unwrap().history_count()
}

fn names(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .map(|field| field.name.to_owned())
        .collect()
}

/// Asserts that `operation` failed with `error` and left the vault exactly as it was.
fn refused<T: std::fmt::Debug>(
    vault: &mut Vault,
    error: EditError,
    operation: impl FnOnce(&mut Vault) -> Result<T, EditError>,
) {
    let before = vault.db.clone();
    let unsaved = vault.has_unsaved_changes();
    assert_eq!(operation(vault).unwrap_err(), error);
    assert!(vault.db == before, "a refused operation changed the vault");
    assert_eq!(vault.has_unsaved_changes(), unsaved);
}

/// A real change: one more history version, the times of "now", the vault marked as modified.
fn assert_real_change(vault: &Vault, id: EntryId, history_before: usize) {
    assert_eq!(
        history_len(vault, id),
        history_before + 1,
        "history version"
    );
    assert!(
        modified(vault, id) >= now_seconds() - 5,
        "modification time"
    );
    assert!(vault.has_unsaved_changes());
}

/// Marks the vault as saved so that the next change shows.
fn saved(vault: &mut Vault) {
    let mut sink = Vec::new();
    vault.save_to(&mut sink).unwrap();
    vault.mark_saved();
}

// ---- custom fields --------------------------------------------------------------------------

#[test]
fn add_custom_fields_plain_and_protected() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    vault
        .add_custom_field(id, "Account", "12345", false)
        .unwrap();
    assert_real_change(&vault, id, 0);
    vault.add_custom_field(id, "PIN", "9876", true).unwrap();
    assert_eq!(history_len(&vault, id), 2);
    let view = vault.entry(id).unwrap();
    let fields: Vec<_> = view.custom_fields().collect();
    assert_eq!(
        fields,
        [
            FieldInfo {
                name: "Account",
                protected: false
            },
            FieldInfo {
                name: "PIN",
                protected: true
            }
        ]
    );
    assert_eq!(view.unprotected_field("Account"), Some("12345"));
    assert_eq!(
        view.unprotected_field("PIN"),
        None,
        "protected: secret only"
    );
    assert_eq!(view.field_secret("PIN").unwrap().as_str(), "9876");
    // the standard fields are untouched
    assert_eq!(view.title(), "t");
    assert_eq!(view.password().unwrap().as_str(), "p0");
    assert_round_trip(&mut vault);
}

#[test]
fn custom_field_names_and_values_are_checked() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "Existing", "v", false).unwrap();
    for standard in ["Title", "UserName", "Password", "URL", "Notes"] {
        refused(&mut vault, EditError::StandardFieldName, |v| {
            v.add_custom_field(id, standard, "x", false)
        });
    }
    refused(&mut vault, EditError::EmptyFieldName, |v| {
        v.add_custom_field(id, "", "x", false)
    });
    refused(&mut vault, EditError::EmptyFieldName, |v| {
        v.add_custom_field(id, "  \t", "x", false)
    });
    refused(&mut vault, EditError::DuplicateFieldName, |v| {
        v.add_custom_field(id, "Existing", "other", true)
    });
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "field name",
        },
        |v| v.add_custom_field(id, "bad\u{1}name", "x", false),
    );
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "custom field value",
        },
        |v| v.add_custom_field(id, "ok", "bad\u{0}value", true),
    );
    let unknown = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.add_custom_field(unknown, "x", "y", false)
    });
    // names are case sensitive, as in KeePassXC: `title` is not `Title`
    vault.add_custom_field(id, "title", "lower", false).unwrap();
    vault
        .add_custom_field(id, "existing", "lower", false)
        .unwrap();
}

#[test]
fn totp_fields_are_listed_among_the_custom_fields_and_say_so() {
    let (mut vault, id) = one_entry();
    // the custom field functions refuse these names (step 1.12, D56): a file made elsewhere has
    // them, so put them in the way a file would
    for (name, text) in [
        ("otp", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
        ("TOTP Seed", "abc"),
    ] {
        vault
            .db
            .entry_mut(id.to_kp())
            .unwrap()
            .set(name, keepass::db::Value::protected(text.to_owned()));
    }
    vault.add_custom_field(id, "otpx", "no", false).unwrap();
    vault.add_custom_field(id, "Other", "no", false).unwrap();
    let flags: Vec<(&str, bool)> = vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .map(|f| (f.name, f.is_totp()))
        .collect();
    assert_eq!(
        flags,
        [
            ("otp", true),
            ("TOTP Seed", true),
            ("otpx", false),
            ("Other", false)
        ]
    );
    assert!(vault.entry(id).unwrap().has_totp());
}

#[test]
fn change_value_keeps_protection() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "one", false).unwrap();
    vault.add_custom_field(id, "S", "secret one", true).unwrap();
    saved(&mut vault);
    assert!(vault.set_custom_field_value(id, "A", "two").unwrap());
    assert_real_change(&vault, id, 2);
    assert!(vault.set_custom_field_value(id, "S", "secret two").unwrap());
    let view = vault.entry(id).unwrap();
    assert_eq!(view.unprotected_field("A"), Some("two"));
    assert_eq!(view.field_secret("S").unwrap().as_str(), "secret two");
    assert!(view.custom_fields().any(|f| f.name == "S" && f.protected));
    // the history holds the values as they were
    let old = view.history().last().unwrap();
    assert_eq!(old.field_secret("S").unwrap().as_str(), "secret one");
    assert_round_trip(&mut vault);
}

#[test]
fn same_value_changes_nothing() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "one", false).unwrap();
    vault.add_custom_field(id, "S", "secret", true).unwrap();
    age_entry(&mut vault, id, 1_000);
    saved(&mut vault);
    let before = vault.db.clone();
    assert!(!vault.set_custom_field_value(id, "A", "one").unwrap());
    assert!(!vault.set_custom_field_value(id, "S", "secret").unwrap());
    assert!(!vault.set_custom_field_protected(id, "A", false).unwrap());
    assert!(!vault.set_custom_field_protected(id, "S", true).unwrap());
    assert!(!vault.rename_custom_field(id, "A", "A").unwrap());
    assert!(vault.db == before);
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn change_value_errors() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "one", false).unwrap();
    refused(&mut vault, EditError::FieldNotFound(id), |v| {
        v.set_custom_field_value(id, "Missing", "x")
    });
    refused(&mut vault, EditError::StandardFieldName, |v| {
        v.set_custom_field_value(id, "Title", "x")
    });
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "custom field value",
        },
        |v| v.set_custom_field_value(id, "A", "\u{8}"),
    );
}

#[test]
fn rename_keeps_value_protection_and_place() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "First", "1", false).unwrap();
    vault.add_custom_field(id, "Second", "2", true).unwrap();
    vault.add_custom_field(id, "Third", "3", false).unwrap();
    saved(&mut vault);
    assert!(vault.rename_custom_field(id, "Second", "Renamed").unwrap());
    assert_real_change(&vault, id, 3);
    assert_eq!(names(&vault, id), ["First", "Renamed", "Third"]);
    let view = vault.entry(id).unwrap();
    assert_eq!(view.field_secret("Renamed").unwrap().as_str(), "2");
    assert!(
        view.custom_fields()
            .any(|f| f.name == "Renamed" && f.protected)
    );
    assert!(view.field_secret("Second").is_none());
    // the history keeps the old name
    assert!(
        view.history()
            .last()
            .unwrap()
            .field_secret("Second")
            .is_some()
    );
    assert_round_trip(&mut vault);
}

#[test]
fn rename_errors() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "1", false).unwrap();
    vault.add_custom_field(id, "B", "2", false).unwrap();
    refused(&mut vault, EditError::DuplicateFieldName, |v| {
        v.rename_custom_field(id, "A", "B")
    });
    refused(&mut vault, EditError::FieldNotFound(id), |v| {
        v.rename_custom_field(id, "Missing", "C")
    });
    refused(&mut vault, EditError::StandardFieldName, |v| {
        v.rename_custom_field(id, "A", "Password")
    });
    refused(&mut vault, EditError::StandardFieldName, |v| {
        v.rename_custom_field(id, "Title", "C")
    });
    refused(&mut vault, EditError::EmptyFieldName, |v| {
        v.rename_custom_field(id, "A", " ")
    });
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "field name",
        },
        |v| v.rename_custom_field(id, "A", "x\u{1}"),
    );
    // only the case changes: it is a different name
    assert!(vault.rename_custom_field(id, "A", "a").unwrap());
}

#[test]
fn delete_custom_field() {
    let (mut vault, id) = one_entry();
    vault.add_custom_field(id, "A", "1", false).unwrap();
    vault.add_custom_field(id, "S", "secret", true).unwrap();
    saved(&mut vault);
    vault.delete_custom_field(id, "S").unwrap();
    assert_real_change(&vault, id, 2);
    assert_eq!(names(&vault, id), ["A"]);
    assert!(vault.entry(id).unwrap().field_secret("S").is_none());
    assert!(
        vault
            .entry(id)
            .unwrap()
            .history()
            .last()
            .unwrap()
            .field_secret("S")
            .is_some()
    );
    refused(&mut vault, EditError::FieldNotFound(id), |v| {
        v.delete_custom_field(id, "S")
    });
    refused(&mut vault, EditError::StandardFieldName, |v| {
        v.delete_custom_field(id, "Password")
    });
    assert_round_trip(&mut vault);
}

#[test]
fn change_protection_keeps_the_value() {
    let (mut vault, id) = one_entry();
    vault
        .add_custom_field(id, "Plain", "plain value", false)
        .unwrap();
    vault
        .add_custom_field(id, "Secret", "secret value", true)
        .unwrap();
    saved(&mut vault);
    assert!(vault.set_custom_field_protected(id, "Plain", true).unwrap());
    assert!(
        vault
            .set_custom_field_protected(id, "Secret", false)
            .unwrap()
    );
    assert_eq!(history_len(&vault, id), 4);
    let view = vault.entry(id).unwrap();
    assert!(
        view.custom_fields()
            .any(|f| f.name == "Plain" && f.protected)
    );
    assert!(
        view.custom_fields()
            .any(|f| f.name == "Secret" && !f.protected)
    );
    assert_eq!(view.field_secret("Plain").unwrap().as_str(), "plain value");
    assert_eq!(view.unprotected_field("Plain"), None);
    assert_eq!(view.unprotected_field("Secret"), Some("secret value"));
    assert_eq!(names(&vault, id), ["Plain", "Secret"], "order kept");
    refused(&mut vault, EditError::FieldNotFound(id), |v| {
        v.set_custom_field_protected(id, "Missing", true)
    });
    refused(&mut vault, EditError::StandardFieldName, |v| {
        v.set_custom_field_protected(id, "Password", false)
    });
    assert_round_trip(&mut vault);
}

#[test]
fn custom_field_text_survives_a_save_in_every_shape() {
    let (mut vault, id) = one_entry();
    let long = "line of a long value\n".repeat(5_000);
    let cases = [
        ("  spaced name  ", "  spaced value  "),
        ("multi", "one\ntwo\n\nthree\n"),
        ("unicode àèìòù € 日本語 🔑", "значение 🔑"),
        ("long", long.as_str()),
        ("tabs", "a\tb"),
        ("empty", ""),
        (
            "less < and & and > and \" and '",
            "<tag attr=\"x\">&amp;</tag>",
        ),
    ];
    for (i, (name, text)) in cases.iter().enumerate() {
        vault.add_custom_field(id, name, text, i % 2 == 0).unwrap();
    }
    let back = assert_round_trip(&mut vault);
    for (name, text) in cases {
        assert_eq!(
            back.entry(id).unwrap().field_secret(name).unwrap().as_str(),
            text,
            "{name:?}"
        );
    }
}

#[test]
fn custom_fields_of_a_vault_opened_from_a_file() {
    let dir = TestDir::new("custom-fields-testdata");
    let path = dir.copy("xc-ref-v40.kdbx");
    let mut file = VaultFile::open(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let vault = file.vault_mut();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let id = vault
        .entries()
        .find(|e| e.title() == "TOTP entry")
        .unwrap()
        .id();
    // written by KeePassXC: one plain, one protected, the TOTP field and an empty one
    let before: Vec<_> = vault
        .entry(id)
        .unwrap()
        .custom_fields()
        .map(|f| (f.name.to_owned(), f.protected))
        .collect();
    assert!(before.contains(&("Custom plain".to_owned(), false)));
    assert!(before.contains(&("Custom secret".to_owned(), true)));
    assert!(before.contains(&("otp".to_owned(), true)));
    vault
        .set_custom_field_protected(id, "Custom plain", true)
        .unwrap();
    vault
        .set_custom_field_value(id, "Custom secret", "changed secret")
        .unwrap();
    vault
        .rename_custom_field(id, "Empty field", "Renamed empty")
        .unwrap();
    vault
        .add_custom_field(id, "Added", "added value", false)
        .unwrap();
    file.save(SaveOptions::default()).unwrap();
    let reopened = Vault::open_path(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let view = reopened.entry(id).unwrap();
    assert_eq!(
        view.field_secret("Custom plain").unwrap().as_str(),
        "plain custom value"
    );
    assert!(
        view.custom_fields()
            .any(|f| f.name == "Custom plain" && f.protected)
    );
    assert_eq!(
        view.field_secret("Custom secret").unwrap().as_str(),
        "changed secret"
    );
    assert_eq!(view.unprotected_field("Renamed empty"), Some(""));
    assert_eq!(view.unprotected_field("Added"), Some("added value"));
    assert!(view.has_totp());
}

// ---- tags -----------------------------------------------------------------------------------

#[test]
fn tags_are_normalized_like_keepassxc() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    assert!(
        vault
            .set_tags(id, &["work", " Beta ", "alpha", "work", "Zed", "10", "9"])
            .unwrap()
    );
    assert_real_change(&vault, id, 0);
    // trimmed, no duplicates, sorted by UTF-16 code unit: digits, capitals, small letters
    assert_eq!(
        vault.entry(id).unwrap().tags(),
        ["10", "9", "Beta", "Zed", "alpha", "work"]
    );
    assert_round_trip(&mut vault);
    assert!(
        !vault
            .set_tags(id, &["work", "Beta", "alpha", "Zed", "9", "10"])
            .unwrap()
    );
    assert!(vault.set_tags(id, &[]).unwrap());
    assert!(vault.entry(id).unwrap().tags().is_empty());
    assert!(!vault.set_tags(id, &[]).unwrap());
}

#[test]
fn tags_are_not_split_or_altered_silently() {
    let (mut vault, id) = one_entry();
    refused(&mut vault, EditError::TagWithSeparator, |v| {
        v.set_tags(id, &["a,b"])
    });
    refused(&mut vault, EditError::TagWithSeparator, |v| {
        v.add_tag(id, "a;b")
    });
    refused(&mut vault, EditError::TagWithSeparator, |v| {
        v.add_tag(id, "a\tb")
    });
    refused(&mut vault, EditError::EmptyTag, |v| v.add_tag(id, " "));
    refused(&mut vault, EditError::EmptyTag, |v| {
        v.set_tags(id, &["ok", ""])
    });
    refused(&mut vault, EditError::InvalidText { field: "tag" }, |v| {
        v.add_tag(id, "bad\u{1}")
    });
    let unknown = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.add_tag(unknown, "x")
    });
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.remove_tag(unknown, "x")
    });
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.set_tags(unknown, &["x"])
    });
}

#[test]
fn add_and_remove_a_tag() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    assert!(vault.add_tag(id, "work").unwrap());
    assert_real_change(&vault, id, 0);
    assert!(vault.add_tag(id, " home ").unwrap());
    assert!(!vault.add_tag(id, "work").unwrap(), "no duplicate");
    assert!(
        !vault.add_tag(id, "home").unwrap(),
        "trimmed before the comparison"
    );
    assert_eq!(vault.entry(id).unwrap().tags(), ["home", "work"]);
    assert_eq!(history_len(&vault, id), 2);
    assert!(vault.remove_tag(id, "home").unwrap());
    assert!(!vault.remove_tag(id, "home").unwrap());
    assert!(!vault.remove_tag(id, "nothing").unwrap());
    assert_eq!(vault.entry(id).unwrap().tags(), ["work"]);
    assert_eq!(history_len(&vault, id), 3);
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().tags(), ["work"]);
}

#[test]
fn tags_are_case_sensitive() {
    let (mut vault, id) = one_entry();
    vault.add_tag(id, "Work").unwrap();
    assert!(vault.add_tag(id, "work").unwrap());
    assert_eq!(vault.entry(id).unwrap().tags(), ["Work", "work"]);
}

#[test]
fn all_tags_of_the_database() {
    let mut vault = new_vault();
    let root = root(&vault);
    let a = vault
        .create_entry(root, &EntryFields::new().title("a"))
        .unwrap();
    let b = vault
        .create_entry(root, &EntryFields::new().title("b"))
        .unwrap();
    let c = vault
        .create_entry(root, &EntryFields::new().title("c"))
        .unwrap();
    assert!(vault.all_tags().is_empty());
    vault.set_tags(a, &["item10", "Beta", "shared"]).unwrap();
    vault.set_tags(b, &["item2", "alpha", "shared"]).unwrap();
    vault.set_tags(c, &["only in the bin"]).unwrap();
    vault.delete_entry(c).unwrap();
    // case insensitive, numbers by value, each tag once, the recycle bin left out
    assert_eq!(
        vault.all_tags(),
        ["alpha", "Beta", "item2", "item10", "shared"]
    );
    vault.restore_entry(c).unwrap();
    assert!(vault.all_tags().contains(&"only in the bin".to_owned()));
}

#[test]
fn tags_of_keepassxc_files_are_read_and_kept() {
    let dir = TestDir::new("tags-testdata");
    let path = dir.copy("xc-ref-v40.kdbx");
    let mut file = VaultFile::open(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let vault = file.vault_mut();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let id = vault
        .entries()
        .find(|e| e.title() == "TOTP entry")
        .unwrap()
        .id();
    assert_eq!(vault.entry(id).unwrap().tags(), ["alpha", "beta", "spike"]);
    assert!(vault.all_tags().contains(&"icon".to_owned()));
    vault.add_tag(id, "gamma").unwrap();
    vault.remove_tag(id, "beta").unwrap();
    file.save(SaveOptions::default()).unwrap();
    let reopened = Vault::open_path(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    assert_eq!(
        reopened.entry(id).unwrap().tags(),
        ["alpha", "gamma", "spike"]
    );
}

// ---- expiry ---------------------------------------------------------------------------------

#[test]
fn set_and_clear_the_expiry() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    let when = Timestamp::from_unix_seconds(1_900_000_000);
    assert!(vault.set_expiry(id, Some(when)).unwrap());
    assert_real_change(&vault, id, 0);
    assert_eq!(vault.entry(id).unwrap().times().expiry, Some(when));
    assert!(!vault.set_expiry(id, Some(when)).unwrap());
    let later = Timestamp::from_unix_seconds(1_950_000_000);
    assert!(vault.set_expiry(id, Some(later)).unwrap());
    assert_eq!(history_len(&vault, id), 2);
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().times().expiry, Some(later));
    // clearing switches `Expires` off; the entry no longer expires
    assert!(vault.set_expiry(id, None).unwrap());
    assert_eq!(vault.entry(id).unwrap().times().expiry, None);
    assert!(!vault.set_expiry(id, None).unwrap());
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().times().expiry, None);
    // the time stays in the file, as in KeePassXC: expiring again at it is a change of the flag
    assert!(vault.set_expiry(id, Some(later)).unwrap());
}

#[test]
fn expired_is_decided_by_the_instant_the_caller_gives() {
    let (mut vault, id) = one_entry();
    let at = Timestamp::from_unix_seconds(1_700_000_000);
    let view = |vault: &Vault| {
        vault
            .entry(id)
            .unwrap()
            .is_expired_at(Timestamp::from_unix_seconds(0))
    };
    assert!(!view(&vault), "no expiry set");
    vault.set_expiry(id, Some(at)).unwrap();
    let entry = vault.entry(id).unwrap();
    assert!(!entry.is_expired_at(Timestamp::from_unix_seconds(at.unix_seconds() - 1)));
    assert!(
        !entry.is_expired_at(at),
        "exactly at the time: not yet, as KeePassXC"
    );
    assert!(entry.is_expired_at(Timestamp::from_unix_seconds(at.unix_seconds() + 1)));
    assert!(
        entry
            .times()
            .is_expired_at(Timestamp::from_unix_seconds(i64::MAX))
    );
    vault.set_expiry(id, None).unwrap();
    assert!(
        !vault
            .entry(id)
            .unwrap()
            .is_expired_at(Timestamp::from_unix_seconds(i64::MAX)),
        "an entry that does not expire is never expired"
    );
}

#[test]
fn expiry_errors() {
    let (mut vault, id) = one_entry();
    refused(&mut vault, EditError::InvalidTimestamp, |v| {
        v.set_expiry(id, Some(Timestamp::from_unix_seconds(i64::MAX)))
    });
    refused(&mut vault, EditError::InvalidTimestamp, |v| {
        v.set_expiry(id, Some(Timestamp::from_unix_seconds(i64::MIN)))
    });
    // year 10000
    refused(&mut vault, EditError::InvalidTimestamp, |v| {
        v.set_expiry(id, Some(Timestamp::from_unix_seconds(253_402_300_800)))
    });
    // year 1 and year 9999 are fine
    vault
        .set_expiry(id, Some(Timestamp::from_unix_seconds(-62_135_596_800)))
        .unwrap();
    vault
        .set_expiry(id, Some(Timestamp::from_unix_seconds(253_402_300_799)))
        .unwrap();
    assert_round_trip(&mut vault);
    let unknown = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.set_expiry(unknown, None)
    });
}

#[test]
fn expiry_before_the_epoch_survives_a_save() {
    let (mut vault, id) = one_entry();
    let when = Timestamp::from_unix_seconds(-1_000_000_000);
    vault.set_expiry(id, Some(when)).unwrap();
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().times().expiry, Some(when));
}

// ---- notes ----------------------------------------------------------------------------------

#[test]
fn notes_with_line_breaks_and_long_text() {
    let (mut vault, id) = one_entry();
    let long = format!(
        "{}\n",
        "a long line of notes with some words in it ".repeat(40)
    )
    .repeat(300);
    assert!(long.len() > 500_000);
    for notes in [
        "one\ntwo",
        "one\n\n\ntwo\n",
        "\nleading and trailing\n",
        "tab\tinside\n\tindented",
        "unicode àèìòù\n€ 日本語\n🔑",
        long.as_str(),
    ] {
        vault
            .update_entry(id, &EntryFields::new().notes(notes))
            .unwrap();
        let back = assert_round_trip(&mut vault);
        assert_eq!(back.entry(id).unwrap().notes(), notes);
    }
}

#[test]
fn notes_with_windows_line_breaks_are_stored_as_given() {
    // XML readers turn "\r\n" into "\n"; a note typed on Windows may hold either. Whatever the
    // file does, the vault must read back what the save wrote (the save verifies it).
    let (mut vault, id) = one_entry();
    for notes in ["one\r\ntwo", "one\rtwo", "a\r\nb\nc\rd\r\n"] {
        vault
            .update_entry(id, &EntryFields::new().notes(notes))
            .unwrap();
        let mut file = Vec::new();
        vault.save_to(&mut file).unwrap();
        let back = Vault::open(&file, password(PW)).unwrap();
        assert_eq!(back.entry(id).unwrap().notes(), notes, "{notes:?}");
        assert!(same_content(&vault, &back));
    }
}

// ---- icons ----------------------------------------------------------------------------------

#[test]
fn standard_icons_of_entries_and_groups() {
    let (mut vault, id) = one_entry();
    let group = vault.create_group(root(&vault), "g").unwrap();
    age_entry(&mut vault, id, 1_000);
    saved(&mut vault);
    assert_eq!(vault.entry(id).unwrap().icon(), Some(IconRef::Standard(0)));
    assert!(vault.set_entry_icon(id, IconRef::Standard(7)).unwrap());
    assert_real_change(&vault, id, 0);
    assert_eq!(vault.entry(id).unwrap().icon(), Some(IconRef::Standard(7)));
    assert!(!vault.set_entry_icon(id, IconRef::Standard(7)).unwrap());
    assert_eq!(history_len(&vault, id), 1);
    assert_eq!(
        vault.entry(id).unwrap().history().last().unwrap().icon(),
        Some(IconRef::Standard(0)),
        "the history keeps the icon it had"
    );
    // a group: no history, the group's times
    saved(&mut vault);
    assert_eq!(
        vault.group(group).unwrap().icon(),
        Some(IconRef::Standard(48))
    );
    assert!(vault.set_group_icon(group, IconRef::Standard(0)).unwrap());
    assert!(vault.has_unsaved_changes());
    assert!(!vault.set_group_icon(group, IconRef::Standard(0)).unwrap());
    assert_eq!(
        vault.group(group).unwrap().icon(),
        Some(IconRef::Standard(0))
    );
    // the last standard icon is 68; a number outside the set is refused
    vault
        .set_entry_icon(id, IconRef::Standard(STANDARD_ICON_COUNT - 1))
        .unwrap();
    refused(&mut vault, EditError::InvalidStandardIcon(69), |v| {
        v.set_entry_icon(id, IconRef::Standard(69))
    });
    refused(
        &mut vault,
        EditError::InvalidStandardIcon(usize::MAX),
        |v| v.set_group_icon(group, IconRef::Standard(usize::MAX)),
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().icon(), Some(IconRef::Standard(68)));
    assert_eq!(
        back.group(group).unwrap().icon(),
        Some(IconRef::Standard(0))
    );
}

#[test]
fn icon_errors() {
    let (mut vault, id) = one_entry();
    let group = root(&vault);
    let missing = CustomIconId::from_bytes([7; 16]);
    refused(&mut vault, EditError::IconNotFound(missing), |v| {
        v.set_entry_icon(id, IconRef::Custom(missing))
    });
    refused(&mut vault, EditError::IconNotFound(missing), |v| {
        v.set_group_icon(group, IconRef::Custom(missing))
    });
    refused(&mut vault, EditError::IconNotFound(missing), |v| {
        v.delete_custom_icon(missing)
    });
    let unknown = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(unknown), |v| {
        v.set_entry_icon(unknown, IconRef::Standard(1))
    });
    let unknown_group = GroupId::from_bytes([9; 16]);
    refused(&mut vault, EditError::GroupNotFound(unknown_group), |v| {
        v.set_group_icon(unknown_group, IconRef::Standard(1))
    });
    refused(&mut vault, EditError::InvalidIconData, |v| {
        v.add_custom_icon(&[], None)
    });
    refused(&mut vault, EditError::InvalidIconData, |v| {
        v.add_custom_icon(b"GIF89a not a png", None)
    });
    refused(&mut vault, EditError::InvalidIconData, |v| {
        v.add_custom_icon(&PNG[..7], None)
    });
    refused(
        &mut vault,
        EditError::InvalidText { field: "icon name" },
        |v| v.add_custom_icon(&png(1), Some("bad\u{1}")),
    );
    assert_eq!(vault.custom_icons().count(), 0);
    assert_eq!(vault.custom_icon_usage(missing), None);
    assert!(vault.custom_icon(missing).is_none());
}

#[test]
fn custom_icons_are_stored_as_given_and_reused() {
    let (mut vault, _) = one_entry();
    saved(&mut vault);
    let image = png(1);
    let first = vault.add_custom_icon(&image, Some("first.png")).unwrap();
    assert!(vault.has_unsaved_changes());
    saved(&mut vault);
    // the same bytes: the same icon, nothing changes
    let again = vault.add_custom_icon(&image, Some("other name")).unwrap();
    assert_eq!(again, first);
    assert!(!vault.has_unsaved_changes());
    let second = vault.add_custom_icon(&png(2), None).unwrap();
    assert_ne!(second, first);
    let icons: Vec<_> = vault.custom_icons().collect();
    assert_eq!(icons.len(), 2);
    assert_eq!(icons[0].id(), first);
    assert_eq!(
        icons[0].name(),
        Some("first.png"),
        "the name of the first add stays"
    );
    assert_eq!(icons[0].data(), image.as_slice(), "byte for byte");
    assert_eq!(icons[1].id(), second);
    assert_eq!(icons[1].name(), None);
    assert!(icons[1].modified().unwrap().unix_seconds() >= now_seconds() - 5);
    assert_eq!(vault.custom_icon(first).unwrap().data(), image.as_slice());
    // a big image is fine up to 256 KB (step 1.12): the core does not look inside
    let mut big = png(3);
    big.extend(std::iter::repeat_n(0xAB, MAX_CUSTOM_ICON_BYTES - big.len()));
    assert_eq!(
        big.len(),
        MAX_CUSTOM_ICON_BYTES,
        "exactly at the ceiling is fine"
    );
    let third = vault.add_custom_icon(&big, None).unwrap();
    let back = assert_round_trip(&mut vault);
    let ids: Vec<_> = back.custom_icons().map(|icon| icon.id()).collect();
    assert_eq!(ids, [first, second, third], "order kept");
    assert_eq!(back.custom_icon(third).unwrap().data(), big.as_slice());
    assert_eq!(back.custom_icon(first).unwrap().name(), Some("first.png"));
}

#[test]
fn assign_custom_icons_to_entries_and_groups() {
    let (mut vault, id) = one_entry();
    let group = vault.create_group(root(&vault), "g").unwrap();
    let icon = vault.add_custom_icon(&png(1), None).unwrap();
    saved(&mut vault);
    assert!(vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap());
    assert_real_change(&vault, id, 0);
    assert!(!vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap());
    assert!(vault.set_group_icon(group, IconRef::Custom(icon)).unwrap());
    assert_eq!(vault.entry(id).unwrap().icon(), Some(IconRef::Custom(icon)));
    assert_eq!(
        vault.group(group).unwrap().icon(),
        Some(IconRef::Custom(icon))
    );
    assert_eq!(
        vault.custom_icon_usage(icon),
        Some(IconUsage {
            entries: 1,
            groups: 1
        })
    );
    // the standard icon can be put back
    assert!(vault.set_entry_icon(id, IconRef::Standard(3)).unwrap());
    assert_eq!(
        vault.custom_icon_usage(icon),
        Some(IconUsage {
            entries: 0,
            groups: 1
        })
    );
    vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap();
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().icon(), Some(IconRef::Custom(icon)));
    assert_eq!(
        back.group(group).unwrap().icon(),
        Some(IconRef::Custom(icon))
    );
    assert_eq!(back.custom_icon_usage(icon).unwrap().entries, 1);
}

#[test]
fn deleting_a_custom_icon_puts_the_standard_one_back() {
    let (mut vault, id) = one_entry();
    let other = vault
        .create_entry(root(&vault), &EntryFields::new().title("o"))
        .unwrap();
    let group = vault.create_group(root(&vault), "g").unwrap();
    let icon = vault.add_custom_icon(&png(1), None).unwrap();
    let keep = vault.add_custom_icon(&png(2), None).unwrap();
    vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap();
    vault.set_entry_icon(other, IconRef::Custom(keep)).unwrap();
    vault.set_group_icon(group, IconRef::Custom(icon)).unwrap();
    // a later edit moves the custom-icon state of `id` into its history
    vault
        .update_entry(id, &EntryFields::new().notes("edited"))
        .unwrap();
    vault.set_entry_icon(id, IconRef::Standard(5)).unwrap();
    vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap();
    age_entry(&mut vault, id, 1_000);
    let history_before = history_len(&vault, id);
    let history_times: Vec<_> = vault
        .entry(id)
        .unwrap()
        .history()
        .map(|v| v.times())
        .collect();
    saved(&mut vault);

    vault.delete_custom_icon(icon).unwrap();
    assert!(vault.has_unsaved_changes());
    assert!(vault.custom_icon(icon).is_none());
    assert_eq!(vault.custom_icons().count(), 1);
    // entries go to icon 0, groups to 48; their times are "now"; no history version
    assert_eq!(vault.entry(id).unwrap().icon(), Some(IconRef::Standard(0)));
    assert!(modified(&vault, id) >= now_seconds() - 5);
    assert_eq!(history_len(&vault, id), history_before);
    assert_eq!(
        vault.group(group).unwrap().icon(),
        Some(IconRef::Standard(48))
    );
    // the versions that used it get icon 0, their times are not touched
    let versions: Vec<_> = vault.entry(id).unwrap().history().collect();
    assert!(
        versions
            .iter()
            .all(|v| v.icon() != Some(IconRef::Custom(icon)))
    );
    assert_eq!(
        versions.iter().map(|v| v.times()).collect::<Vec<_>>(),
        history_times
    );
    // the other icon and its user are not touched
    assert_eq!(
        vault.entry(other).unwrap().icon(),
        Some(IconRef::Custom(keep))
    );
    // recorded as deleted, as KeePassXC does
    assert!(vault.db.deleted_objects.contains_key(&uuid_of(icon)));
    let back = assert_round_trip(&mut vault);
    assert!(back.custom_icon(icon).is_none());
    assert_eq!(back.entry(id).unwrap().icon(), Some(IconRef::Standard(0)));
    assert_eq!(back.custom_icon(keep).unwrap().data(), png(2).as_slice());
}

fn uuid_of(icon: CustomIconId) -> uuid::Uuid {
    uuid::Uuid::from_bytes(*icon.as_bytes())
}

#[test]
fn custom_icons_of_a_keepassxc_file() {
    let dir = TestDir::new("icons-testdata");
    let path = dir.copy("xc-ref-v40.kdbx");
    let mut file = VaultFile::open(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let vault = file.vault_mut();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let user = vault
        .entries()
        .find(|e| e.title() == "Custom icon entry")
        .unwrap()
        .id();
    let Some(IconRef::Custom(icon)) = vault.entry(user).unwrap().icon() else {
        panic!("the entry has a custom icon");
    };
    assert_eq!(vault.custom_icon_usage(icon).unwrap().entries, 1);
    assert_eq!(
        vault.custom_icon(icon).unwrap().data()[..4],
        [0x89, b'P', b'N', b'G']
    );
    // the same image added again is that icon
    let data = vault.custom_icon(icon).unwrap().data().to_vec();
    assert_eq!(vault.add_custom_icon(&data, None).unwrap(), icon);
    let other = vault.add_custom_icon(&png(9), Some("new.png")).unwrap();
    vault
        .set_group_icon(vault.root().id(), IconRef::Custom(other))
        .unwrap();
    vault.delete_custom_icon(icon).unwrap();
    file.save(SaveOptions::default()).unwrap();
    let back = Vault::open_path(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    assert_eq!(back.entry(user).unwrap().icon(), Some(IconRef::Standard(0)));
    assert_eq!(back.root().icon(), Some(IconRef::Custom(other)));
    assert_eq!(back.custom_icons().count(), 1);
}

// ---- database settings ----------------------------------------------------------------------

fn meta_seconds(time: Option<chrono::NaiveDateTime>) -> i64 {
    time.unwrap().and_utc().timestamp()
}

#[test]
fn name_description_and_default_username() {
    let mut vault = new_vault();
    // times of the creation, put far back to see the update
    let long_ago = super::edit_tests::time(1_000);
    vault.db.meta.database_name_changed = Some(long_ago);
    vault.db.meta.database_description_changed = Some(long_ago);
    vault.db.meta.default_username_changed = Some(long_ago);
    vault.db.meta.settings_changed = Some(long_ago);
    saved(&mut vault);

    assert!(vault.set_name("Family").unwrap());
    assert_eq!(vault.metadata().name(), Some("Family"));
    assert!(meta_seconds(vault.db.meta.database_name_changed) >= now_seconds() - 5);
    assert!(meta_seconds(vault.db.meta.settings_changed) >= now_seconds() - 5);
    assert_eq!(
        meta_seconds(vault.db.meta.database_description_changed),
        1_000
    );
    assert!(vault.has_unsaved_changes());
    assert!(!vault.set_name("Family").unwrap());

    saved(&mut vault);
    vault.db.meta.settings_changed = Some(long_ago);
    assert!(vault.set_description("All the family's logins").unwrap());
    assert_eq!(
        vault.metadata().description(),
        Some("All the family's logins")
    );
    assert!(meta_seconds(vault.db.meta.database_description_changed) >= now_seconds() - 5);
    assert_eq!(meta_seconds(vault.db.meta.default_username_changed), 1_000);
    assert!(meta_seconds(vault.db.meta.settings_changed) >= now_seconds() - 5);

    assert!(vault.set_default_username("alice").unwrap());
    assert_eq!(vault.metadata().default_username(), Some("alice"));
    assert!(meta_seconds(vault.db.meta.default_username_changed) >= now_seconds() - 5);
    assert!(!vault.set_default_username("alice").unwrap());
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.metadata().name(), Some("Family"));
    assert_eq!(back.metadata().default_username(), Some("alice"));
}

#[test]
fn clearing_the_texts_of_the_database() {
    let mut vault = new_vault();
    vault.set_description("something").unwrap();
    vault.set_default_username("alice").unwrap();
    saved(&mut vault);
    assert!(vault.set_description("").unwrap());
    assert!(vault.set_default_username("").unwrap());
    assert!(vault.set_name("").unwrap());
    assert!(!vault.set_description("").unwrap());
    assert_eq!(vault.metadata().description(), None);
    // a text of only white space is what an empty element reads as: stored as nothing
    assert!(!vault.set_name("  \n").unwrap());
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.metadata().name(), None);
    assert_eq!(back.metadata().default_username(), None);
}

#[test]
fn database_texts_are_checked_for_characters_a_file_cannot_hold() {
    let mut vault = new_vault();
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "database name",
        },
        |v| v.set_name("bad\u{1}name"),
    );
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "database description",
        },
        |v| v.set_description("bad\u{1b}"),
    );
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "default user name",
        },
        |v| v.set_default_username("\u{fffe}"),
    );
    // tabs, new lines and every other legal character are fine
    vault
        .set_description("line one\nline two\ttabbed àèìòù 🔑")
        .unwrap();
    assert_round_trip(&mut vault);
}

#[test]
fn recycle_bin_setting() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    assert!(vault.metadata().recycle_bin_enabled());
    assert!(!vault.set_recycle_bin_enabled(true));
    assert!(!vault.has_unsaved_changes());
    assert!(vault.set_recycle_bin_enabled(false));
    assert!(!vault.metadata().recycle_bin_enabled());
    assert!(vault.has_unsaved_changes());
    // with the bin off, deleting is for good
    assert_eq!(vault.delete_entry(id).unwrap(), Deletion::Permanent);
    assert!(vault.entry(id).is_none());
    assert!(vault.metadata().recycle_bin().is_none());
    let back = assert_round_trip(&mut vault);
    assert!(!back.metadata().recycle_bin_enabled());
    // on again: the first deletion makes the bin
    assert!(vault.set_recycle_bin_enabled(true));
    let other = vault
        .create_entry(root(&vault), &EntryFields::new().title("o"))
        .unwrap();
    assert_eq!(vault.delete_entry(other).unwrap(), Deletion::Recycled);
    assert!(vault.metadata().recycle_bin().is_some());
    // off again with the bin in place: it stays, with what is in it, and is not emptied
    assert!(vault.set_recycle_bin_enabled(false));
    assert!(vault.metadata().recycle_bin().is_some());
    assert!(vault.entry(other).is_some());
    assert_eq!(vault.empty_recycle_bin().unwrap(), Removed::default());
    assert!(vault.set_recycle_bin_enabled(true));
    assert_eq!(vault.empty_recycle_bin().unwrap().entries, 1);
    assert_round_trip(&mut vault);
}

#[test]
fn history_limits_validation_and_representation() {
    let mut vault = new_vault();
    assert_eq!(vault.metadata().history_max_items(), Some(10));
    assert_eq!(vault.metadata().history_max_size(), Some(6 * 1024 * 1024));
    assert!(!vault.set_history_max_items(Some(10)).unwrap());
    assert!(!vault.set_history_max_size(Some(6 * 1024 * 1024)).unwrap());
    assert!(vault.set_history_max_items(Some(25)).unwrap());
    assert!(vault.set_history_max_size(Some(1_000_000)).unwrap());
    assert_eq!(vault.metadata().history_max_items(), Some(25));
    assert_eq!(vault.metadata().history_max_size(), Some(1_000_000));
    // "no limit" is -1 in the file
    assert!(vault.set_history_max_items(None).unwrap());
    assert!(vault.set_history_max_size(None).unwrap());
    assert!(!vault.set_history_max_items(None).unwrap());
    assert_eq!(vault.db.meta.history_max_items, Some(-1));
    assert_eq!(vault.db.meta.history_max_size, Some(-1));
    assert_eq!(vault.metadata().history_max_items(), None);
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.metadata().history_max_items(), None);
    assert_eq!(back.metadata().history_max_size(), None);
    // zero keeps no history; i32::MAX is the largest number KeePassXC stores
    assert!(vault.set_history_max_items(Some(0)).unwrap());
    assert!(
        vault
            .set_history_max_items(Some(i32::MAX as usize))
            .unwrap()
    );
    assert!(vault.set_history_max_size(Some(i32::MAX as usize)).unwrap());
    let too_big = i32::MAX as usize + 1;
    refused(
        &mut vault,
        EditError::ValueOutOfRange {
            what: "history item limit",
        },
        |v| v.set_history_max_items(Some(too_big)),
    );
    refused(
        &mut vault,
        EditError::ValueOutOfRange {
            what: "history size limit",
        },
        |v| v.set_history_max_size(Some(usize::MAX)),
    );
    assert_round_trip(&mut vault);
}

#[test]
fn a_file_without_history_limits_counts_as_the_defaults() {
    let mut vault = new_vault();
    vault.db.meta.history_max_items = None;
    vault.db.meta.history_max_size = None;
    saved(&mut vault);
    assert!(!vault.set_history_max_items(Some(10)).unwrap());
    assert!(!vault.set_history_max_size(Some(6 * 1024 * 1024)).unwrap());
    assert!(!vault.has_unsaved_changes());
    assert!(vault.set_history_max_items(Some(3)).unwrap());
}

#[test]
fn lowering_a_history_limit_trims_every_entry() {
    let mut vault = new_vault();
    let a = vault
        .create_entry(root(&vault), &EntryFields::new().title("a").password("p"))
        .unwrap();
    let b = vault
        .create_entry(root(&vault), &EntryFields::new().title("b").password("p"))
        .unwrap();
    for i in 0..6 {
        for id in [a, b] {
            vault
                .update_entry(id, &EntryFields::new().password(&format!("p{i}")))
                .unwrap();
        }
    }
    assert_eq!(history_len(&vault, a), 6);
    assert!(vault.set_history_max_items(Some(2)).unwrap());
    assert_eq!(history_len(&vault, a), 2);
    assert_eq!(history_len(&vault, b), 2);
    // the newest versions are the ones kept
    let kept: Vec<_> = vault
        .entry(a)
        .unwrap()
        .history()
        .map(|v| v.password().unwrap().as_str().to_owned())
        .collect();
    assert_eq!(kept, ["p3", "p4"]);
    // raising it brings nothing back, and later edits fit the new limit
    assert!(vault.set_history_max_items(Some(5)).unwrap());
    assert_eq!(history_len(&vault, a), 2);
    // the size limit: each version counts its fields (here a few dozen bytes), so 1 byte keeps
    // none of them
    assert!(vault.set_history_max_size(Some(1)).unwrap());
    assert_eq!(history_len(&vault, a), 0);
    assert_eq!(history_len(&vault, b), 0);
    assert_round_trip(&mut vault);
}

#[test]
fn settings_of_a_keepassxc_file() {
    let dir = TestDir::new("settings-testdata");
    let path = dir.copy("xc-ref-v40.kdbx");
    let mut file = VaultFile::open(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    let vault = file.vault_mut();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    assert_eq!(vault.metadata().name(), Some("Aegis KDBX spike reference"));
    assert_eq!(vault.metadata().default_username(), Some("spike-user"));
    vault.set_name("Renamed").unwrap();
    vault.set_description("").unwrap();
    vault.set_recycle_bin_enabled(false);
    vault.set_history_max_items(None).unwrap();
    file.save(SaveOptions::default()).unwrap();
    let back = Vault::open_path(&path, credentials_for("xc-ref-v40.kdbx")).unwrap();
    assert_eq!(back.metadata().name(), Some("Renamed"));
    assert_eq!(back.metadata().description(), None);
    assert_eq!(back.metadata().default_username(), Some("spike-user"));
    assert!(!back.metadata().recycle_bin_enabled());
    assert_eq!(back.metadata().history_max_items(), None);
    assert_eq!(back.metadata().history_max_size(), Some(6_291_456));
}

// ---- stable order in the file (decision D41) ------------------------------------------------

/// The decrypted XML a vault writes, without the credentials' help beyond the test password.
fn xml_of(vault: &mut Vault) -> String {
    let mut file = Vec::new();
    vault.save_to(&mut file).unwrap();
    xml_of_bytes(&file)
}

fn xml_of_bytes(file: &[u8]) -> String {
    let key = keepass::DatabaseKey::new().with_password(PW);
    String::from_utf8(keepass::Database::get_xml(&mut &file[..], key).unwrap()).unwrap()
}

#[test]
fn saving_twice_writes_the_same_xml() {
    let mut vault = new_vault();
    // nothing protected: protected values are encrypted with a new random key at every save
    vault.db.meta.memory_protection = Some(MemoryProtection {
        protect_title: false,
        protect_username: false,
        protect_password: false,
        protect_url: false,
        protect_notes: false,
    });
    let item = |text: &str| CustomDataItem {
        value: Some(CustomDataValue::String(text.to_owned())),
        last_modification_time: Some(super::edit_tests::time(1_000)),
    };
    let keys: Vec<String> = (0..14).map(|i| format!("key {:02}", 13 - i)).collect();
    for key in &keys {
        vault.db.meta.custom_data.insert(key.clone(), item("meta"));
    }
    let group = vault.create_group(root(&vault), "group").unwrap();
    {
        let mut group = vault.db.group_mut(group.to_kp()).unwrap();
        for key in &keys {
            group.custom_data.insert(key.clone(), item("group"));
        }
    }
    let mut entries = Vec::new();
    for n in 0..6 {
        let entry = vault
            .create_entry(
                group,
                &EntryFields::new().title(&format!("e{n}")).password("p"),
            )
            .unwrap();
        {
            let mut e = vault.db.entry_mut(entry.to_kp()).unwrap();
            for key in &keys {
                e.custom_data.insert(key.clone(), item("entry"));
            }
        }
        for field in 0..8 {
            vault
                .add_custom_field(entry, &format!("field {}", 7 - field), "v", false)
                .unwrap();
        }
        vault.add_tag(entry, "t").unwrap();
        entries.push(entry);
    }
    // many custom icons, assigned to some
    let icons: Vec<_> = (0..14)
        .map(|n| vault.add_custom_icon(&png(n), None).unwrap())
        .collect();
    vault
        .set_entry_icon(entries[0], IconRef::Custom(icons[5]))
        .unwrap();
    vault
        .set_group_icon(group, IconRef::Custom(icons[9]))
        .unwrap();
    // many deleted objects
    for entry in &entries[1..] {
        vault.set_recycle_bin_enabled(false);
        vault.delete_entry(*entry).unwrap();
    }
    vault.delete_custom_icon(icons[2]).unwrap();
    vault.delete_custom_icon(icons[11]).unwrap();
    assert!(vault.db.deleted_objects.len() >= 7);

    let first = xml_of(&mut vault);
    // the same vault, saved again; and databases read back from files, which is where a map with
    // a random order gives every one its own
    assert_eq!(xml_of(&mut vault), first, "same vault");
    let mut file = Vec::new();
    vault.save_to(&mut file).unwrap();
    let mut current = Vault::open(&file, password(PW)).unwrap();
    for round in 0..4 {
        let xml = xml_of(&mut current);
        assert_eq!(xml, first, "round {round}: reopened and saved again");
        let mut file = Vec::new();
        current.save_to(&mut file).unwrap();
        current = Vault::open(&file, password(PW)).unwrap();
    }
    // the order is the order things were added in, not just a stable one
    let key_order: Vec<&str> = first
        .split("<Key>")
        .skip(1)
        .map(|part| part.split("</Key>").next().unwrap())
        .filter(|key| key.starts_with("key "))
        .collect();
    assert_eq!(
        &key_order[..14],
        keys.iter().map(String::as_str).collect::<Vec<_>>()
    );
    let icon_count = first.matches("<Icon>").count();
    assert_eq!(icon_count, 12);
}

#[test]
fn files_of_keepassxc_are_saved_in_a_stable_order() {
    // a database KeePassXC wrote keeps all its keys (fields, custom data), and Aegis writes them
    // in the same order every time it reads and writes the file again (it puts a group's
    // subgroups before its entries, where KeePassXC puts the entries first)
    let original = std::fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    let keys_of = |file: &[u8]| -> Vec<String> {
        let key = keepass::DatabaseKey::new().with_password("spike-ref-pw");
        let xml =
            String::from_utf8(keepass::Database::get_xml(&mut &file[..], key).unwrap()).unwrap();
        xml.split("<Key>")
            .skip(1)
            .map(|part| part.split("</Key>").next().unwrap().to_owned())
            .collect()
    };
    let mut original_keys = keys_of(&original);
    original_keys.sort();
    let mut vault = Vault::open(&original, credentials_for("xc-ref-v40.kdbx")).unwrap();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let mut first: Option<Vec<String>> = None;
    for _ in 0..3 {
        let mut file = Vec::new();
        vault.save_to(&mut file).unwrap();
        let keys = keys_of(&file);
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(sorted, original_keys, "nothing lost, nothing added");
        assert_eq!(
            first.get_or_insert_with(|| keys.clone()),
            &keys,
            "same order"
        );
        vault = Vault::open(&file, credentials_for("xc-ref-v40.kdbx")).unwrap();
    }
}

// ---- search limits (the tests of the search module are in `search/tests.rs`) ------------------

#[test]
fn views_report_searching_and_protection() {
    let mut vault = new_vault();
    let root_id = root(&vault);
    assert!(vault.root().searching_enabled());
    let child = vault.create_group(root_id, "child").unwrap();
    assert!(vault.group(child).unwrap().searching_enabled());
    vault
        .db
        .group_mut(root_id.to_kp())
        .unwrap()
        .enable_searching = Some(false);
    assert!(!vault.root().searching_enabled());
    assert!(
        !vault.group(child).unwrap().searching_enabled(),
        "inherited from the parent"
    );
    vault.db.group_mut(child.to_kp()).unwrap().enable_searching = Some(true);
    assert!(
        vault.group(child).unwrap().searching_enabled(),
        "its own setting wins"
    );
    let entry = vault
        .create_entry(child, &EntryFields::new().title("t").notes("n"))
        .unwrap();
    let view = vault.entry(entry).unwrap();
    // by default only the password is protected
    assert!(!view.title_protected() && !view.username_protected());
    assert!(!view.url_protected() && !view.notes_protected());
    vault.db.meta.memory_protection = Some(MemoryProtection {
        protect_title: true,
        protect_username: true,
        protect_password: true,
        protect_url: true,
        protect_notes: true,
    });
    let second = vault
        .create_entry(
            child,
            &EntryFields::new()
                .title("t2")
                .username("u")
                .url("x")
                .notes("n"),
        )
        .unwrap();
    let view = vault.entry(second).unwrap();
    assert!(view.title_protected() && view.username_protected());
    assert!(view.url_protected() && view.notes_protected());
    // the text is still returned (decision D40)
    assert_eq!(
        (view.title(), view.username(), view.url(), view.notes()),
        ("t2", "u", "x", "n")
    );
}

// ---- round trips on the databases of `testdata/` -------------------------------------------

/// Applies one change of every kind of step 1.5 to the first entry and to the root group of the
/// databases in `testdata/` (the smaller ones, whatever wrote them), saves, reopens, and checks
/// that the reopened database is the one in memory and holds the changes.
#[test]
fn round_trip_of_step_15_changes_on_the_testdata_databases() {
    for name in [
        "aegis-unknown.kdbx",
        "small-aes.kdbx",
        "small-keyfile.kdbx",
        "xc-ref-aes.kdbx",
        "xc-ref-argon2.kdbx",
        "xc-ref-shared.kdbx",
    ] {
        let dir = TestDir::new("step15-testdata");
        let path = dir.copy(name);
        let mut file = VaultFile::open(&path, credentials_for(name)).unwrap();
        let vault = file.vault_mut();
        vault.set_crypto_settings(&fast_settings()).unwrap();
        let id = vault.entries().next().unwrap().id();
        let tags_before: Vec<String> = vault
            .entry(id)
            .unwrap()
            .tags()
            .into_iter()
            .map(str::to_owned)
            .collect();
        vault
            .add_custom_field(id, "Step 1.5 plain", "plain\nvalue", false)
            .unwrap();
        vault
            .add_custom_field(id, "Step 1.5 secret", "secret value", true)
            .unwrap();
        vault
            .set_custom_field_protected(id, "Step 1.5 plain", true)
            .unwrap();
        vault.add_tag(id, "step-1.5").unwrap();
        vault
            .set_expiry(id, Some(Timestamp::from_unix_seconds(1_900_000_000)))
            .unwrap();
        vault
            .update_entry(id, &EntryFields::new().notes("line one\r\nline two\n"))
            .unwrap();
        let icon = vault.add_custom_icon(&png(5), Some("step15.png")).unwrap();
        vault.set_entry_icon(id, IconRef::Custom(icon)).unwrap();
        let root = vault.root().id();
        vault.set_group_icon(root, IconRef::Standard(12)).unwrap();
        vault.set_description("step 1.5").unwrap();
        vault.set_history_max_items(Some(5)).unwrap();
        file.save(SaveOptions::default()).unwrap();
        let back = Vault::open_path(&path, credentials_for(name)).unwrap();
        assert!(
            same_content(file.vault(), &back),
            "{name}: the reopened database differs from the one in memory"
        );
        let view = back.entry(id).unwrap();
        assert_eq!(
            view.field_secret("Step 1.5 plain").unwrap().as_str(),
            "plain\nvalue"
        );
        assert!(
            view.custom_fields()
                .any(|f| f.name == "Step 1.5 plain" && f.protected)
        );
        assert!(view.tags().contains(&"step-1.5"));
        assert!(
            tags_before
                .iter()
                .all(|tag| view.tags().contains(&tag.as_str()))
        );
        assert_eq!(view.notes(), "line one\r\nline two\n");
        assert_eq!(view.icon(), Some(IconRef::Custom(icon)));
        assert_eq!(back.root().icon(), Some(IconRef::Standard(12)));
        assert_eq!(back.metadata().history_max_items(), Some(5));
    }
}

/// Step 6.20 (D137): the database's custom data items, by key. Aegis keeps the group for entries
/// saved from the browser there; the items of other programs stay as they are.
#[test]
fn database_custom_data_is_set_read_removed_and_kept_by_a_round_trip() {
    let mut vault = new_vault();
    vault.db.meta.custom_data.insert(
        "KPXC_OTHER".to_owned(),
        CustomDataItem {
            value: Some(CustomDataValue::String("x".to_owned())),
            last_modification_time: None,
        },
    );
    assert_eq!(vault.metadata().custom_data("AEGIS_X"), None);
    assert!(vault.set_custom_data("AEGIS_X", Some("v1")).unwrap());
    assert!(!vault.set_custom_data("AEGIS_X", Some("v1")).unwrap());
    assert_eq!(vault.metadata().custom_data("AEGIS_X"), Some("v1"));
    assert!(
        vault.db.meta.custom_data["AEGIS_X"]
            .last_modification_time
            .is_some()
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.metadata().custom_data("AEGIS_X"), Some("v1"));
    assert_eq!(back.metadata().custom_data("KPXC_OTHER"), Some("x"));

    assert!(vault.set_custom_data("AEGIS_X", Some("v2")).unwrap());
    assert_eq!(vault.metadata().custom_data("AEGIS_X"), Some("v2"));
    assert!(vault.set_custom_data("AEGIS_X", None).unwrap());
    assert!(!vault.set_custom_data("AEGIS_X", None).unwrap());
    assert_eq!(vault.metadata().custom_data("AEGIS_X"), None);
    assert_eq!(vault.metadata().custom_data("KPXC_OTHER"), Some("x"));

    // a binary item is not text
    vault.db.meta.custom_data.insert(
        "BIN".to_owned(),
        CustomDataItem {
            value: Some(CustomDataValue::Binary(vec![1, 2])),
            last_modification_time: None,
        },
    );
    assert_eq!(vault.metadata().custom_data("BIN"), None);
    assert!(vault.set_custom_data("", Some("v")).is_err());
    assert!(vault.set_custom_data("K", Some("\u{1}")).is_err());
}

#[test]
fn custom_data_base64_looking_strings_survive_verified_save() {
    let dir = TestDir::new("custom-data-b64");
    let path = dir.0.join("db.kdbx");
    let vault = new_vault();
    let mut file = VaultFile::new(vault, &path);
    let cases = [
        ("K_TRUE", "true"),
        ("K_AUTO", "auto"),
        ("K_NONE", "none"),
        ("K_DARK", "dark"),
        ("K_TEST", "test"),
        ("K_NUM", "1234"),
        ("K_EMPTY", ""),
        ("K_B64", "AQIDBAU="),
    ];
    for (k, v) in cases {
        assert!(file.vault_mut().set_custom_data(k, Some(v)).unwrap());
    }
    let options = SaveOptions::default();
    assert!(options.verify);
    file.save(options)
        .expect("verified save must succeed for base64-shaped custom data strings");

    let reopened = VaultFile::open(&path, password(PW)).unwrap();
    for (k, v) in cases {
        assert_eq!(
            reopened.vault().metadata().custom_data(k),
            Some(v),
            "key {k}"
        );
    }
}
