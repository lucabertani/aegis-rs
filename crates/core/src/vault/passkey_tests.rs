//! Tests of the passkey fields of an entry (step 7.1): what is written, what is read (also in
//! the older forms of KeePassXC), round trips through a saved file, and a relying party that
//! accepts what a stored passkey signs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::edit_tests::{new_vault, reopen, root};
use super::*;
use crate::passkey::{
    self, AuthenticatorOptions, PasskeyKey, client_data_hash,
    tests::{RFC6979_PEM, rfc6979_key, rp},
};

const RP: &str = "example.com";

fn new_passkey<'a>(key: &'a PasskeyKey, id: &'a [u8]) -> NewPasskey<'a> {
    NewPasskey {
        relying_party: RP,
        username: "alice@example.com",
        credential_id: id,
        user_handle: b"user-handle-0001",
        key,
    }
}

/// (name, value, protected) of the passkey fields of an entry, in the entry's order.
fn passkey_fields(view: &EntryView<'_>) -> Vec<(String, String, bool)> {
    view.custom_fields()
        .filter(|f| f.name.starts_with("KPEX_PASSKEY") || f.name == "KPXC_PASSKEY_USERNAME")
        .map(|f| {
            let text = if f.protected {
                view.field_secret(f.name).unwrap().as_str().to_owned()
            } else {
                view.unprotected_field(f.name).unwrap().to_owned()
            };
            (f.name.to_owned(), text, f.protected)
        })
        .collect()
}

fn expected_fields(id: &[u8]) -> Vec<(String, String, bool)> {
    [
        (
            "KPEX_PASSKEY_USERNAME",
            "alice@example.com".to_owned(),
            false,
        ),
        (
            "KPEX_PASSKEY_CREDENTIAL_ID",
            passkey::base64url_encode(id),
            true,
        ),
        ("KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM.to_owned(), true),
        ("KPEX_PASSKEY_RELYING_PARTY", RP.to_owned(), false),
        (
            "KPEX_PASSKEY_USER_HANDLE",
            "dXNlci1oYW5kbGUtMDAwMQ".to_owned(),
            true,
        ),
        ("KPEX_PASSKEY_FLAG_BE", "1".to_owned(), false),
        ("KPEX_PASSKEY_FLAG_BS", "1".to_owned(), false),
    ]
    .into_iter()
    .map(|(n, v, p)| (n.to_owned(), v, p))
    .collect()
}

#[test]
fn set_passkey_writes_the_keepassxc_fields_and_tag() {
    let mut v = new_vault();
    let root = root(&v);
    let entry = v
        .create_entry(
            root,
            &EntryFields::new()
                .title("Site")
                .username("alice")
                .password("pw"),
        )
        .unwrap();
    let key = rfc6979_key();
    let id: Vec<u8> = (100u8..132).collect();
    v.set_passkey(entry, &new_passkey(&key, &id), DEFAULT_PASSKEY_TAG)
        .unwrap();
    let view = v.entry(entry).unwrap();
    assert_eq!(passkey_fields(&view), expected_fields(&id));
    assert_eq!(view.tags(), ["Passkey"]);
    // the rest of the entry is untouched; the change is in the history
    assert_eq!(view.title(), "Site");
    assert_eq!(view.username(), "alice");
    assert_eq!(view.password().unwrap().as_str(), "pw");
    assert_eq!(view.history_count(), 1);
    assert!(view.has_passkey());
    let info = view.passkey().unwrap();
    assert_eq!(
        info,
        PasskeyInfo {
            relying_party: RP.to_owned(),
            username: "alice@example.com".to_owned(),
            credential_id: passkey::base64url_encode(&id),
            user_handle: Some("dXNlci1oYW5kbGUtMDAwMQ".to_owned()),
            backup_eligible: true,
            backup_state: true,
        }
    );
    assert_eq!(info.credential_id_bytes().unwrap(), id);
    assert_eq!(
        view.passkey_key().unwrap().public_key_sec1(),
        key.public_key_sec1()
    );
    assert!(v.has_unsaved_changes());
}

#[test]
fn passkey_survives_a_save_and_signs_for_the_relying_party() {
    let mut v = new_vault();
    let root = root(&v);
    let registration = passkey::register(RP, &AuthenticatorOptions::default()).unwrap();
    let credential = rp::verify_registration(&registration.attestation_object, RP, true).unwrap();
    let entry = v
        .create_passkey_entry(
            root,
            "Example (Passkey)",
            "https://example.com",
            &NewPasskey {
                relying_party: RP,
                username: "bob",
                credential_id: &registration.credential_id,
                user_handle: &[1, 2, 3],
                key: &registration.key,
            },
            DEFAULT_PASSKEY_TAG,
        )
        .unwrap();
    drop(registration);
    let back = reopen(&mut v);
    let view = back.entry(entry).unwrap();
    let info = view.passkey().unwrap();
    assert_eq!(info.credential_id_bytes().unwrap(), credential.id);
    assert_eq!(info.user_handle.as_deref(), Some("AQID"));
    let key = view.passkey_key().unwrap();
    let client_data = rp::client_data("webauthn.get", b"challenge", "https://example.com");
    let out = passkey::assert(
        &key,
        &info.relying_party,
        &client_data_hash(&client_data),
        &info.assertion_options(),
    )
    .unwrap();
    assert_eq!(
        rp::verify_assertion(
            &credential,
            &out.authenticator_data,
            &client_data,
            &out.signature,
            RP,
            true
        ),
        Ok(0)
    );
}

#[test]
fn create_passkey_entry_is_made_as_keepassxc_makes_it() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let id = [9u8; 32];
    let entry = v
        .create_passkey_entry(
            root,
            "Example (Passkey)",
            "https://example.com",
            &new_passkey(&key, &id),
            "Passkey",
        )
        .unwrap();
    let view = v.entry(entry).unwrap();
    assert_eq!(view.title(), "Example (Passkey)");
    assert_eq!(view.username(), "alice@example.com");
    assert_eq!(view.url(), "https://example.com");
    assert_eq!(view.password().unwrap().as_str(), "");
    assert_eq!(view.icon(), Some(IconRef::Standard(13)));
    assert_eq!(view.tags(), ["Passkey"]);
    assert_eq!(view.history_count(), 0);
    assert_eq!(passkey_fields(&view), expected_fields(&id));
    let back = reopen(&mut v);
    assert_eq!(
        passkey_fields(&back.entry(entry).unwrap()),
        expected_fields(&id)
    );
}

#[test]
fn replacing_a_passkey_removes_the_old_fields_and_wins_over_legacy_ones() {
    let mut v = new_vault();
    let root = root(&v);
    let entry = v
        .create_entry(root, &EntryFields::new().title("Old"))
        .unwrap();
    // a passkey of an older KeePassXC, with the fields that win when reading
    v.add_custom_field(entry, "KPEX_PASSKEY_GENERATED_USER_ID", "b2xk", true)
        .unwrap();
    v.add_custom_field(entry, "KPXC_PASSKEY_USERNAME", "old-user", false)
        .unwrap();
    v.add_custom_field(entry, "KPEX_PASSKEY_CREDENTIAL_ID", "aWdub3JlZA", true)
        .unwrap();
    v.add_custom_field(entry, "KPEX_PASSKEY_USERNAME", "ignored-user", false)
        .unwrap();
    v.add_custom_field(entry, "KPEX_PASSKEY_RELYING_PARTY", RP, false)
        .unwrap();
    v.add_custom_field(entry, "KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM, true)
        .unwrap();
    v.add_custom_field(entry, "Other", "kept", false).unwrap();
    let info = v.entry(entry).unwrap().passkey().unwrap();
    assert_eq!(info.credential_id, "b2xk");
    assert_eq!(info.username, "old-user");
    assert_eq!(info.user_handle, None);
    assert!(!info.backup_eligible && !info.backup_state);

    let key = PasskeyKey::generate().unwrap();
    let id = [5u8; 16];
    v.set_passkey(entry, &new_passkey(&key, &id), "Passkey")
        .unwrap();
    let view = v.entry(entry).unwrap();
    let mut wanted = expected_fields(&id);
    wanted[2].1 = key.to_pkcs8_pem().as_str().to_owned();
    assert_eq!(passkey_fields(&view), wanted);
    assert_eq!(view.unprotected_field("Other"), Some("kept"));
    assert_eq!(view.passkey().unwrap().credential_id_bytes().unwrap(), id);
    // the old state is in the history, the old key with it
    let old = view.history().last().unwrap();
    assert!(old.field_secret("KPEX_PASSKEY_GENERATED_USER_ID").is_some());
}

#[test]
fn flags_are_read_as_keepassxc_reads_them() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let cases = [
        (Some("1"), true),
        (Some("true"), true),
        (Some("0"), false),
        (Some("false"), false),
        (Some("TRUE"), false),
        (Some(""), false),
        (None, false),
    ];
    for (value, expected) in cases {
        let entry = v.create_entry(root, &EntryFields::new()).unwrap();
        v.set_passkey(entry, &new_passkey(&key, &[1]), "Passkey")
            .unwrap();
        for name in ["KPEX_PASSKEY_FLAG_BE", "KPEX_PASSKEY_FLAG_BS"] {
            v.delete_custom_field(entry, name).unwrap();
            if let Some(text) = value {
                v.add_custom_field(entry, name, text, false).unwrap();
            }
        }
        let info = v.entry(entry).unwrap().passkey().unwrap();
        assert_eq!(
            (info.backup_eligible, info.backup_state),
            (expected, expected),
            "{value:?}"
        );
        let options = info.assertion_options();
        assert_eq!(options.backup_eligible, expected);
        assert!(options.user_verified);
        assert_eq!(options.sign_count, 0);
    }
}

#[test]
fn incomplete_or_broken_passkeys_are_reported() {
    let mut v = new_vault();
    let root = root(&v);
    let plain = v
        .create_entry(root, &EntryFields::new().title("Plain"))
        .unwrap();
    assert!(!v.entry(plain).unwrap().has_passkey());
    assert_eq!(v.entry(plain).unwrap().passkey(), Err(PasskeyError::NotSet));
    assert_eq!(
        v.entry(plain).unwrap().passkey_key().unwrap_err(),
        PasskeyError::NotSet
    );
    let key = rfc6979_key();
    for (missing, reported) in [
        ("KPEX_PASSKEY_RELYING_PARTY", "KPEX_PASSKEY_RELYING_PARTY"),
        ("KPEX_PASSKEY_CREDENTIAL_ID", "KPEX_PASSKEY_CREDENTIAL_ID"),
        (
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        ),
    ] {
        let entry = v.create_entry(root, &EntryFields::new()).unwrap();
        v.set_passkey(entry, &new_passkey(&key, &[1]), "Passkey")
            .unwrap();
        v.delete_custom_field(entry, missing).unwrap();
        let view = v.entry(entry).unwrap();
        assert!(view.has_passkey());
        assert_eq!(view.passkey(), Err(PasskeyError::Missing(reported)));
    }
    // a PEM that is not a P-256 key
    let entry = v.create_entry(root, &EntryFields::new()).unwrap();
    v.set_passkey(entry, &new_passkey(&key, &[1]), "Passkey")
        .unwrap();
    v.set_custom_field_value(
        entry,
        "KPEX_PASSKEY_PRIVATE_KEY_PEM",
        "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
    )
    .unwrap();
    assert!(v.entry(entry).unwrap().passkey().is_ok());
    assert_eq!(
        v.entry(entry).unwrap().passkey_key().unwrap_err(),
        PasskeyError::Invalid(passkey::Error::InvalidPem)
    );
    // a credential ID that is not base64url
    v.set_custom_field_value(entry, "KPEX_PASSKEY_CREDENTIAL_ID", "not base64!")
        .unwrap();
    assert_eq!(
        v.entry(entry)
            .unwrap()
            .passkey()
            .unwrap()
            .credential_id_bytes(),
        Err(PasskeyError::Invalid(passkey::Error::InvalidBase64))
    );
}

#[test]
fn refused_passkeys_change_nothing() {
    let mut v = new_vault();
    let root = root(&v);
    let entry = v
        .create_entry(root, &EntryFields::new().title("E"))
        .unwrap();
    let key = rfc6979_key();
    let saved = reopen(&mut v);
    let mut v = saved;
    let cases: [(NewPasskey<'_>, &str, PasskeyError); 5] = [
        (
            NewPasskey {
                relying_party: "",
                ..new_passkey(&key, &[1])
            },
            "Passkey",
            PasskeyError::Invalid(passkey::Error::InvalidRpId),
        ),
        (
            new_passkey(&key, &[]),
            "Passkey",
            PasskeyError::Invalid(passkey::Error::InvalidCredentialId),
        ),
        (
            new_passkey(&key, &[0; 1024]),
            "Passkey",
            PasskeyError::Invalid(passkey::Error::InvalidCredentialId),
        ),
        (
            NewPasskey {
                username: "bad\u{1}name",
                ..new_passkey(&key, &[1])
            },
            "Passkey",
            PasskeyError::Edit(EditError::InvalidText {
                field: "passkey user name",
            }),
        ),
        (
            new_passkey(&key, &[1]),
            "a,b",
            PasskeyError::Edit(EditError::TagWithSeparator),
        ),
    ];
    for (passkey, tag, error) in cases {
        assert_eq!(v.set_passkey(entry, &passkey, tag), Err(error.clone()));
        assert_eq!(
            v.create_passkey_entry(root, "T", "", &passkey, tag),
            Err(error)
        );
    }
    let missing = EntryId::from_bytes([0xee; 16]);
    assert_eq!(
        v.set_passkey(missing, &new_passkey(&key, &[1]), "Passkey"),
        Err(PasskeyError::Edit(EditError::EntryNotFound(missing)))
    );
    let no_group = GroupId::from_bytes([0xee; 16]);
    assert_eq!(
        v.create_passkey_entry(no_group, "T", "", &new_passkey(&key, &[1]), "Passkey"),
        Err(PasskeyError::Edit(EditError::GroupNotFound(no_group)))
    );
    assert!(!v.has_unsaved_changes());
    assert_eq!(v.entry_count(), 1);
}

#[test]
fn remove_passkey_removes_every_passkey_field_and_the_default_tag() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let entry = v
        .create_passkey_entry(
            root,
            "P",
            "https://example.com",
            &new_passkey(&key, &[1]),
            "Passkey",
        )
        .unwrap();
    v.add_custom_field(entry, "KPXC_PASSKEY_USERNAME", "old", false)
        .unwrap();
    v.add_custom_field(entry, "Notes field", "kept", false)
        .unwrap();
    assert_eq!(v.remove_passkey(entry), Ok(true));
    let view = v.entry(entry).unwrap();
    assert!(!view.has_passkey());
    assert!(passkey_fields(&view).is_empty());
    assert_eq!(view.unprotected_field("Notes field"), Some("kept"));
    assert!(view.tags().is_empty());
    assert_eq!(v.remove_passkey(entry), Ok(false));
}

#[test]
fn remove_passkey_keeps_other_tags_and_the_title_in_one_change() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let entry = v
        .create_passkey_entry(
            root,
            "webauthn.io (Passkey)",
            "https://webauthn.io",
            &new_passkey(&key, &[1]),
            DEFAULT_PASSKEY_TAG,
        )
        .unwrap();
    v.add_tag(entry, "altra").unwrap();
    let history = v.entry(entry).unwrap().history_count();
    assert_eq!(v.remove_passkey(entry), Ok(true));
    let view = v.entry(entry).unwrap();
    assert_eq!(view.tags(), ["altra"]);
    assert_eq!(view.title(), "webauthn.io (Passkey)");
    assert!(passkey_fields(&view).is_empty());
    assert_eq!(view.history_count(), history + 1);
    assert!(v.has_unsaved_changes());
}

#[test]
fn remove_passkey_without_the_tag_works() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let entry = v
        .create_passkey_entry(
            root,
            "P",
            "https://example.com",
            &new_passkey(&key, &[1]),
            "Altro",
        )
        .unwrap();
    assert_eq!(v.remove_passkey(entry), Ok(true));
    let view = v.entry(entry).unwrap();
    assert_eq!(view.tags(), ["Altro"]);
    assert!(!view.has_passkey());
}

#[test]
fn removed_passkey_and_tag_stay_removed_after_a_save() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let entry = v
        .create_passkey_entry(
            root,
            "P (Passkey)",
            "https://example.com",
            &new_passkey(&key, &[1]),
            DEFAULT_PASSKEY_TAG,
        )
        .unwrap();
    v.add_tag(entry, "altra").unwrap();
    assert_eq!(v.remove_passkey(entry), Ok(true));
    let back = reopen(&mut v);
    let view = back.entry(entry).unwrap();
    assert!(!view.has_passkey());
    assert!(passkey_fields(&view).is_empty());
    assert_eq!(view.tags(), ["altra"]);
    assert_eq!(view.title(), "P (Passkey)");
}

#[test]
fn passkey_entries_are_found_by_relying_party_outside_the_bin() {
    let mut v = new_vault();
    let root = root(&v);
    let key = rfc6979_key();
    let make = |v: &mut Vault, rp: &str| {
        v.create_passkey_entry(
            root,
            rp,
            "",
            &NewPasskey {
                relying_party: rp,
                ..new_passkey(&key, &[1])
            },
            "Passkey",
        )
        .unwrap()
    };
    let one = make(&mut v, "example.com");
    let two = make(&mut v, "example.com");
    let _sub = make(&mut v, "login.example.com");
    let binned = make(&mut v, "example.com");
    v.delete_entry(binned).unwrap();
    let plain = v
        .create_entry(root, &EntryFields::new().url("https://example.com"))
        .unwrap();
    let found = v.passkey_entries("example.com");
    assert_eq!(found, [one, two]);
    assert!(!found.contains(&plain));
    assert!(v.passkey_entries("other.example").is_empty());
}
