//! Step 7.1 against KeePassXC 2.8.0 (`keepassxc-cli`; the tests skip themselves when it is not
//! installed), in both directions: the passkey fields Aegis writes are what KeePassXC exports
//! (names, values, protection, tag, icon), and survive KeePassXC rewriting the file; a passkey
//! in the fields as KeePassXC writes them, in a database made by `keepassxc-cli import`, is read
//! by Aegis and signs assertions that the relying party of the tests accepts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use p256::ecdsa::VerifyingKey;

use super::create_tests::xc;
use super::edit_tests::{fast_settings, root};
use super::file::tests::{TestDir, keepassxc_cli, password};
use super::step15_interop_tests::{entry_xml, export, has_field, run};
use super::*;
use crate::passkey::{
    self, client_data_hash,
    tests::{RFC6979_PEM, rfc6979_key, rp},
};

/// The password `step15_interop_tests::run` gives `keepassxc-cli`.
const PW: &str = "interop-pw";
const ID: [u8; 32] = [
    0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
    0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00,
];

/// A relying party credential for the RFC 6979 key.
fn rfc6979_credential() -> rp::Credential {
    rp::Credential {
        id: ID.to_vec(),
        public_key: VerifyingKey::from_sec1_bytes(&rfc6979_key().public_key_sec1()).unwrap(),
        sign_count: 0,
        flags: 0x5d,
        aaguid: passkey::AAGUID,
    }
}

/// Signs an assertion with the passkey of `view` and has the relying party check it.
fn assert_signs(view: &EntryView<'_>, credential: &rp::Credential) {
    let info = view.passkey().unwrap();
    assert_eq!(info.credential_id_bytes().unwrap(), credential.id);
    let key = view.passkey_key().unwrap();
    let client_data = rp::client_data("webauthn.get", b"interop", "https://example.com");
    let out = passkey::assert(
        &key,
        &info.relying_party,
        &client_data_hash(&client_data),
        &info.assertion_options(),
    )
    .unwrap();
    assert_eq!(
        rp::verify_assertion(
            credential,
            &out.authenticator_data,
            &client_data,
            &out.signature,
            "example.com",
            true
        ),
        Ok(0)
    );
}

#[test]
fn keepassxc_reads_the_passkeys_aegis_wrote() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-passkey");
    let path = dir.0.join("passkeys.kdbx");
    let mut file = VaultFile::create(
        &path,
        "Passkeys",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let v = file.vault_mut();
    let root = root(v);
    let key = rfc6979_key();
    let passkey = NewPasskey {
        relying_party: "example.com",
        username: "alice@example.com",
        credential_id: &ID,
        user_handle: b"user-handle-0001",
        key: &key,
    };
    let made = v
        .create_passkey_entry(
            root,
            "Example (Passkey)",
            "https://example.com",
            &passkey,
            DEFAULT_PASSKEY_TAG,
        )
        .unwrap();
    let existing = v
        .create_entry(
            root,
            &EntryFields::new()
                .title("Existing login")
                .username("alice")
                .password("pw"),
        )
        .unwrap();
    v.add_tag(existing, "work").unwrap();
    v.set_passkey(existing, &passkey, DEFAULT_PASSKEY_TAG)
        .unwrap();
    file.save(SaveOptions::default()).unwrap();

    let xml = export(&cli, &path);
    let credential_id = passkey::base64url_encode(&ID);
    for title in ["Example (Passkey)", "Existing login"] {
        let entry = entry_xml(&xml, title);
        for (name, value, protected) in [
            ("KPEX_PASSKEY_USERNAME", "alice@example.com", false),
            ("KPEX_PASSKEY_CREDENTIAL_ID", credential_id.as_str(), true),
            ("KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM, true),
            ("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
            ("KPEX_PASSKEY_USER_HANDLE", "dXNlci1oYW5kbGUtMDAwMQ", true),
            ("KPEX_PASSKEY_FLAG_BE", "1", false),
            ("KPEX_PASSKEY_FLAG_BS", "1", false),
        ] {
            assert!(
                has_field(entry, name, value, protected),
                "{title}: {name} not as expected in\n{entry}"
            );
        }
    }
    let made_xml = entry_xml(&xml, "Example (Passkey)");
    assert!(made_xml.contains("<IconID>13</IconID>"), "{made_xml}");
    assert!(made_xml.contains("<Tags>Passkey</Tags>"), "{made_xml}");
    assert!(has_field(made_xml, "UserName", "alice@example.com", false));
    assert!(has_field(made_xml, "URL", "https://example.com", false));
    assert!(entry_xml(&xml, "Existing login").contains("<Tags>Passkey,work</Tags>"));
    // what KeePassXC hands its own signing code: the attribute, as it is
    let shown = run(
        &cli,
        "show",
        &path,
        &[
            "-s",
            "-a",
            "KPEX_PASSKEY_PRIVATE_KEY_PEM",
            "Example (Passkey)",
        ],
    );
    assert_eq!(shown.trim_end(), RFC6979_PEM.trim_end());

    // KeePassXC rewrites the file; the passkeys are still there and still sign
    run(
        &cli,
        "edit",
        &path,
        &["-t", "Renamed by KeePassXC", "Example (Passkey)"],
    );
    let back = Vault::open_path(&path, password(PW)).unwrap();
    let credential = rfc6979_credential();
    assert_signs(&back.entry(made).unwrap(), &credential);
    assert_eq!(back.entry(made).unwrap().title(), "Renamed by KeePassXC");
    assert_signs(&back.entry(existing).unwrap(), &credential);
    assert_eq!(back.passkey_entries("example.com"), [made, existing]);
}

/// A database as KeePassXC 2.8.0 leaves it after registering a passkey: the fields of
/// `BrowserService::addPasskeyToEntry` (protection included, the attributes in KeePassXC's
/// alphabetical order), the tag, icon 13; and an entry of an older version, whose credential ID
/// is in `KPEX_PASSKEY_GENERATED_USER_ID` and whose user name is in `KPXC_PASSKEY_USERNAME`.
fn keepassxc_xml() -> String {
    let id = passkey::base64url_encode(&ID);
    let times = "<Times><CreationTime>2026-01-01T10:00:00Z</CreationTime>\
<LastModificationTime>2026-01-01T10:00:00Z</LastModificationTime>\
<LastAccessTime>2026-01-01T10:00:00Z</LastAccessTime><ExpiryTime>2026-01-01T10:00:00Z</ExpiryTime>\
<Expires>False</Expires><UsageCount>0</UsageCount><LocationChanged>2026-01-01T10:00:00Z</LocationChanged></Times>";
    let field = |name: &str, value: &str, protected: bool| {
        let attribute = if protected {
            " ProtectInMemory=\"True\""
        } else {
            ""
        };
        format!("<String><Key>{name}</Key><Value{attribute}>{value}</Value></String>")
    };
    let new_entry = [
        field("KPEX_PASSKEY_CREDENTIAL_ID", &id, true),
        field("KPEX_PASSKEY_FLAG_BE", "1", false),
        field("KPEX_PASSKEY_FLAG_BS", "1", false),
        field("KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM, true),
        field("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
        field("KPEX_PASSKEY_USERNAME", "carol", false),
        field("KPEX_PASSKEY_USER_HANDLE", "Y2Fyb2w", true),
        field("Notes", "", false),
        field("Password", "", true),
        field("Title", "Example (Passkey)", false),
        field("URL", "https://example.com", false),
        field("UserName", "carol", false),
    ]
    .concat();
    let old_entry = [
        field("KPEX_PASSKEY_GENERATED_USER_ID", &id, true),
        field("KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM, true),
        field("KPEX_PASSKEY_RELYING_PARTY", "example.com", false),
        field("KPEX_PASSKEY_USER_HANDLE", "ZGF2ZQ", true),
        field("KPXC_PASSKEY_USERNAME", "dave", false),
        field("Title", "Older passkey", false),
    ]
    .concat();
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n\
<KeePassFile><Meta><Generator>KeePassXC</Generator><DatabaseName>KeePassXC passkeys</DatabaseName></Meta>\
<Root><Group><UUID>AAAAAAAAAAAAAAAAAAAAAQ==</UUID><Name>Root</Name><IconID>48</IconID>\
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAg==</UUID><IconID>13</IconID><Tags>Passkey</Tags>{times}{new_entry}\
<CustomData><Item><Key>kdbx4</Key><Value>entry custom data makes KeePassXC write KDBX 4</Value></Item></CustomData></Entry>\
<Entry><UUID>AAAAAAAAAAAAAAAAAAAAAw==</UUID><IconID>13</IconID>{times}{old_entry}</Entry>\
</Group></Root></KeePassFile>"
    )
}

#[test]
fn aegis_uses_the_passkeys_keepassxc_wrote() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    let dir = TestDir::new("xc-passkey-import");
    let xml_path = dir.0.join("passkeys.xml");
    std::fs::write(&xml_path, keepassxc_xml()).unwrap();
    let path = dir.0.join("imported.kdbx");
    let (ok, out) = xc(
        &cli,
        &[
            "import".as_ref(),
            "-q".as_ref(),
            "-p".as_ref(),
            "-t".as_ref(),
            "100".as_ref(),
            xml_path.as_os_str(),
            path.as_os_str(),
        ],
        &format!("{PW}\n{PW}\n"),
    );
    assert!(ok, "{out}");
    // what KeePassXC kept of the fields when it made the database
    let xml = export(&cli, &path);
    let kept = entry_xml(&xml, "Example (Passkey)");
    assert!(
        has_field(kept, "KPEX_PASSKEY_PRIVATE_KEY_PEM", RFC6979_PEM, true),
        "{kept}"
    );

    let mut file = VaultFile::open(&path, password(PW)).unwrap();
    let v = file.vault_mut();
    let credential = rfc6979_credential();
    let new_id = v
        .entries()
        .find(|e| e.title() == "Example (Passkey)")
        .unwrap()
        .id();
    let old_id = v
        .entries()
        .find(|e| e.title() == "Older passkey")
        .unwrap()
        .id();
    let new = v.entry(new_id).unwrap();
    let info = new.passkey().unwrap();
    assert_eq!(info.username, "carol");
    assert_eq!(info.relying_party, "example.com");
    assert_eq!(info.user_handle.as_deref(), Some("Y2Fyb2w"));
    assert!(info.backup_eligible && info.backup_state);
    assert_signs(&new, &credential);
    let old = v.entry(old_id).unwrap();
    let info = old.passkey().unwrap();
    assert_eq!(info.username, "dave");
    assert_signs(&old, &credential);
    assert_eq!(v.passkey_entries("example.com"), [new_id, old_id]);

    // Aegis replaces the older passkey and saves; KeePassXC sees the new form only
    let key = rfc6979_key();
    v.set_passkey(
        old_id,
        &NewPasskey {
            relying_party: "example.com",
            username: "dave",
            credential_id: &ID,
            user_handle: b"dave",
            key: &key,
        },
        DEFAULT_PASSKEY_TAG,
    )
    .unwrap();
    file.save(SaveOptions::default()).unwrap();
    let xml = export(&cli, &path);
    let replaced = entry_xml(&xml, "Older passkey");
    assert!(
        !replaced.contains("KPEX_PASSKEY_GENERATED_USER_ID"),
        "{replaced}"
    );
    assert!(!replaced.contains("KPXC_PASSKEY_USERNAME"), "{replaced}");
    assert!(has_field(
        replaced,
        "KPEX_PASSKEY_CREDENTIAL_ID",
        &passkey::base64url_encode(&ID),
        true
    ));
    assert!(has_field(replaced, "KPEX_PASSKEY_USERNAME", "dave", false));
}
