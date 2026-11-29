//! Aegis: regression tests for the defects fixed in this vendored copy (see VENDORED.md).
//!
//! They use only the public API of upstream keepass 0.17.0, so this same file also runs against
//! the pristine crate, where every test here fails.

#![cfg(feature = "save_kdbx4")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::{convert::TryInto, path::PathBuf};

use keepass::{
    config::DatabaseVersion,
    db::{fields, Value},
    Database, DatabaseKey,
};

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata").join(name)
}

fn open(name: &str, password: &str) -> Database {
    let data = std::fs::read(testdata(name)).unwrap();
    Database::parse(&data, DatabaseKey::new().with_password(password)).unwrap()
}

fn save(db: &Database, password: &str) -> Vec<u8> {
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password(password)).unwrap();
    out
}

fn reopen(data: &[u8], password: &str) -> Database {
    Database::parse(data, DatabaseKey::new().with_password(password)).unwrap()
}

fn entry_id_by_title(db: &Database, title: &str) -> keepass::db::EntryId {
    db.iter_all_entries()
        .find(|e| e.get(fields::TITLE) == Some(title))
        .unwrap_or_else(|| panic!("no entry {}", title))
        .id()
}

/// Spike §4.2. `xc-ref-shared.kdbx` was saved by KeePassXC with the same file attached to two
/// entries, which KeePassXC stores once in the binary pool. Removing one entry used to delete the
/// pooled binary, and the other entry was saved with an empty attachment.
#[test]
fn shared_attachment_survives_removal_of_one_entry() {
    let expected = std::fs::read(testdata("att-small.txt")).unwrap();
    let mut db = open("xc-ref-shared.kdbx", "spike-ref-pw");

    let keep = entry_id_by_title(&db, "TOTP entry");
    let drop = entry_id_by_title(&db, "CLI entry v3");
    let shared_id = db.entry(keep).unwrap().attachment_by_name("shared.txt").unwrap().id();
    assert_eq!(
        db.entry(drop).unwrap().attachment_by_name("small.txt").unwrap().id(),
        shared_id,
        "fixture: both entries must point at the same pooled binary"
    );
    // the back-references are rebuilt by the open itself (no remove_unused_attachments call)
    let users = db
        .iter_all_attachments()
        .find(|a| a.id() == shared_id)
        .unwrap()
        .entries(false)
        .count();
    assert_eq!(users, 2, "both current entries reference the shared binary right after open");

    db.entry_mut(drop).unwrap().remove();

    let data = |db: &Database| -> Vec<u8> {
        db.entry(keep)
            .unwrap()
            .attachment_by_name("shared.txt")
            .map(|a| a.get().clone())
            .unwrap_or_default()
    };
    assert_eq!(data(&db), expected, "attachment lost in memory");

    let saved = save(&db, "spike-ref-pw");
    let db = reopen(&saved, "spike-ref-pw");
    assert_eq!(data(&db), expected, "attachment lost in the saved file");
}

/// Removing an attachment from the current version of an entry must not delete it while a
/// history version still uses it (upstream dropped every reference of the entry, history
/// included, and left the history version pointing at nothing).
#[test]
fn attachment_still_used_by_history_is_kept() {
    let mut db = Database::new();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "v1");
            e.add_attachment("a.bin", Value::protected(b"history-attachment".to_vec()));
        })
        .id();
    db.entry_mut(id)
        .unwrap()
        .edit_tracking(|t| t.set_unprotected(fields::TITLE, "v2"));
    db.entry_mut(id).unwrap().remove_attachment_by_name("a.bin");

    assert_eq!(db.num_attachments(), 1, "the history version still uses it");

    let saved = save(&db, "pw");
    let db = reopen(&saved, "pw");
    let entry = db.entry(id).unwrap();
    assert!(entry.attachment_by_name("a.bin").is_none());
    let old = entry.historical(0).unwrap();
    assert_eq!(old.get(fields::TITLE), Some("v1"));
    assert_eq!(
        old.attachment_by_name("a.bin").map(|a| a.get().clone()),
        Some(b"history-attachment".to_vec())
    );
}

/// Spike §4.4. KeePass/KeePassXC keep history oldest first; a new snapshot was inserted at the
/// head.
#[test]
fn history_snapshots_are_appended_oldest_first() {
    let mut db = Database::new();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "v1"))
        .id();
    for title in ["v2", "v3", "v4"] {
        db.entry_mut(id)
            .unwrap()
            .edit_tracking(|t| t.set_unprotected(fields::TITLE, title));
    }
    let titles = |db: &Database| -> Vec<String> {
        db.entry(id)
            .unwrap()
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|e| e.get(fields::TITLE).unwrap_or_default().to_string())
            .collect()
    };
    assert_eq!(titles(&db), ["v1", "v2", "v3"]);

    let saved = save(&db, "pw");
    assert_eq!(titles(&reopen(&saved, "pw")), ["v1", "v2", "v3"]);
}

/// Same on a history written by KeePassXC: the new snapshot goes after the existing ones.
#[test]
fn history_order_of_a_keepassxc_file_is_kept() {
    let mut db = open("xc-ref-aes.kdbx", "spike-ref-pw");
    let id = entry_id_by_title(&db, "CLI entry v3");
    let before: Vec<_> = db.entry(id).unwrap().history.clone().unwrap().get_entries().clone();
    assert!(before.len() >= 2);
    assert!(
        before
            .windows(2)
            .all(|w| w[0].times.last_modification <= w[1].times.last_modification),
        "fixture: KeePassXC writes history oldest first"
    );

    db.entry_mut(id)
        .unwrap()
        .edit_tracking(|t| t.set_unprotected(fields::USERNAME, "edited"));

    let after = db.entry(id).unwrap().history.clone().unwrap().get_entries().clone();
    assert_eq!(after.len(), before.len() + 1);
    assert_eq!(&after[..before.len()], &before[..], "older versions keep their place");
    let newest = after.last().unwrap();
    assert_eq!(newest.get(fields::USERNAME), Some("xcuser2"), "the pre-edit state goes last");
    assert!(after
        .windows(2)
        .all(|w| w[0].times.last_modification <= w[1].times.last_modification));
}

/// KeePassXC writes KDBX 4.0 by default; upstream refused to save such a database.
#[test]
fn kdbx_4_0_file_can_be_saved() {
    let db = open("xc-ref-v40.kdbx", "spike-ref-pw");
    assert_eq!(db.config.version, DatabaseVersion::KDB4(0));

    let saved = save(&db, "spike-ref-pw");
    let mut again = reopen(&saved, "spike-ref-pw");
    assert_eq!(again.config.version, DatabaseVersion::KDB4(1), "written as 4.1");
    again.config.version = DatabaseVersion::KDB4(0);
    assert_eq!(again, db);
}

/// The `<Key>` values of the `<String>` fields of the entry titled `title`, in XML order.
fn field_keys_in_xml(xml: &str, title: &str) -> Vec<String> {
    let marker = format!("<Value>{title}</Value>");
    let entry_start = xml[..xml.find(&marker).unwrap()].rfind("<Entry>").unwrap();
    let rest = &xml[entry_start..];
    let entry_end = [rest.find("<History>"), rest.find("</Entry>")]
        .iter()
        .flatten()
        .copied()
        .min()
        .unwrap();
    rest[..entry_end]
        .split("<String>")
        .skip(1)
        .map(|s| {
            let key = &s[s.find("<Key>").unwrap() + 5..];
            key[..key.find("</Key>").unwrap()].to_string()
        })
        .collect()
}

/// Spike §4.1 item 7. Entry fields were a HashMap: their order changed on every save.
#[test]
fn custom_field_order_is_kept() {
    let names: Vec<String> = (0..12).map(|i| format!("Custom {:02}", 11 - i)).collect();
    let mut db = Database::new();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "ordered");
            for (i, name) in names.iter().enumerate() {
                e.set_unprotected(name.as_str(), format!("value {i}"));
            }
        })
        .id();

    let mut expected = vec![fields::TITLE.to_string()];
    expected.extend(names.iter().cloned());

    let mut previous_file: Option<Vec<String>> = None;
    for _ in 0..5 {
        let saved = save(&db, "pw");
        let xml = String::from_utf8(
            Database::get_xml(&mut saved.as_slice(), DatabaseKey::new().with_password("pw")).unwrap(),
        )
        .unwrap();
        let in_file = field_keys_in_xml(&xml, "ordered");
        assert_eq!(in_file, expected, "fields written in insertion order");
        if let Some(previous) = &previous_file {
            assert_eq!(&in_file, previous, "same order on every save");
        }
        previous_file = Some(in_file);

        db = reopen(&saved, "pw");
        let in_memory: Vec<String> = db.entry(id).unwrap().fields.keys().map(str::to_owned).collect();
        assert_eq!(in_memory, expected, "fields read back in file order");
    }
}

/// Field order of an entry written by KeePassXC is the order of the file.
#[test]
fn field_order_of_a_keepassxc_file_is_kept() {
    let data = std::fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    let xml = String::from_utf8(
        Database::get_xml(&mut data.as_slice(), DatabaseKey::new().with_password("spike-ref-pw")).unwrap(),
    )
    .unwrap();
    let db = reopen(&data, "spike-ref-pw");
    for entry in db.iter_all_entries() {
        let title = entry.get(fields::TITLE).unwrap().to_string();
        let in_memory: Vec<String> = entry.fields.keys().map(str::to_owned).collect();
        assert_eq!(in_memory, field_keys_in_xml(&xml, &title), "entry {title}");
    }
}

/// Reads the outer header of a KDBX 4 file as (id, data) pairs.
fn outer_header_fields(data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut fields = Vec::new();
    let mut pos = 12;
    loop {
        let id = data[pos];
        let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
        fields.push((id, data[pos + 5..pos + 5 + len].to_vec()));
        pos += 5 + len;
        if id == 0 {
            return fields;
        }
    }
}

/// Spike §4.3. `aegis-unknown.kdbx` has an unknown outer and inner header field and unknown XML
/// elements under KeePassFile, Meta, Root, two groups, an entry and its history version.
/// Upstream could not open it (unknown header field, unknown element in a group).
#[test]
fn unknown_header_fields_and_elements_open_and_survive_a_save() {
    let original = std::fs::read(testdata("aegis-unknown.kdbx")).unwrap();
    assert!(outer_header_fields(&original).contains(&(0x7e, b"aegis-outer-extra".to_vec())));

    let db = reopen(&original, "aegis-unknown-pw");
    let entry = db.iter_all_entries().next().unwrap();
    assert_eq!(entry.get(fields::TITLE), Some("e1"));
    assert_eq!(entry.get(fields::PASSWORD), Some("secret"));

    let saved = save(&db, "aegis-unknown-pw");
    assert!(
        outer_header_fields(&saved).contains(&(0x7e, b"aegis-outer-extra".to_vec())),
        "unknown outer header field written back"
    );
    let xml = String::from_utf8(
        Database::get_xml(&mut saved.as_slice(), DatabaseKey::new().with_password("aegis-unknown-pw")).unwrap(),
    )
    .unwrap();
    for fragment in [
        r#"<FutureMetaThing a="1">meta &amp; extra</FutureMetaThing>"#,
        r#"<FutureGroupThing><Nested x="y">group &lt;extra&gt;</Nested><![CDATA[raw <cdata>]]></FutureGroupThing>"#,
        "<FutureGroupTail/>",
        "<FutureGroupThing>child-extra</FutureGroupThing>",
        "<FutureEntryThing>entry-extra</FutureEntryThing>",
        "<FutureHistoryThing/>",
        "<FutureRootThing>root-extra</FutureRootThing>",
        "<FutureFileThing>file-extra</FutureFileThing>",
    ] {
        assert_eq!(xml.matches(fragment).count(), 1, "{fragment} missing after save");
    }

    assert_eq!(reopen(&saved, "aegis-unknown-pw"), db);
}

/// Step 1.4. A history version carries the `parent` of the entry it was copied from. Moving the
/// entry left the versions pointing at the old group, while a file read gives every version the
/// entry's current parent, so a database edited in memory was never equal to the one saved and
/// read back (Aegis' save verification refused it).
#[test]
fn moving_an_entry_moves_its_history_versions_too() {
    let mut db = Database::new();
    let target = db.root_mut().add_group().id();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| e.set_unprotected(fields::TITLE, "v1"))
        .id();
    db.entry_mut(id)
        .unwrap()
        .edit_tracking(|t| t.set_unprotected(fields::TITLE, "v2"));
    db.entry_mut(id).unwrap().move_to(target).unwrap();
    let versions = db.entry(id).unwrap().history.as_ref().unwrap().get_entries().len();
    assert_eq!(versions, 1);
    for index in 0..versions {
        let entry = db.entry(id).unwrap();
        assert_eq!(entry.historical(index).unwrap().parent().id(), target);
    }

    let saved = save(&db, "pw");
    assert_eq!(reopen(&saved, "pw"), db);
}

/// Step 1.4. A field value made only of (non-ASCII) whitespace was read back as empty: the value
/// of every field went through the helper that turns a blank element into "none". Aegis' save
/// verification refused such a database. (A value of only ASCII whitespace is still dropped,
/// by quick-xml itself: see VENDORED.md.)
#[test]
fn unicode_whitespace_only_field_values_survive_a_save() {
    let mut db = Database::new();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "\u{a0}");
            e.set_unprotected(fields::NOTES, "\u{2003}\u{3000}");
            e.set_unprotected("Custom", "\u{85}");
            e.set_unprotected(fields::URL, "");
        })
        .id();
    let saved = save(&db, "pw");
    let back = reopen(&saved, "pw");
    let entry = back.entry(id).unwrap();
    assert_eq!(entry.get(fields::TITLE), Some("\u{a0}"));
    assert_eq!(entry.get(fields::NOTES), Some("\u{2003}\u{3000}"));
    assert_eq!(entry.get("Custom"), Some("\u{85}"));
    assert_eq!(entry.get(fields::URL).unwrap_or(""), "");
    assert_eq!(back, db);
}

/// Step 1.11. KeePassXC refuses a version 2.0 key file whose `Hash` attribute (the first 4 bytes of
/// the key's SHA-256) is missing or wrong, as corrupt. Upstream keepass 0.17.0 ignores the code
/// (its own `TODO`), so a damaged key file derived a wrong key and the database looked as if it
/// had a wrong password.
#[test]
fn key_file_with_a_wrong_check_code_is_refused() {
    let key_file = |attributes: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile><Meta><Version>2.0</Version></Meta>\
             <Key><Data{attributes}>\n  36057B1C 35037FD9 62257893 C0A22403\n  EE3F8FBB 504D9981 08B821CB 00D28F89\n</Data></Key></KeyFile>"
        )
    };
    let save_with = |text: &str| {
        let key = DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
        let mut out = Vec::new();
        Database::new().save(&mut out, key).map(|()| out)
    };

    let data = save_with(&key_file(" Hash=\"A65F0C2D\"")).expect("the right check code is accepted");
    let key = DatabaseKey::new().with_keyfile(&mut key_file(" Hash=\"a65f0c2d\"").as_bytes()).unwrap();
    Database::parse(&data, key).expect("lower case and the same key: opens");

    for wrong in [" Hash=\"00000000\"", "", " Hash=\"\"", " Hash=\"A65F0C2D00\""] {
        assert!(save_with(&key_file(wrong)).is_err(), "check code {:?} must be refused", wrong);
        let key = DatabaseKey::new().with_keyfile(&mut key_file(wrong).as_bytes()).unwrap();
        assert!(Database::parse(&data, key).is_err(), "check code {:?} must be refused", wrong);
    }
}

/// The decrypted XML of a saved database.
fn xml_of(saved: &[u8], password: &str) -> String {
    String::from_utf8(
        Database::get_xml(&mut &saved[..], DatabaseKey::new().with_password(password)).unwrap(),
    )
    .unwrap()
}

/// The text between each `<tag>` and `</tag>` of the XML, in file order.
fn texts(xml: &str, tag: &str) -> Vec<String> {
    let (open, close) = (format!("<{tag}>"), format!("</{tag}>"));
    xml.split(&open)
        .skip(1)
        .map(|part| part[..part.find(&close).unwrap()].to_string())
        .collect()
}

/// Step 1.5 (decision D41). Custom data of entries, groups and the database, custom icons and
/// deleted objects were `HashMap`s: every database read from a file got its own random order, so
/// saving a database again after opening it wrote the same content in another order. Nothing
/// here is protected (protected values are encrypted with a fresh inner key at every save).
#[test]
fn custom_data_icons_and_deleted_objects_keep_their_order() {
    use keepass::db::{CustomDataItem, CustomDataValue};

    let item = |text: &str| CustomDataItem {
        value: Some(CustomDataValue::String(text.to_string())),
        last_modification_time: None,
    };
    let keys: Vec<String> = (0..16).map(|i| format!("key-{:02}", 15 - i)).collect();
    let mut db = Database::new();
    for key in &keys {
        db.meta.custom_data.insert(key.clone(), item("meta"));
    }
    for i in 0..16u128 {
        db.deleted_objects
            .insert(uuid::Uuid::from_u128(0x100 + (i * 7919) % 97), None);
    }
    let entry = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "carrier");
            for key in &keys {
                e.custom_data.insert(key.clone(), item("entry"));
            }
            e.set_icon_custom_new(vec![0]);
        })
        .id();
    db.root_mut().edit(|g| {
        for key in &keys {
            g.custom_data.insert(key.clone(), item("group"));
        }
    });
    for i in 1..16u8 {
        db.entry_mut(entry)
            .unwrap()
            .set_icon_custom_new(vec![i, i.wrapping_mul(31)]);
    }
    let icon_data = |xml: &str| texts(xml, "Data");

    let first = save(&db, "pw");
    let first_xml = xml_of(&first, "pw");
    let mut db = reopen(&first, "pw");
    for round in 0..4 {
        let again = save(&db, "pw");
        let xml = xml_of(&again, "pw");
        assert_eq!(xml, first_xml, "round {round}: the XML changed with nothing changed");
        db = reopen(&again, "pw");
    }
    // and the order is the insertion order, not just a stable one
    assert_eq!(texts(&first_xml, "Key")[..16], keys[..], "meta custom data");
    assert_eq!(icon_data(&first_xml).len(), 16, "custom icons");
}

/// Step 1.5. KeePassXC 2.8.0 writes the tags of an entry joined with `,` (`Entry::tags()`);
/// KeePass writes `;`. Both are read.
#[test]
fn tags_are_written_with_the_keepassxc_separator() {
    let mut db = Database::new();
    let id = db
        .root_mut()
        .add_entry()
        .edit(|e| {
            e.set_unprotected(fields::TITLE, "tagged");
            e.tags = vec!["alpha".to_string(), "beta".to_string(), "gamma".to_string()].into();
        })
        .id();
    let saved = save(&db, "pw");
    assert_eq!(texts(&xml_of(&saved, "pw"), "Tags"), ["alpha,beta,gamma"]);
    assert_eq!(reopen(&saved, "pw").entry(id).unwrap().tags, ["alpha", "beta", "gamma"]);
}

/// Step 1.12 (D53). KeePassXC refuses a version 2.0 key file whose `Data` is malformed (empty, not
/// hex digits only, cut by an XML error, ...) as corrupt. Upstream keepass 0.17.0 hashed such a
/// file as if it were a bare key file (or took its text as the key), so the database looked as if
/// it had a wrong password.
#[test]
fn key_file_with_malformed_key_data_is_refused() {
    let key_file = |data: &str| {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile><Meta><Version>2.0</Version></Meta>\
             <Key><Data Hash=\"A65F0C2D\">{data}</Data></Key></KeyFile>"
        )
    };
    let good = "36057B1C 35037FD9 62257893 C0A22403 EE3F8FBB 504D9981 08B821CB 00D28F89";
    let key_of = |text: &str| DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
    let mut out = Vec::new();
    Database::new().save(&mut out, key_of(&key_file(good))).unwrap();
    // an entity reference or a CDATA section inside the key is part of it (KeePassXC reads it so)
    Database::parse(&out, key_of(&key_file("36057B1C&#32;35037FD9 62257893 C0A22403 EE3F8FBB 504D9981 08B821CB 00D28F89")))
        .expect("a character reference to a space: opens");
    for bad in ["not hex at all", "", "36057B1CZ", "3605&7B1C", "3605<b/>7B1C"] {
        let text = key_file(bad);
        let mut sink = Vec::new();
        assert!(Database::new().save(&mut sink, key_of(&text)).is_err(), "{:?} must be refused when saving", bad);
        assert!(Database::parse(&out, key_of(&text)).is_err(), "{:?} must be refused when opening", bad);
    }
}

/// Step 1.13 (D57). KeePassXC refuses an XML key file with an unknown, empty or missing version
/// ("Unsupported key file version" / "Unexpected key file data") and hashes the whole file when it
/// is cut after `</Data>` or has the declaration after white space. Upstream keepass 0.17.0 read
/// the key from such files (a missing or other version as version 1.0, a cut file as complete), so
/// a database made with one of them could not be opened by KeePassXC and the other way round.
#[test]
fn key_file_with_an_unknown_version_or_cut_after_the_key_is_read_like_keepassxc() {
    let v1 = "<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>NgV7HDUDf9liJXiTwKIkA+4/j7tQTZmBCLghywDSj4k=</Data></Key></KeyFile>";
    let key_of = |text: &str| DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
    let mut out = Vec::new();
    Database::new().save(&mut out, key_of(v1)).unwrap();
    Database::parse(&out, key_of(v1)).expect("version 1.0 opens");
    for refused in [v1.replace("1.0", "2.1"), v1.replace("1.0", ""), v1.replace("<Meta><Version>1.0</Version></Meta>", "")] {
        let mut sink = Vec::new();
        assert!(Database::new().save(&mut sink, key_of(&refused)).is_err(), "{}: refused when saving", refused);
        assert!(Database::parse(&out, key_of(&refused)).is_err(), "{}: refused when opening", refused);
    }
    // cut after the key, or declaration after white space: the file is hashed, not read as a key
    for hashed in [v1[..v1.find("</Data>").unwrap() + 7].to_owned(), format!(" <?xml version=\"1.0\"?>{v1}")] {
        assert!(Database::parse(&out, key_of(&hashed)).is_err(), "{}: not the key of the file", hashed);
        let mut own = Vec::new();
        Database::new().save(&mut own, key_of(&hashed)).unwrap();
        Database::parse(&own, key_of(&hashed)).expect("a database made with it opens with it");
    }
}
