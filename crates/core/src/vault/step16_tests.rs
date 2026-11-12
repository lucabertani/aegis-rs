//! Tests of step 1.6: attachments (listing, reading on request, add, rename, replace, delete,
//! sharing of identical content, history, wiping). The comparisons with KeePassXC are in
//! `step16_interop_tests.rs`.
//!
//! Vaults are made in memory with a cheap key derivation; round trips go through the real
//! encryption (`save_to` and `Vault::open`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::edit_tests::{age_entry, assert_round_trip, new_vault, now_seconds, root};
use super::file::tests::{TestDir, credentials_for, testdata};
use super::*;

/// Deterministic bytes that cover every value, different for each `seed`.
fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// A vault with one entry `t`, its times set to long ago.
fn one_entry() -> (Vault, EntryId) {
    let mut vault = new_vault();
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new().title("t").username("u").password("p0"),
        )
        .unwrap();
    age_entry(&mut vault, id, 1_000);
    (vault, id)
}

fn second_entry(vault: &mut Vault) -> EntryId {
    let id = vault
        .create_entry(root(vault), &EntryFields::new().title("t2"))
        .unwrap();
    age_entry(vault, id, 1_000);
    id
}

fn listing(vault: &Vault, id: EntryId) -> Vec<(String, usize, bool)> {
    vault
        .entry(id)
        .unwrap()
        .attachments()
        .map(|a| (a.name.to_owned(), a.size, a.protected))
        .collect()
}

fn names(vault: &Vault, id: EntryId) -> Vec<String> {
    listing(vault, id).into_iter().map(|a| a.0).collect()
}

fn history_len(vault: &Vault, id: EntryId) -> usize {
    vault.entry(id).unwrap().history_count()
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

/// Asserts that `operation` changed nothing and said so.
fn unchanged(vault: &mut Vault, operation: impl FnOnce(&mut Vault) -> Result<bool, EditError>) {
    let before = vault.db.clone();
    let unsaved = vault.has_unsaved_changes();
    assert_eq!(operation(vault), Ok(false));
    assert!(vault.db == before, "a no-op changed the vault");
    assert_eq!(vault.has_unsaved_changes(), unsaved);
}

fn read(vault: &Vault, id: EntryId, name: &str) -> Vec<u8> {
    vault.read_attachment(id, name).unwrap().as_slice().to_vec()
}

/// Marks the vault as saved so that the next change shows.
fn saved(vault: &mut Vault) {
    let mut sink = Vec::new();
    vault.save_to(&mut sink).unwrap();
    vault.mark_saved();
}

// ---- add and read ---------------------------------------------------------------------------

#[test]
fn add_and_read_text_binary_and_empty_attachments() {
    let (mut vault, id) = one_entry();
    saved(&mut vault);
    let all_values: Vec<u8> = (0..=255).collect();
    let big = bytes(7, 100 * 1024);
    vault.add_attachment(id, "note.txt", b"hello").unwrap();
    // a real change: a history version, the times of now, the vault marked as modified
    assert_eq!(history_len(&vault, id), 1);
    assert!(modified(&vault, id) >= now_seconds() - 5);
    assert!(vault.has_unsaved_changes());
    vault.add_attachment(id, "all.bin", &all_values).unwrap();
    vault.add_attachment(id, "big.bin", &big).unwrap();
    vault.add_attachment(id, "empty", b"").unwrap();
    assert_eq!(history_len(&vault, id), 4);

    assert_eq!(
        listing(&vault, id),
        [
            ("note.txt".to_owned(), 5, true),
            ("all.bin".to_owned(), 256, true),
            ("big.bin".to_owned(), 100 * 1024, true),
            ("empty".to_owned(), 0, true),
        ]
    );
    assert_eq!(read(&vault, id, "note.txt"), b"hello");
    assert_eq!(read(&vault, id, "all.bin"), all_values);
    assert_eq!(read(&vault, id, "big.bin"), big);
    assert!(vault.read_attachment(id, "empty").unwrap().is_empty());

    let back = assert_round_trip(&mut vault);
    assert_eq!(listing(&back, id), listing(&vault, id));
    assert_eq!(read(&back, id, "all.bin"), all_values);
    assert_eq!(read(&back, id, "big.bin"), big);
    assert!(back.read_attachment(id, "empty").unwrap().is_empty());
}

#[test]
fn names_with_spaces_and_unicode_survive_a_save() {
    let (mut vault, id) = one_entry();
    for (index, name) in [" lead.txt", "trail.txt ", "a  b.txt", "é 日本 🔑.pdf"]
        .into_iter()
        .enumerate()
    {
        vault
            .add_attachment(id, name, &bytes(index as u8, 10 + index))
            .unwrap();
    }
    let back = assert_round_trip(&mut vault);
    assert_eq!(
        names(&back, id),
        [" lead.txt", "trail.txt ", "a  b.txt", "é 日本 🔑.pdf"]
    );
}

#[test]
fn add_is_refused_for_bad_names_and_unknown_entries() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a.txt", b"1").unwrap();
    refused(&mut vault, EditError::DuplicateAttachmentName, |v| {
        v.add_attachment(id, "a.txt", b"2")
    });
    refused(&mut vault, EditError::EmptyAttachmentName, |v| {
        v.add_attachment(id, "", b"2")
    });
    refused(&mut vault, EditError::EmptyAttachmentName, |v| {
        v.add_attachment(id, "  \t", b"2")
    });
    for bad in ["dir/file", "dir\\file", "new\nline", "tab\tname"] {
        refused(&mut vault, EditError::InvalidAttachmentName, |v| {
            v.add_attachment(id, bad, b"2")
        });
    }
    refused(
        &mut vault,
        EditError::InvalidText {
            field: "attachment name",
        },
        |v| v.add_attachment(id, "bell\u{7}", b"2"),
    );
    let ghost = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(ghost), |v| {
        v.add_attachment(ghost, "a", b"2")
    });
    // names are compared exactly
    vault.add_attachment(id, "A.txt", b"3").unwrap();
    assert_eq!(names(&vault, id), ["a.txt", "A.txt"]);
}

#[test]
fn read_errors() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"x").unwrap();
    assert_eq!(
        vault.read_attachment(id, "b").unwrap_err(),
        EditError::AttachmentNotFound(id)
    );
    let ghost = EntryId::from_bytes([9; 16]);
    assert_eq!(
        vault.read_attachment(ghost, "a").unwrap_err(),
        EditError::EntryNotFound(ghost)
    );
    assert_eq!(
        vault.read_history_attachment(id, 5, "a").unwrap_err(),
        EditError::VersionNotFound {
            entry: id,
            index: 5
        }
    );
    // the version before the add had no attachment
    assert_eq!(
        vault.read_history_attachment(id, 0, "a").unwrap_err(),
        EditError::AttachmentNotFound(id)
    );
}

// ---- rename ---------------------------------------------------------------------------------

#[test]
fn rename_keeps_content_and_place() {
    let (mut vault, id) = one_entry();
    for name in ["a", "b", "c"] {
        vault.add_attachment(id, name, name.as_bytes()).unwrap();
    }
    saved(&mut vault);
    assert_eq!(vault.rename_attachment(id, "b", "B.txt"), Ok(true));
    assert_eq!(names(&vault, id), ["a", "B.txt", "c"]);
    assert_eq!(read(&vault, id, "B.txt"), b"b");
    assert_eq!(history_len(&vault, id), 4);
    assert!(vault.has_unsaved_changes());
    // the history version before the rename still has the old name
    let version = vault.entry(id).unwrap().history_version(3).unwrap();
    assert_eq!(
        version.attachments().map(|a| a.name).collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    assert_eq!(
        vault
            .read_history_attachment(id, 3, "b")
            .unwrap()
            .as_slice(),
        b"b"
    );
    // one pooled binary per content, renaming added none
    assert_eq!(vault.db.num_attachments(), 3);
    let back = assert_round_trip(&mut vault);
    assert_eq!(names(&back, id), ["a", "B.txt", "c"]);
}

#[test]
fn rename_errors_and_no_ops() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"1").unwrap();
    vault.add_attachment(id, "b", b"2").unwrap();
    unchanged(&mut vault, |v| v.rename_attachment(id, "a", "a"));
    refused(&mut vault, EditError::AttachmentNotFound(id), |v| {
        v.rename_attachment(id, "zz", "c")
    });
    refused(&mut vault, EditError::DuplicateAttachmentName, |v| {
        v.rename_attachment(id, "a", "b")
    });
    refused(&mut vault, EditError::EmptyAttachmentName, |v| {
        v.rename_attachment(id, "a", " ")
    });
    refused(&mut vault, EditError::InvalidAttachmentName, |v| {
        v.rename_attachment(id, "a", "x/y")
    });
    let ghost = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(ghost), |v| {
        v.rename_attachment(ghost, "a", "c")
    });
}

// ---- replace --------------------------------------------------------------------------------

#[test]
fn replace_changes_the_content_and_keeps_name_and_place() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"old").unwrap();
    vault.add_attachment(id, "b", b"other").unwrap();
    saved(&mut vault);
    assert_eq!(
        vault.replace_attachment(id, "a", b"the new content"),
        Ok(true)
    );
    assert_eq!(names(&vault, id), ["a", "b"]);
    assert_eq!(read(&vault, id, "a"), b"the new content");
    assert_eq!(history_len(&vault, id), 3);
    assert!(vault.has_unsaved_changes());
    // the version before still reads the old content
    assert_eq!(
        vault
            .read_history_attachment(id, 2, "a")
            .unwrap()
            .as_slice(),
        b"old"
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(read(&back, id, "a"), b"the new content");
    assert_eq!(read(&back, id, "b"), b"other");
}

#[test]
fn replace_with_the_same_content_or_a_missing_name() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"same").unwrap();
    unchanged(&mut vault, |v| v.replace_attachment(id, "a", b"same"));
    refused(&mut vault, EditError::AttachmentNotFound(id), |v| {
        v.replace_attachment(id, "nope", b"x")
    });
    let ghost = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(ghost), |v| {
        v.replace_attachment(ghost, "a", b"x")
    });
    // an empty replacement is a replacement
    assert_eq!(vault.replace_attachment(id, "a", b""), Ok(true));
    assert!(vault.read_attachment(id, "a").unwrap().is_empty());
}

#[test]
fn replace_keeps_the_protection_flag_of_the_attachment() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"old").unwrap();
    // make the attachment unprotected, as a file from another program may have it
    let attachment_id = vault
        .db
        .get_entry(id.to_kp())
        .unwrap()
        .attachment_ids()
        .next()
        .unwrap()
        .1;
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .attachment_mut(attachment_id)
        .unwrap()
        .data = keepass::db::Value::Unprotected(b"old".to_vec());
    assert_eq!(listing(&vault, id), [("a".to_owned(), 3, false)]);
    vault.replace_attachment(id, "a", b"fresh").unwrap();
    assert_eq!(listing(&vault, id), [("a".to_owned(), 5, false)]);
    // the flag is what the file says: it survives a save
    let back = assert_round_trip(&mut vault);
    assert_eq!(listing(&back, id), [("a".to_owned(), 5, false)]);
}

// ---- delete ---------------------------------------------------------------------------------

#[test]
fn delete_removes_it_from_the_entry_but_not_from_the_history() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"keep me readable").unwrap();
    vault.add_attachment(id, "b", b"2").unwrap();
    saved(&mut vault);
    vault.delete_attachment(id, "a").unwrap();
    assert_eq!(names(&vault, id), ["b"]);
    assert_eq!(history_len(&vault, id), 3);
    assert!(vault.has_unsaved_changes());
    assert!(modified(&vault, id) >= now_seconds() - 5);
    assert_eq!(
        vault.read_attachment(id, "a").unwrap_err(),
        EditError::AttachmentNotFound(id)
    );
    // the content is still in the file, for the history version that had it
    assert_eq!(vault.db.num_attachments(), 2);
    assert_eq!(
        vault
            .read_history_attachment(id, 2, "a")
            .unwrap()
            .as_slice(),
        b"keep me readable"
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(
        back.read_history_attachment(id, 2, "a").unwrap().as_slice(),
        b"keep me readable"
    );
    assert_eq!(names(&back, id), ["b"]);

    // once the history goes, so does the content
    vault.clear_history(id).unwrap();
    assert_eq!(vault.db.num_attachments(), 1);
    let back = assert_round_trip(&mut vault);
    assert_eq!(names(&back, id), ["b"]);
}

#[test]
fn delete_errors() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"1").unwrap();
    refused(&mut vault, EditError::AttachmentNotFound(id), |v| {
        v.delete_attachment(id, "b")
    });
    let ghost = EntryId::from_bytes([9; 16]);
    refused(&mut vault, EditError::EntryNotFound(ghost), |v| {
        v.delete_attachment(ghost, "a")
    });
}

#[test]
fn deleting_the_last_attachment_leaves_an_entry_that_round_trips() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"1").unwrap();
    vault.delete_attachment(id, "a").unwrap();
    vault.clear_history(id).unwrap();
    assert_eq!(vault.db.num_attachments(), 0);
    let back = assert_round_trip(&mut vault);
    assert!(names(&back, id).is_empty());
}

// ---- sharing --------------------------------------------------------------------------------

#[test]
fn identical_content_is_stored_once() {
    let (mut vault, first) = one_entry();
    let second = second_entry(&mut vault);
    let data = bytes(3, 5000);
    vault.add_attachment(first, "one.bin", &data).unwrap();
    vault.add_attachment(second, "two.bin", &data).unwrap();
    // the same bytes under another name in the same entry share too
    vault.add_attachment(first, "again.bin", &data).unwrap();
    vault
        .add_attachment(second, "other.bin", &bytes(4, 5000))
        .unwrap();
    assert_eq!(vault.db.num_attachments(), 2);

    let back = assert_round_trip(&mut vault);
    assert_eq!(back.db.num_attachments(), 2);
    assert_eq!(read(&back, second, "two.bin"), data);
    assert_eq!(read(&back, first, "again.bin"), data);
}

#[test]
fn a_shared_file_is_smaller_than_two_copies() {
    // 200 KiB of bytes that do not compress: sharing shows in the size of the file
    let mut state = 0x1234_5678_9abc_def0u64;
    let random: Vec<u8> = (0..200 * 1024)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    let (mut vault, first) = one_entry();
    let second = second_entry(&mut vault);
    vault.add_attachment(first, "a.bin", &random).unwrap();
    let mut one = Vec::new();
    vault.save_to(&mut one).unwrap();
    vault.add_attachment(second, "b.bin", &random).unwrap();
    let mut two = Vec::new();
    vault.save_to(&mut two).unwrap();
    assert!(
        two.len() < one.len() + 10 * 1024,
        "{} bytes with one copy, {} with the shared second use",
        one.len(),
        two.len()
    );
}

#[test]
fn deleting_from_one_entry_does_not_touch_the_other_or_its_history() {
    let (mut vault, first) = one_entry();
    let second = second_entry(&mut vault);
    vault.add_attachment(first, "a", b"shared").unwrap();
    vault.add_attachment(second, "b", b"shared").unwrap();
    assert_eq!(vault.db.num_attachments(), 1);
    vault.delete_attachment(first, "a").unwrap();
    assert_eq!(read(&vault, second, "b"), b"shared");
    // the second entry's history is untouched by the first's changes
    assert_eq!(history_len(&vault, second), 1);
    vault.clear_history(first).unwrap();
    assert_eq!(
        vault.db.num_attachments(),
        1,
        "the second entry still uses it"
    );
    assert_eq!(read(&vault, second, "b"), b"shared");
    let back = assert_round_trip(&mut vault);
    assert_eq!(read(&back, second, "b"), b"shared");
    assert!(names(&back, first).is_empty());
}

#[test]
fn replacing_in_one_entry_leaves_the_shared_content_to_the_other() {
    let (mut vault, first) = one_entry();
    let second = second_entry(&mut vault);
    vault.add_attachment(first, "a", b"shared").unwrap();
    vault.add_attachment(second, "b", b"shared").unwrap();
    vault.replace_attachment(first, "a", b"first only").unwrap();
    assert_eq!(read(&vault, second, "b"), b"shared");
    assert_eq!(read(&vault, first, "a"), b"first only");
    assert_eq!(vault.db.num_attachments(), 2);
    // replacing back to the shared content shares it again
    vault.replace_attachment(first, "a", b"shared").unwrap();
    assert_eq!(
        vault.db.num_attachments(),
        2,
        "the version in the history keeps `first only`"
    );
    vault.clear_history(first).unwrap();
    assert_eq!(vault.db.num_attachments(), 1);
    let back = assert_round_trip(&mut vault);
    assert_eq!(read(&back, first, "a"), b"shared");
    assert_eq!(read(&back, second, "b"), b"shared");
}

#[test]
fn deleting_an_entry_for_good_keeps_what_another_entry_shares() {
    let (mut vault, first) = one_entry();
    let second = second_entry(&mut vault);
    vault.add_attachment(first, "a", b"shared").unwrap();
    vault.add_attachment(second, "b", b"shared").unwrap();
    vault.add_attachment(first, "own", b"mine").unwrap();
    vault.delete_entry(first).unwrap();
    vault.delete_entry(first).unwrap();
    assert!(vault.entry(first).is_none());
    assert_eq!(vault.db.num_attachments(), 1);
    assert_eq!(read(&vault, second, "b"), b"shared");
    assert_round_trip(&mut vault);
}

// ---- history --------------------------------------------------------------------------------

#[test]
fn restoring_a_version_brings_its_attachments_back() {
    let (mut vault, id) = one_entry();
    vault.add_attachment(id, "a", b"first").unwrap();
    vault.replace_attachment(id, "a", b"second").unwrap();
    vault.delete_attachment(id, "a").unwrap();
    // version 2 is the state with "second"
    assert_eq!(vault.restore_history_version(id, 2), Ok(true));
    assert_eq!(read(&vault, id, "a"), b"second");
    assert_eq!(
        vault
            .read_history_attachment(id, 1, "a")
            .unwrap()
            .as_slice(),
        b"first"
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(read(&back, id, "a"), b"second");
}

#[test]
fn the_history_size_limit_counts_attachments() {
    let (mut vault, id) = one_entry();
    vault.set_history_max_size(Some(150)).unwrap();
    vault.add_attachment(id, "a", &[1; 100]).unwrap();
    vault.replace_attachment(id, "a", &[2; 100]).unwrap();
    vault.replace_attachment(id, "a", &[3; 100]).unwrap();
    // the versions holding the first and second contents do not fit together with the third
    let count = vault.db.num_attachments();
    assert!(count <= 3);
    assert!(
        history_len(&vault, id) < 3,
        "the limit dropped old versions"
    );
    let contents: Vec<u8> = vault
        .db
        .iter_all_attachments()
        .map(|a| a.data.get()[0])
        .collect();
    assert!(contents.contains(&3));
    let back = assert_round_trip(&mut vault);
    assert_eq!(read(&back, id, "a"), [3; 100]);
}

// ---- files written by KeePassXC -------------------------------------------------------------

#[test]
fn attachments_of_a_keepassxc_file_read_back_and_can_be_edited() {
    let mut vault = Vault::open(
        &std::fs::read(testdata("xc-ref-aes.kdbx")).unwrap(),
        credentials_for("xc-ref-aes.kdbx"),
    )
    .unwrap();
    let small = std::fs::read(testdata("att-small.txt")).unwrap();
    let hundred = std::fs::read(testdata("att-100k.bin")).unwrap();
    let mut found: Vec<(EntryId, String, usize)> = Vec::new();
    for entry in vault.entries() {
        for attachment in entry.attachments() {
            assert!(
                attachment.protected,
                "KeePassXC writes attachments protected"
            );
            found.push((entry.id(), attachment.name.to_owned(), attachment.size));
        }
    }
    assert_eq!(found.len(), 2, "{found:?}");
    for (id, name, size) in &found {
        let content = vault.read_attachment(*id, name).unwrap();
        let expected = if *size == small.len() {
            &small
        } else {
            &hundred
        };
        assert_eq!(content.as_slice(), expected.as_slice(), "{name}");
    }
    // edit: add one, replace one, rename one, delete one; save; the rest is intact
    let (id, name, _) = found[0].clone();
    vault
        .add_attachment(id, "added.bin", &bytes(1, 300))
        .unwrap();
    vault.rename_attachment(id, &name, "renamed").unwrap();
    let (other_id, other_name, _) = found[1].clone();
    vault.delete_attachment(other_id, &other_name).unwrap();
    let mut saved_bytes = Vec::new();
    vault.save_to(&mut saved_bytes).unwrap();
    let back = Vault::open(&saved_bytes, credentials_for("xc-ref-aes.kdbx")).unwrap();
    assert!(super::file::tests::same_content(&vault, &back));
    assert_eq!(read(&back, id, "added.bin"), bytes(1, 300));
    assert_eq!(read(&back, id, "renamed").len(), found[0].2);
    assert!(names(&back, other_id).iter().all(|n| *n != other_name));
}

#[test]
fn saving_with_verification_after_an_attachment_vanished_from_the_middle() {
    // attachments 0, 1, 2; the first one goes (entry and history), leaving a gap in the numbers
    // the vault keeps, which the file does not have: the save must still verify
    let dir = TestDir::new("att-gap");
    let path = dir.0.join("gap.kdbx");
    let mut file = VaultFile::create(
        &path,
        "gap",
        super::file::tests::password(super::edit_tests::PW),
        &super::edit_tests::fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    let top = root(file.vault());
    let id = file
        .vault_mut()
        .create_entry(top, &EntryFields::new().title("t"))
        .unwrap();
    for (name, data) in [("a", b"AAAA"), ("b", b"BBBB"), ("c", b"CCCC")] {
        file.vault_mut().add_attachment(id, name, data).unwrap();
    }
    file.vault_mut().delete_attachment(id, "a").unwrap();
    file.vault_mut().clear_history(id).unwrap();
    file.save(SaveOptions::default()).unwrap();
    let back =
        Vault::open_path(&path, super::file::tests::password(super::edit_tests::PW)).unwrap();
    assert_eq!(names(&back, id), ["b", "c"]);
    assert_eq!(read(&back, id, "b"), b"BBBB");
    assert_eq!(read(&back, id, "c"), b"CCCC");
}

#[test]
fn names_a_file_already_has_can_be_read_renamed_and_deleted() {
    // KeePassXC accepts any name (verified with `attachment-import`: empty, `a/b`, a tab);
    // such a file opens, and the entry can be tidied up with the checked operations
    let (mut vault, id) = one_entry();
    for (name, data) in [("a/b.txt", b"1"), ("with\ttab", b"2"), ("plain", b"3")] {
        vault
            .db
            .entry_mut(id.to_kp())
            .unwrap()
            .add_attachment(name, keepass::db::Value::protected(data.to_vec()));
    }
    let back = assert_round_trip(&mut vault);
    assert_eq!(names(&back, id), ["a/b.txt", "with\ttab", "plain"]);
    assert_eq!(read(&vault, id, "a/b.txt"), b"1");
    assert_eq!(vault.rename_attachment(id, "a/b.txt", "b.txt"), Ok(true));
    vault.delete_attachment(id, "with\ttab").unwrap();
    assert_eq!(names(&vault, id), ["b.txt", "plain"]);
    // renaming to a name like that is refused
    refused(&mut vault, EditError::InvalidAttachmentName, |v| {
        v.rename_attachment(id, "plain", "x/y")
    });
}
