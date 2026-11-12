//! Tests of the entry history (step 1.4): versions stored by edits, their order, the limits of
//! the database, reading old versions (with their secrets), restoring and deleting versions.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use keepass::db::Value;

use super::edit_tests::{age_entry, assert_round_trip, new_vault, now_seconds, reopen, root};
use super::file::tests::{FAST, FAST_PW, password, same_content, testdata};
use super::*;

/// A vault with one entry whose password is `p0`.
fn one_entry() -> (Vault, EntryId) {
    let mut vault = new_vault();
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new()
                .title("t0")
                .username("u")
                .password("p0")
                .notes("n0"),
        )
        .unwrap();
    (vault, id)
}

/// Edits the password to `p1`, `p2`, ... `p{count}`.
fn edit_passwords(vault: &mut Vault, id: EntryId, count: usize) {
    for i in 1..=count {
        let password = format!("p{i}");
        assert!(
            vault
                .update_entry(id, &EntryFields::new().password(&password))
                .unwrap()
        );
    }
}

fn passwords(vault: &Vault, id: EntryId) -> Vec<String> {
    vault
        .entry(id)
        .unwrap()
        .history()
        .map(|v| v.password().unwrap().as_str().to_owned())
        .collect()
}

fn history_len(vault: &Vault, id: EntryId) -> usize {
    vault.entry(id).unwrap().history_count()
}

fn set_limits(vault: &mut Vault, items: Option<isize>, size: Option<isize>) {
    vault.db.meta.history_max_items = items;
    vault.db.meta.history_max_size = size;
}

// ---- storing versions -----------------------------------------------------------------------

#[test]
fn each_edit_stores_the_previous_state_oldest_first() {
    let (mut vault, id) = one_entry();
    assert_eq!(history_len(&vault, id), 0);
    age_entry(&mut vault, id, 1_000_000);
    edit_passwords(&mut vault, id, 3);
    assert_eq!(passwords(&vault, id), ["p0", "p1", "p2"]);
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p3");
    let indexes: Vec<usize> = vault
        .entry(id)
        .unwrap()
        .history()
        .map(|v| v.index())
        .collect();
    assert_eq!(indexes, [0, 1, 2]);
    // the first version has the times the entry had before the first edit
    let first = vault.entry(id).unwrap().history_version(0).unwrap();
    assert_eq!(first.times().modified.unwrap().unix_seconds(), 1_000_000);
    assert_eq!(first.title(), "t0");
    assert_eq!(first.username(), "u");
    assert_eq!(first.notes(), "n0");
    // a version made by an edit later has the (then current) newer time
    let last = vault.entry(id).unwrap().history_version(2).unwrap();
    assert!((now_seconds() - last.times().modified.unwrap().unix_seconds()).abs() <= 2);
    assert!(vault.entry(id).unwrap().history_version(3).is_none());
    // versions are plain entries without history of their own
    assert_eq!(
        vault
            .db
            .get_entry(id.to_kp())
            .unwrap()
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .filter(|v| v.history.is_some())
            .count(),
        0
    );
    // order and content survive saving
    let back = assert_round_trip(&mut vault);
    assert_eq!(passwords(&back, id), ["p0", "p1", "p2"]);
}

#[test]
fn an_edit_of_several_fields_makes_one_version() {
    let (mut vault, id) = one_entry();
    vault
        .update_entry(
            id,
            &EntryFields::new()
                .title("t1")
                .username("u1")
                .password("p1")
                .url("x")
                .notes("n1"),
        )
        .unwrap();
    assert_eq!(history_len(&vault, id), 1);
    let version = vault.entry(id).unwrap().history_version(0).unwrap();
    assert_eq!(
        (
            version.title(),
            version.username(),
            version.url(),
            version.notes()
        ),
        ("t0", "u", "", "n0")
    );
}

#[test]
fn an_edit_that_changes_nothing_leaves_no_version() {
    let (mut vault, id) = one_entry();
    assert!(
        !vault
            .update_entry(id, &EntryFields::new().title("t0").password("p0"))
            .unwrap()
    );
    assert_eq!(history_len(&vault, id), 0);
    // nor does a move, or a rename of the group around it
    let other = vault.create_group(root(&vault), "g").unwrap();
    vault.move_entry(id, other).unwrap();
    assert_eq!(history_len(&vault, id), 0);
}

#[test]
fn history_survives_moving_the_entry_and_saving() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 2);
    let other = vault.create_group(root(&vault), "g").unwrap();
    vault.move_entry(id, other).unwrap();
    edit_passwords(&mut vault, id, 0);
    vault
        .update_entry(id, &EntryFields::new().notes("after the move"))
        .unwrap();
    let back = assert_round_trip(&mut vault);
    assert_eq!(history_len(&back, id), 3);
    assert_eq!(passwords(&back, id), ["p0", "p1", "p2"]);
    // delete into the bin and save again: the history comes along
    vault.delete_entry(id).unwrap();
    let back = assert_round_trip(&mut vault);
    assert_eq!(history_len(&back, id), 3);
}

#[test]
fn history_of_an_existing_database_is_readable_and_extended_in_order() {
    let mut vault = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
    let e1 = vault.entries().find(|e| e.title() == "e1").unwrap().id();
    let before: Vec<String> = vault
        .entry(e1)
        .unwrap()
        .history()
        .map(|v| v.title().to_owned())
        .collect();
    assert_eq!(before, ["e1-old"]);
    vault
        .update_entry(e1, &EntryFields::new().title("e1-new"))
        .unwrap();
    let after: Vec<String> = vault
        .entry(e1)
        .unwrap()
        .history()
        .map(|v| v.title().to_owned())
        .collect();
    assert_eq!(after, ["e1-old", "e1"], "the new version goes last");
    assert_eq!(vault.entry(e1).unwrap().title(), "e1-new");
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    let back = Vault::open(&out, password(FAST_PW)).unwrap();
    assert!(same_content(&vault, &back));
}

// ---- reading versions -----------------------------------------------------------------------

#[test]
fn old_passwords_are_only_reachable_as_secrets() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 1);
    let version = vault.entry(id).unwrap().history_version(0).unwrap();
    let secret = version.password().unwrap();
    assert_eq!(secret.as_str(), "p0");
    assert_eq!(version.field_secret("Password").unwrap().as_str(), "p0");
    assert_eq!(
        version.unprotected_field("Password"),
        None,
        "protected value not listed"
    );
    assert_eq!(version.unprotected_field("Title"), Some("t0"));
    let shown = format!("{version:?} {secret:?}");
    assert!(
        !shown.contains("p0") || shown.contains("redacted"),
        "{shown}"
    );
    assert!(!format!("{version:?}").contains("p0"));
    assert!(version.tags().is_empty());
    assert_eq!(version.custom_fields().count(), 0);
    assert_eq!(version.attachments().count(), 0);
    assert_eq!(version.icon(), Some(IconRef::Standard(0)));
}

// ---- limits ---------------------------------------------------------------------------------

#[test]
fn the_version_count_is_limited_by_the_database() {
    let (mut vault, id) = one_entry();
    set_limits(&mut vault, Some(2), Some(-1));
    assert_eq!(vault.metadata().history_max_items(), Some(2));
    assert_eq!(vault.metadata().history_max_size(), None);
    edit_passwords(&mut vault, id, 5);
    // the newest two versions (the states before the 4th and 5th edit)
    assert_eq!(passwords(&vault, id), ["p3", "p4"]);
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p5");
    let back = assert_round_trip(&mut vault);
    assert_eq!(passwords(&back, id), ["p3", "p4"]);
}

#[test]
fn a_limit_of_zero_keeps_no_history_and_a_negative_one_keeps_all() {
    let (mut vault, id) = one_entry();
    set_limits(&mut vault, Some(0), None);
    edit_passwords(&mut vault, id, 3);
    assert_eq!(history_len(&vault, id), 0);
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p3");
    assert_round_trip(&mut vault);

    let (mut vault, id) = one_entry();
    set_limits(&mut vault, Some(-1), Some(-1));
    assert_eq!(vault.metadata().history_max_items(), None);
    edit_passwords(&mut vault, id, 25);
    assert_eq!(history_len(&vault, id), 25);
}

#[test]
fn without_limits_in_the_file_keepassxcs_defaults_apply() {
    let (mut vault, id) = one_entry();
    set_limits(&mut vault, None, None);
    assert_eq!(vault.metadata().history_max_items(), Some(10));
    assert_eq!(vault.metadata().history_max_size(), Some(6 * 1024 * 1024));
    edit_passwords(&mut vault, id, 13);
    assert_eq!(history_len(&vault, id), 10);
    let expected: Vec<String> = (3..13).map(|i| format!("p{i}")).collect();
    assert_eq!(passwords(&vault, id), expected);
}

#[test]
fn a_new_database_keeps_ten_versions_and_six_mib() {
    let vault = new_vault();
    assert_eq!(vault.metadata().history_max_items(), Some(10));
    assert_eq!(vault.metadata().history_max_size(), Some(6 * 1024 * 1024));
}

/// The size of a version is the sum of the byte lengths of its field names and values.
#[test]
fn the_size_limit_drops_the_oldest_versions_like_keepassxc() {
    let (mut vault, id) = one_entry();
    let note = |c: char| c.to_string().repeat(1000);
    vault
        .update_entry(id, &EntryFields::new().notes(&note('a')))
        .unwrap();
    // a version of this entry weighs: keys 5 + 8 + 8 + 3 + 5, values 2 + 1 + 2 + 0 (no URL)
    // + 1000 (the note)
    let weight = (5 + 8 + 8 + 3 + 5) + (2 + 1 + 2 + 1000);
    assert_eq!(weight, 1034);
    // room for two versions, not for three
    set_limits(&mut vault, Some(-1), Some(2 * weight as isize + 10));
    for c in ['b', 'c', 'd', 'e'] {
        vault
            .update_entry(id, &EntryFields::new().notes(&note(c)))
            .unwrap();
        assert!(history_len(&vault, id) <= 2);
    }
    assert_eq!(history_len(&vault, id), 2);
    let notes: Vec<String> = vault
        .entry(id)
        .unwrap()
        .history()
        .map(|v| v.notes().chars().next().unwrap().to_string())
        .collect();
    assert_eq!(notes, ["c", "d"], "the newest versions stay");
    assert_eq!(vault.entry(id).unwrap().notes(), note('e'));
    assert_round_trip(&mut vault);

    // a limit under the size of one version keeps none
    set_limits(&mut vault, Some(-1), Some(weight as isize - 1));
    vault
        .update_entry(id, &EntryFields::new().notes(&note('f')))
        .unwrap();
    assert_eq!(history_len(&vault, id), 0);
    // zero keeps none either
    set_limits(&mut vault, Some(-1), Some(0));
    vault
        .update_entry(id, &EntryFields::new().notes(&note('g')))
        .unwrap();
    assert_eq!(history_len(&vault, id), 0);
}

#[test]
fn attachments_count_once_and_not_when_the_entry_still_has_them() {
    let (mut vault, id) = one_entry();
    let blob = vec![7u8; 5000];
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .add_attachment("blob.bin", Value::protected(blob));
    // a tiny limit that only the attachment could break: it is held by the entry itself, so
    // the versions that share it do not weigh it
    set_limits(&mut vault, Some(-1), Some(2_000));
    edit_passwords(&mut vault, id, 3);
    assert_eq!(history_len(&vault, id), 3);
    // the versions share the attachment with the entry: one copy in the database
    assert_eq!(vault.db.num_attachments(), 1);
    assert_round_trip(&mut vault);

    // an attachment only the history still holds counts, once, for the newest version
    // that has it: 5000 bytes is over the limit, so every version holding it goes
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .remove_attachment_by_name("blob.bin");
    assert_eq!(vault.db.num_attachments(), 1, "kept for the history");
    vault
        .update_entry(id, &EntryFields::new().notes("trigger"))
        .unwrap();
    // the version just made has no attachment; the older ones are over the limit
    assert_eq!(history_len(&vault, id), 1);
    assert_eq!(vault.db.num_attachments(), 0, "nothing holds it any more");
    assert_round_trip(&mut vault);
}

// ---- restoring and deleting -----------------------------------------------------------------

#[test]
fn restore_history_version_brings_the_old_content_back_and_keeps_the_trail() {
    let (mut vault, id) = one_entry();
    vault
        .update_entry(id, &EntryFields::new().title("t1").password("p1").url("u1"))
        .unwrap();
    vault
        .update_entry(
            id,
            &EntryFields::new().title("t2").password("p2").notes("n2"),
        )
        .unwrap();
    age_entry(&mut vault, id, 1_000_000);
    vault.mark_saved();
    assert_eq!(history_len(&vault, id), 2);

    assert_eq!(vault.restore_history_version(id, 0), Ok(true));
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.title(), "t0");
    assert_eq!(entry.username(), "u");
    assert_eq!(entry.url(), "");
    assert_eq!(entry.notes(), "n0");
    assert_eq!(entry.password().unwrap().as_str(), "p0");
    // what it was just before is a new version; the restored one stays
    assert_eq!(history_len(&vault, id), 3);
    assert_eq!(passwords(&vault, id), ["p0", "p1", "p2"]);
    assert!((now_seconds() - entry.times().modified.unwrap().unix_seconds()).abs() <= 2);
    assert!(vault.has_unsaved_changes());
    // the restored version is the same content as the entry now: restoring it again does nothing
    vault.mark_saved();
    assert_eq!(vault.restore_history_version(id, 0), Ok(false));
    assert_eq!(history_len(&vault, id), 3);
    assert!(!vault.has_unsaved_changes());
    // and the restore can be undone from the new version
    assert_eq!(vault.restore_history_version(id, 2), Ok(true));
    assert_eq!(vault.entry(id).unwrap().title(), "t2");
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p2");
    let back = assert_round_trip(&mut vault);
    assert_eq!(history_len(&back, id), 4);
}

#[test]
fn restore_history_version_does_not_touch_the_entrys_place_or_creation() {
    let (mut vault, id) = one_entry();
    let other = vault.create_group(root(&vault), "g").unwrap();
    edit_passwords(&mut vault, id, 1);
    vault.move_entry(id, other).unwrap();
    let before = vault.entry(id).unwrap().times();
    vault.restore_history_version(id, 0).unwrap();
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.group(), other);
    assert_eq!(entry.times().created, before.created);
    assert_eq!(entry.times().location_changed, before.location_changed);
    assert_round_trip(&mut vault);
}

#[test]
fn restore_history_version_respects_the_limits() {
    let (mut vault, id) = one_entry();
    set_limits(&mut vault, Some(2), None);
    edit_passwords(&mut vault, id, 2);
    assert_eq!(passwords(&vault, id), ["p0", "p1"]);
    vault.restore_history_version(id, 0).unwrap();
    // the current state (p2) became a version, the oldest (p0) went
    assert_eq!(passwords(&vault, id), ["p1", "p2"]);
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p0");
    assert_round_trip(&mut vault);
}

#[test]
fn restore_history_version_errors() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 1);
    vault.mark_saved();
    let missing = EntryId::from_bytes([7; 16]);
    assert_eq!(
        vault.restore_history_version(missing, 0),
        Err(EditError::EntryNotFound(missing))
    );
    assert_eq!(
        vault.restore_history_version(id, 1),
        Err(EditError::VersionNotFound {
            entry: id,
            index: 1
        })
    );
    assert_eq!(
        vault.restore_history_version(id, usize::MAX),
        Err(EditError::VersionNotFound {
            entry: id,
            index: usize::MAX
        })
    );
    assert!(!vault.has_unsaved_changes());
    assert_eq!(history_len(&vault, id), 1);
}

#[test]
fn delete_history_version_removes_one_and_leaves_the_entry_alone() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 3);
    age_entry(&mut vault, id, 1_000_000);
    vault.mark_saved();
    vault.delete_history_version(id, 1).unwrap();
    assert_eq!(passwords(&vault, id), ["p0", "p2"]);
    let indexes: Vec<usize> = vault
        .entry(id)
        .unwrap()
        .history()
        .map(|v| v.index())
        .collect();
    assert_eq!(indexes, [0, 1], "later versions move down");
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.password().unwrap().as_str(), "p3");
    assert_eq!(entry.times().modified.unwrap().unix_seconds(), 1_000_000);
    assert!(vault.has_unsaved_changes());
    let back = assert_round_trip(&mut vault);
    assert_eq!(passwords(&back, id), ["p0", "p2"]);

    vault.delete_history_version(id, 0).unwrap();
    vault.delete_history_version(id, 0).unwrap();
    assert_eq!(history_len(&vault, id), 0);
    assert_round_trip(&mut vault);

    let missing = EntryId::from_bytes([7; 16]);
    assert_eq!(
        vault.delete_history_version(missing, 0),
        Err(EditError::EntryNotFound(missing))
    );
    vault.mark_saved();
    assert_eq!(
        vault.delete_history_version(id, 0),
        Err(EditError::VersionNotFound {
            entry: id,
            index: 0
        })
    );
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn clear_history_removes_every_version() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 4);
    age_entry(&mut vault, id, 1_000_000);
    vault.mark_saved();
    assert_eq!(vault.clear_history(id), Ok(4));
    assert_eq!(history_len(&vault, id), 0);
    assert_eq!(vault.entry(id).unwrap().password().unwrap().as_str(), "p4");
    assert_eq!(
        vault
            .entry(id)
            .unwrap()
            .times()
            .modified
            .unwrap()
            .unix_seconds(),
        1_000_000
    );
    assert!(vault.has_unsaved_changes());
    assert_round_trip(&mut vault);
    // nothing left to clear: not a change
    vault.mark_saved();
    assert_eq!(vault.clear_history(id), Ok(0));
    assert!(!vault.has_unsaved_changes());
    let missing = EntryId::from_bytes([7; 16]);
    assert_eq!(
        vault.clear_history(missing),
        Err(EditError::EntryNotFound(missing))
    );
    // editing again starts a new history
    edit_passwords(&mut vault, id, 1);
    assert_eq!(passwords(&vault, id), ["p4"]);
}

#[test]
fn deleting_versions_drops_the_attachments_only_they_held() {
    let (mut vault, id) = one_entry();
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .add_attachment("a.bin", Value::protected(vec![1u8; 100]));
    edit_passwords(&mut vault, id, 1); // version 0 holds a.bin
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .remove_attachment_by_name("a.bin");
    assert_eq!(vault.db.num_attachments(), 1, "the version still holds it");
    vault.delete_history_version(id, 0).unwrap();
    assert_eq!(vault.db.num_attachments(), 0);
    assert_round_trip(&mut vault);
}

#[test]
fn restoring_a_version_restores_its_attachments() {
    let (mut vault, id) = one_entry();
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .add_attachment("a.bin", Value::protected(vec![1u8; 100]));
    edit_passwords(&mut vault, id, 1);
    vault
        .db
        .entry_mut(id.to_kp())
        .unwrap()
        .remove_attachment_by_name("a.bin");
    assert_eq!(vault.restore_history_version(id, 0), Ok(true));
    let names: Vec<&str> = vault
        .entry(id)
        .unwrap()
        .attachments()
        .map(|a| a.name)
        .collect();
    assert_eq!(names, ["a.bin"]);
    assert_eq!(
        vault.entry(id).unwrap().attachments().next().unwrap().size,
        100
    );
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().attachments().count(), 1);
}

#[test]
fn history_of_a_permanently_deleted_entry_is_gone_with_it() {
    let (mut vault, id) = one_entry();
    edit_passwords(&mut vault, id, 2);
    vault.delete_entry(id).unwrap();
    vault.delete_entry(id).unwrap();
    assert!(vault.entry(id).is_none());
    assert_eq!(vault.db.num_entries(), 0);
    let back = reopen(&mut vault);
    assert!(back.entry(id).is_none());
}
