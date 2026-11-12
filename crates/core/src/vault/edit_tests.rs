//! Tests of step 1.4: creating, changing, moving and deleting entries and groups, the recycle
//! bin, and the unsaved-changes flag. History has its own file (`history_tests.rs`).
//!
//! Vaults are made in memory with a cheap key derivation; round trips go through the real
//! encryption (`save_to` and `Vault::open`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use chrono::NaiveDateTime;
use keepass::db::{Times, Value, fields};

use super::file::tests::{
    FAST, FAST_PW, TestDir, XC_PW, credentials_for, password, same_content, testdata,
};
use super::*;

pub(super) const PW: &str = "edit-test-pw";

pub(super) fn fast_settings() -> CryptoSettings {
    CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 1_000 },
        ..CryptoSettings::default()
    }
}

/// A new, empty database, cheap to save and open.
pub(super) fn new_vault() -> Vault {
    Vault::create(
        "edit tests",
        password(PW),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap()
}

/// Saves to memory and opens the result.
pub(super) fn reopen(vault: &mut Vault) -> Vault {
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    Vault::open(&out, password(PW)).unwrap()
}

pub(super) fn root(vault: &Vault) -> GroupId {
    vault.root().id()
}

/// Saves, reopens, and checks that the reopened database is the one in memory.
pub(super) fn assert_round_trip(vault: &mut Vault) -> Vault {
    let back = reopen(vault);
    assert!(
        same_content(vault, &back),
        "the reopened database differs from the one in memory"
    );
    back
}

pub(super) fn time(seconds: i64) -> NaiveDateTime {
    chrono::DateTime::from_timestamp(seconds, 0)
        .unwrap()
        .naive_utc()
}

/// Sets every time of an entry to `seconds`, so that a change to "now" is visible.
pub(super) fn age_entry(vault: &mut Vault, id: EntryId, seconds: i64) {
    let mut entry = vault.db.entry_mut(id.to_kp()).unwrap();
    entry.times.last_modification = Some(time(seconds));
    entry.times.last_access = Some(time(seconds));
    entry.times.location_changed = Some(time(seconds));
}

pub(super) fn age_group(vault: &mut Vault, id: GroupId, seconds: i64) {
    let mut group = vault.db.group_mut(id.to_kp()).unwrap();
    group.times.last_modification = Some(time(seconds));
    group.times.last_access = Some(time(seconds));
    group.times.location_changed = Some(time(seconds));
}

pub(super) fn now_seconds() -> i64 {
    Times::now().and_utc().timestamp()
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

fn group_modified(vault: &Vault, id: GroupId) -> i64 {
    vault
        .db
        .get_group(id.to_kp())
        .unwrap()
        .times
        .last_modification
        .unwrap()
        .and_utc()
        .timestamp()
}

fn is_deleted(vault: &Vault, uuid: uuid::Uuid) -> bool {
    vault.db.deleted_objects.contains_key(&uuid)
}

fn entry_uuid(id: EntryId) -> uuid::Uuid {
    id.to_kp().uuid()
}

fn group_uuid(id: GroupId) -> uuid::Uuid {
    id.to_kp().uuid()
}

/// A tree to work on: root > { work > { mail }, play }, with entries `a` (root), `b` (work),
/// `c` (mail). Returns the vault, saved once (so that it has no unsaved changes).
struct Tree {
    vault: Vault,
    work: GroupId,
    mail: GroupId,
    play: GroupId,
    a: EntryId,
    b: EntryId,
    c: EntryId,
}

fn tree() -> Tree {
    let mut vault = new_vault();
    let root = root(&vault);
    let work = vault.create_group(root, "work").unwrap();
    let mail = vault.create_group(work, "mail").unwrap();
    let play = vault.create_group(root, "play").unwrap();
    let a = vault
        .create_entry(
            root,
            &EntryFields::new()
                .title("a")
                .username("ua")
                .password("pa")
                .url("http://a")
                .notes("na"),
        )
        .unwrap();
    let b = vault
        .create_entry(work, &EntryFields::new().title("b").password("pb"))
        .unwrap();
    let c = vault
        .create_entry(mail, &EntryFields::new().title("c").password("pc"))
        .unwrap();
    vault.mark_saved();
    Tree {
        vault,
        work,
        mail,
        play,
        a,
        b,
        c,
    }
}

fn titles_in(vault: &Vault, group: GroupId) -> Vec<String> {
    vault
        .group(group)
        .unwrap()
        .entries()
        .map(|e| e.title().to_owned())
        .collect()
}

fn names_in(vault: &Vault, group: GroupId) -> Vec<String> {
    vault
        .group(group)
        .unwrap()
        .children()
        .map(|g| g.name().to_owned())
        .collect()
}

// ---- creating entries -----------------------------------------------------------------------

#[test]
fn create_entry_stores_the_fields_and_the_defaults_of_a_new_entry() {
    let mut vault = new_vault();
    let root = root(&vault);
    age_group(&mut vault, root, 1_000_000);
    vault.mark_saved();
    let id = vault
        .create_entry(
            root,
            &EntryFields::new()
                .title("Mail")
                .username("me@example.com")
                .password("s3cret")
                .url("https://mail.example.com")
                .notes("two\nlines"),
        )
        .unwrap();
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.title(), "Mail");
    assert_eq!(entry.username(), "me@example.com");
    assert_eq!(entry.url(), "https://mail.example.com");
    assert_eq!(entry.notes(), "two\nlines");
    assert_eq!(entry.password().unwrap().as_str(), "s3cret");
    assert_eq!(entry.group(), root);
    assert_eq!(entry.icon(), Some(IconRef::Standard(0)));
    assert_eq!(entry.history_count(), 0);
    assert_eq!(entry.custom_fields().count(), 0);
    assert!(entry.tags().is_empty());
    let times = entry.times();
    let now = now_seconds();
    for t in [
        times.created,
        times.modified,
        times.accessed,
        times.location_changed,
    ] {
        assert!((now - t.unwrap().unix_seconds()).abs() <= 2, "{t:?}");
    }
    assert_eq!(times.expiry, None);
    // the password is protected as the database setting says (default: password only)
    let stored = vault.db.get_entry(id.to_kp()).unwrap();
    assert!(stored.fields[fields::PASSWORD].is_protected());
    assert!(!stored.fields[fields::TITLE].is_protected());
    // all five standard fields exist, in a stable order
    let names: Vec<&str> = stored.fields.keys().map(String::as_str).collect();
    assert_eq!(names, ["Title", "UserName", "Password", "URL", "Notes"]);
    // the group's modification time moved
    assert!((now - group_modified(&vault, root)).abs() <= 2);
    assert_eq!(vault.entry_count(), 1);
    assert!(vault.has_unsaved_changes());
    assert_round_trip(&mut vault);
}

#[test]
fn create_entry_without_fields_is_empty_and_two_entries_get_two_identifiers() {
    let mut vault = new_vault();
    let root = root(&vault);
    let first = vault.create_entry(root, &EntryFields::new()).unwrap();
    let second = vault.create_entry(root, &EntryFields::new()).unwrap();
    assert_ne!(first, second);
    let entry = vault.entry(first).unwrap();
    assert_eq!(
        (entry.title(), entry.username(), entry.url(), entry.notes()),
        ("", "", "", "")
    );
    assert_eq!(entry.password().unwrap().as_str(), "");
    assert_eq!(vault.root().entry_count(), 2);
    let ids: Vec<EntryId> = vault.root().entries().map(|e| e.id()).collect();
    assert_eq!(ids, [first, second], "new entries go last");
    assert_round_trip(&mut vault);
}

#[test]
fn create_entry_follows_the_memory_protection_setting() {
    let mut vault = new_vault();
    vault.db.meta.memory_protection = Some(keepass::db::MemoryProtection {
        protect_title: true,
        protect_username: true,
        protect_password: false,
        protect_url: true,
        protect_notes: true,
    });
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new()
                .title("t")
                .username("u")
                .password("p")
                .url("l")
                .notes("n"),
        )
        .unwrap();
    let stored = vault.db.get_entry(id.to_kp()).unwrap();
    for (name, protected) in [
        ("Title", true),
        ("UserName", true),
        ("Password", false),
        ("URL", true),
        ("Notes", true),
    ] {
        assert_eq!(stored.fields[name].is_protected(), protected, "{name}");
    }
    // protected title is still shown as display text (decision D44), the secret accessor works
    let entry = vault.entry(id).unwrap();
    assert_eq!(entry.title(), "t");
    assert_eq!(entry.password().unwrap().as_str(), "p");
    assert_round_trip(&mut vault);
}

#[test]
fn create_entry_in_an_unknown_group_fails_and_changes_nothing() {
    let mut vault = new_vault();
    vault.mark_saved();
    let missing = GroupId::from_bytes([9; 16]);
    assert_eq!(
        vault.create_entry(missing, &EntryFields::new()),
        Err(EditError::GroupNotFound(missing))
    );
    assert_eq!(vault.entry_count(), 0);
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn text_with_unusual_characters_survives_a_round_trip() {
    let mut vault = new_vault();
    let tricky = "tab\there \"quoted\" <tag> & ampersand ]]> \u{e9}\u{4e2d}\u{1f600} \r\n end  ";
    let id = vault
        .create_entry(
            root(&vault),
            &EntryFields::new()
                .title(tricky)
                .username("  padded  ")
                .password(tricky)
                .url("")
                .notes(tricky),
        )
        .unwrap();
    let back = assert_round_trip(&mut vault);
    let entry = back.entry(id).unwrap();
    assert_eq!(entry.username(), "  padded  ");
    assert_eq!(entry.password().unwrap().as_str(), tricky);
    assert_eq!(entry.title(), tricky);
    assert_eq!(entry.notes(), tricky);
}

#[test]
fn text_xml_cannot_carry_is_refused_before_anything_changes() {
    // KeePassXC cannot open a file with these in it (checked with keepassxc-cli 2.8.0)
    let mut t = tree();
    let before = t.vault.db.clone();
    let root = root(&t.vault);
    for bad in [
        "a\u{1}b", "\u{0}", "x\u{b}", "\u{c}", "\u{1f}", "\u{fffe}", "\u{ffff}",
    ] {
        assert_eq!(
            t.vault.create_entry(root, &EntryFields::new().notes(bad)),
            Err(EditError::InvalidText { field: "Notes" }),
            "{bad:?}"
        );
        assert_eq!(
            t.vault
                .update_entry(t.a, &EntryFields::new().title("fine").password(bad)),
            Err(EditError::InvalidText { field: "Password" })
        );
        assert_eq!(
            t.vault.create_group(root, bad),
            Err(EditError::InvalidText {
                field: "group name"
            })
        );
        assert_eq!(
            t.vault.rename_group(t.work, bad),
            Err(EditError::InvalidText {
                field: "group name"
            })
        );
    }
    assert_eq!(
        t.vault.db, before,
        "nothing was changed, not even the field before the bad one"
    );
    assert!(!t.vault.has_unsaved_changes());
    assert!(
        EditError::InvalidText { field: "Title" }
            .to_string()
            .contains("Title")
    );
    // what XML does carry is accepted: tab, LF, CR, DEL, NEL, U+FFFD, the last planes
    for ok in [
        "tab\t",
        "x\n\r",
        "\u{7f}",
        "\u{85}x",
        "\u{fffd}",
        "\u{10000}",
        "\u{10ffff}",
    ] {
        t.vault
            .update_entry(t.a, &EntryFields::new().notes(ok))
            .unwrap();
    }
    assert_round_trip(&mut t.vault);
}

#[test]
fn whitespace_only_text_is_kept_where_the_file_format_can_keep_it() {
    let mut vault = new_vault();
    let root = root(&vault);
    // an unprotected value of only spaces, tabs and line breaks cannot be read back from a
    // KDBX file (the XML parser drops it), so it is stored empty; a protected value (the
    // password, encrypted) and other kinds of white space are kept
    let id = vault
        .create_entry(
            root,
            &EntryFields::new()
                .title(" ")
                .username(" \t\r\n ")
                .password(" ")
                .url("\u{a0}")
                .notes("\n"),
        )
        .unwrap();
    let entry = vault.entry(id).unwrap();
    assert_eq!(
        (entry.title(), entry.username(), entry.notes()),
        ("", "", "")
    );
    assert_eq!(entry.url(), "\u{a0}");
    assert_eq!(entry.password().unwrap().as_str(), " ");
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.entry(id).unwrap().password().unwrap().as_str(), " ");
    // so changing an empty field to blanks is not a change, and a field to blanks is a change
    assert!(
        !vault
            .update_entry(id, &EntryFields::new().title("  "))
            .unwrap()
    );
    assert_eq!(vault.entry(id).unwrap().history_count(), 0);
    vault
        .update_entry(id, &EntryFields::new().notes("text"))
        .unwrap();
    assert!(
        vault
            .update_entry(id, &EntryFields::new().notes(" "))
            .unwrap()
    );
    assert_eq!(vault.entry(id).unwrap().notes(), "");
    assert_round_trip(&mut vault);
    // group names keep their blanks
    let group = vault.create_group(root, " ").unwrap();
    let back = assert_round_trip(&mut vault);
    assert_eq!(back.group(group).unwrap().name(), " ");
}

// ---- changing entries -----------------------------------------------------------------------

#[test]
fn update_entry_changes_only_the_given_fields() {
    let Tree { mut vault, a, .. } = tree();
    age_entry(&mut vault, a, 1_000_000);
    vault.mark_saved();
    let changed = vault
        .update_entry(a, &EntryFields::new().username("new-user").notes(""))
        .unwrap();
    assert!(changed);
    let entry = vault.entry(a).unwrap();
    assert_eq!(entry.title(), "a");
    assert_eq!(entry.username(), "new-user");
    assert_eq!(entry.url(), "http://a");
    assert_eq!(entry.notes(), "");
    assert_eq!(entry.password().unwrap().as_str(), "pa");
    assert_eq!(entry.history_count(), 1);
    let now = now_seconds();
    let times = entry.times();
    assert!((now - times.modified.unwrap().unix_seconds()).abs() <= 2);
    assert!((now - times.accessed.unwrap().unix_seconds()).abs() <= 2);
    assert_eq!(
        times.location_changed.unwrap().unix_seconds(),
        1_000_000,
        "an edit is not a move"
    );
    assert!(vault.has_unsaved_changes());
    assert_round_trip(&mut vault);
}

#[test]
fn update_entry_keeps_the_field_order_and_the_protection() {
    let Tree { mut vault, a, .. } = tree();
    // an entry whose password is stored unprotected stays so, and a protected title stays so
    {
        let mut entry = vault.db.entry_mut(a.to_kp()).unwrap();
        entry
            .fields
            .insert("Password".into(), Value::unprotected("pa"));
        entry.fields.insert("Title".into(), Value::protected("a"));
    }
    vault
        .update_entry(a, &EntryFields::new().title("a2").password("pa2"))
        .unwrap();
    let stored = vault.db.get_entry(a.to_kp()).unwrap();
    assert!(!stored.fields["Password"].is_protected());
    assert!(stored.fields["Title"].is_protected());
    let names: Vec<&str> = stored.fields.keys().map(String::as_str).collect();
    assert_eq!(names, ["Title", "UserName", "Password", "URL", "Notes"]);
    assert_round_trip(&mut vault);
}

#[test]
fn update_entry_creates_a_missing_standard_field() {
    let Tree { mut vault, a, .. } = tree();
    vault
        .db
        .entry_mut(a.to_kp())
        .unwrap()
        .fields
        .shift_remove("URL");
    // absent counts as empty: setting it to empty changes nothing
    assert!(!vault.update_entry(a, &EntryFields::new().url("")).unwrap());
    assert!(
        vault
            .update_entry(a, &EntryFields::new().url("http://x"))
            .unwrap()
    );
    assert_eq!(vault.entry(a).unwrap().url(), "http://x");
    assert_eq!(vault.entry(a).unwrap().history_count(), 1);
    assert_round_trip(&mut vault);
}

#[test]
fn update_entry_with_nothing_new_changes_nothing() {
    let Tree { mut vault, a, .. } = tree();
    age_entry(&mut vault, a, 1_000_000);
    vault.mark_saved();
    let before = vault.db.clone();
    for changes in [
        EntryFields::new(),
        EntryFields::new().title("a"),
        EntryFields::new().title("a").username("ua").password("pa"),
        EntryFields::new().url("http://a").notes("na"),
    ] {
        assert!(!vault.update_entry(a, &changes).unwrap(), "{changes:?}");
    }
    assert_eq!(vault.db, before, "the database is untouched");
    assert_eq!(vault.entry(a).unwrap().history_count(), 0);
    assert_eq!(modified(&vault, a), 1_000_000);
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn update_entry_unknown_entry_fails_and_changes_nothing() {
    let mut t = tree();
    let missing = EntryId::from_bytes([7; 16]);
    assert_eq!(
        t.vault
            .update_entry(missing, &EntryFields::new().title("x")),
        Err(EditError::EntryNotFound(missing))
    );
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn fields_debug_does_not_show_the_password() {
    let shown = format!("{:?}", EntryFields::new().title("t").password("hunter2"));
    assert!(shown.contains('t') && !shown.contains("hunter2"), "{shown}");
    assert!(shown.contains("redacted"));
}

// ---- moving entries -------------------------------------------------------------------------

#[test]
fn move_entry_updates_location_and_previous_group_but_not_history() {
    let Tree {
        mut vault,
        work,
        play,
        a,
        b,
        ..
    } = tree();
    let root = root(&vault);
    for group in [root, work, play] {
        age_group(&mut vault, group, 1_000_000);
    }
    age_entry(&mut vault, a, 1_000_000);
    vault.mark_saved();

    vault.move_entry(a, play).unwrap();
    let entry = vault.entry(a).unwrap();
    assert_eq!(entry.group(), play);
    assert_eq!(entry.previous_group(), Some(root));
    assert_eq!(entry.history_count(), 0, "a move leaves the history alone");
    let now = now_seconds();
    let times = entry.times();
    assert!((now - times.location_changed.unwrap().unix_seconds()).abs() <= 2);
    assert!((now - times.modified.unwrap().unix_seconds()).abs() <= 2);
    assert_eq!(titles_in(&vault, play), ["a"]);
    assert!(!titles_in(&vault, root).contains(&"a".to_owned()));
    // both groups' modification times moved, the third one's did not
    assert!((now - group_modified(&vault, root)).abs() <= 2);
    assert!((now - group_modified(&vault, play)).abs() <= 2);
    assert_eq!(group_modified(&vault, work), 1_000_000);
    assert!(vault.has_unsaved_changes());

    // moves go to the end of the new group
    vault.move_entry(b, play).unwrap();
    assert_eq!(titles_in(&vault, play), ["a", "b"]);
    assert_eq!(vault.entry(b).unwrap().previous_group(), Some(work));
    assert_round_trip(&mut vault);
}

#[test]
fn move_entry_to_its_own_group_does_nothing() {
    let Tree { mut vault, a, .. } = tree();
    let root = root(&vault);
    age_entry(&mut vault, a, 1_000_000);
    vault.mark_saved();
    let before = vault.db.clone();
    vault.move_entry(a, root).unwrap();
    assert_eq!(vault.db, before);
    assert!(!vault.has_unsaved_changes());
}

#[test]
fn move_entry_errors() {
    let Tree { mut vault, a, .. } = tree();
    let before = vault.db.clone();
    let missing_entry = EntryId::from_bytes([7; 16]);
    let missing_group = GroupId::from_bytes([8; 16]);
    assert_eq!(
        vault.move_entry(missing_entry, root(&vault)),
        Err(EditError::EntryNotFound(missing_entry))
    );
    assert_eq!(
        vault.move_entry(a, missing_group),
        Err(EditError::GroupNotFound(missing_group))
    );
    assert_eq!(vault.db, before);
    assert!(!vault.has_unsaved_changes());
}

// ---- groups ---------------------------------------------------------------------------------

#[test]
fn create_group_adds_a_named_empty_group_with_the_folder_icon() {
    let mut t = tree();
    let root = root(&t.vault);
    age_group(&mut t.vault, root, 1_000_000);
    t.vault.mark_saved();
    let id = t.vault.create_group(root, "new").unwrap();
    let group = t.vault.group(id).unwrap();
    assert_eq!(group.name(), "new");
    assert_eq!(group.parent(), Some(root));
    assert_eq!(group.icon(), Some(IconRef::Standard(48)));
    assert_eq!((group.child_count(), group.entry_count()), (0, 0));
    assert_eq!(names_in(&t.vault, root), ["work", "play", "new"]);
    assert_eq!(
        group_modified(&t.vault, root),
        1_000_000,
        "the parent is not touched"
    );
    assert!(t.vault.has_unsaved_changes());
    assert_round_trip(&mut t.vault);
    let missing = GroupId::from_bytes([8; 16]);
    assert_eq!(
        t.vault.create_group(missing, "x"),
        Err(EditError::GroupNotFound(missing))
    );
}

#[test]
fn rename_group_changes_the_name_and_the_time() {
    let mut t = tree();
    age_group(&mut t.vault, t.work, 1_000_000);
    t.vault.mark_saved();
    assert!(!t.vault.rename_group(t.work, "work").unwrap());
    assert!(!t.vault.has_unsaved_changes());
    assert_eq!(group_modified(&t.vault, t.work), 1_000_000);
    assert!(t.vault.rename_group(t.work, "job").unwrap());
    assert_eq!(t.vault.group(t.work).unwrap().name(), "job");
    assert!((now_seconds() - group_modified(&t.vault, t.work)).abs() <= 2);
    assert!(t.vault.has_unsaved_changes());
    // the root can be renamed too
    let root = root(&t.vault);
    assert!(t.vault.rename_group(root, "all").unwrap());
    assert_round_trip(&mut t.vault);
    let missing = GroupId::from_bytes([8; 16]);
    assert_eq!(
        t.vault.rename_group(missing, "x"),
        Err(EditError::GroupNotFound(missing))
    );
}

#[test]
fn move_group_moves_the_subtree_and_records_the_old_parent() {
    let mut t = tree();
    let root = root(&t.vault);
    age_group(&mut t.vault, t.work, 1_000_000);
    t.vault.mark_saved();
    t.vault.move_group(t.work, t.play).unwrap();
    let group = t.vault.group(t.work).unwrap();
    assert_eq!(group.parent(), Some(t.play));
    assert_eq!(group.previous_parent(), Some(root));
    assert_eq!(names_in(&t.vault, t.play), ["work"]);
    assert_eq!(names_in(&t.vault, root), ["play"]);
    // the content came along
    assert_eq!(names_in(&t.vault, t.work), ["mail"]);
    assert_eq!(titles_in(&t.vault, t.mail), ["c"]);
    let now = now_seconds();
    assert!((now - group_modified(&t.vault, t.work)).abs() <= 2);
    let location = t
        .vault
        .db
        .get_group(t.work.to_kp())
        .unwrap()
        .times
        .location_changed;
    assert!((now - location.unwrap().and_utc().timestamp()).abs() <= 2);
    assert!(t.vault.has_unsaved_changes());
    assert_round_trip(&mut t.vault);
}

#[test]
fn move_group_refuses_the_root_itself_and_descendants() {
    let mut t = tree();
    let root = root(&t.vault);
    let deep = t.vault.create_group(t.mail, "deep").unwrap();
    t.vault.mark_saved();
    let before = t.vault.db.clone();
    assert_eq!(
        t.vault.move_group(root, t.play),
        Err(EditError::CannotMoveRoot)
    );
    assert_eq!(
        t.vault.move_group(t.work, t.work),
        Err(EditError::MoveIntoItself)
    );
    assert_eq!(
        t.vault.move_group(t.work, t.mail),
        Err(EditError::MoveIntoItself)
    );
    assert_eq!(
        t.vault.move_group(t.work, deep),
        Err(EditError::MoveIntoItself)
    );
    let missing = GroupId::from_bytes([8; 16]);
    assert_eq!(
        t.vault.move_group(missing, root),
        Err(EditError::GroupNotFound(missing))
    );
    assert_eq!(
        t.vault.move_group(t.work, missing),
        Err(EditError::GroupNotFound(missing))
    );
    assert_eq!(
        t.vault.db, before,
        "every refusal left the database as it was"
    );
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn move_group_to_its_own_parent_does_nothing() {
    let mut t = tree();
    let root = root(&t.vault);
    let before = t.vault.db.clone();
    t.vault.move_group(t.work, root).unwrap();
    assert_eq!(t.vault.db, before);
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn delete_group_for_good_removes_everything_inside_and_records_it() {
    let mut t = tree();
    t.vault.metadata_mut_for_test().recyclebin_enabled = Some(false);
    t.vault.mark_saved();
    let groups_before = t.vault.group_count();
    assert_eq!(t.vault.delete_group(t.work), Ok(Deletion::Permanent));
    assert!(t.vault.group(t.work).is_none() && t.vault.group(t.mail).is_none());
    assert!(t.vault.entry(t.b).is_none() && t.vault.entry(t.c).is_none());
    assert!(t.vault.entry(t.a).is_some(), "other entries stay");
    assert_eq!(t.vault.group_count(), groups_before - 2);
    for uuid in [
        group_uuid(t.work),
        group_uuid(t.mail),
        entry_uuid(t.b),
        entry_uuid(t.c),
    ] {
        assert!(is_deleted(&t.vault, uuid), "{uuid} recorded as deleted");
    }
    assert!(!is_deleted(&t.vault, entry_uuid(t.a)));
    assert!(t.vault.has_unsaved_changes());
    let back = assert_round_trip(&mut t.vault);
    assert!(back.group(t.work).is_none());
}

#[test]
fn delete_group_refuses_the_root() {
    let mut t = tree();
    let root = root(&t.vault);
    let before = t.vault.db.clone();
    assert_eq!(t.vault.delete_group(root), Err(EditError::CannotDeleteRoot));
    let missing = GroupId::from_bytes([8; 16]);
    assert_eq!(
        t.vault.delete_group(missing),
        Err(EditError::GroupNotFound(missing))
    );
    assert_eq!(t.vault.db, before);
    assert!(!t.vault.has_unsaved_changes());
}

// ---- the recycle bin ------------------------------------------------------------------------

impl Vault {
    /// Test access to the metadata of the backend database.
    fn metadata_mut_for_test(&mut self) -> &mut keepass::db::Meta {
        &mut self.db.meta
    }
}

#[test]
fn the_first_deletion_creates_the_recycle_bin_like_keepassxc() {
    let mut t = tree();
    let root = root(&t.vault);
    assert_eq!(t.vault.metadata().recycle_bin(), None);
    assert!(t.vault.metadata().recycle_bin_enabled());
    age_entry(&mut t.vault, t.a, 1_000_000);
    t.vault.mark_saved();
    assert_eq!(t.vault.delete_entry(t.a), Ok(Deletion::Recycled));

    let bin = t.vault.metadata().recycle_bin().expect("bin created");
    let group = t.vault.group(bin).unwrap();
    assert_eq!(group.name(), "Recycle Bin");
    assert_eq!(group.icon(), Some(IconRef::Standard(43)));
    assert_eq!(group.parent(), Some(root));
    let stored = t.vault.db.get_group(bin.to_kp()).unwrap();
    assert_eq!(stored.enable_searching, Some(false));
    assert_eq!(stored.enable_autotype, Some(false));
    let now = now_seconds();
    let changed = t
        .vault
        .db
        .meta
        .recyclebin_changed
        .unwrap()
        .and_utc()
        .timestamp();
    assert!((now - changed).abs() <= 2, "RecycleBinChanged is set");
    assert_eq!(t.vault.db.meta.recyclebin_uuid, Some(bin.to_kp().uuid()));
    // the entry is in the bin, not gone, not recorded as deleted
    let entry = t.vault.entry(t.a).unwrap();
    assert_eq!(entry.group(), bin);
    assert!(entry.in_recycle_bin());
    assert_eq!(entry.previous_group(), Some(root));
    assert!((now - entry.times().location_changed.unwrap().unix_seconds()).abs() <= 2);
    assert!(!is_deleted(&t.vault, entry_uuid(t.a)));
    assert!(t.vault.group(bin).unwrap().in_recycle_bin());
    assert!(t.vault.is_in_recycle_bin(bin));
    assert!(!t.vault.is_in_recycle_bin(root));
    assert!(t.vault.has_unsaved_changes());
    let back = assert_round_trip(&mut t.vault);
    assert_eq!(back.metadata().recycle_bin(), Some(bin));
    assert_eq!(back.entry(t.a).unwrap().group(), bin);

    // a second deletion reuses the bin
    assert_eq!(t.vault.delete_entry(t.b), Ok(Deletion::Recycled));
    assert_eq!(t.vault.metadata().recycle_bin(), Some(bin));
    assert_eq!(t.vault.group_count(), 5);
    assert_eq!(titles_in(&t.vault, bin), ["a", "b"]);
    assert_eq!(t.vault.entry(t.b).unwrap().previous_group(), Some(t.work));
    assert_round_trip(&mut t.vault);
}

#[test]
fn deleting_inside_the_bin_or_with_the_bin_off_is_permanent() {
    let mut t = tree();
    assert_eq!(t.vault.delete_entry(t.a), Ok(Deletion::Recycled));
    t.vault.mark_saved();
    // already in the bin: for good, with its history, recorded
    t.vault
        .update_entry(t.a, &EntryFields::new().password("pa2"))
        .unwrap();
    assert_eq!(t.vault.delete_entry(t.a), Ok(Deletion::Permanent));
    assert!(t.vault.entry(t.a).is_none());
    assert!(is_deleted(&t.vault, entry_uuid(t.a)));
    assert!(t.vault.has_unsaved_changes());
    assert_eq!(
        t.vault.delete_entry(t.a),
        Err(EditError::EntryNotFound(t.a)),
        "a deleted entry is gone"
    );
    let back = assert_round_trip(&mut t.vault);
    assert!(back.entry(t.a).is_none());
    assert!(is_deleted(&back, entry_uuid(t.a)));

    // bin switched off: for good, and no bin is created
    let mut t = tree();
    t.vault.metadata_mut_for_test().recyclebin_enabled = Some(false);
    assert_eq!(t.vault.delete_entry(t.b), Ok(Deletion::Permanent));
    assert_eq!(t.vault.metadata().recycle_bin(), None);
    assert!(is_deleted(&t.vault, entry_uuid(t.b)));
    assert_eq!(t.vault.entry_count(), 2);
    assert_round_trip(&mut t.vault);
}

#[test]
fn a_file_that_does_not_say_has_the_recycle_bin_on() {
    let mut t = tree();
    t.vault.metadata_mut_for_test().recyclebin_enabled = None;
    assert_eq!(t.vault.delete_entry(t.a), Ok(Deletion::Recycled));
}

#[test]
fn a_stale_bin_uuid_gets_a_new_bin() {
    let mut t = tree();
    t.vault.metadata_mut_for_test().recyclebin_uuid = Some(uuid::Uuid::from_bytes([5; 16]));
    assert_eq!(t.vault.metadata().recycle_bin(), None);
    assert_eq!(t.vault.delete_entry(t.a), Ok(Deletion::Recycled));
    let bin = t.vault.metadata().recycle_bin().unwrap();
    assert_eq!(t.vault.entry(t.a).unwrap().group(), bin);
}

#[test]
fn delete_group_recycles_it_with_its_content_and_previous_parent() {
    let mut t = tree();
    let root = root(&t.vault);
    assert_eq!(t.vault.delete_group(t.work), Ok(Deletion::Recycled));
    let bin = t.vault.metadata().recycle_bin().unwrap();
    let group = t.vault.group(t.work).unwrap();
    assert_eq!(group.parent(), Some(bin));
    assert_eq!(group.previous_parent(), Some(root));
    assert!(group.in_recycle_bin());
    // the content is still there, and now counts as being in the bin
    assert!(t.vault.entry(t.b).unwrap().in_recycle_bin());
    assert!(t.vault.entry(t.c).unwrap().in_recycle_bin());
    assert!(t.vault.group(t.mail).unwrap().in_recycle_bin());
    assert!(!is_deleted(&t.vault, group_uuid(t.work)));
    assert_round_trip(&mut t.vault);

    // deleting it again (it is in the bin now) removes it for good, content included
    assert_eq!(t.vault.delete_group(t.work), Ok(Deletion::Permanent));
    for uuid in [
        group_uuid(t.work),
        group_uuid(t.mail),
        entry_uuid(t.b),
        entry_uuid(t.c),
    ] {
        assert!(is_deleted(&t.vault, uuid));
    }
    assert!(t.vault.group(t.mail).is_none());
    assert_round_trip(&mut t.vault);
}

#[test]
fn deleting_the_bin_itself_or_a_group_holding_it_is_permanent() {
    // the bin itself
    let mut t = tree();
    t.vault.delete_entry(t.a).unwrap();
    let bin = t.vault.metadata().recycle_bin().unwrap();
    assert_eq!(t.vault.delete_group(bin), Ok(Deletion::Permanent));
    assert!(t.vault.group(bin).is_none());
    assert!(t.vault.entry(t.a).is_none());
    assert!(is_deleted(&t.vault, group_uuid(bin)) && is_deleted(&t.vault, entry_uuid(t.a)));
    assert_eq!(t.vault.metadata().recycle_bin(), None);
    assert_eq!(
        t.vault.db.meta.recyclebin_uuid, None,
        "no stale bin in the metadata"
    );
    assert_round_trip(&mut t.vault);
    // and the next deletion makes a fresh one
    assert_eq!(t.vault.delete_entry(t.b), Ok(Deletion::Recycled));
    assert_ne!(t.vault.metadata().recycle_bin(), Some(bin));

    // a group that holds the bin (it cannot be moved into the bin it contains)
    let mut t = tree();
    t.vault.delete_entry(t.a).unwrap();
    let bin = t.vault.metadata().recycle_bin().unwrap();
    t.vault.move_group(bin, t.mail).unwrap();
    assert_eq!(t.vault.delete_group(t.work), Ok(Deletion::Permanent));
    assert!(t.vault.group(t.work).is_none() && t.vault.group(bin).is_none());
    assert!(t.vault.entry(t.a).is_none() && t.vault.entry(t.c).is_none());
    assert_round_trip(&mut t.vault);
}

#[test]
fn the_bin_cannot_be_moved_into_itself() {
    let mut t = tree();
    t.vault.delete_group(t.work).unwrap();
    let bin = t.vault.metadata().recycle_bin().unwrap();
    assert_eq!(t.vault.move_group(bin, bin), Err(EditError::MoveIntoItself));
    // t.work is inside the bin now: the bin cannot go into its own descendant either
    assert_eq!(
        t.vault.move_group(bin, t.work),
        Err(EditError::MoveIntoItself)
    );
    assert_eq!(
        t.vault.move_group(bin, t.mail),
        Err(EditError::MoveIntoItself)
    );
    // nothing stops moving something into the bin by hand, or the bin elsewhere
    t.vault.move_group(t.play, bin).unwrap();
    assert!(t.vault.group(t.play).unwrap().in_recycle_bin());
    let root = root(&t.vault);
    assert_eq!(
        t.vault.move_group(bin, root),
        Ok(()),
        "already in the root: no-op"
    );
}

#[test]
fn empty_recycle_bin_removes_everything_in_it_for_good() {
    let mut t = tree();
    assert_eq!(
        t.vault.empty_recycle_bin(),
        Ok(Removed::default()),
        "no bin yet"
    );
    assert!(!t.vault.has_unsaved_changes());
    t.vault.delete_entry(t.a).unwrap();
    t.vault.delete_group(t.work).unwrap();
    let bin = t.vault.metadata().recycle_bin().unwrap();
    t.vault.mark_saved();
    let removed = t.vault.empty_recycle_bin().unwrap();
    assert_eq!(
        removed,
        Removed {
            entries: 3,
            groups: 2
        }
    );
    assert!(t.vault.has_unsaved_changes());
    // the bin stays, empty; the rest of the tree is untouched
    assert_eq!(t.vault.metadata().recycle_bin(), Some(bin));
    let bin_view = t.vault.group(bin).unwrap();
    assert_eq!((bin_view.child_count(), bin_view.entry_count()), (0, 0));
    assert_eq!(t.vault.entry_count(), 0);
    for uuid in [
        group_uuid(t.work),
        group_uuid(t.mail),
        entry_uuid(t.a),
        entry_uuid(t.b),
        entry_uuid(t.c),
    ] {
        assert!(is_deleted(&t.vault, uuid), "{uuid}");
    }
    assert!(!is_deleted(&t.vault, group_uuid(bin)));
    assert!(t.vault.group(t.play).is_some());
    assert_round_trip(&mut t.vault);
    // emptying an empty bin is not a change
    t.vault.mark_saved();
    assert_eq!(t.vault.empty_recycle_bin(), Ok(Removed::default()));
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn empty_recycle_bin_does_nothing_while_the_bin_is_off() {
    let mut t = tree();
    t.vault.delete_entry(t.a).unwrap();
    t.vault.metadata_mut_for_test().recyclebin_enabled = Some(false);
    t.vault.mark_saved();
    assert_eq!(t.vault.empty_recycle_bin(), Ok(Removed::default()));
    assert!(t.vault.entry(t.a).is_some());
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn restore_entry_goes_back_to_the_previous_group() {
    let mut t = tree();
    t.vault.delete_entry(t.b).unwrap();
    assert_eq!(t.vault.restore_entry(t.b), Ok(t.work));
    let entry = t.vault.entry(t.b).unwrap();
    assert_eq!(entry.group(), t.work);
    assert!(!entry.in_recycle_bin());
    assert_eq!(entry.history_count(), 0);
    assert_eq!(
        t.vault.restore_entry(t.b),
        Err(EditError::NotInRecycleBin),
        "it is out of the bin now"
    );
    assert_round_trip(&mut t.vault);
}

#[test]
fn restore_entry_falls_back_to_the_root() {
    let mut t = tree();
    let root = root(&t.vault);
    // the previous group is in the bin too
    t.vault.delete_entry(t.c).unwrap();
    t.vault.delete_group(t.mail).unwrap();
    assert_eq!(t.vault.entry(t.c).unwrap().previous_group(), Some(t.mail));
    assert_eq!(t.vault.restore_entry(t.c), Ok(root));
    // the previous group deleted for good
    t.vault.delete_entry(t.b).unwrap();
    t.vault.delete_group(t.work).unwrap();
    let bin = t.vault.metadata().recycle_bin().unwrap();
    t.vault.delete_group(t.work).unwrap(); // for good (it was in the bin)
    assert!(t.vault.group(t.work).is_none());
    // b was moved into the bin before its group went: it is still there, and its previous
    // group no longer exists
    assert!(t.vault.entry(t.b).unwrap().in_recycle_bin());
    assert_eq!(t.vault.entry(t.b).unwrap().previous_group(), None);
    assert_eq!(t.vault.restore_entry(t.b), Ok(root));
    assert!(t.vault.group(bin).is_some());
    // an entry created in the bin has no previous group
    let fresh = t
        .vault
        .create_entry(bin, &EntryFields::new().title("fresh"))
        .unwrap();
    assert_eq!(t.vault.entry(fresh).unwrap().previous_group(), None);
    assert_eq!(t.vault.restore_entry(fresh), Ok(root));
    assert_round_trip(&mut t.vault);
}

#[test]
fn restore_entry_errors() {
    let mut t = tree();
    let missing = EntryId::from_bytes([7; 16]);
    assert_eq!(
        t.vault.restore_entry(missing),
        Err(EditError::EntryNotFound(missing))
    );
    assert_eq!(t.vault.restore_entry(t.a), Err(EditError::NotInRecycleBin));
    assert!(!t.vault.has_unsaved_changes());
}

#[test]
fn restore_group_goes_back_and_refuses_what_is_not_in_the_bin() {
    let mut t = tree();
    let root = root(&t.vault);
    t.vault.delete_group(t.mail).unwrap();
    assert_eq!(t.vault.restore_group(t.mail), Ok(t.work));
    assert_eq!(t.vault.group(t.mail).unwrap().parent(), Some(t.work));
    assert_eq!(
        titles_in(&t.vault, t.mail),
        ["c"],
        "content came back with it"
    );
    assert_eq!(
        t.vault.restore_group(t.mail),
        Err(EditError::NotInRecycleBin)
    );
    assert_eq!(t.vault.restore_group(root), Err(EditError::NotInRecycleBin));
    let bin = t.vault.metadata().recycle_bin().unwrap();
    assert_eq!(t.vault.restore_group(bin), Err(EditError::NotInRecycleBin));
    let missing = GroupId::from_bytes([8; 16]);
    assert_eq!(
        t.vault.restore_group(missing),
        Err(EditError::GroupNotFound(missing))
    );
    assert_round_trip(&mut t.vault);

    // a previous parent that is itself in the bin: the root instead
    t.vault.delete_group(t.work).unwrap();
    t.vault.move_group(t.mail, t.play).unwrap(); // mail: previous parent work (in the bin)
    t.vault.delete_group(t.mail).unwrap(); // into the bin, previous parent play
    t.vault.delete_group(t.play).unwrap(); // play into the bin
    assert_eq!(t.vault.restore_group(t.mail), Ok(root));
    assert_round_trip(&mut t.vault);
}

// ---- unsaved changes ------------------------------------------------------------------------

/// A copy of the tree's vault as it would be after saving and opening it.
fn reopened_tree(t: &mut Tree) -> Tree {
    Tree {
        vault: reopen(&mut t.vault),
        work: t.work,
        mail: t.mail,
        play: t.play,
        a: t.a,
        b: t.b,
        c: t.c,
    }
}

#[test]
fn a_vault_has_unsaved_changes_from_every_operation_that_changes_something() {
    let mut t = tree();
    let root = root(&t.vault);
    t.vault.delete_entry(t.b).unwrap(); // makes a bin and a restorable entry
    t.vault
        .update_entry(t.a, &EntryFields::new().title("a2"))
        .unwrap(); // makes a history version

    type Op = fn(&mut Tree, GroupId);
    let ops: Vec<(&str, Op)> = vec![
        ("create_entry", |t, root| {
            t.vault.create_entry(root, &EntryFields::new()).unwrap();
        }),
        ("update_entry", |t, _| {
            t.vault
                .update_entry(t.a, &EntryFields::new().notes("x"))
                .unwrap();
        }),
        ("move_entry", |t, _| {
            t.vault.move_entry(t.a, t.play).unwrap();
        }),
        ("delete_entry", |t, _| {
            t.vault.delete_entry(t.c).unwrap();
        }),
        ("create_group", |t, root| {
            t.vault.create_group(root, "g").unwrap();
        }),
        ("rename_group", |t, _| {
            t.vault.rename_group(t.play, "p2").unwrap();
        }),
        ("move_group", |t, _| {
            t.vault.move_group(t.play, t.work).unwrap();
        }),
        ("delete_group", |t, _| {
            t.vault.delete_group(t.play).unwrap();
        }),
        ("restore_entry", |t, _| {
            t.vault.restore_entry(t.b).unwrap();
        }),
        ("empty_recycle_bin", |t, _| {
            t.vault.empty_recycle_bin().unwrap();
        }),
        ("restore_history_version", |t, _| {
            t.vault.restore_history_version(t.a, 0).unwrap();
        }),
        ("delete_history_version", |t, _| {
            t.vault.delete_history_version(t.a, 0).unwrap();
        }),
        ("clear_history", |t, _| {
            t.vault.clear_history(t.a).unwrap();
        }),
        ("set_password", |t, _| t.vault.set_password("other")),
        ("set_key_file", |t, _| {
            t.vault.set_key_file(KeyFile::from_bytes(b"some key file"));
        }),
        ("set_crypto_settings", |t, _| {
            let mut settings = t.vault.crypto_settings().clone();
            settings.kdf = Kdf::AesKdf { rounds: 2_000 };
            t.vault.set_crypto_settings(&settings).unwrap();
        }),
    ];
    for (name, op) in ops {
        // every operation starts from the same, saved state
        let mut fresh = reopened_tree(&mut t);
        assert!(
            !fresh.vault.has_unsaved_changes(),
            "{name}: a fresh open has none"
        );
        op(&mut fresh, root);
        assert!(fresh.vault.has_unsaved_changes(), "{name} marks the vault");
    }
}

#[test]
fn credential_and_settings_changes_that_change_nothing_do_not_mark() {
    let mut t = tree();
    t.vault.set_password("pw2");
    assert!(t.vault.has_unsaved_changes(), "a new password is a change");
    t.vault.mark_saved();
    let same = t.vault.crypto_settings().clone();
    t.vault.set_crypto_settings(&same).unwrap();
    assert!(!t.vault.has_unsaved_changes(), "the same settings again");
    // refused changes do not mark either
    assert!(
        t.vault.remove_key_file().is_ok(),
        "no key file: nothing to remove"
    );
    assert!(t.vault.remove_password().is_err());
    assert!(!t.vault.has_unsaved_changes());
    assert!(t.vault.set_credentials(Credentials::new()).is_err());
    assert!(!t.vault.has_unsaved_changes());
    let mut bad = same.clone();
    bad.kdf = Kdf::AesKdf { rounds: 0 };
    assert!(t.vault.set_crypto_settings(&bad).is_err());
    assert!(!t.vault.has_unsaved_changes());
    t.vault.set_credentials(password("pw3")).unwrap();
    assert!(t.vault.has_unsaved_changes());
}

#[test]
fn opening_clears_the_flag_and_creating_sets_it() {
    let mut vault = new_vault();
    assert!(
        vault.has_unsaved_changes(),
        "created in memory, not saved anywhere"
    );
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    assert!(
        vault.has_unsaved_changes(),
        "a save to a writer is not a save of the file"
    );
    let opened = Vault::open(&out, password(PW)).unwrap();
    assert!(!opened.has_unsaved_changes());
    assert!(format!("{opened:?}").contains("unsaved: false"));
}

#[test]
fn only_a_successful_save_of_the_file_clears_the_flag() {
    let dir = TestDir::new("unsaved");
    let path = dir.copy(FAST);
    let mut file = VaultFile::open(&path, password(FAST_PW)).unwrap();
    assert!(!file.has_unsaved_changes());
    let root = file.vault().root().id();
    file.vault_mut()
        .create_entry(root, &EntryFields::new().title("new"))
        .unwrap();
    assert!(file.has_unsaved_changes());
    // a save that fails (the file changed on disk) leaves it set
    let mut data = std::fs::read(&path).unwrap();
    data.push(0);
    std::fs::write(&path, data).unwrap();
    assert!(matches!(
        file.save(SaveOptions::default()),
        Err(Error::ChangedOnDisk(_))
    ));
    assert!(file.has_unsaved_changes(), "a failed save keeps the flag");
    assert!(file.vault().has_unsaved_changes());
    // forced, it succeeds and clears it
    file.save(SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    })
    .unwrap();
    assert!(!file.has_unsaved_changes());
    // the next edit marks it again; save_as clears it too
    file.vault_mut().create_group(root, "g").unwrap();
    assert!(file.has_unsaved_changes());
    let other = dir.0.join("copy.kdbx");
    file.save_as(&other, SaveOptions::default()).unwrap();
    assert!(!file.has_unsaved_changes());
    let reopened = VaultFile::open(&other, password(FAST_PW)).unwrap();
    assert!(!reopened.has_unsaved_changes());
    assert!(reopened.vault().entries().any(|e| e.title() == "new"));
    // a vault created and written straight to a file has nothing unsaved either
    let created = VaultFile::create(
        &dir.0.join("created.kdbx"),
        "n",
        password("x"),
        &fast_settings(),
        &CreateOptions::default(),
    )
    .unwrap();
    assert!(!created.has_unsaved_changes());
}

// ---- round trips over testdata/ --------------------------------------------------------------

/// What `edit_everything` did, for `check_edits`.
struct Edits {
    entries_before: usize,
    groups_before: usize,
    group: GroupId,
    sub: GroupId,
    first: EntryId,
    second: Option<EntryId>,
    created: EntryId,
    history_before: usize,
    old_password: Option<String>,
}

/// Applies a bit of everything to a database opened from `testdata/`.
fn edit_everything(vault: &mut Vault) -> Edits {
    let entries_before = vault.entry_count();
    let groups_before = vault.group_count();
    let root = vault.root().id();
    let first = vault
        .entries()
        .find(|e| !e.in_recycle_bin())
        .expect("an entry outside the bin")
        .id();
    let second = vault
        .entries()
        .find(|e| !e.in_recycle_bin() && e.id() != first)
        .map(|e| e.id());
    let history_before = vault.entry(first).unwrap().history_count();
    let old_password = vault
        .entry(first)
        .unwrap()
        .password()
        .map(|p| p.as_str().to_owned());

    let group = vault.create_group(root, "Added by Aegis").unwrap();
    let sub = vault.create_group(group, "Sub").unwrap();
    let created = vault
        .create_entry(
            sub,
            &EntryFields::new()
                .title("Created")
                .username("cu")
                .password("cp")
                .url("http://c"),
        )
        .unwrap();
    let changes = EntryFields::new().password("changed-pw").notes("edited");
    assert!(vault.update_entry(first, &changes).unwrap());
    vault.move_entry(first, sub).unwrap();
    vault
        .update_entry(created, &EntryFields::new().title("Created 2"))
        .unwrap();
    if let Some(second) = second {
        assert_eq!(vault.delete_entry(second), Ok(Deletion::Recycled));
    }
    vault.rename_group(group, "Renamed").unwrap();
    assert!(vault.has_unsaved_changes());
    Edits {
        entries_before,
        groups_before,
        group,
        sub,
        first,
        second,
        created,
        history_before,
        old_password,
    }
}

/// `back` (the saved and reopened vault) holds what `edit_everything` left in `memory`.
fn check_edits(name: &str, memory: &Vault, back: &Vault, e: &Edits) {
    assert!(same_content(memory, back), "{name}: reopened == in memory");
    assert_eq!(back.entry_count(), e.entries_before + 1);
    assert!(back.group_count() >= e.groups_before + 2);
    let entry = back.entry(e.first).unwrap();
    assert_eq!(entry.group(), e.sub);
    assert_eq!(entry.notes(), "edited");
    assert_eq!(entry.password().unwrap().as_str(), "changed-pw");
    assert_eq!(
        entry.history_count(),
        (e.history_before + 1).min(10),
        "{name}"
    );
    let newest = entry.history().last().unwrap();
    assert_eq!(
        newest.password().map(|p| p.as_str().to_owned()),
        e.old_password,
        "{name}: the history holds the old password"
    );
    assert_eq!(back.entry(e.created).unwrap().title(), "Created 2");
    assert_eq!(back.entry(e.created).unwrap().history_count(), 1);
    assert_eq!(back.group(e.group).unwrap().name(), "Renamed");
    if let Some(second) = e.second {
        assert!(back.entry(second).unwrap().in_recycle_bin());
        assert!(back.metadata().recycle_bin().is_some());
    }
}

/// Through the file: open, edit, `VaultFile::save` (atomic, verified), open again.
fn edit_save_reopen_file(name: &str) {
    let dir = TestDir::new("rt");
    let path = dir.copy(name);
    let mut file = VaultFile::open(&path, credentials_for(name)).unwrap();
    let edits = edit_everything(file.vault_mut());
    file.save(SaveOptions::default()).unwrap();
    assert!(!file.has_unsaved_changes());
    let back = VaultFile::open(&path, credentials_for(name)).unwrap();
    check_edits(name, file.vault(), back.vault(), &edits);
}

/// For the files whose key derivation is slow: open (once), switch to a cheap key derivation,
/// edit, save to memory and open again. The content logic is the same; the file is not.
fn edit_save_reopen_memory(name: &str) {
    let mut vault = Vault::open_path(&testdata(name), credentials_for(name)).unwrap();
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let edits = edit_everything(&mut vault);
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    let back = Vault::open(&out, credentials_for(name)).unwrap();
    check_edits(name, &vault, &back, &edits);
}

#[test]
fn edits_survive_a_round_trip_on_the_unknown_content_database() {
    edit_save_reopen_file(FAST);
}

#[test]
fn edits_survive_a_round_trip_on_a_database_with_key_file_and_argon2() {
    edit_save_reopen_file("small-keyfile.kdbx");
}

#[test]
fn edits_survive_a_round_trip_on_a_keepassxc_database() {
    edit_save_reopen_memory("xc-ref-aes.kdbx");
}

#[test]
fn edits_survive_a_round_trip_on_a_keepassxc_argon2_database() {
    edit_save_reopen_memory("xc-ref-argon2.kdbx");
}

#[test]
fn edits_survive_a_round_trip_on_a_database_with_a_bin_history_and_attachments() {
    // medium-aes: attachments, history on the first 50 entries, a bin with 5 entries
    edit_save_reopen_memory("medium-aes.kdbx");
}

#[test]
fn edits_survive_a_round_trip_on_a_kdbx_4_0_database() {
    let mut vault = Vault::open_path(&testdata("xc-ref-v40.kdbx"), password(XC_PW)).unwrap();
    assert!(vault.save_upgrades_format());
    vault.set_crypto_settings(&fast_settings()).unwrap();
    let root = vault.root().id();
    vault
        .create_entry(root, &EntryFields::new().title("x"))
        .unwrap();
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    let back = Vault::open(&out, password(XC_PW)).unwrap();
    assert!(same_content(&vault, &back));
    assert_eq!(back.format_version(), KdbxVersion::V4_1);
    assert!(back.entries().any(|e| e.title() == "x"));
}

#[test]
fn unknown_elements_survive_editing_the_entries_that_carry_them() {
    let dir = TestDir::new("unknown");
    let path = dir.copy(FAST);
    let original = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
    let mut file = VaultFile::open(&path, password(FAST_PW)).unwrap();
    // edit every entry (the unknown elements sit under the root, two groups and an entry)
    let ids: Vec<EntryId> = file.vault().entries().map(|e| e.id()).collect();
    for id in &ids {
        file.vault_mut()
            .update_entry(*id, &EntryFields::new().notes("edited"))
            .unwrap();
    }
    for group in file.vault().groups().map(|g| g.id()).collect::<Vec<_>>() {
        let name = file.vault().group(group).unwrap().name().to_owned();
        file.vault_mut()
            .rename_group(group, &format!("{name}!"))
            .unwrap();
    }
    file.save(SaveOptions::default()).unwrap();
    let back = Vault::open_path(&path, password(FAST_PW)).unwrap();
    // `Database` equality covers the unknown XML kept by the backend: the reopened database
    // equals the edited one. The backend's `Debug` output shows the raw unknown elements
    // (`Future*`): the file had them before, and every one is still there.
    assert!(same_content(file.vault(), &back));
    assert_eq!(back.entry_count(), original.entry_count());
    assert_eq!(back.group_count(), original.group_count());
    let futures = |vault: &Vault| format!("{:?}", vault.db).matches("Future").count();
    assert!(futures(&original) >= 6, "the fixture has unknown elements");
    // every unknown element is still there; the history versions that editing the entry that
    // carries some added hold a copy of them, as they hold a copy of the rest of the entry
    assert!(futures(&back) >= futures(&original));
    assert_eq!(futures(&back), futures(file.vault()));
}
