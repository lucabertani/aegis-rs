//! The default group for the entries saved from the browser in the database settings window
//! (step 6.20, D137): read from and written to the file's custom data, the root when there is
//! none that works. What the browser does with it is in `browser.rs`.

mod common;

use aegis_app::BROWSER_GROUP_KEY;
use aegis_core::vault::GroupId;
use aegis_ui_api::{Action, AppAction, DatabaseSettings, DatabaseSettingsAction};
use common::{Harness, make_db, read_db};

struct Made {
    work: GroupId,
    path: std::path::PathBuf,
}

/// A database with the groups `Mail`, `Mail/Work` and `Old` (in the recycle bin), another
/// program's custom data item, and `stored` as the default group's item when given.
fn open_with(stored: Option<&str>) -> (Harness, Made) {
    let text = stored.map(str::to_owned);
    open_with_text(move |_| text)
}

/// The same, with the item made from the group `Work`.
fn open_with_text(stored: impl FnOnce(GroupId) -> Option<String>) -> (Harness, Made) {
    let h = Harness::new();
    let mut work = None;
    let path = make_db(&h.dir, "groups.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        let mail = vault.create_group(root, "Mail").expect("group");
        let made = vault.create_group(mail, "Work").expect("group");
        work = Some(made);
        let old = vault.create_group(root, "Old").expect("group");
        vault.delete_group(old).expect("to the recycle bin");
        vault
            .set_custom_data("KPXC_SOMETHING", Some("theirs"))
            .expect("custom data");
        if let Some(text) = stored(made) {
            vault
                .set_custom_data(BROWSER_GROUP_KEY, Some(&text))
                .expect("custom data");
        }
    });
    h.open(&path);
    let work = work.expect("built");
    (h, Made { work, path })
}

fn window(h: &Harness) -> DatabaseSettings {
    *h.snapshot()
        .database_settings
        .expect("the database settings window")
}

fn stored(made: &Made) -> Option<String> {
    let file = read_db(&made.path);
    let meta = file.vault().metadata();
    assert_eq!(meta.custom_data("KPXC_SOMETHING"), Some("theirs"));
    meta.custom_data(BROWSER_GROUP_KEY).map(str::to_owned)
}

fn apply_and_save(h: &Harness) {
    h.send(Action::DatabaseSettings(DatabaseSettingsAction::Apply));
    assert!(h.snapshot().database_settings.is_none(), "applied");
    h.send(Action::App(AppAction::Save));
    assert!(!h.app(|a| a.has_unsaved_changes()));
}

#[test]
fn the_window_lists_the_groups_and_writes_the_default_in_the_file() {
    let (h, made) = open_with(None);
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let shown = window(&h);
    assert_eq!(shown.browser_groups, ["Root", "Mail", "Mail/Work"]);
    assert_eq!(shown.browser_group, 0, "the root when the file names none");
    assert!(!shown.dirty);

    // a position outside the list changes nothing
    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::SetBrowserGroup(7),
    ));
    assert!(!window(&h).dirty);

    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::SetBrowserGroup(2),
    ));
    let shown = window(&h);
    assert_eq!(shown.browser_group, 2);
    assert!(shown.dirty);
    apply_and_save(&h);
    assert_eq!(stored(&made), Some(made.work.to_string()));

    // the window shows it next time
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert_eq!(window(&h).browser_group, 2);
    // back to the root: the item goes away
    h.send(Action::DatabaseSettings(
        DatabaseSettingsAction::SetBrowserGroup(0),
    ));
    apply_and_save(&h);
    assert_eq!(stored(&made), None);
}

#[test]
fn a_default_written_by_another_copy_of_the_file_is_read() {
    // the file is what counts, not the computer: any casing and form of the UUID
    let (h, made) = open_with_text(|work| Some(work.to_string().to_uppercase()));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert_eq!(window(&h).browser_group, 2);
    assert_eq!(
        stored(&made),
        Some(made.work.to_string().to_uppercase()),
        "read, not rewritten"
    );
}

#[test]
fn a_default_that_does_not_work_shows_the_root_and_stays_as_it_is_until_changed() {
    for text in ["not a uuid", "5a5a5a5a-5a5a-5a5a-5a5a-5a5a5a5a5a5a"] {
        let (h, made) = open_with(Some(text));
        h.send(Action::App(AppAction::OpenDatabaseSettings));
        assert_eq!(window(&h).browser_group, 0, "{text}");
        // another change of the window leaves the item alone
        h.send(Action::DatabaseSettings(DatabaseSettingsAction::SetName(
            "Renamed".into(),
        )));
        apply_and_save(&h);
        assert_eq!(stored(&made).as_deref(), Some(text));
    }
}
