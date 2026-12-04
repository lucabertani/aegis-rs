//! The columns of the entry list (step 4.20, D136): fitted to the content until the user drags a
//! border, then the user's; kept in the settings file and read again at the next start.

mod common;

use aegis_app::AppConfig;
use aegis_ui_api::{Action, Column, ColumnWidths, GroupId, MainAction};
use common::{FakeLocale, FakeSettingsStore, Harness, standard_db};

fn open_standard(store: &FakeSettingsStore) -> Harness {
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn columns(h: &Harness) -> ColumnWidths {
    h.snapshot().main.expect("main").columns
}

fn group(h: &Harness, name: &str) -> GroupId {
    h.snapshot()
        .main
        .expect("main")
        .groups
        .nodes
        .iter()
        .find(|node| node.name == name)
        .unwrap_or_else(|| panic!("no group {name:?}"))
        .id
}

fn select_group(h: &Harness, name: &str) {
    h.send(Action::Main(MainAction::SelectGroup(group(h, name))));
}

fn search(h: &Harness, query: &str) {
    h.send(Action::Main(MainAction::Search(query.to_owned())));
}

const OWN: ColumnWidths = ColumnWidths {
    title: 210,
    username: 95,
    third: 333,
};

#[test]
fn the_columns_fit_the_rows_of_every_group_and_search() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let root = columns(&h);
    select_group(&h, "Mail");
    let mail = columns(&h);
    assert_ne!(root, mail, "another group, other content, other widths");
    // the title of "Mail account" is longer than "Bank" and "Shop"
    assert!(mail.title > root.title);
    // a search lists the whole database: the widths follow the rows found, and the group
    // column is measured on the group path
    search(&h, "a");
    let found = columns(&h);
    assert_ne!(found, mail);
    search(&h, "");
    select_group(&h, "Root");
    assert_eq!(columns(&h), root, "the same rows, the same widths");
    assert!(store.value("column_title").is_none(), "nothing is saved");
}

#[test]
fn a_drag_stops_the_fitting_and_is_saved() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    assert_eq!(columns(&h), OWN);
    select_group(&h, "Mail");
    assert_eq!(columns(&h), OWN);
    search(&h, "bank");
    assert_eq!(columns(&h), OWN);
    search(&h, "");
    assert_eq!(columns(&h), OWN);
    assert_eq!(store.value("column_title").as_deref(), Some("210"));
    assert_eq!(store.value("column_username").as_deref(), Some("95"));
    assert_eq!(store.value("column_third").as_deref(), Some("333"));
}

#[test]
fn widths_outside_the_limits_are_brought_inside() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    h.send(Action::Main(MainAction::SetColumnWidths(ColumnWidths {
        title: 1,
        username: 60_000,
        third: 100,
    })));
    let now = columns(&h);
    assert_eq!(now.title, ColumnWidths::MIN);
    assert_eq!(now.username, ColumnWidths::MAX);
    assert_eq!(now.third, 100);
}

#[test]
fn the_user_widths_come_back_at_the_next_start() {
    let store = FakeSettingsStore::default();
    {
        let h = open_standard(&store);
        h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    }
    let again = open_standard(&store);
    assert_eq!(columns(&again), OWN);
    select_group(&again, "Mail");
    assert_eq!(
        columns(&again),
        OWN,
        "still the user's after a group change"
    );
}

#[test]
fn a_double_click_fits_one_column_and_keeps_the_others() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    select_group(&h, "Mail");
    let fitted = columns(&h);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    h.send(Action::Main(MainAction::FitColumn(Column::Title)));
    let now = columns(&h);
    assert_eq!(now.title, fitted.title, "fitted to the rows shown");
    assert_eq!((now.username, now.third), (OWN.username, OWN.third));
    assert_eq!(
        store.value("column_title").as_deref(),
        Some(fitted.title.to_string().as_str())
    );
}

#[test]
fn fitting_a_column_before_any_drag_makes_the_widths_the_users() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let root = columns(&h);
    h.send(Action::Main(MainAction::FitColumn(Column::Username)));
    assert_eq!(columns(&h), root, "the same rows, nothing moves");
    select_group(&h, "Mail");
    assert_eq!(columns(&h), root, "but the fitting has stopped");
    assert!(store.value("column_third").is_some());
}

#[test]
fn bad_values_in_the_file_are_ignored_and_good_ones_kept() {
    let store = FakeSettingsStore::with_text(
        "column_title = 5\ncolumn_username = 99999\ncolumn_third = 250\n",
    );
    let h = open_standard(&store);
    // only the valid line counts; the rest of the widths are the defaults
    let now = columns(&h);
    assert_eq!(now.third, 250);
    assert_eq!(now.title, ColumnWidths::default().title);
    let none = FakeSettingsStore::with_text("column_title = abc\n");
    let h = open_standard(&none);
    select_group(&h, "Mail");
    let fitted = columns(&h);
    select_group(&h, "Root");
    assert_ne!(columns(&h), fitted, "no valid width: fitted as always");
}
