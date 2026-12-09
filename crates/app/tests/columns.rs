//! The columns of the entry list (step 4.20, D136): fitted to the content until the user drags a
//! border, then the user's; kept in the settings file and read again at the next start. Step 4.22
//! (D139): the fitted columns stay inside the room of the list, the third column has a width of
//! the user's for the URL and one for the group, "Automatic widths" forgets them.

mod common;

use aegis_app::AppConfig;
use aegis_ui_api::{Action, Column, ColumnWidths, GroupId, MainAction, MainWindow};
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

fn space(h: &Harness, pixels: u16) {
    h.send(Action::Main(MainAction::SetColumnSpace(pixels)));
}

fn total(widths: ColumnWidths) -> u32 {
    u32::from(widths.title) + u32::from(widths.username) + u32::from(widths.third)
}

#[test]
fn a_drag_stops_the_fitting_and_is_saved() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    assert_eq!(columns(&h), OWN);
    select_group(&h, "Mail");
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
        search(&h, "a");
        h.send(Action::Main(MainAction::SetColumnWidths(GROUP)));
    }
    let again = open_standard(&store);
    assert_eq!(columns(&again), OWN);
    select_group(&again, "Mail");
    assert_eq!(
        columns(&again),
        OWN,
        "still the user's after a group change"
    );
    search(&again, "a");
    assert_eq!(columns(&again), GROUP);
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
        "column_title = 5\ncolumn_username = 99999\ncolumn_third = 250\ncolumn_group = 77\n",
    );
    let h = open_standard(&store);
    // only the valid lines count; the other widths are fitted
    let now = columns(&h);
    assert_eq!(now.third, 250);
    assert_eq!(now.title, fitted_root().title);
    search(&h, "a");
    assert_eq!(columns(&h).third, 77, "the group has a width of its own");
    let none = FakeSettingsStore::with_text("column_title = abc\n");
    let h = open_standard(&none);
    select_group(&h, "Mail");
    let fitted = columns(&h);
    select_group(&h, "Root");
    assert_ne!(columns(&h), fitted, "no valid width: fitted as always");
}

fn fitted_root() -> ColumnWidths {
    columns(&open_standard(&FakeSettingsStore::default()))
}

const GROUP: ColumnWidths = ColumnWidths {
    title: 210,
    username: 95,
    third: 77,
};

#[test]
fn fitted_columns_stay_inside_the_room_of_the_list() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let natural = columns(&h);
    assert!(
        total(natural) > 300,
        "the test needs content wider than 300 px"
    );
    // not enough room: narrower, in proportion, and still readable
    space(&h, 300);
    let narrow = columns(&h);
    assert!(total(narrow) <= 300, "{narrow:?}");
    assert!(narrow.title >= ColumnWidths::MIN);
    assert!(narrow.title < natural.title && narrow.username < natural.username);
    // a group and a search are fitted to the room as well
    select_group(&h, "Mail");
    assert!(total(columns(&h)) <= 300);
    search(&h, "a");
    assert!(total(columns(&h)) <= 300);
    // wide again: the natural widths come back
    search(&h, "");
    select_group(&h, "Root");
    space(&h, 5000);
    assert_eq!(columns(&h), natural);
    // no room at all: every column at the minimum
    space(&h, 10);
    let least = columns(&h);
    assert_eq!(
        (least.title, least.username, least.third),
        (ColumnWidths::MIN, ColumnWidths::MIN, ColumnWidths::MIN)
    );
    assert!(store.value("column_title").is_none(), "nothing is saved");
}

#[test]
fn the_room_is_known_before_the_database_is_opened() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    space(&h, 280);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    assert!(total(columns(&h)) <= 280);
}

#[test]
fn the_users_columns_stay_when_the_window_changes_size() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    space(&h, 200);
    assert_eq!(columns(&h), OWN, "the user's widths are not shrunk");
    // a column the user has not set (the group) is fitted into what the others leave
    search(&h, "a");
    let found = columns(&h);
    assert_eq!((found.title, found.username), (OWN.title, OWN.username));
    assert_eq!(
        found.third,
        ColumnWidths::MIN,
        "no room is left under 200 px"
    );
    space(&h, 3000);
    assert!(columns(&h).third > ColumnWidths::MIN);
}

#[test]
fn the_url_and_the_group_have_two_widths_that_are_saved_apart() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    assert_eq!(store.value("column_third").as_deref(), Some("333"));
    assert!(store.value("column_group").is_none());
    // the group of a search has no width of the user's yet: fitted
    search(&h, "a");
    assert_ne!(columns(&h).third, OWN.third);
    // the user sets one for the group: the URL keeps its own
    h.send(Action::Main(MainAction::SetColumnWidths(GROUP)));
    assert_eq!(columns(&h), GROUP);
    assert_eq!(store.value("column_group").as_deref(), Some("77"));
    assert_eq!(store.value("column_third").as_deref(), Some("333"));
    search(&h, "");
    assert_eq!(columns(&h).third, 333);
    search(&h, "a");
    assert_eq!(columns(&h).third, 77);
    // a double click fits the group column alone, not the URL one
    h.send(Action::Main(MainAction::FitColumn(Column::Third)));
    assert_ne!(columns(&h).third, 77);
    assert_eq!(store.value("column_third").as_deref(), Some("333"));
}

#[test]
fn a_double_click_does_not_overflow_the_list() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    space(&h, 330);
    let before = columns(&h);
    assert!(total(before) <= 330);
    h.send(Action::Main(MainAction::FitColumn(Column::Title)));
    let now = columns(&h);
    assert!(total(now) <= 330, "{now:?}");
    assert!(
        store.value("column_title").is_some(),
        "the fit is the user's"
    );
}

#[test]
fn automatic_widths_forget_what_the_user_chose() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let fitted = columns(&h);
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    search(&h, "a");
    h.send(Action::Main(MainAction::SetColumnWidths(GROUP)));
    search(&h, "");
    for key in [
        "column_title",
        "column_username",
        "column_third",
        "column_group",
    ] {
        assert!(store.value(key).is_some(), "{key}");
    }
    h.send(Action::Main(MainAction::AutomaticColumns));
    assert_eq!(columns(&h), fitted);
    for key in [
        "column_title",
        "column_username",
        "column_third",
        "column_group",
    ] {
        assert!(store.value(key).is_none(), "{key} is removed");
    }
    // fitted again at the next change, and the room counts
    select_group(&h, "Mail");
    assert_ne!(columns(&h), fitted);
    space(&h, 300);
    assert!(total(columns(&h)) <= 300);
    // and at the next start
    let again = open_standard(&store);
    assert_eq!(columns(&again), fitted);
}

#[test]
fn repeated_column_space_updates_are_stable_and_reflect_cache_invalidation() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let natural = columns(&h);

    // resize back and forth: cached natural widths produce identical results every time
    space(&h, 300);
    let at_300 = columns(&h);
    assert!(total(at_300) <= 300);
    space(&h, 450);
    let at_450 = columns(&h);
    space(&h, 300);
    assert_eq!(columns(&h), at_300, "resizing back is deterministic");
    space(&h, 450);
    assert_eq!(columns(&h), at_450);
    space(&h, 5000);
    assert_eq!(columns(&h), natural);

    // adding an entry with a much longer title invalidates the cached widths
    h.send(Action::Main(MainAction::NewEntry {
        group: group(&h, "Root"),
    }));
    h.send(Action::Editor(aegis_ui_api::EditorAction::SetTitle(
        "A very long entry title that definitely widens the column".into(),
    )));
    h.send(Action::Editor(aegis_ui_api::EditorAction::Save));
    let widened = columns(&h);
    assert!(widened.title > natural.title);
    space(&h, 300);
    assert!(total(columns(&h)) <= 300);
    space(&h, 5000);
    assert_eq!(columns(&h), widened);

    // with all three columns fixed by the user, SetColumnSpace sends no redundant update
    h.send(Action::Main(MainAction::SetColumnWidths(OWN)));
    let sent_before = h.sent_log().len();
    space(&h, 240);
    space(&h, 360);
    space(&h, 800);
    assert_eq!(columns(&h), OWN);
    assert_eq!(
        h.sent_log().len(),
        sent_before,
        "all-user widths early-return on SetColumnSpace"
    );
}

// D144: the width of the groups pane.

fn groups_width(h: &Harness) -> u16 {
    h.snapshot().main.expect("main").groups_width
}

#[test]
fn the_groups_pane_width_is_kept_clamped_and_forgotten_by_a_double_click() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    assert_eq!(groups_width(&h), MainWindow::GROUPS_WIDTH_DEFAULT);
    assert!(store.value("groups_width").is_none(), "nothing is saved");
    h.send(Action::Main(MainAction::SetGroupsWidth(Some(260))));
    assert_eq!(groups_width(&h), 260);
    assert_eq!(store.value("groups_width").as_deref(), Some("260"));
    h.send(Action::Main(MainAction::SetGroupsWidth(Some(10))));
    assert_eq!(groups_width(&h), MainWindow::GROUPS_WIDTH_MIN);
    h.send(Action::Main(MainAction::SetGroupsWidth(Some(u16::MAX))));
    assert_eq!(groups_width(&h), MainWindow::GROUPS_WIDTH_MAX);
    h.send(Action::Main(MainAction::SetGroupsWidth(Some(333))));
    // the next start reads it again
    let again = open_standard(&store);
    assert_eq!(groups_width(&again), 333);
    again.send(Action::Main(MainAction::SetGroupsWidth(None)));
    assert_eq!(groups_width(&again), MainWindow::GROUPS_WIDTH_DEFAULT);
    assert!(store.value("groups_width").is_none(), "the key is removed");
}

#[test]
fn a_groups_width_out_of_bounds_in_the_file_is_ignored() {
    for text in [
        "groups_width = 139\n",
        "groups_width = 1201\n",
        "groups_width = x\n",
    ] {
        let h = open_standard(&FakeSettingsStore::with_text(text));
        assert_eq!(
            groups_width(&h),
            MainWindow::GROUPS_WIDTH_DEFAULT,
            "{text:?}"
        );
    }
    let h = open_standard(&FakeSettingsStore::with_text("groups_width = 140\n"));
    assert_eq!(groups_width(&h), 140);
}
