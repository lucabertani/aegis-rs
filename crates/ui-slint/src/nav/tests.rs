//! Tests of the keys and clicks of the main window.

use std::sync::Arc;

use aegis_ui_api::{
    Appearance, AttachmentId, AttachmentRow, Catalog, ChoiceRole, Column, ColumnWidths,
    DatabaseHeader, Dialog, DialogChoice, DialogKind, EntryDetail, EntryList, EntryRow, FieldId,
    FieldRow, GroupNode, GroupTree, HistoryRow, Language, Lifecycle, PasskeyId, PasskeyRow,
    Revision, RowOrder, RowTable, RowText, RowView, Theme, TotpStatus, UrlId, UrlRow, VersionId,
};

use super::*;

const NONE: &NoReveals = &NoReveals;

struct NoReveals;

impl Revealed for NoReveals {
    fn revealed(&self, _: RevealTarget) -> Option<&str> {
        None
    }
}

struct Shown(RevealTarget);

impl Revealed for Shown {
    fn revealed(&self, target: RevealTarget) -> Option<&str> {
        (target == self.0).then_some("secret")
    }
}

fn gid(n: u8) -> GroupId {
    GroupId::from_bytes([n; 16])
}

fn eid(n: u8) -> EntryId {
    EntryId::from_bytes([n; 16])
}

fn group(n: u8, depth: u16, children: bool, expanded: bool) -> GroupNode {
    GroupNode {
        id: gid(n),
        depth,
        name: format!("group {n}"),
        icon: None,
        entry_count: 0,
        has_children: children,
        expanded,
        is_recycle_bin: false,
        in_recycle_bin: false,
    }
}

fn row(n: u8) -> EntryRow {
    EntryRow {
        id: eid(n),
        text: RowText::new(&format!("entry {n}"), "", ""),
        group_path: "".into(),
        group: gid(0),
        icon: None,
        expired: false,
        has_totp: false,
        has_attachments: false,
        in_recycle_bin: false,
    }
}

fn detail(n: u8) -> Box<EntryDetail> {
    Box::new(EntryDetail {
        id: eid(n),
        version: None,
        title: format!("entry {n}"),
        username: "me".to_owned(),
        url: "x.example".to_owned(),
        other_urls: vec![
            UrlRow {
                id: UrlId::new(0),
                url: "y.example".to_owned(),
            },
            UrlRow {
                id: UrlId::new(1),
                url: "z.example".to_owned(),
            },
        ],
        notes: String::new(),
        has_password: true,
        tags: Vec::new(),
        icon: None,
        expiry: None,
        expired: false,
        created: None,
        modified: None,
        fields: vec![
            FieldRow {
                id: FieldId::new(7),
                name: "PIN".to_owned(),
                protected: true,
                value: None,
            },
            FieldRow {
                id: FieldId::new(8),
                name: "Plain".to_owned(),
                protected: false,
                value: Some("v".to_owned()),
            },
        ],
        attachments: vec![AttachmentRow {
            id: AttachmentId::new(3),
            name: "a.txt".to_owned(),
            size_bytes: 1,
            size_text: "1 B".to_owned(),
        }],
        totp: TotpStatus::None,
        history: vec![HistoryRow {
            id: VersionId::new(5),
            modified: "then".to_owned(),
            title: "old".to_owned(),
        }],
        passkeys: vec![PasskeyRow {
            id: PasskeyId::from_bytes([6; 16]),
            relying_party: "example.com".to_owned(),
            user_name: "alice".to_owned(),
            created: None,
        }],
        in_recycle_bin: false,
    })
}

/// Root (open) with Mail (open, with Inbox) and Shop, listing `entries` entries.
fn state_with(entries: u8, selected_entry: Option<u8>, selected_group: Option<u8>) -> Snapshot {
    let revision = Revision::new(1);
    let table = RowTable {
        revision,
        rows: (1..=entries).map(row).collect(),
    };
    let order = RowOrder {
        table: revision,
        indices: (0..u32::from(entries)).collect(),
    };
    let nodes = vec![
        group(1, 0, true, true),
        group(2, 1, true, true),
        group(3, 2, false, false),
        group(4, 1, false, false),
    ];
    let mut snapshot = Snapshot::new(
        Arc::new(Catalog::build(Language::English, |key| key.id().to_owned())),
        Appearance {
            theme: Theme::Dark,
            language: Language::English,
        },
        Lifecycle::Unlocked,
    );
    snapshot.main = Some(Box::new(MainWindow {
        header: DatabaseHeader {
            name: "db".to_owned(),
            path: "db.kdbx".to_owned(),
            unsaved: false,
            read_only: false,
        },
        groups: GroupTree {
            nodes: Arc::from(nodes),
        },
        selected_group: selected_group.map(gid),
        search_query: String::new(),
        list: EntryList {
            rows: RowView { table, order },
            selected: selected_entry.map(eid),
        },
        detail: selected_entry.map(detail),
        focus: Pane::Entries,
        columns: Default::default(),
        groups_width: 200,
    }));
    snapshot
}

fn main_mut(snapshot: &mut Snapshot) -> &mut MainWindow {
    snapshot.main.as_deref_mut().expect("main")
}

/// The main-window actions among the effects, in order.
fn main_actions(effects: &[Effect]) -> Vec<MainAction> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Send(Action::Main(action)) => Some(action.clone()),
            _ => None,
        })
        .collect()
}

fn only_main(effects: &[Effect]) -> MainAction {
    let mut actions = main_actions(effects);
    assert_eq!(actions.len(), 1, "{effects:?}");
    actions.remove(0)
}

fn key(snapshot: &Snapshot, pane: Option<Pane>, input: KeyInput) -> Vec<Effect> {
    on_key(snapshot, pane, input, 3)
}

fn slint_text(key: SlintKey) -> String {
    String::from(char::from(key))
}

// ---- reading keys ------------------------------------------------------------------------------

#[test]
fn slint_key_codes_are_read() {
    let up = parse_key(&slint_text(SlintKey::UpArrow), false, false, false);
    assert_eq!(up, Some(KeyInput::plain(Key::Up)));
    let enter = parse_key("\n", false, false, false);
    assert_eq!(enter, Some(KeyInput::plain(Key::Enter)));
    let f6 = parse_key(&slint_text(SlintKey::F6), false, true, false);
    assert_eq!(f6.map(|k| (k.key, k.shift)), Some((Key::F6, true)));
    let delete = parse_key(&slint_text(SlintKey::Delete), false, false, false);
    assert_eq!(delete.map(|k| k.key), Some(Key::Delete));
    let escape = parse_key(&slint_text(SlintKey::Escape), false, false, false);
    assert_eq!(escape.map(|k| k.key), Some(Key::Escape));
    let insert = parse_key(&slint_text(SlintKey::Insert), false, false, false);
    assert_eq!(insert.map(|k| k.key), Some(Key::Insert));
    let f2 = parse_key(&slint_text(SlintKey::F2), false, false, false);
    assert_eq!(f2.map(|k| k.key), Some(Key::F2));
}

#[test]
fn letters_are_lowercase_and_control_codes_become_letters() {
    assert_eq!(
        parse_key("F", true, false, false),
        Some(KeyInput::ctrl('f'))
    );
    assert_eq!(
        parse_key("f", true, false, false),
        Some(KeyInput::ctrl('f'))
    );
    // Ctrl+F as the control character 6
    assert_eq!(
        parse_key("\u{6}", true, false, false),
        Some(KeyInput::ctrl('f'))
    );
    assert_eq!(
        parse_key("\u{c}", true, false, false),
        Some(KeyInput::ctrl('l'))
    );
}

#[test]
fn keys_the_window_has_no_use_for_are_not_read() {
    assert_eq!(parse_key("", false, false, false), None);
    assert_eq!(parse_key("ab", false, false, false), None);
    // a control character without Ctrl, and the code Slint gives to a key we do not name
    assert_eq!(parse_key("\u{1}", false, false, false), None);
    assert_eq!(
        parse_key(&slint_text(SlintKey::F5), false, false, false),
        None
    );
    assert_eq!(
        parse_key(&slint_text(SlintKey::Tab), false, false, false),
        None
    );
}

// ---- the entry list ----------------------------------------------------------------------------

#[test]
fn down_and_up_move_the_selection_by_one() {
    let state = state_with(5, Some(2), Some(1));
    let effects = key(&state, Some(Pane::Entries), KeyInput::plain(Key::Down));
    assert_eq!(only_main(&effects), MainAction::SelectEntry(Some(eid(3))));
    let effects = key(&state, Some(Pane::Entries), KeyInput::plain(Key::Up));
    assert_eq!(only_main(&effects), MainAction::SelectEntry(Some(eid(1))));
}

#[test]
fn the_selection_stops_at_the_ends_and_the_key_is_then_not_taken() {
    let state = state_with(3, Some(3), Some(1));
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Down)).is_empty());
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::End)).is_empty());
    let state = state_with(3, Some(1), Some(1));
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Up)).is_empty());
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Home)).is_empty());
}

#[test]
fn home_end_and_pages_jump() {
    let state = state_with(10, Some(5), Some(1));
    let to = |k: Key| only_main(&key(&state, Some(Pane::Entries), KeyInput::plain(k)));
    assert_eq!(to(Key::Home), MainAction::SelectEntry(Some(eid(1))));
    assert_eq!(to(Key::End), MainAction::SelectEntry(Some(eid(10))));
    // a page is 3 rows in these tests
    assert_eq!(to(Key::PageDown), MainAction::SelectEntry(Some(eid(8))));
    assert_eq!(to(Key::PageUp), MainAction::SelectEntry(Some(eid(2))));
}

#[test]
fn with_nothing_selected_down_picks_the_first_and_up_the_last() {
    let state = state_with(4, None, Some(1));
    let to = |k: Key| only_main(&key(&state, Some(Pane::Entries), KeyInput::plain(k)));
    assert_eq!(to(Key::Down), MainAction::SelectEntry(Some(eid(1))));
    assert_eq!(to(Key::Up), MainAction::SelectEntry(Some(eid(4))));
    assert_eq!(to(Key::End), MainAction::SelectEntry(Some(eid(4))));
}

#[test]
fn an_empty_list_takes_no_movement_key() {
    let state = state_with(0, None, Some(1));
    for k in [
        Key::Up,
        Key::Down,
        Key::Home,
        Key::End,
        Key::PageUp,
        Key::PageDown,
    ] {
        assert!(key(&state, Some(Pane::Entries), KeyInput::plain(k)).is_empty());
    }
}

#[test]
fn a_selected_entry_that_is_not_listed_counts_as_no_selection() {
    // after a search the selected entry may be outside the rows shown
    let mut state = state_with(3, None, None);
    main_mut(&mut state).list.selected = Some(eid(99));
    assert_eq!(
        only_main(&key(
            &state,
            Some(Pane::Entries),
            KeyInput::plain(Key::Down)
        )),
        MainAction::SelectEntry(Some(eid(1)))
    );
}

#[test]
fn a_long_list_is_walked_with_one_action_per_key() {
    // thousands of rows: movement is one lookup, never work per row drawn
    let state = state_with(200, Some(100), Some(1));
    let effects = key(&state, Some(Pane::Entries), KeyInput::plain(Key::PageDown));
    assert_eq!(effects.len(), 1);
    assert_eq!(only_main(&effects), MainAction::SelectEntry(Some(eid(103))));
}

#[test]
fn delete_in_the_list_deletes_the_selected_entry() {
    let state = state_with(3, Some(2), Some(1));
    assert_eq!(
        only_main(&key(
            &state,
            Some(Pane::Entries),
            KeyInput::plain(Key::Delete)
        )),
        MainAction::DeleteEntry(eid(2))
    );
    let state = state_with(3, None, Some(1));
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Delete)).is_empty());
}

#[test]
fn command_backspace_deletes_entry_and_group_on_macos_only() {
    let state = state_with(3, Some(2), Some(1));
    let cmd_bs = KeyInput {
        key: Key::Backspace,
        ctrl: true,
        shift: false,
        alt: false,
    };
    let parsed = parse_key(&slint_text(SlintKey::Backspace), true, false, false);
    assert_eq!(parsed, Some(cmd_bs));
    assert_eq!(
        only_main(&on_key_for(
            System::MacOs,
            &state,
            Some(Pane::Entries),
            cmd_bs,
            10
        )),
        MainAction::DeleteEntry(eid(2))
    );
    assert!(on_key_for(System::Windows, &state, Some(Pane::Entries), cmd_bs, 10).is_empty());
    // bare Backspace does not delete
    assert!(
        on_key_for(
            System::MacOs,
            &state,
            Some(Pane::Entries),
            KeyInput::plain(Key::Backspace),
            10
        )
        .is_empty()
    );
    // groups pane too
    let with_sub = state_with(0, None, Some(2));
    assert_eq!(
        only_main(&on_key_for(
            System::MacOs,
            &with_sub,
            Some(Pane::Groups),
            cmd_bs,
            10
        )),
        MainAction::DeleteGroup(gid(2))
    );
    assert!(on_key_for(System::Windows, &with_sub, Some(Pane::Groups), cmd_bs, 10).is_empty());
}

#[test]
fn left_and_right_in_the_list_move_between_panes() {
    let state = state_with(3, Some(2), Some(1));
    assert!(matches!(
        key(&state, Some(Pane::Entries), KeyInput::plain(Key::Left)).as_slice(),
        [Effect::Focus(Pane::Groups)]
    ));
    assert!(matches!(
        key(&state, Some(Pane::Entries), KeyInput::plain(Key::Right)).as_slice(),
        [Effect::Focus(Pane::Detail)]
    ));
    // nothing selected: no details to go to
    let state = state_with(3, None, Some(1));
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Right)).is_empty());
}

#[test]
fn enter_in_the_list_edits_the_selected_entry() {
    let state = state_with(3, Some(2), Some(1));
    let effects = key(&state, Some(Pane::Entries), KeyInput::plain(Key::Enter));
    assert_eq!(only_main(&effects), MainAction::EditEntry(eid(2)));
    // nothing selected: nothing to edit
    let state = state_with(3, None, Some(1));
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Enter)).is_empty());
}

#[test]
fn a_double_click_edits_the_entry_under_the_mouse() {
    let state = state_with(3, Some(1), Some(1));
    let effects = open_entry(&state, 2);
    assert_eq!(only_main(&effects), MainAction::EditEntry(eid(3)));
    assert!(open_entry(&state, 3).is_empty(), "no row there");
}

#[test]
fn dragging_a_header_border_sends_the_widths_and_a_double_click_a_fit() {
    let mut state = state_with(3, Some(1), Some(1));
    assert_eq!(
        only_main(&set_columns(&state, [210, 95, 333])),
        MainAction::SetColumnWidths(ColumnWidths {
            title: 210,
            username: 95,
            third: 333
        })
    );
    // a width that cannot be one is brought to zero, and the app brings it inside its limits
    assert_eq!(
        only_main(&set_columns(&state, [-5, 95, 70_000])),
        MainAction::SetColumnWidths(ColumnWidths {
            title: 0,
            username: 95,
            third: u16::MAX
        })
    );
    assert_eq!(
        only_main(&fit_column(&state, 0)),
        MainAction::FitColumn(Column::Title)
    );
    assert_eq!(
        only_main(&fit_column(&state, 1)),
        MainAction::FitColumn(Column::Username)
    );
    assert_eq!(
        only_main(&fit_column(&state, 2)),
        MainAction::FitColumn(Column::Third)
    );
    assert!(
        fit_column(&state, 3).is_empty(),
        "there is no fourth column"
    );
    // not under the editor or a dialog
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    assert!(set_columns(&state, [100, 100, 100]).is_empty());
    assert!(fit_column(&state, 0).is_empty());
}

#[test]
fn dragging_the_groups_border_sends_the_width_and_a_double_click_the_default() {
    let mut state = state_with(3, Some(1), Some(1));
    assert_eq!(
        only_main(&set_groups_width(&state, Some(260))),
        MainAction::SetGroupsWidth(Some(260))
    );
    // a width that cannot be one is brought to zero or the top, and the app clamps it (D144)
    assert_eq!(
        only_main(&set_groups_width(&state, Some(-5))),
        MainAction::SetGroupsWidth(Some(0))
    );
    assert_eq!(
        only_main(&set_groups_width(&state, Some(70_000))),
        MainAction::SetGroupsWidth(Some(u16::MAX))
    );
    assert_eq!(
        only_main(&set_groups_width(&state, None)),
        MainAction::SetGroupsWidth(None)
    );
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    assert!(set_groups_width(&state, Some(200)).is_empty());
}

#[test]
fn the_room_of_the_columns_and_the_automatic_widths_reach_the_app() {
    let mut state = state_with(3, Some(1), Some(1));
    assert_eq!(
        only_main(&set_column_space(640)),
        MainAction::SetColumnSpace(640)
    );
    // a list that is not laid out yet has no room: nothing to say
    assert!(set_column_space(0).is_empty());
    assert!(set_column_space(-20).is_empty());
    assert!(
        set_column_space(100_000).is_empty(),
        "more than a window can be"
    );
    assert_eq!(
        only_main(&automatic_columns(&state)),
        MainAction::AutomaticColumns
    );
    // the same item in the entry's menu (D143)
    assert_eq!(
        only_main(&entry_menu_command(
            &state,
            eid(1),
            Command::AutomaticWidths
        )),
        MainAction::AutomaticColumns
    );
    // the menu is not for the editor or a dialog; the room is told whatever is on screen
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    assert!(automatic_columns(&state).is_empty());
    assert_eq!(
        only_main(&set_column_space(300)),
        MainAction::SetColumnSpace(300)
    );
}

#[test]
fn the_buttons_create_and_edit_entries() {
    let state = state_with(3, Some(2), Some(2));
    let effects = command(&state, NONE, Command::NewEntry);
    assert_eq!(only_main(&effects), MainAction::NewEntry { group: gid(2) });
    let effects = command(&state, NONE, Command::EditEntry);
    assert_eq!(only_main(&effects), MainAction::EditEntry(eid(2)));
    // no entry selected: nothing to edit; no group shown (a search): nowhere to create
    let state = state_with(3, None, None);
    assert!(command(&state, NONE, Command::EditEntry).is_empty());
    assert!(command(&state, NONE, Command::NewEntry).is_empty());
}

#[test]
fn while_the_editor_is_open_the_panes_take_nothing() {
    let mut state = state_with(3, Some(2), Some(2));
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    for pane in [Pane::Search, Pane::Groups, Pane::Entries, Pane::Detail] {
        assert!(key(&state, Some(pane), KeyInput::plain(Key::Enter)).is_empty());
        assert!(key(&state, Some(pane), KeyInput::plain(Key::Down)).is_empty());
    }
    assert!(
        key(&state, None, KeyInput::ctrl('s')).is_empty(),
        "Ctrl+S is the editor's"
    );
    assert!(key(&state, None, KeyInput::ctrl('l')).is_empty());
    assert!(command(&state, NONE, Command::NewEntry).is_empty());
    assert!(command(&state, NONE, Command::Lock).is_empty());
    assert!(open_entry(&state, 0).is_empty());
    assert!(click_entry(&state, 0).is_empty());
    assert!(click_group(&state, 0).is_empty());
    assert!(toggle_group(&state, 0).is_empty());
    // and they work again when it is closed
    state.editor = None;
    assert!(!key(&state, Some(Pane::Entries), KeyInput::plain(Key::Enter)).is_empty());
}

// ---- the group tree ----------------------------------------------------------------------------

#[test]
fn up_and_down_in_the_tree_select_the_neighbour_in_display_order() {
    let state = state_with(0, None, Some(2));
    let effects = key(&state, Some(Pane::Groups), KeyInput::plain(Key::Down));
    assert_eq!(only_main(&effects), MainAction::SelectGroup(gid(3)));
    let to = |k: Key| only_main(&key(&state, Some(Pane::Groups), KeyInput::plain(k)));
    assert_eq!(to(Key::Up), MainAction::SelectGroup(gid(1)));
    assert_eq!(to(Key::End), MainAction::SelectGroup(gid(4)));
    assert_eq!(to(Key::Home), MainAction::SelectGroup(gid(1)));
}

#[test]
fn with_a_search_listing_everything_down_picks_the_first_group() {
    let state = state_with(2, None, None);
    assert_eq!(
        only_main(&key(&state, Some(Pane::Groups), KeyInput::plain(Key::Down))),
        MainAction::SelectGroup(gid(1))
    );
}

#[test]
fn left_collapses_an_open_group_and_goes_to_the_parent_from_a_closed_one() {
    let left =
        |state: &Snapshot| only_main(&key(state, Some(Pane::Groups), KeyInput::plain(Key::Left)));
    let state = state_with(0, None, Some(2));
    assert_eq!(
        left(&state),
        MainAction::SetGroupExpanded {
            group: gid(2),
            expanded: false
        }
    );
    // Inbox (depth 2) is a leaf: its parent is Mail, the nearest row above with less depth
    assert_eq!(
        left(&state_with(0, None, Some(3))),
        MainAction::SelectGroup(gid(2))
    );
    // Shop (depth 1) comes after Inbox: its parent is the root, not Mail
    assert_eq!(
        left(&state_with(0, None, Some(4))),
        MainAction::SelectGroup(gid(1))
    );
    // an open root collapses
    assert_eq!(
        left(&state_with(0, None, Some(1))),
        MainAction::SetGroupExpanded {
            group: gid(1),
            expanded: false
        }
    );
}

#[test]
fn left_on_a_closed_root_does_nothing() {
    let mut state = state_with(0, None, Some(1));
    main_mut(&mut state).groups = GroupTree {
        nodes: Arc::from(vec![group(1, 0, true, false)]),
    };
    assert!(key(&state, Some(Pane::Groups), KeyInput::plain(Key::Left)).is_empty());
}

#[test]
fn right_expands_then_enters_then_goes_to_the_list() {
    let right = |state: &Snapshot| key(state, Some(Pane::Groups), KeyInput::plain(Key::Right));
    // a closed group with children expands
    let mut state = state_with(0, None, Some(2));
    main_mut(&mut state).groups = GroupTree {
        nodes: Arc::from(vec![
            group(1, 0, true, true),
            group(2, 1, true, false),
            group(4, 1, false, false),
        ]),
    };
    assert_eq!(
        only_main(&right(&state)),
        MainAction::SetGroupExpanded {
            group: gid(2),
            expanded: true
        }
    );
    // an open one goes to its first subgroup
    assert_eq!(
        only_main(&right(&state_with(0, None, Some(2)))),
        MainAction::SelectGroup(gid(3))
    );
    // a leaf goes to the list
    assert!(matches!(
        right(&state_with(0, None, Some(3))).as_slice(),
        [Effect::Focus(Pane::Entries)]
    ));
    // with no group selected there is nothing to open or close
    let none = state_with(0, None, None);
    assert!(right(&none).is_empty());
    assert!(key(&none, Some(Pane::Groups), KeyInput::plain(Key::Left)).is_empty());
}

#[test]
fn enter_in_the_tree_goes_to_the_list() {
    let state = state_with(0, None, Some(2));
    assert!(matches!(
        key(&state, Some(Pane::Groups), KeyInput::plain(Key::Enter)).as_slice(),
        [Effect::Focus(Pane::Entries)]
    ));
}

#[test]
fn insert_f2_and_delete_in_the_tree_ask_for_the_group_commands() {
    let state = state_with(0, None, Some(2));
    assert!(matches!(
        key(&state, Some(Pane::Groups), KeyInput::plain(Key::Insert)).as_slice(),
        [Effect::PromptNewGroup(g)] if *g == gid(2)
    ));
    match key(&state, Some(Pane::Groups), KeyInput::plain(Key::F2)).as_slice() {
        [Effect::PromptRenameGroup(g, name)] => {
            assert_eq!(*g, gid(2));
            assert_eq!(name, "group 2");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        only_main(&key(
            &state,
            Some(Pane::Groups),
            KeyInput::plain(Key::Delete)
        )),
        MainAction::DeleteGroup(gid(2))
    );
    // the root cannot be deleted; no group, no command
    let root = state_with(0, None, Some(1));
    assert!(key(&root, Some(Pane::Groups), KeyInput::plain(Key::Delete)).is_empty());
    let none = state_with(0, None, None);
    assert!(key(&none, Some(Pane::Groups), KeyInput::plain(Key::Insert)).is_empty());
    assert!(key(&none, Some(Pane::Groups), KeyInput::plain(Key::F2)).is_empty());
}

// ---- the search box ----------------------------------------------------------------------------

#[test]
fn escape_in_the_search_box_clears_it_and_then_goes_to_the_list() {
    let mut state = state_with(3, None, None);
    main_mut(&mut state).search_query = "ba".to_owned();
    let effects = key(&state, Some(Pane::Search), KeyInput::plain(Key::Escape));
    assert!(matches!(effects[0], Effect::ClearSearchText));
    assert_eq!(only_main(&effects), MainAction::ClearSearch);
    main_mut(&mut state).search_query.clear();
    assert!(matches!(
        key(&state, Some(Pane::Search), KeyInput::plain(Key::Escape)).as_slice(),
        [Effect::Focus(Pane::Entries)]
    ));
}

#[test]
fn enter_and_down_in_the_search_box_go_to_the_list_and_pick_the_first_match() {
    let state = state_with(3, None, None);
    for k in [Key::Enter, Key::Down] {
        let effects = key(&state, Some(Pane::Search), KeyInput::plain(k));
        assert!(matches!(effects[0], Effect::Focus(Pane::Entries)));
        assert_eq!(only_main(&effects), MainAction::SelectEntry(Some(eid(1))));
    }
    // something already selected stays
    let state = state_with(3, Some(2), None);
    let effects = key(&state, Some(Pane::Search), KeyInput::plain(Key::Enter));
    assert!(main_actions(&effects).is_empty());
    assert!(matches!(effects.as_slice(), [Effect::Focus(Pane::Entries)]));
    // nothing to pick in an empty list
    let state = state_with(0, None, None);
    let effects = key(&state, Some(Pane::Search), KeyInput::plain(Key::Enter));
    assert!(matches!(effects.as_slice(), [Effect::Focus(Pane::Entries)]));
}

// ---- the whole window --------------------------------------------------------------------------

#[test]
fn f6_visits_the_panes_in_a_circle_in_both_directions() {
    let state = state_with(3, Some(1), Some(1));
    let next = |pane: Pane, shift: bool| {
        let input = KeyInput {
            key: Key::F6,
            ctrl: false,
            shift,
            alt: false,
        };
        match key(&state, Some(pane), input).as_slice() {
            [Effect::Focus(p)] => *p,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(next(Pane::Search, false), Pane::Groups);
    assert_eq!(next(Pane::Groups, false), Pane::Entries);
    assert_eq!(next(Pane::Entries, false), Pane::Detail);
    assert_eq!(next(Pane::Detail, false), Pane::Search);
    assert_eq!(next(Pane::Search, true), Pane::Detail);
    assert_eq!(next(Pane::Entries, true), Pane::Groups);
    // from a control in no pane
    let f6 = KeyInput::plain(Key::F6);
    assert!(matches!(
        key(&state, None, f6).as_slice(),
        [Effect::Focus(Pane::Entries)]
    ));
}

#[test]
fn the_shortcuts_of_the_whole_window() {
    let state = state_with(3, Some(2), Some(1));
    assert!(matches!(
        key(&state, None, KeyInput::ctrl('f')).as_slice(),
        [Effect::FocusSearch]
    ));
    assert!(matches!(
        key(&state, None, KeyInput::ctrl('l')).as_slice(),
        [Effect::Send(Action::App(AppAction::Lock))]
    ));
    assert!(matches!(
        key(&state, None, KeyInput::ctrl('s')).as_slice(),
        [Effect::Send(Action::App(AppAction::Save))]
    ));
    let deliver_of = |c: char| match key(&state, None, KeyInput::ctrl(c)).as_slice() {
        [
            Effect::Send(Action::Deliver {
                entry,
                credential,
                delivery,
            }),
        ] => (*entry, *credential, *delivery),
        other => panic!("{other:?}"),
    };
    assert_eq!(
        deliver_of('b'),
        (eid(2), Credential::Username, Delivery::Copy)
    );
    assert_eq!(
        deliver_of('p'),
        (eid(2), Credential::Password, Delivery::Copy)
    );
    assert_eq!(deliver_of('t'), (eid(2), Credential::Totp, Delivery::Copy));
    assert_eq!(
        only_main(&key(&state, None, KeyInput::ctrl('u'))),
        MainAction::OpenUrl(eid(2))
    );
}

#[test]
fn the_entry_shortcuts_need_a_selected_entry() {
    let state = state_with(3, None, Some(1));
    for c in ['b', 'p', 't', 'u'] {
        assert!(key(&state, None, KeyInput::ctrl(c)).is_empty(), "{c}");
    }
    // but lock and save work
    assert_eq!(key(&state, None, KeyInput::ctrl('l')).len(), 1);
}

#[test]
fn keys_a_pane_does_not_use_are_passed_on_to_the_window() {
    let state = state_with(3, Some(2), Some(1));
    // a pane never takes a key with Ctrl: the whole window gets it
    for pane in [Pane::Search, Pane::Groups, Pane::Entries, Pane::Detail] {
        assert!(key(&state, Some(pane), KeyInput::ctrl('l')).is_empty());
        assert!(key(&state, Some(pane), KeyInput::ctrl('f')).is_empty());
    }
    // an unknown key means nothing anywhere
    assert!(key(&state, None, KeyInput::plain(Key::Char('x'))).is_empty());
    assert!(key(&state, None, KeyInput::plain(Key::Down)).is_empty());
    let alt = KeyInput {
        key: Key::Down,
        ctrl: false,
        shift: false,
        alt: true,
    };
    assert!(key(&state, Some(Pane::Entries), alt).is_empty());
    // shift with an arrow is not a plain movement
    let shifted = KeyInput {
        key: Key::Down,
        ctrl: false,
        shift: true,
        alt: false,
    };
    assert!(key(&state, Some(Pane::Entries), shifted).is_empty());
    // Ctrl+Shift+letter is nothing of ours
    let both = KeyInput {
        key: Key::Char('l'),
        ctrl: true,
        shift: true,
        alt: false,
    };
    assert!(key(&state, None, both).is_empty());
}

fn confirm_dialog() -> Dialog {
    Dialog {
        id: DialogId::new(1),
        kind: DialogKind::Confirm,
        title: "t".to_owned(),
        message: "m".to_owned(),
        detail: None,
        choices: vec![DialogChoice {
            id: ChoiceId::new(2),
            label: "ok".to_owned(),
            role: ChoiceRole::Primary,
        }],
        default_choice: None,
        cancel_choice: None,
    }
}

#[test]
fn no_key_does_anything_while_a_dialog_is_open() {
    let mut state = state_with(3, Some(2), Some(1));
    state.dialogs.push(confirm_dialog());
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Down)).is_empty());
    assert!(key(&state, None, KeyInput::ctrl('l')).is_empty());
    assert!(command(&state, NONE, Command::Lock).is_empty());
    assert!(click_entry(&state, 0).is_empty());
    assert!(click_group(&state, 0).is_empty());
    assert!(toggle_group(&state, 0).is_empty());
}

#[test]
fn no_key_does_anything_without_a_main_window() {
    let state = Snapshot::new(
        Arc::new(Catalog::build(Language::English, |_| String::new())),
        Appearance {
            theme: Theme::Dark,
            language: Language::English,
        },
        Lifecycle::Locked,
    );
    assert!(key(&state, None, KeyInput::ctrl('l')).is_empty());
    assert!(key(&state, Some(Pane::Entries), KeyInput::plain(Key::Down)).is_empty());
    assert!(click_entry(&state, 0).is_empty());
    assert!(command(&state, NONE, Command::Lock).is_empty());
}

// ---- buttons and clicks ------------------------------------------------------------------------

#[test]
fn clicks_select_what_is_not_selected_and_nothing_twice() {
    let state = state_with(3, Some(2), Some(2));
    assert_eq!(
        only_main(&click_entry(&state, 0)),
        MainAction::SelectEntry(Some(eid(1)))
    );
    assert!(click_entry(&state, 1).is_empty(), "already selected");
    assert!(click_entry(&state, 9).is_empty(), "no such row");
    assert_eq!(
        only_main(&click_group(&state, 3)),
        MainAction::SelectGroup(gid(4))
    );
    assert!(click_group(&state, 1).is_empty(), "already selected");
    assert!(click_group(&state, 9).is_empty());
}

#[test]
fn the_arrow_of_a_row_toggles_only_groups_with_children() {
    let state = state_with(0, None, Some(2));
    assert_eq!(
        only_main(&toggle_group(&state, 1)),
        MainAction::SetGroupExpanded {
            group: gid(2),
            expanded: false
        }
    );
    assert!(toggle_group(&state, 2).is_empty(), "a leaf");
}

#[test]
fn the_buttons_of_the_panes_send_the_matching_actions() {
    let state = state_with(3, Some(2), Some(2));
    let one = |c: Command| only_main(&command(&state, NONE, c));
    assert_eq!(one(Command::DeleteEntry), MainAction::DeleteEntry(eid(2)));
    assert_eq!(one(Command::DeleteGroup), MainAction::DeleteGroup(gid(2)));
    assert_eq!(
        one(Command::SaveAttachment(0)),
        MainAction::SaveAttachment(AttachmentId::new(3))
    );
    assert_eq!(
        one(Command::ShowVersion(0)),
        MainAction::ShowVersion(Some(VersionId::new(5)))
    );
    assert_eq!(one(Command::BackToEntry), MainAction::ShowVersion(None));
    assert_eq!(
        one(Command::DeletePasskey(0)),
        MainAction::DeletePasskey(PasskeyId::from_bytes([6; 16]))
    );
    assert!(command(&state, NONE, Command::DeletePasskey(1)).is_empty());
    assert!(command(&state, NONE, Command::SaveAttachment(4)).is_empty());
    assert!(command(&state, NONE, Command::ShowVersion(4)).is_empty());
    assert!(
        command(&state, NONE, Command::RestoreEntry).is_empty(),
        "not in the bin"
    );
    assert!(
        command(&state, NONE, Command::EmptyBin).is_empty(),
        "not the bin"
    );
    assert!(command(&state, NONE, Command::RestoreGroup).is_empty());
    match command(&state, NONE, Command::CopyField(1)).as_slice() {
        [Effect::Send(Action::Deliver { credential, .. })] => {
            assert_eq!(*credential, Credential::Field(FieldId::new(8)));
        }
        other => panic!("{other:?}"),
    }
    assert!(command(&state, NONE, Command::CopyField(5)).is_empty());
    assert!(matches!(
        command(&state, NONE, Command::CopyUrl).as_slice(),
        [Effect::Send(Action::Deliver {
            credential: Credential::Url,
            ..
        })]
    ));
}

#[test]
fn each_other_url_is_opened_and_copied_by_its_own_identifier() {
    let state = state_with(3, Some(2), Some(2));
    match command(&state, NONE, Command::OpenOtherUrl(1)).as_slice() {
        [Effect::Send(Action::Main(MainAction::OpenOtherUrl(entry, url)))] => {
            assert_eq!(*entry, eid(2));
            assert_eq!(*url, UrlId::new(1));
        }
        other => panic!("{other:?}"),
    }
    match command(&state, NONE, Command::CopyOtherUrl(0)).as_slice() {
        [
            Effect::Send(Action::Deliver {
                entry,
                credential,
                delivery: Delivery::Copy,
            }),
        ] => {
            assert_eq!(*entry, eid(2));
            assert_eq!(*credential, Credential::OtherUrl(UrlId::new(0)));
        }
        other => panic!("{other:?}"),
    }
    // a position that is not there asks nothing
    assert!(command(&state, NONE, Command::OpenOtherUrl(2)).is_empty());
    assert!(command(&state, NONE, Command::CopyOtherUrl(2)).is_empty());
}

#[test]
fn a_history_version_over_the_editor_can_be_left_and_the_other_commands_still_wait() {
    // the editor is open and the window draws a version of the entry over it: "back" (the button
    // and Esc) must reach the app, or the user could not leave the version
    let mut state = state_with(3, Some(2), Some(2));
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    assert_eq!(
        only_main(&command(&state, NONE, Command::BackToEntry)),
        MainAction::ShowVersion(None)
    );
    // showing the version's password and fields is the version's too
    assert!(!command(&state, NONE, Command::TogglePassword).is_empty());
    // what belongs to the panes under the editor is not available
    for other in [
        Command::DeleteEntry,
        Command::EditEntry,
        Command::ShowVersion(0),
        Command::SaveAttachment(0),
        Command::DeletePasskey(0),
        Command::CopyPassword,
        Command::Lock,
    ] {
        assert!(command(&state, NONE, other).is_empty(), "{other:?}");
    }
}

#[test]
fn the_bin_commands_follow_the_selected_group_and_entry() {
    let mut state = state_with(3, Some(2), Some(2));
    {
        let main = main_mut(&mut state);
        let mut nodes: Vec<GroupNode> = main.groups.nodes.to_vec();
        nodes[1].is_recycle_bin = true;
        nodes[2].in_recycle_bin = true;
        main.groups = GroupTree {
            nodes: Arc::from(nodes),
        };
        main.detail.as_mut().expect("detail").in_recycle_bin = true;
    }
    assert_eq!(
        only_main(&command(&state, NONE, Command::EmptyBin)),
        MainAction::EmptyRecycleBin
    );
    assert_eq!(
        only_main(&command(&state, NONE, Command::RestoreEntry)),
        MainAction::RestoreEntry(eid(2))
    );
    main_mut(&mut state).selected_group = Some(gid(3));
    assert_eq!(
        only_main(&command(&state, NONE, Command::RestoreGroup)),
        MainAction::RestoreGroup(gid(3))
    );
}

#[test]
fn the_eye_asks_for_the_secret_and_a_second_press_masks_it_again() {
    let state = state_with(3, Some(2), Some(2));
    let password = RevealTarget::EntryPassword(eid(2));
    assert!(matches!(
        command(&state, NONE, Command::TogglePassword).as_slice(),
        [Effect::Send(Action::Reveal(t))] if *t == password
    ));
    assert!(matches!(
        command(&state, &Shown(password), Command::TogglePassword).as_slice(),
        [Effect::Send(Action::Conceal(t))] if *t == password
    ));
    let field = RevealTarget::EntryField(eid(2), FieldId::new(7));
    assert!(matches!(
        command(&state, NONE, Command::ToggleField(0)).as_slice(),
        [Effect::Send(Action::Reveal(t))] if *t == field
    ));
    assert!(matches!(
        command(&state, &Shown(field), Command::ToggleField(0)).as_slice(),
        [Effect::Send(Action::Conceal(t))] if *t == field
    ));
    // an unprotected field has nothing to reveal
    assert!(command(&state, NONE, Command::ToggleField(1)).is_empty());
}

#[test]
fn a_history_version_is_revealed_through_its_own_target() {
    let mut state = state_with(3, Some(2), Some(2));
    main_mut(&mut state)
        .detail
        .as_mut()
        .expect("detail")
        .version = Some(VersionId::new(5));
    assert!(matches!(
        command(&state, NONE, Command::TogglePassword).as_slice(),
        [Effect::Send(Action::Reveal(RevealTarget::VersionPassword(v)))]
            if *v == VersionId::new(5)
    ));
}

#[test]
fn the_group_buttons_open_the_name_prompt() {
    let state = state_with(0, None, Some(2));
    assert!(matches!(
        command(&state, NONE, Command::NewGroup).as_slice(),
        [Effect::PromptNewGroup(g)] if *g == gid(2)
    ));
    assert!(matches!(
        command(&state, NONE, Command::RenameGroup).as_slice(),
        [Effect::PromptRenameGroup(g, _)] if *g == gid(2)
    ));
    let none = state_with(0, None, None);
    assert!(command(&none, NONE, Command::NewGroup).is_empty());
    assert!(command(&none, NONE, Command::RenameGroup).is_empty());
}

#[test]
fn the_name_typed_goes_to_the_app_untouched() {
    match name_answer(NameFor::NewGroup(gid(2)), " Work ".to_owned()) {
        Action::Main(MainAction::NewGroup { parent, name }) => {
            assert_eq!(parent, gid(2));
            assert_eq!(name, " Work ", "the app trims and refuses an empty name");
        }
        other => panic!("{other:?}"),
    }
    match name_answer(NameFor::Rename(gid(3)), "x".to_owned()) {
        Action::Main(MainAction::RenameGroup { group, name }) => {
            assert_eq!((group, name.as_str()), (gid(3), "x"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn save_and_lock_are_plain_app_actions() {
    let state = state_with(0, None, None);
    assert!(matches!(
        command(&state, NONE, Command::Save).as_slice(),
        [Effect::Send(Action::App(AppAction::Save))]
    ));
    assert!(matches!(
        command(&state, NONE, Command::Lock).as_slice(),
        [Effect::Send(Action::App(AppAction::Lock))]
    ));
}

// ---- dialogs -----------------------------------------------------------------------------------

#[test]
fn a_button_of_the_top_dialog_answers_it() {
    let mut state = state_with(0, None, None);
    let dialog = |id: u64, first: u64| Dialog {
        id: DialogId::new(id),
        choices: vec![
            DialogChoice {
                id: ChoiceId::new(first),
                label: "a".to_owned(),
                role: ChoiceRole::Primary,
            },
            DialogChoice {
                id: ChoiceId::new(first + 1),
                label: "b".to_owned(),
                role: ChoiceRole::Cancel,
            },
        ],
        ..confirm_dialog()
    };
    assert!(dialog_answer(&state, 0).is_none(), "no dialog");
    state.dialogs.push(dialog(1, 10));
    state.dialogs.push(dialog(2, 20));
    match dialog_answer(&state, 1) {
        Some(Action::Dialog { dialog, choice }) => {
            assert_eq!(dialog, DialogId::new(2), "only the top dialog takes input");
            assert_eq!(choice, ChoiceId::new(21));
        }
        other => panic!("{other:?}"),
    }
    assert!(dialog_answer(&state, 2).is_none(), "no such button");
}

#[test]
fn pane_codes_round_trip() {
    for pane in PANES {
        assert_eq!(pane_of_code(pane_code(pane)), Some(pane));
    }
    assert_eq!(pane_of_code(-1), None);
    assert_eq!(pane_of_code(4), None);
}

// ---- the one-time code (step 4.5) --------------------------------------------------------------

/// A window that shows the one-time code of the entry with this number.
struct ShowsCode(u8);

impl Revealed for ShowsCode {
    fn revealed(&self, _: RevealTarget) -> Option<&str> {
        None
    }

    fn totp(&self, owner: TotpOwner) -> Option<views::TotpShown<'_>> {
        (owner == TotpOwner::Entry(eid(self.0))).then_some(views::TotpShown {
            code: "123456",
            seconds_remaining: 9,
            period: 30,
        })
    }
}

fn with_totp(status: TotpStatus) -> Snapshot {
    let mut state = state_with(3, Some(2), Some(1));
    main_mut(&mut state)
        .detail
        .as_deref_mut()
        .expect("detail")
        .totp = status;
    state
}

/// What the effects ask the app to watch: `None` when they ask nothing, `Some(None)` to stop.
fn watch_of(effects: &[Effect]) -> Option<Option<TotpOwner>> {
    match effects {
        [Effect::Send(Action::WatchTotp(owner))] => Some(*owner),
        [] => None,
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_code_is_asked_for_on_a_click_and_hidden_on_the_next() {
    let state = with_totp(TotpStatus::Configured { period: 30 });
    let owner = TotpOwner::Entry(eid(2));
    assert_eq!(
        watch_of(&command(&state, NONE, Command::ToggleTotp)),
        Some(Some(owner))
    );
    // while it is shown the same button stops it (the app then stops its once-a-second timer)
    assert_eq!(
        watch_of(&command(&state, &ShowsCode(2), Command::ToggleTotp)),
        Some(None)
    );
    // a code that arrived for another entry is not this one's
    assert_eq!(
        watch_of(&command(&state, &ShowsCode(3), Command::ToggleTotp)),
        Some(Some(owner))
    );
}

#[test]
fn only_a_usable_one_time_password_of_the_entry_itself_can_be_shown() {
    for status in [TotpStatus::None, TotpStatus::Invalid] {
        assert!(command(&with_totp(status), NONE, Command::ToggleTotp).is_empty());
    }
    let mut state = with_totp(TotpStatus::Configured { period: 30 });
    main_mut(&mut state)
        .detail
        .as_deref_mut()
        .expect("detail")
        .version = Some(VersionId::new(5));
    assert!(command(&state, NONE, Command::ToggleTotp).is_empty());
    let none = state_with(3, None, Some(1));
    assert!(command(&none, NONE, Command::ToggleTotp).is_empty());
}

#[test]
fn the_code_cannot_be_asked_for_behind_a_dialog_or_the_editor() {
    let mut state = with_totp(TotpStatus::Configured { period: 30 });
    state.dialogs.push(confirm_dialog());
    assert!(command(&state, NONE, Command::ToggleTotp).is_empty());
    state.dialogs.clear();
    assert!(!command(&state, NONE, Command::ToggleTotp).is_empty());
    state.editor = Some(Box::new(crate::editor::tests::editor()));
    assert!(command(&state, NONE, Command::ToggleTotp).is_empty());
}

#[test]
fn entry_context_menu_selects_and_targets_clicked_row_directly() {
    // Row 0 (eid(1)) is selected; right-clicking row 2 (eid(3)) selects eid(3) and any menu
    // command acts on eid(3) directly even before `main.detail` catches up.
    let state = state_with(3, Some(1), Some(1));
    let (target, effects) = open_entry_menu(&state, 2).expect("row 2 exists");
    assert_eq!(target, eid(3));
    assert_eq!(only_main(&effects), MainAction::SelectEntry(Some(eid(3))));

    // Right-clicking the already-selected row needs no extra selection action.
    let (same, same_effects) = open_entry_menu(&state, 0).expect("row 0 exists");
    assert_eq!(same, eid(1));
    assert!(same_effects.is_empty());

    // Out-of-bounds row returns None.
    assert!(open_entry_menu(&state, 9).is_none());

    // Commands act on `target` (eid(3)), NOT on stale `main.detail` (eid(1)).
    assert!(matches!(
        entry_menu_command(&state, target, Command::CopyPassword).as_slice(),
        [Effect::Send(Action::Deliver {
            entry,
            credential: Credential::Password,
            delivery: Delivery::Copy,
        })] if *entry == eid(3)
    ));
    assert!(matches!(
        entry_menu_command(&state, target, Command::CopyTotp).as_slice(),
        [Effect::Send(Action::Deliver {
            entry,
            credential: Credential::Totp,
            delivery: Delivery::Copy,
        })] if *entry == eid(3)
    ));
    assert_eq!(
        only_main(&entry_menu_command(&state, target, Command::OpenUrl)),
        MainAction::OpenUrl(eid(3))
    );
    assert_eq!(
        only_main(&entry_menu_command(&state, target, Command::EditEntry)),
        MainAction::EditEntry(eid(3))
    );
    assert_eq!(
        only_main(&entry_menu_command(&state, target, Command::DeleteEntry)),
        MainAction::DeleteEntry(eid(3))
    );
    // Restore is refused when the entry is not in the recycle bin.
    assert!(entry_menu_command(&state, target, Command::RestoreEntry).is_empty());
}

#[test]
fn menu_move_skips_separators_and_disabled_items_with_wraparound() {
    let mut state = state_with(2, Some(1), Some(1));
    let main = state.main.as_deref().unwrap();
    let mut row = row(1);
    row.text = aegis_ui_api::RowText::new("Item", "", ""); // username & url empty -> disabled
    let items = views::entry_menu_items(main, &state.catalog, &row);
    // Index 0: CopyUsername (disabled)
    // Index 1: CopyPassword (enabled)
    // Index 2: CopyUrl (disabled)
    // Index 3: separator
    // Index 4: OpenUrl (disabled)
    // Index 5: separator
    // Index 6: EditEntry (enabled)
    // Index 7: MoveEntry (enabled)
    // Index 8: DeleteEntry (enabled)
    // Index 9: separator
    // Index 10: NewEntry (enabled)
    // Index 11: separator
    // Index 12: AutomaticWidths (enabled)
    assert_eq!(menu_move(&items, -1, "home"), 1);
    assert_eq!(menu_move(&items, -1, "end"), 12);
    assert_eq!(menu_move(&items, 1, "down"), 6);
    assert_eq!(menu_move(&items, 6, "down"), 7);
    assert_eq!(menu_move(&items, 7, "down"), 8);
    assert_eq!(menu_move(&items, 8, "down"), 10);
    assert_eq!(menu_move(&items, 10, "down"), 12);
    assert_eq!(menu_move(&items, 12, "down"), 1, "wraps to first enabled");
    assert_eq!(menu_move(&items, 1, "up"), 12, "wraps to last enabled");
    assert_eq!(
        menu_move(&items, 6, "up"),
        1,
        "skips separators and disabled"
    );

    // Blocked when dialog is open.
    state.dialogs.push(confirm_dialog());
    assert!(open_entry_menu(&state, 0).is_none());
    assert!(entry_menu_command(&state, eid(1), Command::CopyPassword).is_empty());
}

// ---- drag and drop of an entry onto a group (D145) ----------------------------------------------

/// The drag payload of entry `n`.
fn payload(snapshot: &Snapshot, n: u8) -> String {
    let main = snapshot.main.as_deref().expect("main");
    let at = main.list.rows.position_of(eid(n)).expect("row");
    drag_key(main.list.rows.row(at).expect("row"))
}

/// Changes the rows of the list (they are shared, so the table gets a new copy of them).
fn edit_rows(main: &mut MainWindow, change: impl FnOnce(&mut [EntryRow])) {
    let mut rows = main.list.rows.table.rows.to_vec();
    change(&mut rows);
    main.list.rows.table.rows = Arc::from(rows);
}

/// Puts entry `n` in group `g` (its own group, whatever the selected one is).
fn put_entry_in(snapshot: &mut Snapshot, n: u8, g: u8) {
    let main = main_mut(snapshot);
    edit_rows(main, |rows| rows[usize::from(n) - 1].group = gid(g));
}

/// Marks the tree node at `position` as the recycle bin, or as inside it.
fn mark_bin(snapshot: &mut Snapshot, position: usize, itself: bool) {
    let main = main_mut(snapshot);
    let mut nodes = main.groups.nodes.to_vec();
    nodes[position].is_recycle_bin = itself;
    nodes[position].in_recycle_bin = !itself;
    main.groups.nodes = Arc::from(nodes);
}

#[test]
fn a_drag_payload_names_the_entry_and_nothing_else_is_taken() {
    let state = state_with(3, None, Some(1));
    let text = payload(&state, 2);
    assert!(text.starts_with("aegis-entry:"), "{text}");
    assert_eq!(dragged_entry(&text), Some(eid(2)));
    assert_eq!(dragged_entry(""), None);
    assert_eq!(dragged_entry("hello"), None);
    assert_eq!(dragged_entry("aegis-entry:zz"), None);
    assert_eq!(
        dragged_entry(&format!("aegis-entry:{}", "g".repeat(32))),
        None
    );
    assert_eq!(dragged_entry(&format!("{text}00")), None);
    // multi-byte text of the right byte length must not panic
    assert_eq!(
        dragged_entry(&format!("aegis-entry:{}", "\u{e9}".repeat(16))),
        None
    );
}

#[test]
fn an_entry_in_the_recycle_bin_cannot_be_dragged() {
    let mut state = state_with(2, None, Some(1));
    edit_rows(main_mut(&mut state), |rows| rows[0].in_recycle_bin = true);
    assert_eq!(payload(&state, 1), "");
    assert!(payload(&state, 2).starts_with("aegis-entry:"));
}

#[test]
fn a_drop_moves_the_entry_and_keeps_the_selected_group() {
    let state = state_with(3, Some(1), Some(2));
    let text = payload(&state, 2);
    assert!(can_drop(&state, &text, 3));
    assert_eq!(
        only_main(&drop_entry(&state, &text, 3)),
        MainAction::MoveEntry {
            entry: eid(2),
            group: gid(4)
        }
    );
    // the view stays where it was: only the move is sent
    assert_eq!(main_actions(&drop_entry(&state, &text, 3)).len(), 1);
}

#[test]
fn the_current_group_of_the_entry_is_refused_even_during_a_search() {
    // the selected group is Mail (2), but this row of the search results lives in Shop (4)
    let mut state = state_with(2, None, Some(2));
    put_entry_in(&mut state, 1, 4);
    put_entry_in(&mut state, 2, 2);
    let text = payload(&state, 1);
    assert!(
        !can_drop(&state, &text, 3),
        "its own group, not the selected one"
    );
    assert!(drop_entry(&state, &text, 3).is_empty());
    assert!(
        can_drop(&state, &text, 1),
        "the selected group is not the entry's"
    );
    let text = payload(&state, 2);
    assert!(!can_drop(&state, &text, 1));
    assert!(can_drop(&state, &text, 3));
}

#[test]
fn the_recycle_bin_and_what_is_inside_it_take_no_drop() {
    let mut state = state_with(1, None, Some(1));
    let text = payload(&state, 1);
    assert!(can_drop(&state, &text, 3));
    mark_bin(&mut state, 3, true);
    assert!(!can_drop(&state, &text, 3), "the bin");
    assert!(drop_entry(&state, &text, 3).is_empty());
    mark_bin(&mut state, 2, false);
    assert!(!can_drop(&state, &text, 2), "inside the bin");
    assert!(drop_entry(&state, &text, 2).is_empty());
}

#[test]
fn a_drop_of_something_else_or_on_nothing_does_nothing() {
    let state = state_with(1, None, Some(1));
    assert!(!can_drop(&state, "just some text", 3));
    assert!(drop_entry(&state, "just some text", 3).is_empty());
    let unknown = format!("aegis-entry:{}", "ab".repeat(16));
    assert!(
        !can_drop(&state, &unknown, 3),
        "an entry that is not listed"
    );
    let text = payload(&state, 1);
    assert!(!can_drop(&state, &text, 9), "no such group row");
    assert!(drop_entry(&state, &text, 9).is_empty());
}

#[test]
fn nothing_is_dropped_under_a_dialog() {
    let mut state = state_with(1, None, Some(1));
    let text = payload(&state, 1);
    state.dialogs.push(confirm_dialog());
    assert!(!can_drop(&state, &text, 3));
    assert!(drop_entry(&state, &text, 3).is_empty());
}

#[test]
fn the_list_of_a_dialog_stops_at_its_ends_and_pages() {
    assert_eq!(list_move(5, 0, "up"), 0);
    assert_eq!(list_move(5, 0, "down"), 1);
    assert_eq!(list_move(5, 4, "down"), 4);
    assert_eq!(list_move(5, 2, "home"), 0);
    assert_eq!(list_move(5, 2, "end"), 4);
    assert_eq!(list_move(20, 1, "page-down"), 9);
    assert_eq!(list_move(20, 18, "page-down"), 19);
    assert_eq!(list_move(20, 9, "page-up"), 1);
    assert_eq!(list_move(20, 3, "page-up"), 0);
    // out of range starts from the first row; no rows, no move
    assert_eq!(list_move(5, -1, "down"), 1);
    assert_eq!(list_move(5, 9, "up"), 0);
    assert_eq!(list_move(0, 3, "down"), 0);
    assert_eq!(list_move(5, 2, "other"), 2);
}

#[test]
fn move_to_asks_the_app_for_the_group_unless_the_entry_is_in_the_bin() {
    let state = state_with(3, Some(2), Some(2));
    assert_eq!(
        only_main(&entry_menu_command(&state, eid(2), Command::MoveEntry)),
        MainAction::ChooseEntryGroup(eid(2))
    );
    assert_eq!(
        only_main(&command(&state, NONE, Command::MoveEntry)),
        MainAction::ChooseEntryGroup(eid(2))
    );
    let mut bin = state_with(3, Some(2), Some(2));
    {
        let main = main_mut(&mut bin);
        main.detail.as_mut().expect("detail").in_recycle_bin = true;
    }
    assert!(command(&bin, NONE, Command::MoveEntry).is_empty());
}
