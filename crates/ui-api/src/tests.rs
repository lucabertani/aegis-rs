//! Tests of the state model across modules.

use std::sync::Arc;

use crate::list::tests::view;
use crate::*;

fn catalog(language: Language) -> Arc<Catalog> {
    Arc::new(Catalog::build(language, |key| key.id().to_owned()))
}

fn appearance() -> Appearance {
    Appearance {
        theme: Theme::Dark,
        language: Language::Italian,
    }
}

fn main_window(revision: u64) -> MainWindow {
    MainWindow {
        header: DatabaseHeader {
            name: "Test".into(),
            path: "test.kdbx".into(),
            unsaved: false,
            read_only: false,
        },
        groups: GroupTree::default(),
        selected_group: None,
        search_query: String::new(),
        list: EntryList {
            rows: view(revision, 3, &[0, 1, 2]),
            selected: None,
        },
        detail: None,
        focus: Pane::Entries,
        columns: Default::default(),
        groups_width: 200,
    }
}

fn unlocked() -> Snapshot {
    let mut snapshot = Snapshot::new(
        catalog(Language::Italian),
        appearance(),
        Lifecycle::Unlocked,
    );
    snapshot.main = Some(Box::new(main_window(1)));
    snapshot
}

fn order(revision: u64, indices: &[u32]) -> RowOrder {
    RowOrder {
        table: Revision::new(revision),
        indices: Arc::from(indices),
    }
}

#[test]
fn payloads_cross_threads() {
    fn send<T: Send>() {}
    fn send_sync<T: Send + Sync>() {}
    send::<UiUpdate>();
    send::<Action>();
    send::<Transient>();
    send::<SecretText>();
    send_sync::<Snapshot>();
    send_sync::<StateUpdate>();
    send_sync::<Catalog>();
    send_sync::<Arc<dyn UpdateSink>>();
    send_sync::<Arc<dyn ActionSink>>();
}

#[test]
fn search_keystroke_only_replaces_the_order() {
    let mut snapshot = unlocked();
    let table_before = Arc::clone(&snapshot.main.as_ref().expect("main").list.rows.table.rows);
    let selected = Some(EntryId::from_bytes([2; 16]));
    assert!(snapshot.apply(StateUpdate::EntryOrder {
        query: "ent".into(),
        order: order(1, &[2]),
        selected,
    }));
    let main = snapshot.main.as_ref().expect("main");
    assert_eq!(main.search_query, "ent");
    assert_eq!(main.list.rows.len(), 1);
    assert_eq!(main.list.rows.row(0).map(|r| r.id), selected);
    assert_eq!(main.list.selected, selected);
    // Same shared table: nothing was copied.
    assert!(Arc::ptr_eq(&table_before, &main.list.rows.table.rows));
}

#[test]
fn stale_or_misdirected_updates_are_refused_without_change() {
    let mut snapshot = unlocked();
    let before = snapshot.clone();
    assert!(!snapshot.apply(StateUpdate::EntryOrder {
        query: "x".into(),
        order: order(9, &[0]),
        selected: None,
    }));
    assert_eq!(snapshot, before);

    let mut locked = Snapshot::new(catalog(Language::English), appearance(), Lifecycle::Locked);
    let before = locked.clone();
    assert!(!locked.apply(StateUpdate::Focus(Pane::Search)));
    assert!(!locked.apply(StateUpdate::SelectedEntry(None)));
    assert!(!locked.apply(StateUpdate::QuickSearchResults {
        query: String::new(),
        order: order(0, &[]),
        suggested: 0,
        selected: None,
    }));
    assert_eq!(locked, before);
}

#[test]
fn surfaces_open_and_close() {
    let mut snapshot = Snapshot::new(catalog(Language::English), appearance(), Lifecycle::Locked);
    assert!(!snapshot.is_open(Surface::About));
    assert!(
        snapshot.apply(StateUpdate::About(Some(Box::new(AboutScreen {
            version: "0.1.0".into(),
            details: Vec::new(),
        }))))
    );
    assert!(snapshot.is_open(Surface::About));
    assert!(snapshot.apply(StateUpdate::About(None)));
    assert!(!snapshot.is_open(Surface::About));
}

#[test]
fn folding_updates_equals_the_app_state() {
    // The app's view of the state, built directly.
    let mut expected = unlocked();
    expected.catalog = catalog(Language::English);
    expected.appearance.language = Language::English;
    if let Some(main) = expected.main.as_deref_mut() {
        main.focus = Pane::Search;
        main.header.unsaved = true;
    }
    expected.notice = Some(Notice {
        kind: NoticeKind::Success,
        text: "copied".into(),
    });

    // The GUI's mirror, built from a snapshot and updates.
    let mut mirror = Mirror::new();
    assert!(mirror.state().is_none());
    assert!(
        mirror
            .apply(UiUpdate::Snapshot(Box::new(unlocked())))
            .is_none()
    );
    let mut header = expected.main.as_ref().expect("main").header.clone();
    header.unsaved = true;
    mirror.apply(UiUpdate::Batch(vec![
        StateUpdate::Catalog(catalog(Language::English)),
        StateUpdate::Appearance(Appearance {
            theme: Theme::Dark,
            language: Language::English,
        }),
        StateUpdate::Focus(Pane::Search),
        StateUpdate::Header(header),
    ]));
    mirror.apply(UiUpdate::State(StateUpdate::Notice(
        expected.notice.clone(),
    )));
    assert_eq!(mirror.state(), Some(&expected));
    assert_eq!(mirror.rejected(), 0);
}

#[test]
fn release_drops_the_state_and_a_snapshot_rebuilds_it() {
    let mut mirror = Mirror::new();
    mirror.apply(UiUpdate::Snapshot(Box::new(unlocked())));
    assert!(mirror.apply(UiUpdate::Release).is_none());
    assert!(mirror.state().is_none());
    // Partial updates without a snapshot are refused.
    mirror.apply(UiUpdate::State(StateUpdate::Focus(Pane::Groups)));
    assert_eq!(mirror.rejected(), 1);
    assert!(mirror.state().is_none());
    mirror.apply(UiUpdate::Snapshot(Box::new(unlocked())));
    assert_eq!(mirror.state(), Some(&unlocked()));
}

#[test]
fn transients_are_handed_back_and_never_kept() {
    let mut mirror = Mirror::new();
    mirror.apply(UiUpdate::Snapshot(Box::new(unlocked())));
    let before = mirror.state().cloned();
    let entry = EntryId::from_bytes([1; 16]);
    let back = mirror.apply(UiUpdate::Transient(Transient::Reveal {
        target: RevealTarget::EntryPassword(entry),
        value: SecretText::copy_of("hunter2"),
    }));
    match back {
        Some(Transient::Reveal { target, value }) => {
            assert_eq!(target, RevealTarget::EntryPassword(entry));
            assert_eq!(value.as_str(), "hunter2");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(mirror.state().cloned(), before);
    assert!(!format!("{:?}", mirror.state()).contains("hunter2"));
}

#[test]
fn debug_of_actions_and_updates_never_shows_secrets() {
    let action = Action::Unlock(UnlockAction::CreateSubmit {
        password: Some(SecretText::copy_of("hunter2")),
        confirmation: Some(SecretText::copy_of("hunter2")),
    });
    let update = UiUpdate::Transient(Transient::TotpCode(TotpCode {
        owner: TotpOwner::Editor,
        code: SecretText::copy_of("123456"),
        seconds_remaining: 12,
        period: 30,
    }));
    let shown = format!("{action:?} {update:?}");
    assert!(!shown.contains("hunter2"));
    assert!(!shown.contains("123456"));
}

#[test]
fn quick_search_results_fold_into_the_popup() {
    let mut snapshot = unlocked();
    snapshot.quick_search = Some(Box::new(QuickSearch {
        query: String::new(),
        rows: view(4, 5, &[0, 1, 2, 3, 4]),
        suggested: 0,
        selected: None,
        target_window: Some("Browser".into()),
        bindings: Vec::new(),
        locked: false,
    }));
    let pick = EntryId::from_bytes([3; 16]);
    assert!(snapshot.apply(StateUpdate::QuickSearchResults {
        query: "mail".into(),
        order: order(4, &[3, 1]),
        suggested: 1,
        selected: Some(pick),
    }));
    let popup = snapshot.quick_search.as_ref().expect("popup");
    assert_eq!(popup.query, "mail");
    assert_eq!(popup.suggested, 1);
    assert_eq!(popup.rows.row(0).map(|r| r.id), Some(pick));
    assert_eq!(popup.selected, Some(pick));
}

#[test]
fn the_passkey_prompt_opens_changes_and_closes_with_updates() {
    let mut snapshot = unlocked();
    assert!(!snapshot.is_open(Surface::PasskeyPrompt));
    let prompt = |selected: usize| PasskeyPrompt {
        operation: PasskeyOperation::Use,
        message: "Choose".into(),
        site: "example.org".into(),
        accounts: vec!["casey".into(), "dana".into()],
        selected,
        groups: Vec::new(),
        group: 0,
        confirm: "Use".into(),
    };
    assert!(snapshot.apply(StateUpdate::PasskeyPrompt(Some(Box::new(prompt(0))))));
    assert!(snapshot.is_open(Surface::PasskeyPrompt));
    // another account selected: the whole prompt is replaced
    assert!(snapshot.apply(StateUpdate::PasskeyPrompt(Some(Box::new(prompt(1))))));
    assert_eq!(
        snapshot.passkey_prompt.as_ref().map(|p| p.selected),
        Some(1)
    );
    // it is not part of the main window: both are open at once
    assert!(snapshot.is_open(Surface::Main));
    assert!(snapshot.apply(StateUpdate::PasskeyPrompt(None)));
    assert!(!snapshot.is_open(Surface::PasskeyPrompt));
}

#[test]
fn columns_that_do_not_fit_get_narrower_in_proportion_but_not_under_the_minimum() {
    let wide = ColumnWidths {
        title: 200,
        username: 200,
        third: 400,
    };
    let free = [false; 3];
    // it fits: nothing changes
    assert_eq!(wide.fitted_into(800, free), wide);
    assert_eq!(wide.fitted_into(900, free), wide);
    // half the room: half of each, rounded down
    let half = wide.fitted_into(400, free);
    assert_eq!((half.title, half.username, half.third), (100, 100, 200));
    // a column that would be under the minimum stays at the minimum, the others share the rest
    let uneven = ColumnWidths {
        title: 400,
        username: 60,
        third: 400,
    };
    let narrow = uneven.fitted_into(300, free);
    assert_eq!(narrow.username, ColumnWidths::MIN);
    assert_eq!(narrow.title, 130);
    assert!(narrow.title + narrow.username + narrow.third <= 300);
    // no room at all: every column at the minimum
    let none = wide.fitted_into(10, free);
    assert_eq!(
        none,
        ColumnWidths {
            title: 40,
            username: 40,
            third: 40
        }
    );
}

#[test]
fn columns_the_user_chose_are_not_shrunk_and_leave_less_room_to_the_others() {
    let widths = ColumnWidths {
        title: 300,
        username: 100,
        third: 300,
    };
    let locked = [true, false, false];
    let out = widths.fitted_into(500, locked);
    assert_eq!(out.title, 300, "the user's width stays");
    assert_eq!(out.username + out.third, 200);
    assert_eq!((out.username, out.third), (50, 150));
    // the user's alone are wider than the room: the others get the minimum
    let tight = widths.fitted_into(250, locked);
    assert_eq!((tight.title, tight.username, tight.third), (300, 40, 40));
    // all locked: nothing changes whatever the room
    assert_eq!(widths.fitted_into(10, [true; 3]), widths);
}
