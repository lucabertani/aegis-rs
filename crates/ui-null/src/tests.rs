//! Tests of `NullUi` driven by hand-built updates (no app exists at this layer).

use std::sync::Arc;

use aegis_ui_api::{
    Appearance, Catalog, ChoiceId, ChoiceRole, DatabaseHeader, Dialog, DialogChoice, DialogId,
    DialogKind, EntryId, EntryList, EntryRow, GroupTree, Language, MainWindow, Pane, Revision,
    RowOrder, RowTable, RowText, RowView, StateUpdate, Theme, TotpCode, UnlockScreen,
};

use super::*;

impl NullUi {
    /// Feeds an update as the app would, through the sink.
    fn send_update_for_test(&self, update: UiUpdate) {
        UpdateSink::send(self, update);
    }
}

fn snapshot(lifecycle: Lifecycle) -> Snapshot {
    Snapshot::new(
        Arc::new(Catalog::build(Language::English, |key| key.id().to_owned())),
        Appearance {
            theme: Theme::Dark,
            language: Language::English,
        },
        lifecycle,
    )
}

fn row(n: u8, title: &str) -> EntryRow {
    EntryRow {
        id: EntryId::from_bytes([n; 16]),
        text: RowText::new(title, "", ""),
        group_path: "".into(),
        group: aegis_ui_api::GroupId::from_bytes([0; 16]),
        icon: None,
        expired: false,
        has_totp: false,
        has_attachments: false,
        in_recycle_bin: false,
    }
}

fn view(revision: u64, titles: &[&str], order: &[u32]) -> RowView {
    let revision = Revision::new(revision);
    RowView {
        table: RowTable {
            revision,
            rows: titles
                .iter()
                .zip(0u8..)
                .map(|(title, n)| row(n, title))
                .collect(),
        },
        order: RowOrder {
            table: revision,
            indices: Arc::from(order),
        },
    }
}

fn main_window(rows: RowView) -> MainWindow {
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
            rows,
            selected: None,
        },
        detail: None,
        focus: Pane::Entries,
        columns: Default::default(),
        groups_width: 200,
    }
}

fn unlocked_snapshot() -> UiUpdate {
    let mut snap = snapshot(Lifecycle::Unlocked);
    snap.main = Some(Box::new(main_window(view(
        1,
        &["Bank", "Mail", "Shop"],
        &[2, 0, 1],
    ))));
    UiUpdate::Snapshot(Box::new(snap))
}

fn reveal(target: RevealTarget, text: &str) -> UiUpdate {
    UiUpdate::Transient(Transient::Reveal {
        target,
        value: SecretText::copy_of(text),
    })
}

fn code(owner: TotpOwner, text: &str, left: u32) -> UiUpdate {
    UiUpdate::Transient(Transient::TotpCode(TotpCode {
        owner,
        code: SecretText::copy_of(text),
        seconds_remaining: left,
        period: 30,
    }))
}

fn dialog(id: u64, choices: &[(u64, ChoiceRole)]) -> Dialog {
    Dialog {
        id: DialogId::new(id),
        kind: DialogKind::Confirm,
        title: "t".into(),
        message: "m".into(),
        detail: None,
        choices: choices
            .iter()
            .map(|&(id, role)| DialogChoice {
                id: ChoiceId::new(id),
                label: format!("choice {id}"),
                role,
            })
            .collect(),
        default_choice: choices.first().map(|&(id, _)| ChoiceId::new(id)),
        cancel_choice: choices
            .iter()
            .find(|c| c.1 == ChoiceRole::Cancel)
            .map(|&(id, _)| ChoiceId::new(id)),
    }
}

fn connected() -> (NullUi, Arc<ActionRecorder>) {
    let recorder = Arc::new(ActionRecorder::new());
    (NullUi::connected(recorder.clone()), recorder)
}

#[test]
fn starts_empty_and_applies_on_the_calling_thread() {
    let ui = NullUi::new();
    assert!(!ui.has_state());
    assert!(!ui.is_released());
    assert!(ui.snapshot().is_none());
    assert_eq!(ui.lifecycle(), None);
    assert!(!ui.is_open(Surface::Main));

    let sink = ui.update_sink();
    sink.send(unlocked_snapshot());
    // No wait: the update is already there.
    assert_eq!(ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert!(ui.is_open(Surface::Main));
    assert!(!ui.is_open(Surface::Unlock));
    assert_eq!(ui.rejected_updates(), 0);
}

#[test]
fn frontend_and_sink_share_the_same_state() {
    let mut ui = NullUi::new();
    let clone = ui.clone();
    Frontend::apply(&mut ui, unlocked_snapshot());
    assert!(clone.has_state());
    UpdateSink::send(&clone, UiUpdate::Release);
    assert!(ui.is_released());
}

#[test]
fn list_rows_follow_the_order_and_search_updates_replace_it() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    assert_eq!(ui.main_titles(), ["Shop", "Bank", "Mail"]);
    assert_eq!(
        ui.find_main_row("Bank").map(|r| r.id),
        Some(EntryId::from_bytes([0; 16]))
    );
    assert!(ui.find_main_row("Nope").is_none());

    ui.send_update_for_test(UiUpdate::State(StateUpdate::EntryOrder {
        query: "ma".into(),
        order: RowOrder {
            table: Revision::new(1),
            indices: Arc::from(&[1u32][..]),
        },
        selected: Some(EntryId::from_bytes([1; 16])),
    }));
    assert_eq!(ui.main_titles(), ["Mail"]);
    assert_eq!(ui.selected_entry(), Some(EntryId::from_bytes([1; 16])));
    assert_eq!(ui.rejected_updates(), 0);
}

#[test]
fn stale_order_is_counted_as_rejected() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(UiUpdate::State(StateUpdate::EntryOrder {
        query: String::new(),
        order: RowOrder::empty(Revision::new(9)),
        selected: None,
    }));
    assert_eq!(ui.rejected_updates(), 1);
    assert_eq!(ui.main_titles(), ["Shop", "Bank", "Mail"]);
}

#[test]
fn partial_updates_without_state_are_rejected() {
    let ui = NullUi::new();
    ui.send_update_for_test(UiUpdate::State(StateUpdate::Focus(Pane::Search)));
    ui.send_update_for_test(UiUpdate::Batch(vec![
        StateUpdate::Focus(Pane::Groups),
        StateUpdate::SelectedEntry(None),
    ]));
    assert_eq!(ui.rejected_updates(), 3);
    assert!(!ui.has_state());
}

#[test]
fn batches_dialogs_and_notices_fold_in() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(UiUpdate::Batch(vec![
        StateUpdate::Dialogs(vec![
            dialog(1, &[(10, ChoiceRole::Primary)]),
            dialog(
                2,
                &[(20, ChoiceRole::Destructive), (21, ChoiceRole::Cancel)],
            ),
        ]),
        StateUpdate::Notice(Some(Notice {
            kind: aegis_ui_api::NoticeKind::Info,
            text: "saved".into(),
        })),
    ]));
    assert_eq!(ui.dialogs().len(), 2);
    assert_eq!(ui.top_dialog().map(|d| d.id), Some(DialogId::new(2)));
    assert_eq!(ui.notice().map(|n| n.text), Some("saved".to_owned()));
}

#[test]
fn reveal_is_held_until_concealed_and_never_in_the_state() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    let target = RevealTarget::EntryPassword(EntryId::from_bytes([1; 16]));
    let other = RevealTarget::EditorPassword;

    ui.send_update_for_test(reveal(target, "hunter2"));
    ui.send_update_for_test(reveal(other, "second"));
    assert_eq!(ui.revealed_text(target).as_deref(), Some("hunter2"));
    assert_eq!(ui.revealed_count(), 2);
    // The folded state is untouched by a transient.
    assert_eq!(ui.rejected_updates(), 0);
    assert!(!format!("{:?}", ui.snapshot()).contains("hunter2"));

    ui.send_update_for_test(UiUpdate::Transient(Transient::Conceal(target)));
    assert_eq!(ui.revealed_text(target), None);
    assert_eq!(ui.revealed_text(other).as_deref(), Some("second"));

    ui.send_update_for_test(UiUpdate::Transient(Transient::ConcealAll));
    assert_eq!(ui.revealed_count(), 0);
    assert_eq!(
        ui.events(),
        [
            TransientEvent::Revealed(target),
            TransientEvent::Revealed(other),
            TransientEvent::Concealed(target),
            TransientEvent::ConcealedAll,
        ]
    );
}

#[test]
fn a_second_reveal_of_the_same_target_replaces_the_first() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    let target = RevealTarget::GeneratorPreview;
    ui.send_update_for_test(reveal(target, "one"));
    ui.send_update_for_test(reveal(target, "two"));
    assert_eq!(ui.revealed_text(target).as_deref(), Some("two"));
    assert_eq!(ui.revealed_count(), 1);
}

#[test]
fn release_drops_revealed_values_and_codes_and_a_snapshot_rebuilds() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    let target = RevealTarget::EditorPassword;
    let owner = TotpOwner::Editor;
    ui.send_update_for_test(reveal(target, "secret"));
    ui.send_update_for_test(code(owner, "123456", 12));
    assert_eq!(ui.totp_text(owner).as_deref(), Some("123456"));
    assert_eq!(ui.totp_countdown(owner), Some((12, 30)));

    ui.send_update_for_test(UiUpdate::Release);
    assert!(ui.is_released());
    assert_eq!(ui.release_count(), 1);
    assert!(!ui.has_state());
    assert_eq!(ui.revealed_count(), 0);
    assert_eq!(ui.totp_text(owner), None);
    assert!(ui.main_titles().is_empty());

    // Rebuilding does not bring the secrets back.
    ui.send_update_for_test(unlocked_snapshot());
    assert!(!ui.is_released());
    assert_eq!(ui.revealed_text(target), None);
    assert_eq!(ui.totp_text(owner), None);
    assert_eq!(ui.main_titles().len(), 3);
}

#[test]
fn secrets_arriving_with_no_windows_are_dropped() {
    let ui = NullUi::new();
    ui.send_update_for_test(reveal(RevealTarget::EditorPassword, "late"));
    ui.send_update_for_test(code(TotpOwner::Editor, "000000", 1));
    ui.send_update_for_test(UiUpdate::Transient(Transient::Raise(Surface::Main)));
    assert_eq!(ui.revealed_count(), 0);
    assert_eq!(ui.totp_text(TotpOwner::Editor), None);
    assert_eq!(ui.dropped_transients(), 3);
    assert!(ui.events().is_empty());

    // The same after a release.
    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(UiUpdate::Release);
    ui.send_update_for_test(reveal(RevealTarget::EditorPassword, "late"));
    assert_eq!(ui.revealed_count(), 0);
    assert_eq!(ui.dropped_transients(), 4);
}

#[test]
fn totp_codes_refresh_and_hide() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    let owner = TotpOwner::Entry(EntryId::from_bytes([3; 16]));
    ui.send_update_for_test(code(owner, "111111", 2));
    ui.send_update_for_test(code(owner, "222222", 30));
    assert_eq!(ui.totp_text(owner).as_deref(), Some("222222"));
    assert_eq!(ui.totp_countdown(owner), Some((30, 30)));
    ui.send_update_for_test(UiUpdate::Transient(Transient::TotpHidden(owner)));
    assert_eq!(ui.totp_text(owner), None);
    assert_eq!(
        ui.take_events().last(),
        Some(&TransientEvent::TotpHidden(owner))
    );
    assert!(ui.events().is_empty());
}

#[test]
fn raise_and_clear_inputs_are_logged() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(UiUpdate::Transient(Transient::Raise(Surface::QuickSearch)));
    ui.send_update_for_test(UiUpdate::Transient(Transient::ClearSecretInputs));
    ui.send_update_for_test(UiUpdate::Transient(Transient::ClearSecretInputs));
    assert_eq!(ui.secret_inputs_cleared(), 2);
    assert_eq!(ui.events()[0], TransientEvent::Raised(Surface::QuickSearch));
}

#[test]
fn debug_output_shows_no_secret() {
    let ui = NullUi::new();
    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(reveal(RevealTarget::EditorPassword, "hunter2"));
    ui.send_update_for_test(code(TotpOwner::Editor, "987654", 5));
    let shown = format!("{ui:?} {:?}", ui.events());
    assert!(!shown.contains("hunter2"));
    assert!(!shown.contains("987654"));
}

#[test]
fn locking_state_changes_are_visible() {
    let ui = NullUi::new();
    let mut locked = snapshot(Lifecycle::Locked);
    locked.unlock = Some(Box::new(UnlockScreen {
        database_path: "test.kdbx".into(),
        key_file_path: None,
        system_unlock_available: false,
        busy: false,
        error: None,
        create: None,
    }));
    ui.send_update_for_test(UiUpdate::Snapshot(Box::new(locked)));
    assert!(ui.is_open(Surface::Unlock));
    assert_eq!(ui.lifecycle(), Some(Lifecycle::Locked));
    ui.send_update_for_test(UiUpdate::Batch(vec![
        StateUpdate::Unlock(None),
        StateUpdate::Lifecycle(Lifecycle::Unlocked),
    ]));
    assert!(!ui.is_open(Surface::Unlock));
    assert_eq!(ui.lifecycle(), Some(Lifecycle::Unlocked));
}

#[test]
fn actions_go_to_the_sink_in_order() {
    let (ui, recorder) = connected();
    ui.ready();
    ui.submit_password("pw");
    ui.search("ban");
    ui.select_entry(EntryId::from_bytes([1; 16]));
    ui.reveal(RevealTarget::EditorPassword);
    ui.conceal(RevealTarget::EditorPassword);
    ui.activity();
    ui.lock_database();
    let actions = recorder.take();
    assert_eq!(actions.len(), 8);
    assert!(recorder.is_empty());
    assert!(matches!(actions[0], Action::App(AppAction::Ready)));
    match &actions[1] {
        Action::Unlock(UnlockAction::Submit { password: Some(p) }) => {
            assert_eq!(p.as_str(), "pw");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(matches!(&actions[2], Action::Main(MainAction::Search(q)) if q == "ban"));
    assert!(matches!(
        actions[4],
        Action::Reveal(RevealTarget::EditorPassword)
    ));
    assert!(matches!(actions[7], Action::App(AppAction::Lock)));
}

#[test]
fn dialog_helpers_answer_the_top_dialog_only() {
    let (ui, recorder) = connected();
    // No state, no dialog: nothing is sent.
    assert!(!ui.answer_top_dialog(ChoiceId::new(1)));
    assert!(!ui.dismiss_top_dialog());
    assert!(!ui.press_enter_on_dialog());
    assert!(recorder.is_empty());

    ui.send_update_for_test(unlocked_snapshot());
    ui.send_update_for_test(UiUpdate::State(StateUpdate::Dialogs(vec![
        dialog(1, &[(10, ChoiceRole::Primary)]),
        dialog(
            2,
            &[(20, ChoiceRole::Destructive), (21, ChoiceRole::Cancel)],
        ),
    ])));

    assert!(ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    assert!(ui.dismiss_top_dialog());
    assert!(ui.press_enter_on_dialog());
    assert!(!ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    let sent = recorder.take();
    let expect = [(2, 20), (2, 21), (2, 20)];
    assert_eq!(sent.len(), expect.len());
    for (action, (dialog, choice)) in sent.iter().zip(expect) {
        match action {
            Action::Dialog {
                dialog: d,
                choice: c,
            } => {
                assert_eq!((*d, *c), (DialogId::new(dialog), ChoiceId::new(choice)));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn a_dialog_that_cannot_be_dismissed_ignores_escape() {
    let (ui, recorder) = connected();
    ui.send_update_for_test(unlocked_snapshot());
    let mut d = dialog(1, &[(10, ChoiceRole::Primary)]);
    d.cancel_choice = None;
    d.default_choice = None;
    ui.send_update_for_test(UiUpdate::State(StateUpdate::Dialogs(vec![d])));
    assert!(!ui.dismiss_top_dialog());
    assert!(!ui.press_enter_on_dialog());
    assert!(recorder.is_empty());
}

#[test]
#[should_panic(expected = "no action sink")]
fn sending_without_a_connection_is_a_test_bug() {
    NullUi::new().ready();
}

#[test]
fn updates_from_another_thread_are_visible_once_the_call_returns() {
    let ui = NullUi::new();
    let sink = ui.update_sink();
    std::thread::spawn(move || sink.send(unlocked_snapshot()))
        .join()
        .expect("worker");
    assert!(ui.is_open(Surface::Main));
}

#[test]
fn a_synchronous_app_may_answer_from_inside_send_action() {
    /// An "app" that replies to every action with an update on the same thread.
    struct Echo(NullUi);
    impl ActionSink for Echo {
        fn send(&self, _action: Action) {
            self.0.update_sink().send(unlocked_snapshot());
        }
    }
    let ui = NullUi::new();
    let connected = NullUi::connected(Arc::new(Echo(ui.clone())));
    connected.ready();
    assert!(ui.is_open(Surface::Main));
}
