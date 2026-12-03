//! Every deletion and every removal asks first (D123, step 4.17): the action opens a dialog and
//! changes nothing; Cancel, Escape and Enter leave everything as it was; the destructive choice
//! does the work. Enter means Cancel, so a stray Enter never deletes.

mod common;

use aegis_ui_api::{
    Action, AppAction, ChoiceRole, DatabaseSettingsAction, Dialog, DialogKind, EditorAction,
    EntryEditor, GroupId, KeyFileChoice, MainAction, Surface,
};
use common::{Harness, standard_db};

fn open_standard() -> Harness {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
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

fn editor(h: &Harness) -> EntryEditor {
    *h.snapshot().editor.expect("the editor is open")
}

fn edit(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::EditEntry(h.entry(title))));
    assert!(h.is_open(Surface::Editor));
}

fn ed(action: EditorAction) -> Action {
    Action::Editor(action)
}

fn dbs(action: DatabaseSettingsAction) -> Action {
    Action::DatabaseSettings(action)
}

/// The dialog that the last action opened, checked to be a safe question: a destructive choice
/// and Cancel, and both Enter and Escape mean Cancel.
fn question(h: &Harness) -> Dialog {
    let dialogs = h.ui.dialogs();
    assert_eq!(dialogs.len(), 1, "exactly one question");
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.kind, DialogKind::Confirm);
    assert_eq!(dialog.choices.len(), 2);
    assert_eq!(dialog.choices[0].role, ChoiceRole::Destructive);
    assert_eq!(dialog.choices[1].role, ChoiceRole::Cancel);
    let cancel = dialog.choices[1].id;
    assert_eq!(dialog.default_choice, Some(cancel), "Enter means Cancel");
    assert_eq!(dialog.cancel_choice, Some(cancel), "Escape means Cancel");
    dialog
}

/// Runs `ask`, checks that it asks and `state` is the same, that Cancel, Escape and Enter keep
/// it, and then asks again and confirms.
fn asks_then_acts<T: PartialEq + std::fmt::Debug>(
    h: &Harness,
    state: impl Fn(&Harness) -> T,
    ask: impl Fn(&Harness),
) {
    let before = state(h);
    ask(h);
    question(h);
    assert_eq!(state(h), before, "asking changed something");
    // Cancel
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Cancel));
    h.check_sync();
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(state(h), before, "Cancel changed something");
    // Escape
    ask(h);
    question(h);
    assert!(h.ui.dismiss_top_dialog());
    h.check_sync();
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(state(h), before, "Escape changed something");
    // Enter
    ask(h);
    question(h);
    assert!(h.ui.press_enter_on_dialog());
    h.check_sync();
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(state(h), before, "Enter changed something");
    // the destructive choice
    ask(h);
    question(h);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(h.ui.dialogs().is_empty());
    assert_ne!(state(h), before, "the confirmation did nothing");
}

#[test]
fn deleting_an_entry_into_the_bin_asks_first() {
    let h = open_standard();
    let bank = h.entry("Bank");
    h.send(Action::Main(MainAction::SelectEntry(Some(bank))));
    asks_then_acts(
        &h,
        |h| h.ui.main_titles(),
        |h| h.send(Action::Main(MainAction::DeleteEntry(bank))),
    );
    assert_eq!(h.ui.main_titles(), ["Shop"]);
}

#[test]
fn the_question_names_the_entry_or_the_group() {
    let h = open_standard();
    h.send(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert!(question(&h).message.contains("Bank"));
    assert!(h.ui.dismiss_top_dialog());
    h.send(Action::Main(MainAction::DeleteGroup(group(&h, "Mail"))));
    assert!(question(&h).message.contains("Mail"));
}

#[test]
fn deleting_a_group_into_the_bin_asks_first() {
    let h = open_standard();
    let mail = group(&h, "Mail");
    asks_then_acts(
        &h,
        |h| {
            h.snapshot()
                .main
                .unwrap()
                .groups
                .nodes
                .iter()
                .map(|n| (n.name.clone(), n.is_recycle_bin))
                .collect::<Vec<_>>()
        },
        |h| h.send(Action::Main(MainAction::DeleteGroup(mail))),
    );
}

#[test]
fn emptying_the_recycle_bin_asks_first() {
    let h = open_standard();
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    let bin = group(&h, "Recycle Bin");
    h.send(Action::Main(MainAction::SelectGroup(bin)));
    asks_then_acts(
        &h,
        |h| h.ui.main_titles(),
        |h| h.send(Action::Main(MainAction::EmptyRecycleBin)),
    );
    assert!(h.ui.main_titles().is_empty());
}

#[test]
fn removing_a_custom_field_asks_first_and_names_it() {
    let h = open_standard();
    edit(&h, "Bank");
    let pin = editor(&h)
        .fields
        .iter()
        .find(|f| f.name == "PIN")
        .expect("the PIN field")
        .id;
    h.send(ed(EditorAction::RemoveField(pin)));
    assert!(question(&h).message.contains("PIN"));
    assert!(h.ui.dismiss_top_dialog());
    asks_then_acts(
        &h,
        |h| editor(h).fields.len(),
        |h| h.send(ed(EditorAction::RemoveField(pin))),
    );
    assert!(editor(&h).fields.iter().all(|f| f.name != "PIN"));
}

#[test]
fn removing_an_attachment_asks_first_and_names_it() {
    let h = open_standard();
    h.files.put("docs/report.pdf", b"report-bytes");
    edit(&h, "Bank");
    h.send(ed(EditorAction::AddAttachment));
    h.answer_pick(Some("docs/report.pdf"));
    let id = editor(&h).attachments[0].id;
    h.send(ed(EditorAction::RemoveAttachment(id)));
    assert!(question(&h).message.contains("report.pdf"));
    assert!(h.ui.dismiss_top_dialog());
    asks_then_acts(
        &h,
        |h| editor(h).attachments.len(),
        |h| h.send(ed(EditorAction::RemoveAttachment(id))),
    );
}

#[test]
fn removing_a_tag_asks_first_and_names_it() {
    let h = open_standard();
    edit(&h, "Bank");
    assert_eq!(editor(&h).tags, ["finance"]);
    h.send(ed(EditorAction::SetTags(Vec::new())));
    assert!(question(&h).message.contains("finance"));
    assert!(h.ui.dismiss_top_dialog());
    asks_then_acts(
        &h,
        |h| editor(h).tags,
        |h| h.send(ed(EditorAction::SetTags(Vec::new()))),
    );
}

#[test]
fn adding_a_tag_asks_nothing() {
    let h = open_standard();
    edit(&h, "Bank");
    h.send(ed(EditorAction::SetTags(vec![
        "finance".into(),
        "work".into(),
    ])));
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(editor(&h).tags, ["finance", "work"]);
}

#[test]
fn removing_the_one_time_password_asks_first() {
    let h = open_standard();
    edit(&h, "Bank");
    asks_then_acts(
        &h,
        |h| format!("{:?}", editor(h).totp.status),
        |h| h.send(ed(EditorAction::RemoveTotp)),
    );
}

#[test]
fn removing_the_master_password_or_the_key_file_asks_first() {
    let h = open_standard();
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    let key = h.dir.join("added.key");
    h.send(dbs(DatabaseSettingsAction::ChangeKeyFile(
        KeyFileChoice::Generate(key.display().to_string()),
    )));
    let state = |h: &Harness| {
        let window = h.snapshot().database_settings.unwrap();
        (window.has_password, window.has_key_file, window.dirty)
    };
    asks_then_acts(
        &h,
        |h| h.snapshot().database_settings.unwrap().has_password,
        |h| h.send(dbs(DatabaseSettingsAction::RemovePassword)),
    );
    assert_eq!(state(&h), (false, true, true));
    // the key file is only staged, and the password is gone: it cannot be removed (an error, no
    // question); put the password back by cancelling the window and start again
    h.send(dbs(DatabaseSettingsAction::Cancel));
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    h.send(dbs(DatabaseSettingsAction::ChangeKeyFile(
        KeyFileChoice::Generate(key.display().to_string()),
    )));
    asks_then_acts(
        &h,
        |h| h.snapshot().database_settings.unwrap().dirty,
        |h| h.send(dbs(DatabaseSettingsAction::RemoveKeyFile)),
    );
    // staged and removed again: back to what the file has
    assert_eq!(state(&h), (true, false, false));
}
