//! The other URLs of an entry (step 4.19, D135): the additional URL fields KeePassXC 2.8 keeps in
//! `KP2A_URL`, `KP2A_URL_1`, ... are listed under the URL in the detail pane and the editor, not
//! among the custom fields, and saved under the names KeePassXC uses.

mod common;

use std::path::{Path, PathBuf};

use aegis_ui_api::{
    Action, AppAction, ChoiceRole, Credential, Delivery, EditorAction, EntryDetail, EntryEditor,
    MainAction, Surface, UrlId,
};
use common::{Harness, make_db, read_db};

use aegis_core::vault::EntryFields;

fn open_fixture() -> (Harness, PathBuf) {
    let h = Harness::new();
    let path = make_db(&h.dir, "urls.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        let multi = vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Multi")
                    .username("ann")
                    .url("https://primary.example"),
            )
            .expect("entry");
        vault
            .add_custom_field(multi, "KP2A_URL", "https://second.example", false)
            .expect("field");
        vault
            .add_custom_field(multi, "Account", "AC-9", false)
            .expect("field");
        vault
            .add_custom_field(multi, "KP2A_URL_1", "third.example/login", false)
            .expect("field");
        // an empty one stays where it is, and is neither shown nor matched
        vault
            .add_custom_field(multi, "KP2A_URL_2", "", false)
            .expect("field");
        vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Plain")
                    .url("https://plain.example"),
            )
            .expect("entry");
    });
    h.open(&path);
    (h, path)
}

fn ed(action: EditorAction) -> Action {
    Action::Editor(action)
}

fn editor(h: &Harness) -> EntryEditor {
    *h.snapshot().editor.expect("the editor is open")
}

fn detail(h: &Harness) -> EntryDetail {
    *h.snapshot().main.expect("main").detail.expect("a detail")
}

fn edit(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::EditEntry(h.entry(title))));
    assert!(h.is_open(Surface::Editor));
}

fn urls_of(editor: &EntryEditor) -> Vec<String> {
    editor.other_urls.iter().map(|u| u.url.clone()).collect()
}

/// Adds an other URL with this text and returns its identifier.
fn add_url(h: &Harness, text: &str) -> UrlId {
    h.send(ed(EditorAction::AddOtherUrl));
    let id = editor(h).other_urls.last().expect("the new row").id;
    h.send(ed(EditorAction::SetOtherUrl {
        url: id,
        value: text.to_owned(),
    }));
    id
}

/// What the saved entry holds in its additional URL fields, in the order of the file.
fn saved_urls(path: &Path, title: &str) -> Vec<(String, String)> {
    let file = read_db(path);
    let entry = file
        .vault()
        .entries()
        .find(|e| e.title() == title)
        .expect("the entry");
    entry
        .custom_fields()
        .filter(|f| f.name.starts_with("KP2A_URL"))
        .map(|f| {
            (
                f.name.to_owned(),
                entry
                    .unprotected_field(f.name)
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect()
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

fn save_editor_and_file(h: &Harness) {
    h.send(ed(EditorAction::Save));
    assert!(!h.is_open(Surface::Editor), "the editor did not close");
    h.send(Action::App(AppAction::Save));
    assert!(!h.snapshot().main.unwrap().header.unsaved);
}

#[test]
fn the_detail_pane_lists_the_other_urls_and_hides_their_fields() {
    let (h, _) = open_fixture();
    h.send(Action::Main(MainAction::SelectEntry(Some(
        h.entry("Multi"),
    ))));
    let d = detail(&h);
    assert_eq!(d.url, "https://primary.example");
    let shown: Vec<&str> = d.other_urls.iter().map(|u| u.url.as_str()).collect();
    assert_eq!(shown, ["https://second.example", "third.example/login"]);
    assert_eq!(d.fields.len(), 1);
    assert_eq!(d.fields[0].name, "Account");
    // an entry with none shows none
    h.send(Action::Main(MainAction::SelectEntry(Some(
        h.entry("Plain"),
    ))));
    assert!(detail(&h).other_urls.is_empty());
}

#[test]
fn each_other_url_can_be_opened_and_copied() {
    let (h, _) = open_fixture();
    let multi = h.entry("Multi");
    h.send(Action::Main(MainAction::SelectEntry(Some(multi))));
    let ids: Vec<UrlId> = detail(&h).other_urls.iter().map(|u| u.id).collect();
    h.send(Action::Main(MainAction::OpenOtherUrl(multi, ids[0])));
    h.send(Action::Main(MainAction::OpenOtherUrl(multi, ids[1])));
    // no scheme means https (D50), like the main URL
    assert_eq!(
        h.urls.opened(),
        ["https://second.example", "https://third.example/login"]
    );
    h.send(Action::Deliver {
        entry: multi,
        credential: Credential::OtherUrl(ids[1]),
        delivery: Delivery::Copy,
    });
    assert_eq!(h.clipboard.text().as_deref(), Some("third.example/login"));
    // an identifier that is not there does nothing
    h.send(Action::Main(MainAction::OpenOtherUrl(multi, UrlId::new(9))));
    assert_eq!(h.urls.opened().len(), 2);
}

#[test]
fn the_editor_lists_the_other_urls_and_not_their_fields() {
    let (h, _) = open_fixture();
    edit(&h, "Multi");
    let e = editor(&h);
    assert_eq!(
        urls_of(&e),
        ["https://second.example", "third.example/login"]
    );
    assert_eq!(e.fields.len(), 1);
    assert_eq!(e.fields[0].name, "Account");
    assert!(!e.dirty);
}

#[test]
fn adding_editing_and_saving_keeps_the_names_and_gives_new_ones_the_first_free() {
    let (h, path) = open_fixture();
    edit(&h, "Multi");
    let first = editor(&h).other_urls[0].id;
    // an existing URL keeps its field when its text changes
    h.send(ed(EditorAction::SetOtherUrl {
        url: first,
        value: "https://changed.example".into(),
    }));
    assert!(editor(&h).dirty);
    // new ones: KP2A_URL_2 is taken (empty, but still a field), so they get _3 and _4
    add_url(&h, "  https://new.example/a  ");
    add_url(&h, "");
    add_url(&h, "https://new.example/b");
    save_editor_and_file(&h);
    assert_eq!(
        saved_urls(&path, "Multi"),
        [
            pair("KP2A_URL", "https://changed.example"),
            pair("KP2A_URL_1", "third.example/login"),
            pair("KP2A_URL_2", ""),
            pair("KP2A_URL_3", "https://new.example/a"),
            pair("KP2A_URL_4", "https://new.example/b"),
        ]
    );
    // the standard and custom fields are as they were
    let file = read_db(&path);
    let multi = file
        .vault()
        .entries()
        .find(|e| e.title() == "Multi")
        .unwrap();
    assert_eq!(multi.unprotected_field("Account"), Some("AC-9"));
    assert_eq!(multi.url(), "https://primary.example");
}

#[test]
fn a_first_url_is_named_kp2a_url_and_the_next_ones_count_from_one() {
    let (h, path) = open_fixture();
    edit(&h, "Plain");
    assert!(editor(&h).other_urls.is_empty());
    add_url(&h, "https://one.example");
    add_url(&h, "https://two.example");
    add_url(&h, "https://three.example");
    save_editor_and_file(&h);
    assert_eq!(
        saved_urls(&path, "Plain"),
        [
            pair("KP2A_URL", "https://one.example"),
            pair("KP2A_URL_1", "https://two.example"),
            pair("KP2A_URL_2", "https://three.example"),
        ]
    );
}

#[test]
fn empty_urls_are_not_saved_and_an_emptied_one_loses_its_field() {
    let (h, path) = open_fixture();
    edit(&h, "Multi");
    let second = editor(&h).other_urls[1].id;
    h.send(ed(EditorAction::SetOtherUrl {
        url: second,
        value: "   ".into(),
    }));
    add_url(&h, "");
    save_editor_and_file(&h);
    // KP2A_URL_1 is gone; the empty KP2A_URL_2 that was already there is left alone; nothing new
    assert_eq!(
        saved_urls(&path, "Multi"),
        [
            pair("KP2A_URL", "https://second.example"),
            pair("KP2A_URL_2", "")
        ]
    );
    // a row that was added and never typed in is not a change
    edit(&h, "Plain");
    add_url(&h, "");
    assert!(!editor(&h).dirty);
    save_editor_and_file(&h);
    assert!(saved_urls(&path, "Plain").is_empty());
}

#[test]
fn saving_without_touching_the_urls_keeps_every_field_as_it_is() {
    let (h, path) = open_fixture();
    edit(&h, "Multi");
    h.send(ed(EditorAction::SetUsername("ann2".into())));
    save_editor_and_file(&h);
    assert_eq!(
        saved_urls(&path, "Multi"),
        [
            pair("KP2A_URL", "https://second.example"),
            pair("KP2A_URL_1", "third.example/login"),
            pair("KP2A_URL_2", ""),
        ]
    );
}

fn answer(h: &Harness, how: impl Fn(&Harness) -> bool) {
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.choices[0].role, ChoiceRole::Destructive);
    assert_eq!(dialog.choices[1].role, ChoiceRole::Cancel);
    assert_eq!(
        dialog.default_choice,
        Some(dialog.choices[1].id),
        "Enter is Cancel"
    );
    assert_eq!(
        dialog.cancel_choice,
        Some(dialog.choices[1].id),
        "Esc is Cancel"
    );
    assert!(how(h));
    h.check_sync();
}

#[test]
fn removing_an_other_url_asks_first_and_cancel_enter_and_escape_keep_it() {
    let (h, path) = open_fixture();
    edit(&h, "Multi");
    let first = editor(&h).other_urls[0].id;
    for how in [
        (|h: &Harness| h.ui.answer_top_dialog_with_role(ChoiceRole::Cancel))
            as fn(&Harness) -> bool,
        |h| h.ui.dismiss_top_dialog(),
        |h| h.ui.press_enter_on_dialog(),
    ] {
        h.send(ed(EditorAction::RemoveOtherUrl(first)));
        let dialog = h.ui.top_dialog().expect("a question");
        assert!(dialog.message.contains("https://second.example"));
        answer(&h, how);
        assert!(h.ui.dialogs().is_empty());
        assert_eq!(editor(&h).other_urls.len(), 2, "the URL went without a yes");
        assert!(!editor(&h).dirty);
    }
    h.send(ed(EditorAction::RemoveOtherUrl(first)));
    answer(&h, |h| {
        h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive)
    });
    assert_eq!(urls_of(&editor(&h)), ["third.example/login"]);
    assert!(editor(&h).dirty);
    // nothing is in the file until the editor is saved
    assert_eq!(saved_urls(&path, "Multi").len(), 3);
    save_editor_and_file(&h);
    assert_eq!(
        saved_urls(&path, "Multi"),
        [
            pair("KP2A_URL_1", "third.example/login"),
            pair("KP2A_URL_2", "")
        ]
    );
}

#[test]
fn a_removed_name_is_free_again_for_a_new_url() {
    let (h, path) = open_fixture();
    edit(&h, "Multi");
    let first = editor(&h).other_urls[0].id;
    h.send_confirmed(ed(EditorAction::RemoveOtherUrl(first)));
    add_url(&h, "https://replacement.example");
    save_editor_and_file(&h);
    assert_eq!(
        saved_urls(&path, "Multi"),
        [
            pair("KP2A_URL_1", "third.example/login"),
            pair("KP2A_URL_2", ""),
            // a new field goes at the end of the entry
            pair("KP2A_URL", "https://replacement.example"),
        ]
    );
}

#[test]
fn an_entry_is_found_for_each_of_its_urls_after_saving() {
    let (h, path) = open_fixture();
    edit(&h, "Plain");
    add_url(&h, "https://alpha.example/login");
    add_url(&h, "https://beta.example");
    save_editor_and_file(&h);
    let file = read_db(&path);
    let vault = file.vault();
    let plain = vault.entries().find(|e| e.title() == "Plain").unwrap().id();
    for page in [
        "https://plain.example/",
        "https://alpha.example/login",
        "https://beta.example/",
    ] {
        let found: Vec<_> = vault
            .find_entries_for_url(page)
            .into_iter()
            .map(|m| m.entry)
            .collect();
        assert_eq!(found, [plain], "{page}");
    }
    assert!(
        vault
            .find_entries_for_url("https://gamma.example/")
            .is_empty()
    );
}

#[test]
fn the_other_urls_enter_the_history_like_the_other_fields() {
    let (h, path) = open_fixture();
    let before = read_db(&path)
        .vault()
        .entries()
        .find(|e| e.title() == "Multi")
        .unwrap()
        .history_count();
    edit(&h, "Multi");
    let first = editor(&h).other_urls[0].id;
    h.send(ed(EditorAction::SetOtherUrl {
        url: first,
        value: "https://changed.example".into(),
    }));
    add_url(&h, "https://added.example");
    save_editor_and_file(&h);
    let file = read_db(&path);
    let multi = file
        .vault()
        .entries()
        .find(|e| e.title() == "Multi")
        .unwrap();
    // one version for the whole save, holding the URLs as they were
    assert_eq!(multi.history_count(), before + 1);
    let version = multi.history().last().expect("a version");
    assert_eq!(
        version.unprotected_field("KP2A_URL"),
        Some("https://second.example")
    );
    assert!(version.custom_fields().all(|f| f.name != "KP2A_URL_3"));
    // and the detail pane shows them when that version is viewed
    h.send(Action::Main(MainAction::SelectEntry(Some(
        h.entry("Multi"),
    ))));
    let last = detail(&h).history.last().expect("a version row").id;
    h.send(Action::Main(MainAction::ShowVersion(Some(last))));
    let shown: Vec<String> = detail(&h)
        .other_urls
        .iter()
        .map(|u| u.url.clone())
        .collect();
    assert_eq!(shown, ["https://second.example", "third.example/login"]);
}

#[test]
fn leaving_the_editor_with_a_new_url_asks_about_the_draft() {
    let (h, _) = open_fixture();
    edit(&h, "Plain");
    add_url(&h, "https://typed.example");
    assert!(editor(&h).dirty);
    h.send(ed(EditorAction::Cancel));
    assert!(h.ui.top_dialog().is_some(), "the draft has a change");
}
