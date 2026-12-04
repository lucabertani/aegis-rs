//! The passkey of an entry in the main window (step 7.5): the detail pane lists it without any
//! secret, the editor does not show or lose its fields, and removing it asks first.

mod common;

use aegis_core::passkey::PasskeyKey;
use aegis_core::vault::{EntryFields, NewPasskey};
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, DialogKind, EditorAction, EntryDetail, MainAction, PasskeyId,
    Surface,
};
use common::{Harness, make_db, read_db};

const CREDENTIAL_ID: &[u8] = b"credential-id-0001";

/// `Plain` (no passkey) and `GitHub` (a passkey for github.com, user octocat, one ordinary
/// custom field `Account`).
fn open_with_passkey() -> (Harness, std::path::PathBuf) {
    let h = Harness::new();
    let path = make_db(&h.dir, "pk.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title("Plain").username("zed"))
            .expect("entry");
        let key = PasskeyKey::generate().expect("key");
        let entry = vault
            .create_passkey_entry(
                root,
                "GitHub (Passkey)",
                "https://github.com",
                &NewPasskey {
                    relying_party: "github.com",
                    username: "octocat",
                    credential_id: CREDENTIAL_ID,
                    user_handle: b"handle-0001",
                    key: &key,
                },
                "Passkey",
            )
            .expect("passkey entry");
        vault
            .add_custom_field(entry, "Account", "AC-9", false)
            .expect("field");
    });
    h.open(&path);
    (h, path)
}

fn select(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::SelectEntry(Some(h.entry(title)))));
}

fn detail(h: &Harness) -> EntryDetail {
    *h.snapshot()
        .main
        .expect("main")
        .detail
        .expect("a detail pane")
}

#[test]
fn the_detail_pane_lists_the_passkey_without_its_secrets_and_hides_its_fields() {
    let (h, _) = open_with_passkey();
    select(&h, "Plain");
    assert!(detail(&h).passkeys.is_empty());

    select(&h, "GitHub (Passkey)");
    let d = detail(&h);
    assert_eq!(d.passkeys.len(), 1);
    assert_eq!(d.passkeys[0].relying_party, "github.com");
    assert_eq!(d.passkeys[0].user_name, "octocat");
    assert_eq!(d.tags, ["Passkey"]);
    // the KPEX_PASSKEY_* fields are not custom fields; the ordinary one stays
    let names: Vec<&str> = d.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["Account"], "{names:?}");
    // neither the private key nor the credential id reach the GUI
    let shown = format!("{:?}", h.snapshot());
    assert!(!shown.contains("PRIVATE KEY"));
    assert!(!shown.contains("KPEX_PASSKEY"));
    assert!(!shown.contains("credential-id-0001"));
    assert!(
        !shown.contains("Y3JlZGVudGlhbC1pZC0wMDAx"),
        "base64url of the id"
    );
}

#[test]
fn the_passkey_entries_are_found_by_searching_for_the_tag() {
    let (h, _) = open_with_passkey();
    h.ui.search("passkey");
    assert_eq!(h.ui.main_titles(), ["GitHub (Passkey)"]);
    // the site is searchable too
    h.ui.search("github.com");
    assert_eq!(h.ui.main_titles(), ["GitHub (Passkey)"]);
}

#[test]
fn removing_the_passkey_asks_first_and_keeps_the_rest_of_the_entry() {
    let (h, path) = open_with_passkey();
    select(&h, "GitHub (Passkey)");
    let id = detail(&h).passkeys[0].id;

    h.send(Action::Main(MainAction::DeletePasskey(id)));
    let dialog = h.ui.top_dialog().expect("a confirmation");
    assert_eq!(dialog.kind, DialogKind::Confirm);
    assert!(dialog.message.contains("github.com") && dialog.message.contains("octocat"));
    let cancel = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Cancel)
        .expect("cancel");
    assert_eq!(
        dialog.default_choice,
        Some(cancel.id),
        "the safe answer is the default"
    );
    assert_eq!(dialog.cancel_choice, Some(cancel.id));
    assert!(h.ui.dismiss_top_dialog());
    assert_eq!(detail(&h).passkeys.len(), 1, "cancel keeps it");

    h.send(Action::Main(MainAction::DeletePasskey(id)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    let d = detail(&h);
    assert!(d.passkeys.is_empty());
    assert_eq!(d.title, "GitHub (Passkey)");
    assert_eq!(d.fields.len(), 1, "the ordinary field stays");
    assert!(d.tags.is_empty(), "the Passkey tag goes with the passkey");
    assert!(h.snapshot().main.unwrap().header.unsaved || h.ui.notice().is_some());

    h.send(Action::App(AppAction::Save));
    let file = read_db(&path);
    let vault = file.vault();
    let entry = vault
        .entry(vault_entry(vault, "GitHub (Passkey)"))
        .expect("entry");
    assert!(!entry.has_passkey());
    assert!(entry.custom_fields().all(|f| !f.is_passkey()));
    assert!(entry.tags().is_empty());
    assert_eq!(entry.title(), "GitHub (Passkey)");
}

#[test]
fn removing_the_passkey_keeps_the_other_tags_and_is_one_undoable_change() {
    let h = Harness::new();
    let path = make_db(&h.dir, "tags.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        let key = PasskeyKey::generate().expect("key");
        let entry = vault
            .create_passkey_entry(
                root,
                "webauthn.io (Passkey)",
                "https://webauthn.io",
                &NewPasskey {
                    relying_party: "webauthn.io",
                    username: "u",
                    credential_id: CREDENTIAL_ID,
                    user_handle: b"handle-0001",
                    key: &key,
                },
                "Passkey",
            )
            .expect("passkey entry");
        vault.add_tag(entry, "altra").expect("tag");
    });
    h.open(&path);
    select(&h, "webauthn.io (Passkey)");
    let id = detail(&h).passkeys[0].id;
    h.send(Action::Main(MainAction::DeletePasskey(id)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    let d = detail(&h);
    assert!(d.passkeys.is_empty());
    assert_eq!(d.tags, ["altra"]);
    assert_eq!(d.title, "webauthn.io (Passkey)");
    h.send(Action::App(AppAction::Save));
    let file = read_db(&path);
    let vault = file.vault();
    let entry = vault
        .entry(vault_entry(vault, "webauthn.io (Passkey)"))
        .expect("entry");
    assert!(!entry.has_passkey());
    assert_eq!(entry.tags(), ["altra"]);
}

fn vault_entry(vault: &aegis_core::vault::Vault, title: &str) -> aegis_core::vault::EntryId {
    vault
        .entries()
        .find(|e| e.title() == title)
        .map(|e| e.id())
        .expect("entry")
}

#[test]
fn removing_a_passkey_that_is_not_shown_or_not_there_does_nothing() {
    let (h, _) = open_with_passkey();
    // nothing selected: the identifier of the entry is not enough
    let github = h.entry("GitHub (Passkey)");
    let id = PasskeyId::from_bytes(*github.as_bytes());
    h.send(Action::Main(MainAction::DeletePasskey(id)));
    assert!(h.ui.dialogs().is_empty());
    // an entry without a passkey
    select(&h, "Plain");
    let plain = PasskeyId::from_bytes(*h.entry("Plain").as_bytes());
    h.send(Action::Main(MainAction::DeletePasskey(plain)));
    assert!(h.ui.dialogs().is_empty());
    // a made-up identifier
    h.send(Action::Main(MainAction::DeletePasskey(
        PasskeyId::from_bytes([9; 16]),
    )));
    assert!(h.ui.dialogs().is_empty());
}

#[test]
fn the_editor_does_not_list_the_passkey_fields_and_saving_keeps_them() {
    let (h, path) = open_with_passkey();
    h.send(Action::Main(MainAction::EditEntry(
        h.entry("GitHub (Passkey)"),
    )));
    assert!(h.is_open(Surface::Editor));
    let e = *h.snapshot().editor.expect("editor");
    let names: Vec<&str> = e.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["Account"], "{names:?}");

    h.send(Action::Editor(EditorAction::SetTitle(
        "GitHub login".into(),
    )));
    h.send(Action::Editor(EditorAction::SetFieldValue {
        field: e.fields[0].id,
        value: "AC-10".into(),
    }));
    h.send(Action::Editor(EditorAction::Save));
    assert!(!h.is_open(Surface::Editor));
    select(&h, "GitHub login");
    let d = detail(&h);
    assert_eq!(d.passkeys.len(), 1);
    assert_eq!(d.passkeys[0].relying_party, "github.com");
    assert_eq!(d.fields[0].value.as_deref(), Some("AC-10"));

    h.send(Action::App(AppAction::Save));
    let file = read_db(&path);
    let vault = file.vault();
    let entry = vault
        .entry(vault_entry(vault, "GitHub login"))
        .expect("entry");
    let info = entry.passkey().expect("the passkey survives the save");
    assert_eq!(info.relying_party, "github.com");
    assert!(entry.passkey_key().is_ok());
}
