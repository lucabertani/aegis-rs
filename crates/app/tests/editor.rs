//! The entry editor: the draft, custom fields, tags, expiry, attachments, TOTP, the generator
//! and history, all through the fake GUI.

mod common;

use std::path::PathBuf;

use aegis_app::Event;
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, CivilDateTime, EditorAction, EditorPart, EditorTarget,
    EntryEditor, GeneratorAction, GeneratorOptions, MainAction, RevealTarget, SecretText, Surface,
    TotpAlgorithm, TotpOwner, TotpParams, TotpStatus,
};
use common::{Harness, PASSWORD, make_db, read_db, standard_db};

const PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xFF, 0xFF, 0x3F,
    0x00, 0x05, 0xFE, 0x02, 0xFE, 0xA7, 0x35, 0x81, 0x84, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
    0x44, 0xAE, 0x42, 0x60, 0x82,
];

fn open_standard() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn ed(action: EditorAction) -> Action {
    Action::Editor(action)
}

fn editor(h: &Harness) -> EntryEditor {
    *h.snapshot().editor.expect("the editor is open")
}

fn edit(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::EditEntry(h.entry(title))));
    assert!(h.is_open(Surface::Editor));
}

fn save_file(h: &Harness) {
    h.send(Action::App(AppAction::Save));
    assert!(
        !h.snapshot().main.unwrap().header.unsaved,
        "the save did not happen"
    );
}

fn secret(text: &str) -> SecretText {
    SecretText::copy_of(text)
}

#[test]
fn a_new_entry_is_built_in_a_draft_and_created_when_saved() {
    let (h, path) = open_standard();
    let root = h.snapshot().main.unwrap().groups.nodes[0].id;
    h.send(Action::Main(MainAction::NewEntry { group: root }));
    let e = editor(&h);
    assert!(matches!(e.target, EditorTarget::New { group } if group == root));
    assert!(!e.dirty);
    assert!(!e.password.has_value);

    h.send(ed(EditorAction::SetTitle("Gym".into())));
    assert!(editor(&h).dirty);
    h.send(ed(EditorAction::SetUsername("dave".into())));
    h.send(ed(EditorAction::SetUrl("https://gym.example".into())));
    h.send(ed(EditorAction::SetNotes("line1\nline2".into())));
    h.send(ed(EditorAction::SetPassword(secret("gym-pw-1"))));
    let e = editor(&h);
    assert!(e.password.has_value && e.password.changed);
    assert!(e.password_strength.is_some());
    // nothing is in the database until the editor is saved
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);

    h.send(ed(EditorAction::Save));
    assert!(!h.is_open(Surface::Editor));
    assert_eq!(h.ui.main_titles(), ["Bank", "Gym", "Shop"]);
    assert_eq!(h.ui.selected_entry(), Some(h.entry("Gym")));
    assert!(h.snapshot().main.unwrap().header.unsaved);

    save_file(&h);
    let file = read_db(&path);
    let found = file
        .vault()
        .entries()
        .find(|e| e.title() == "Gym")
        .expect("saved");
    assert_eq!(found.username(), "dave");
    assert_eq!(found.notes(), "line1\nline2");
    assert_eq!(
        found.password().map(|p| p.as_str().to_owned()).as_deref(),
        Some("gym-pw-1")
    );
    assert_eq!(
        found.history_count(),
        0,
        "a new entry starts with no history"
    );
}

#[test]
fn an_existing_entry_opens_with_its_password_masked_and_not_loaded() {
    let (h, path) = open_standard();
    edit(&h, "Bank");
    let e = editor(&h);
    assert_eq!(e.title, "Bank");
    assert_eq!(e.username, "alice");
    // D58/139: present but not loaded
    assert!(e.password.has_value && !e.password.changed);
    assert!(e.password_strength.is_none());
    assert!(!h.sent_log().contains("bank-secret"));
    assert_eq!(h.ui.revealed_count(), 0);
    // D37: no `otp` among the custom fields; the TOTP has its own section
    assert!(e.fields.iter().all(|f| f.name != "otp"));
    assert_eq!(e.totp.status, TotpStatus::Configured { period: 30 });
    let pin = e.fields.iter().find(|f| f.name == "PIN").expect("PIN");
    assert!(pin.protected && pin.value.is_none() && pin.secret.has_value);

    // "show" loads it on request
    h.send(Action::Reveal(RevealTarget::EditorPassword));
    assert_eq!(
        h.ui.revealed_text(RevealTarget::EditorPassword),
        Some("bank-secret".to_owned())
    );
    h.send(Action::Reveal(RevealTarget::EditorField(pin.id)));
    assert_eq!(
        h.ui.revealed_text(RevealTarget::EditorField(pin.id)),
        Some("pin-4821x".to_owned())
    );
    h.send(Action::Conceal(RevealTarget::EditorPassword));
    assert_eq!(h.ui.revealed_text(RevealTarget::EditorPassword), None);

    // saving without touching the password keeps it
    h.send(ed(EditorAction::SetTitle("Bank 2".into())));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let found = file
        .vault()
        .entries()
        .find(|e| e.title() == "Bank 2")
        .expect("renamed");
    assert_eq!(
        found.password().map(|p| p.as_str().to_owned()).as_deref(),
        Some("bank-secret")
    );
    // typing a new one replaces it
    edit(&h, "Bank 2");
    h.send(ed(EditorAction::SetPassword(secret("changed-pw"))));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let found = file
        .vault()
        .entries()
        .find(|e| e.title() == "Bank 2")
        .unwrap();
    assert_eq!(
        found.password().map(|p| p.as_str().to_owned()).as_deref(),
        Some("changed-pw")
    );
}

#[test]
fn one_save_of_many_changes_leaves_one_history_version() {
    let (h, path) = open_standard();
    // the fixture's attachment already made one version
    let before = read_db(&path)
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap()
        .history_count();
    edit(&h, "Shop");
    h.send(ed(EditorAction::SetTitle("Shop 2".into())));
    h.send(ed(EditorAction::SetUsername("zed".into())));
    h.send(ed(EditorAction::SetTags(vec!["a".into(), "b".into()])));
    h.send(ed(EditorAction::AddField {
        name: "Extra".into(),
        protected: false,
    }));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let found = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop 2")
        .expect("saved");
    assert_eq!(
        found.history_count(),
        before + 1,
        "one version for the whole save"
    );
    assert_eq!(found.username(), "zed");
    assert_eq!(found.tags(), ["a", "b"]);
    // and the version is the state before the edit
    assert_eq!(found.history_version(before).unwrap().title(), "Shop");
}

#[test]
fn closing_a_clean_editor_closes_it_and_a_dirty_one_asks_first() {
    let (h, path) = open_standard();
    edit(&h, "Bank");
    h.send(ed(EditorAction::Cancel));
    assert!(!h.is_open(Surface::Editor));

    edit(&h, "Bank");
    h.send(ed(EditorAction::SetTitle("Changed".into())));
    h.send(ed(EditorAction::Cancel));
    assert!(h.is_open(Surface::Editor));
    let dialog = h.ui.top_dialog().expect("a question");
    // the safe answer is the default
    let keep = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Cancel)
        .expect("keep editing");
    assert_eq!(dialog.default_choice, Some(keep.id));
    assert!(h.ui.dismiss_top_dialog());
    assert!(h.is_open(Surface::Editor));
    assert_eq!(editor(&h).title, "Changed");

    // the close button means the same
    h.send(Action::App(AppAction::CloseRequested(Surface::Editor)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(!h.is_open(Surface::Editor));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    assert!(!h.snapshot().main.unwrap().header.unsaved);
    drop(path);
}

#[test]
fn custom_fields_are_added_renamed_protected_and_removed() {
    let (h, path) = open_standard();
    edit(&h, "Shop");
    h.send(ed(EditorAction::AddField {
        name: "Plain".into(),
        protected: false,
    }));
    h.send(ed(EditorAction::AddField {
        name: "Hidden".into(),
        protected: true,
    }));
    // empty and duplicate names are refused with a message
    h.send(ed(EditorAction::AddField {
        name: " ".into(),
        protected: false,
    }));
    assert!(!editor(&h).errors.is_empty());
    h.send(ed(EditorAction::AddField {
        name: "Plain".into(),
        protected: false,
    }));
    assert_eq!(editor(&h).fields.len(), 2);

    let e = editor(&h);
    let plain = e.fields.iter().find(|f| f.name == "Plain").unwrap().id;
    let hidden = e.fields.iter().find(|f| f.name == "Hidden").unwrap().id;
    h.send(ed(EditorAction::SetFieldValue {
        field: plain,
        value: "visible".into(),
    }));
    h.send(ed(EditorAction::SetFieldSecret {
        field: hidden,
        value: secret("hush"),
    }));
    h.send(ed(EditorAction::RenameField {
        field: plain,
        name: "Renamed".into(),
    }));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let shop = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap();
    assert_eq!(shop.unprotected_field("Renamed"), Some("visible"));
    assert_eq!(
        shop.field_secret("Hidden")
            .map(|s| s.as_str().to_owned())
            .as_deref(),
        Some("hush")
    );
    drop(file);

    // protection can change, fields can go; the stored secret is read on demand, not loaded
    edit(&h, "Shop");
    let e = editor(&h);
    let hidden = e.fields.iter().find(|f| f.name == "Hidden").unwrap();
    assert!(hidden.protected && hidden.value.is_none() && hidden.secret.has_value);
    let (hidden_id, renamed_id) = (
        hidden.id,
        e.fields.iter().find(|f| f.name == "Renamed").unwrap().id,
    );
    h.send(ed(EditorAction::SetFieldProtected {
        field: hidden_id,
        protected: false,
    }));
    assert_eq!(
        editor(&h)
            .fields
            .iter()
            .find(|f| f.name == "Hidden")
            .unwrap()
            .value
            .as_deref(),
        Some("hush")
    );
    h.send_confirmed(ed(EditorAction::RemoveField(renamed_id)));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let shop = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap();
    assert_eq!(shop.unprotected_field("Hidden"), Some("hush"));
    assert!(shop.custom_fields().all(|f| f.name != "Renamed"));
}

#[test]
fn a_field_named_like_the_totp_field_is_refused_at_save() {
    let (h, _) = open_standard();
    edit(&h, "Shop");
    h.send(ed(EditorAction::AddField {
        name: "otp".into(),
        protected: false,
    }));
    h.send(ed(EditorAction::Save));
    // the editor stays open and says where the problem is
    assert!(h.is_open(Surface::Editor));
    let e = editor(&h);
    assert!(
        e.errors
            .iter()
            .any(|error| matches!(error.part, EditorPart::Field(_)))
    );
    assert!(
        h.snapshot()
            .main
            .unwrap()
            .detail
            .is_none_or(|d| d.totp == TotpStatus::None)
    );
}

#[test]
fn tags_expiry_and_their_errors() {
    let (h, path) = open_standard();
    edit(&h, "Shop");
    h.send(ed(EditorAction::SetTags(vec!["x".into(), "y".into()])));
    // an impossible date is refused at once and leaves the draft's expiry alone
    h.send(ed(EditorAction::SetExpiry(Some(CivilDateTime {
        year: 2024,
        month: 2,
        day: 30,
        hour: 0,
        minute: 0,
    }))));
    let e = editor(&h);
    assert_eq!(e.expiry, None);
    assert!(e.errors.iter().any(|x| x.part == EditorPart::Expiry));
    // a date in the past (the fake clock is in November 2023): the entry shows as expired
    let past = CivilDateTime {
        year: 2020,
        month: 1,
        day: 2,
        hour: 3,
        minute: 4,
    };
    h.send(ed(EditorAction::SetExpiry(Some(past))));
    assert_eq!(editor(&h).expiry, Some(past));
    assert!(editor(&h).errors.is_empty());
    h.send(ed(EditorAction::Save));
    assert!(h.row("Shop").expired);
    assert!(h.snapshot().main.unwrap().detail.unwrap().expired);
    save_file(&h);
    let file = read_db(&path);
    let shop = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap();
    assert_eq!(shop.tags(), ["x", "y"]);
    drop(file);

    // a tag with a separator is refused when saving
    edit(&h, "Shop");
    h.send(ed(EditorAction::SetTags(vec![
        "x".into(),
        "y".into(),
        "bad,tag".into(),
    ])));
    h.send(ed(EditorAction::Save));
    assert!(h.is_open(Surface::Editor));
    assert!(editor(&h).errors.iter().any(|x| x.part == EditorPart::Tags));
    // dropping the bad tag is a removal: it asks first
    h.send_confirmed(ed(EditorAction::SetTags(vec!["x".into(), "y".into()])));
    assert!(editor(&h).errors.is_empty());
    // no expiry again
    h.send(ed(EditorAction::SetExpiry(None)));
    h.send(ed(EditorAction::Save));
    assert!(!h.row("Shop").expired);
}

#[test]
fn attachments_are_added_replaced_renamed_saved_and_removed_through_the_picker() {
    let (h, path) = open_standard();
    h.files.put("docs/report.pdf", b"report-bytes");
    edit(&h, "Bank");
    h.send(ed(EditorAction::AddAttachment));
    assert_eq!(
        h.answer_pick(Some("docs/report.pdf")),
        aegis_platform::PickRequest::OpenAttachment
    );
    let e = editor(&h);
    assert_eq!(e.attachments.len(), 1);
    assert_eq!(e.attachments[0].name, "report.pdf");
    assert_eq!(e.attachments[0].size_bytes, 12);
    // the same name twice, and a file that cannot be read
    h.send(ed(EditorAction::AddAttachment));
    h.answer_pick(Some("docs/report.pdf"));
    assert_eq!(editor(&h).attachments.len(), 1);
    assert!(!editor(&h).errors.is_empty());
    h.send(ed(EditorAction::AddAttachment));
    h.answer_pick(Some("docs/missing.pdf"));
    assert_eq!(editor(&h).attachments.len(), 1);
    assert_eq!(h.ui.notice().unwrap().kind, aegis_ui_api::NoticeKind::Error);
    // cancelled dialog: nothing
    h.send(ed(EditorAction::AddAttachment));
    h.answer_pick(None);
    assert_eq!(editor(&h).attachments.len(), 1);

    // an attachment not saved yet can already be written out
    let id = editor(&h).attachments[0].id;
    h.send(ed(EditorAction::SaveAttachment(id)));
    h.answer_pick(Some("out/r.pdf"));
    assert_eq!(h.files.get("out/r.pdf"), Some(b"report-bytes".to_vec()));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    assert_eq!(attachment(&file, "Bank", "report.pdf"), b"report-bytes");
    drop(file);

    // replace, rename, then remove another
    h.files.put("docs/v2.pdf", b"second version");
    edit(&h, "Bank");
    let id = editor(&h).attachments[0].id;
    h.send(ed(EditorAction::ReplaceAttachment(id)));
    h.answer_pick(Some("docs/v2.pdf"));
    h.send(ed(EditorAction::RenameAttachment {
        attachment: id,
        name: "final.pdf".into(),
    }));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    assert_eq!(attachment(&file, "Bank", "final.pdf"), b"second version");
    drop(file);
    edit(&h, "Bank");
    let id = editor(&h).attachments[0].id;
    h.send_confirmed(ed(EditorAction::RemoveAttachment(id)));
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let bank = file
        .vault()
        .entries()
        .find(|e| e.title() == "Bank")
        .unwrap();
    assert_eq!(bank.attachments().count(), 0);
}

/// Reads an attachment through the core for the assertions above.
fn attachment(file: &aegis_core::vault::VaultFile, title: &str, name: &str) -> Vec<u8> {
    let id = file
        .vault()
        .entries()
        .find(|e| e.title() == title)
        .expect("entry")
        .id();
    file.vault()
        .read_attachment(id, name)
        .expect("attachment")
        .as_slice()
        .to_vec()
}

#[test]
fn the_totp_is_set_checked_shown_changed_and_removed_in_its_own_section() {
    let (h, path) = open_standard();
    // the RFC 6238 test key; at second 59 the six-digit code is 287082
    h.clock.set_unix(59);
    edit(&h, "Shop");
    assert_eq!(editor(&h).totp.status, TotpStatus::None);

    h.send(ed(EditorAction::SetTotpFromText(secret("0189 not base32"))));
    assert!(editor(&h).errors.iter().any(|e| e.part == EditorPart::Totp));
    h.send(ed(EditorAction::SetTotpFromText(secret(
        "otpauth://totp/Shop:carol?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Shop",
    ))));
    let e = editor(&h);
    assert!(e.errors.is_empty());
    assert_eq!(e.totp.status, TotpStatus::Configured { period: 30 });
    assert!(e.totp.secret.changed && e.totp.secret.has_value);
    assert_eq!(e.totp.params.unwrap().digits, 6);
    // no `otp` custom field appears
    assert!(e.fields.iter().all(|f| f.name != "otp"));

    // the code is sent only after the GUI asks (D58/141), and refreshed every second
    assert_eq!(h.ui.totp_text(TotpOwner::Editor), None);
    h.send(Action::WatchTotp(Some(TotpOwner::Editor)));
    assert_eq!(h.ui.totp_text(TotpOwner::Editor).as_deref(), Some("287082"));
    assert_eq!(h.ui.totp_countdown(TotpOwner::Editor), Some((1, 30)));
    h.advance(1);
    assert_ne!(h.ui.totp_text(TotpOwner::Editor).as_deref(), Some("287082"));
    assert_eq!(h.ui.totp_countdown(TotpOwner::Editor), Some((30, 30)));
    // the secret itself can be shown on request
    h.send(Action::Reveal(RevealTarget::EditorTotpSecret));
    assert_eq!(
        h.ui.revealed_text(RevealTarget::EditorTotpSecret)
            .as_deref(),
        Some("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
    );

    // other settings keep the secret
    h.send(ed(EditorAction::SetTotpParams(TotpParams {
        algorithm: TotpAlgorithm::Sha256,
        digits: 8,
        period: 60,
        steam: false,
    })));
    assert_eq!(
        editor(&h).totp.params,
        Some(TotpParams {
            algorithm: TotpAlgorithm::Sha256,
            digits: 8,
            period: 60,
            steam: false
        })
    );
    // digits out of range are refused and change nothing
    h.send(ed(EditorAction::SetTotpParams(TotpParams {
        algorithm: TotpAlgorithm::Sha1,
        digits: 12,
        period: 30,
        steam: false,
    })));
    assert!(editor(&h).errors.iter().any(|e| e.part == EditorPart::Totp));
    assert_eq!(editor(&h).totp.params.unwrap().digits, 8);

    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let shop = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap();
    assert!(shop.has_totp());
    drop(file);
    // in the detail pane: configured, no code until asked
    h.send(Action::Main(MainAction::SelectEntry(Some(h.entry("Shop")))));
    assert_eq!(
        h.snapshot().main.unwrap().detail.unwrap().totp,
        TotpStatus::Configured { period: 60 }
    );
    assert_eq!(h.ui.totp_text(TotpOwner::Entry(h.entry("Shop"))), None);

    // set with a secret and explicit settings, then remove
    edit(&h, "Shop");
    h.send(ed(EditorAction::SetTotp {
        secret: secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"),
        params: TotpParams {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            steam: false,
        },
    }));
    assert_eq!(
        editor(&h).totp.status,
        TotpStatus::Configured { period: 30 }
    );
    h.send_confirmed(ed(EditorAction::RemoveTotp));
    assert_eq!(editor(&h).totp.status, TotpStatus::None);
    h.send(ed(EditorAction::Save));
    assert_eq!(
        h.snapshot().main.unwrap().detail.unwrap().totp,
        TotpStatus::None
    );
    // setting the parameters of a TOTP that has no secret asks for the secret first
    edit(&h, "Shop");
    h.send(ed(EditorAction::SetTotpParams(TotpParams {
        algorithm: TotpAlgorithm::Sha1,
        digits: 6,
        period: 30,
        steam: false,
    })));
    assert!(editor(&h).errors.iter().any(|e| e.part == EditorPart::Totp));
}

#[test]
fn the_generator_proposes_a_password_the_user_can_use_without_it_crossing_the_gui_in_the_state() {
    let (h, path) = open_standard();
    edit(&h, "Shop");
    h.send(ed(EditorAction::Generator(GeneratorAction::Open)));
    let panel = editor(&h).generator.expect("generator panel");
    assert!(panel.has_preview);
    assert!(panel.strength.is_some());
    // nothing is sent until the GUI asks (D90/305)
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
    h.send(Action::Reveal(RevealTarget::GeneratorPreview));
    let first =
        h.ui.revealed_text(RevealTarget::GeneratorPreview)
            .expect("a preview was sent on request");
    assert_eq!(first.chars().count(), panel.options.length as usize);

    h.send(ed(EditorAction::Generator(GeneratorAction::SetOptions(
        GeneratorOptions {
            length: 33,
            ..panel.options
        },
    ))));
    // shown now: the new password replaces the shown one
    let second = h.ui.revealed_text(RevealTarget::GeneratorPreview).unwrap();
    assert_eq!(second.chars().count(), 33);
    // concealed: a new password is not sent
    h.send(Action::Conceal(RevealTarget::GeneratorPreview));
    h.send(ed(EditorAction::Generator(GeneratorAction::Regenerate)));
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
    h.send(Action::Reveal(RevealTarget::GeneratorPreview));
    assert!(h.ui.revealed_text(RevealTarget::GeneratorPreview).is_some());
    // no class chosen: an error, no preview
    h.send(ed(EditorAction::Generator(GeneratorAction::SetOptions(
        GeneratorOptions {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..panel.options
        },
    ))));
    let panel2 = editor(&h).generator.unwrap();
    assert!(!panel2.has_preview && panel2.error.is_some());
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
    h.send(ed(EditorAction::Generator(GeneratorAction::SetOptions(
        GeneratorOptions {
            length: 33,
            ..panel.options
        },
    ))));
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
    h.send(Action::Reveal(RevealTarget::GeneratorPreview));
    let wanted = h.ui.revealed_text(RevealTarget::GeneratorPreview).unwrap();
    assert!(!h.sent_log().contains(&wanted));

    h.send(ed(EditorAction::Generator(GeneratorAction::Use)));
    let e = editor(&h);
    assert!(e.generator.is_none());
    assert!(e.password.changed && e.password.has_value);
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
    h.send(ed(EditorAction::Save));
    save_file(&h);
    let file = read_db(&path);
    let shop = file
        .vault()
        .entries()
        .find(|e| e.title() == "Shop")
        .unwrap();
    assert_eq!(shop.password().map(|p| p.as_str().to_owned()), Some(wanted));
    drop(file);

    // closing the generator without using it leaves the password alone
    edit(&h, "Shop");
    h.send(ed(EditorAction::Generator(GeneratorAction::Open)));
    h.send(ed(EditorAction::Generator(GeneratorAction::Regenerate)));
    h.send(ed(EditorAction::Generator(GeneratorAction::Close)));
    assert!(editor(&h).generator.is_none());
    assert!(!editor(&h).password.changed);
    assert_eq!(h.ui.revealed_text(RevealTarget::GeneratorPreview), None);
}

#[test]
fn history_of_an_entry_can_be_restored_trimmed_and_cleared_after_questions() {
    let h = Harness::new();
    let path = make_db(&h.dir, "hist.kdbx", PASSWORD, |vault| {
        let root = vault.root().id();
        let id = vault
            .create_entry(
                root,
                &aegis_core::vault::EntryFields::new()
                    .title("Hist")
                    .username("u1"),
            )
            .unwrap();
        for name in ["u2", "u3", "u4"] {
            vault
                .update_entry(id, &aegis_core::vault::EntryFields::new().username(name))
                .unwrap();
        }
    });
    h.open(&path);
    edit(&h, "Hist");
    let versions = editor(&h).history;
    assert_eq!(versions.len(), 3);

    // restoring asks, and the editor then shows the restored state
    h.send(ed(EditorAction::RestoreVersion(versions[0].id)));
    assert!(h.ui.dismiss_top_dialog());
    assert_eq!(editor(&h).username, "u4");
    h.send(ed(EditorAction::RestoreVersion(versions[0].id)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();
    assert_eq!(editor(&h).username, "u1");
    // the state before the restore is kept in the history
    assert_eq!(editor(&h).history.len(), 4);

    let last = editor(&h).history[3].id;
    h.send(ed(EditorAction::DeleteVersion(last)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert_eq!(editor(&h).history.len(), 3);

    h.send(ed(EditorAction::ClearHistory));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(editor(&h).history.is_empty());
    // nothing left to clear: no question
    h.send(ed(EditorAction::ClearHistory));
    assert!(h.ui.dialogs().is_empty());
}

#[test]
fn custom_icons_come_from_png_files_and_deleting_one_asks() {
    let (h, _) = open_standard();
    h.files.put("icons/ok.png", PNG_1X1);
    h.files.put("icons/bad.png", b"GIF89a not a png");
    edit(&h, "Shop");
    h.send(ed(EditorAction::AddCustomIcon));
    assert_eq!(
        h.answer_pick(Some("icons/bad.png")),
        aegis_platform::PickRequest::OpenIcon
    );
    assert!(editor(&h).errors.iter().any(|e| e.part == EditorPart::Icon));
    assert!(h.snapshot().icons.icons.is_empty());

    h.send(ed(EditorAction::AddCustomIcon));
    h.answer_pick(Some("icons/ok.png"));
    let snapshot = h.snapshot();
    assert_eq!(snapshot.icons.icons.len(), 1);
    let icon = snapshot.icons.icons[0].id;
    assert_eq!(editor(&h).icon, Some(aegis_ui_api::IconRef::Custom(icon)));
    h.send(ed(EditorAction::Save));
    assert_eq!(
        h.row("Shop").icon,
        Some(aegis_ui_api::IconRef::Custom(icon))
    );

    edit(&h, "Shop");
    h.send(ed(EditorAction::DeleteCustomIcon(icon)));
    assert!(h.ui.dismiss_top_dialog());
    assert_eq!(h.snapshot().icons.icons.len(), 1);
    h.send(ed(EditorAction::DeleteCustomIcon(icon)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(h.snapshot().icons.icons.is_empty());
    assert_eq!(editor(&h).icon, h.row("Shop").icon);
    assert!(!matches!(
        h.row("Shop").icon,
        Some(aegis_ui_api::IconRef::Custom(_))
    ));
}

#[test]
fn the_draft_survives_the_tray_and_is_dropped_by_a_lock() {
    let mut settings = aegis_app::Settings::default();
    settings.values.minimize_to_tray = true;
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    edit(&h, "Bank");
    h.send(ed(EditorAction::SetTitle("Half typed".into())));
    h.send(ed(EditorAction::SetPassword(secret("typed-not-saved"))));
    h.send(Action::Reveal(RevealTarget::EditorPassword));
    assert!(h.ui.revealed_text(RevealTarget::EditorPassword).is_some());

    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());
    h.event(Event::ShowMainWindow);
    let e = editor(&h);
    assert_eq!(e.title, "Half typed");
    assert!(e.password.changed);
    // the revealed value did not survive the release
    assert_eq!(h.ui.revealed_count(), 0);
    assert!(!h.sent_log().contains("typed-not-saved"));

    // locking with unsaved work asks; discarding locks and the draft is gone for good
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.top_dialog().is_some());
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert_eq!(h.ui.lifecycle(), Some(aegis_ui_api::Lifecycle::Locked));
    assert!(!h.is_open(Surface::Editor));
    h.unlock(&path, PASSWORD);
    assert!(!h.is_open(Surface::Editor));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn only_one_editor_is_open_at_a_time() {
    let (h, _) = open_standard();
    edit(&h, "Bank");
    h.ui.take_events();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Shop"))));
    assert_eq!(editor(&h).title, "Bank");
    assert!(
        h.ui.events()
            .contains(&aegis_ui_null::TransientEvent::Raised(Surface::Editor))
    );
    // actions for a missing editor are ignored
    h.send(ed(EditorAction::Cancel));
    h.send(ed(EditorAction::SetTitle("late".into())));
    assert!(!h.is_open(Surface::Editor));
}

// ---- dates carry the offset from UTC of their own day (D80/271) -------------------------------

/// 2024-03-31 01:00 UTC: the zone of these tests goes from UTC+1 to UTC+2.
const SPRING_FORWARD: i64 = 1_711_846_800;

fn civil(year: i32, month: u8, day: u8, hour: u8) -> CivilDateTime {
    CivilDateTime {
        year,
        month,
        day,
        hour,
        minute: 0,
    }
}

#[test]
fn an_expiry_date_is_stored_and_shown_with_the_offset_of_its_own_day() {
    let (h, path) = open_standard();
    // the clock is in November 2023, winter time: the offset of today is not the one of July
    h.clock.set_zone(3600, 7200, SPRING_FORWARD);

    edit(&h, "Shop");
    h.send(ed(EditorAction::SetExpiry(Some(civil(2024, 7, 15, 14)))));
    assert!(editor(&h).errors.is_empty());
    h.send(ed(EditorAction::Save));
    // what the user reads is what he typed, in the summer offset of that day
    assert_eq!(
        h.snapshot().main.unwrap().detail.unwrap().expiry.as_deref(),
        Some("2024-07-15 14:00")
    );
    edit(&h, "Shop");
    assert_eq!(editor(&h).expiry, Some(civil(2024, 7, 15, 14)));
    h.send(ed(EditorAction::Save));

    // a January date of the same year, in the winter offset
    edit(&h, "Bank");
    h.send(ed(EditorAction::SetExpiry(Some(civil(2024, 1, 15, 13)))));
    h.send(ed(EditorAction::Save));
    assert_eq!(
        h.snapshot().main.unwrap().detail.unwrap().expiry.as_deref(),
        Some("2024-01-15 13:00")
    );
    save_file(&h);

    // in the file the instants are UTC: 14:00 in July is 12:00 UTC, 13:00 in January too
    let file = read_db(&path);
    let expiry_of = |title: &str| {
        file.vault()
            .entries()
            .find(|e| e.title() == title)
            .unwrap()
            .times()
            .expiry
            .unwrap()
            .unix_seconds()
    };
    assert_eq!(expiry_of("Shop"), 1_721_044_800);
    assert_eq!(expiry_of("Bank"), 1_705_320_000);
}
