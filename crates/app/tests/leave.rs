//! Leaving with a database-settings draft that was edited (D62/181): the manual lock, the close
//! and the quit ask the same question as for the entry editor's draft.

mod common;

use std::path::{Path, PathBuf};

use aegis_app::State;
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, CryptoForm, DatabaseSettingsAction, DialogKind, EditorAction,
    Lifecycle, MainAction, SecretText, Surface,
};
use common::{Harness, PASSWORD, read_db, standard_db};

fn open_standard() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn dbs(action: DatabaseSettingsAction) -> Action {
    Action::DatabaseSettings(action)
}

fn open_db_settings(h: &Harness) {
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert!(h.is_open(Surface::DatabaseSettings));
}

fn opens_with(path: &Path, password: &str) -> bool {
    aegis_core::vault::VaultFile::open(
        path,
        aegis_core::vault::Credentials::new().with_password(password),
    )
    .is_ok()
}

fn edit_everything(h: &Harness) {
    open_db_settings(h);
    let window = h.snapshot().database_settings.unwrap();
    h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
    h.send(dbs(DatabaseSettingsAction::SetCrypto(CryptoForm {
        aes_rounds: window.crypto.aes_rounds + 1,
        ..window.crypto
    })));
    h.send(dbs(DatabaseSettingsAction::ChangePassword {
        password: SecretText::copy_of("new-password"),
        confirmation: SecretText::copy_of("new-password"),
    }));
}

type Leave = (&'static str, fn(&Harness));

fn leaves() -> [Leave; 3] {
    [
        ("lock", |h| h.send(Action::App(AppAction::Lock))),
        ("quit", |h| h.send(Action::App(AppAction::Quit))),
        // `close_minimizes` is off by default: the close button leaves
        ("close", |h| {
            h.send(Action::App(AppAction::CloseRequested(Surface::Main)))
        }),
    ]
}

fn gone(h: &Harness, name: &str) -> bool {
    match name {
        "lock" => h.ui.lifecycle() == Some(Lifecycle::Locked),
        _ => h.app(|a| a.should_quit()),
    }
}

#[test]
fn every_way_of_leaving_asks_about_an_edited_database_settings_draft() {
    for (name, leave) in leaves() {
        let (h, path) = open_standard();
        let before = std::fs::read(&path).unwrap();
        open_db_settings(&h);
        h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
        leave(&h);
        let dialog =
            h.ui.top_dialog()
                .unwrap_or_else(|| panic!("{name}: no question"));
        assert_eq!(dialog.kind, DialogKind::UnsavedChanges, "{name}");
        assert_eq!(dialog.choices.len(), 3, "{name}");
        assert_eq!(h.app(|a| a.state()), State::Unlocked, "{name}");
        // cancel keeps everything
        assert!(h.ui.dismiss_top_dialog(), "{name}");
        assert!(h.is_open(Surface::DatabaseSettings), "{name}");
        assert!(h.snapshot().database_settings.unwrap().dirty, "{name}");
        assert_eq!(h.app(|a| a.state()), State::Unlocked, "{name}");
        assert!(!h.app(|a| a.should_quit()), "{name}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{name}");
    }
}

#[test]
fn discard_and_leave_drops_the_draft_and_writes_nothing() {
    for (name, leave) in leaves() {
        let (h, path) = open_standard();
        let before = std::fs::read(&path).unwrap();
        edit_everything(&h);
        leave(&h);
        assert!(
            h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive),
            "{name}"
        );
        h.check_sync();
        assert!(gone(&h, name), "{name}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{name}");
        assert_eq!(h.app(|a| a.save_counts()), (0, 0), "{name}");
        assert!(!h.sent_log().contains("new-password"), "{name}");
    }
}

#[test]
fn save_and_leave_applies_the_whole_draft_as_apply_does_and_saves() {
    for (name, leave) in leaves() {
        let (h, path) = open_standard();
        edit_everything(&h);
        leave(&h);
        assert!(
            h.ui.answer_top_dialog_with_role(ChoiceRole::Primary),
            "{name}"
        );
        h.check_sync();
        assert!(gone(&h, name), "{name}");
        // master key and encryption included: the user explicitly asked
        let file = aegis_core::vault::VaultFile::open(
            &path,
            aegis_core::vault::Credentials::new().with_password("new-password"),
        )
        .unwrap_or_else(|_| panic!("{name}: the new password opens the file"));
        assert_eq!(file.vault().metadata().name(), Some("Renamed"), "{name}");
        assert!(
            matches!(
                file.vault().crypto_settings().kdf,
                aegis_core::vault::Kdf::AesKdf { rounds: 2 }
            ),
            "{name}"
        );
        drop(file);
        assert!(
            !opens_with(&path, PASSWORD),
            "{name}: the old password is gone"
        );
        assert!(!h.sent_log().contains("new-password"), "{name}");
    }
}

#[test]
fn save_and_leave_with_a_refused_draft_does_not_leave() {
    for (name, leave) in leaves() {
        let (h, path) = open_standard();
        let before = std::fs::read(&path).unwrap();
        open_db_settings(&h);
        let window = h.snapshot().database_settings.unwrap();
        h.send(dbs(DatabaseSettingsAction::SetCrypto(CryptoForm {
            aes_rounds: 0,
            ..window.crypto
        })));
        leave(&h);
        assert!(
            h.ui.answer_top_dialog_with_role(ChoiceRole::Primary),
            "{name}"
        );
        h.check_sync();
        assert!(!gone(&h, name), "{name}: the lock did not happen");
        assert_eq!(h.app(|a| a.state()), State::Unlocked, "{name}");
        assert!(
            h.is_open(Surface::DatabaseSettings),
            "{name}: the window stays open"
        );
        assert!(
            h.snapshot().database_settings.unwrap().error.is_some(),
            "{name}"
        );
        assert!(h.ui.dialogs().is_empty(), "{name}");
        assert_eq!(std::fs::read(&path).unwrap(), before, "{name}");
    }
}

#[test]
fn an_untouched_database_settings_window_does_not_ask() {
    let (h, _) = open_standard();
    open_db_settings(&h);
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn an_entry_draft_and_a_settings_draft_together_are_both_saved() {
    let (h, path) = open_standard();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    open_db_settings(&h);
    h.send(dbs(DatabaseSettingsAction::SetName("Renamed".into())));
    h.send(Action::App(AppAction::Lock));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Primary));
    h.check_sync();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    let file = read_db(&path);
    assert_eq!(file.vault().metadata().name(), Some("Renamed"));
    assert!(file.vault().entries().any(|e| e.title() == "Bank renamed"));
}
