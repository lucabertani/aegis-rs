//! The settings file (step 2.4): defaults on the first start, the system language, every setting
//! kept between runs, the database remembered for the next start, damaged files, a failing disk,
//! and no secret in the file.

mod common;

use std::path::Path;

use aegis_app::{AppConfig, SETTINGS_FILE_NAME, Settings, StdSettingsStore};
use aegis_core::vault::{Credentials, KeyFile, VaultFile};
use aegis_ui_api::{
    Action, AppAction, CryptoForm, DatabaseSettingsAction, DialogKind, EditorAction, KdfChoice,
    Key, KeyChord, KeyFileChoice, Language, Lifecycle, MainAction, Modifiers, NoticeKind,
    SecretText, SettingChange, SettingsAction, SettingsValues, Surface, Theme, UnlockAction,
};
use common::{
    FakeLocale, FakeSettingsStore, Harness, PASSWORD, TestDir, fast_crypto, make_db, standard_db,
};

fn set(h: &Harness, change: SettingChange) {
    if !h.is_open(Surface::Settings) {
        h.send(Action::App(AppAction::OpenSettings));
    }
    h.send(Action::Settings(SettingsAction::Set(change)));
}

fn values(h: &Harness) -> SettingsValues {
    h.app(|a| a.settings().values)
}

fn chord(ctrl: bool, alt: bool, key: Key) -> KeyChord {
    KeyChord {
        modifiers: Modifiers {
            ctrl,
            alt,
            shift: false,
            logo: false,
        },
        key,
    }
}

/// A second app started on the settings the first one wrote.
fn restart(store: &FakeSettingsStore, locale: FakeLocale) -> Harness {
    let h = Harness::with_parts(AppConfig::default(), store.clone(), locale);
    h.start();
    h
}

fn unlock_screen(h: &Harness) -> (String, Option<String>) {
    let screen = h.snapshot().unlock.expect("the unlock screen");
    (screen.database_path, screen.key_file_path)
}

fn unsaved(h: &Harness) -> bool {
    h.snapshot().main.expect("main").header.unsaved
}

// ---- first start ---------------------------------------------------------------------------

#[test]
fn the_first_start_has_the_defaults_and_writes_nothing() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let expected = Settings::default().values;
    assert_eq!(values(&h), expected);
    assert!(!expected.save_automatically, "D60/152: off by default");
    assert_eq!(h.snapshot().appearance.language, Language::English);
    // opening a window and reading the settings does not write anything
    h.send(Action::App(AppAction::OpenSettings));
    assert!(h.snapshot().settings.unwrap().values == expected);
    assert!(!store.exists());
    assert_eq!(store.attempts(), 0);
    assert_eq!(unlock_screen(&h), (String::new(), None));
}

#[test]
fn the_first_start_follows_the_language_of_the_system() {
    for (tag, expected) in [
        (Some("it-IT"), Language::Italian),
        (Some("it"), Language::Italian),
        (Some("en-US"), Language::English),
        (Some("de-DE"), Language::English),
        (Some("fr_FR"), Language::English),
        (None, Language::English),
    ] {
        let locale = tag.map_or_else(FakeLocale::default, FakeLocale::tag);
        let h = Harness::with_parts(AppConfig::default(), FakeSettingsStore::default(), locale);
        h.start();
        assert_eq!(values(&h).language, expected, "{tag:?}");
        let snapshot = h.snapshot();
        assert_eq!(snapshot.appearance.language, expected, "{tag:?}");
        assert_eq!(snapshot.catalog.language(), expected, "{tag:?}");
    }
}

#[test]
fn a_language_the_user_chose_is_saved_and_wins_over_the_system() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(
        AppConfig::default(),
        store.clone(),
        FakeLocale::tag("it-IT"),
    );
    h.start();
    assert_eq!(values(&h).language, Language::Italian);
    // another setting changes first: the system language is not pinned by that
    set(&h, SettingChange::Theme(Theme::Light));
    assert!(store.value("language").is_none(), "{:?}", store.text());
    // the system language is still followed on the next start
    let again = restart(&store, FakeLocale::tag("en-GB"));
    assert_eq!(values(&again).language, Language::English);
    // the user picks English on an Italian system: saved
    set(&h, SettingChange::Language(Language::English));
    assert_eq!(store.value("language").as_deref(), Some("en"));
    let later = restart(&store, FakeLocale::tag("it-IT"));
    assert_eq!(
        values(&later).language,
        Language::English,
        "the choice wins"
    );
    assert_eq!(later.snapshot().catalog.language(), Language::English);
    assert_eq!(values(&later).theme, Theme::Light);
}

// ---- every setting is kept -------------------------------------------------------------------

#[test]
fn every_setting_round_trips_through_save_and_load() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let shortcut = chord(true, true, Key::Char('+'));
    for change in [
        SettingChange::StartAtLogin(true),
        SettingChange::StartMinimized(true),
        SettingChange::CloseMinimizes(true),
        SettingChange::MinimizeToTray(true),
        SettingChange::GlobalShortcut(shortcut),
        SettingChange::AutoLockMinutes(999),
        SettingChange::ClipboardClearSeconds(5),
        SettingChange::Language(Language::Italian),
        SettingChange::Theme(Theme::Light),
        SettingChange::SaveAutomatically(true),
    ] {
        set(&h, change);
    }
    let expected = SettingsValues {
        start_at_login: true,
        start_minimized: true,
        close_minimizes: true,
        minimize_to_tray: true,
        global_shortcut: shortcut,
        auto_lock_minutes: 999,
        clipboard_clear_seconds: 5,
        language: Language::Italian,
        theme: Theme::Light,
        save_automatically: true,
        key_custody: false,
        hello_unlock: true,
    };
    assert_eq!(values(&h), expected);
    let text = store.text().expect("the file was written");
    assert!(
        text.contains("global_shortcut = ctrl+alt+char:2b\n"),
        "{text}"
    );

    // the system still has "start with Windows" on (D68/211: at the start the app follows it)
    let again = Harness::with_autostart_answer(store.clone(), Some(true));
    assert_eq!(values(&again), expected);
    // the platform layer is told nothing at start: the values are simply there
    assert!(again.app(|a| a.take_changed_settings()).is_empty());
    // start minimized was honoured: no window is built until asked
    again.start();
    assert!(!again.app(|a| a.is_shown()));
    assert!(again.ui.snapshot().is_none());
}

#[test]
fn the_values_of_the_window_come_from_the_file_and_the_limits_are_inclusive() {
    let store = FakeSettingsStore::with_text(
        "format_version = 1\nauto_lock_minutes = 1\nclipboard_clear_seconds = 999\nsave_automatically = true\n",
    );
    let h = restart(&store, FakeLocale::default());
    h.send(Action::App(AppAction::OpenSettings));
    let window = *h.snapshot().settings.unwrap();
    assert_eq!(window.values.auto_lock_minutes, 1);
    assert_eq!(window.values.clipboard_clear_seconds, 999);
    assert!(window.values.save_automatically);
}

#[test]
fn many_changes_before_the_pump_make_one_write_and_a_refused_change_none() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    h.send(Action::App(AppAction::OpenSettings));
    h.app(|app| {
        for change in [
            SettingChange::Theme(Theme::Light),
            SettingChange::AutoLockMinutes(30),
            SettingChange::StartAtLogin(true),
        ] {
            app.handle(Action::Settings(SettingsAction::Set(change)));
        }
        assert_eq!(store.attempts(), 0, "nothing is written before the pump");
        app.pump();
        assert_eq!(store.attempts(), 1);
        app.pump();
        assert_eq!(store.attempts(), 1, "and nothing more is pending");
        let changes = app.take_changed_settings();
        assert_eq!(changes.len(), 3, "the platform layer is told as before");
    });
    set(&h, SettingChange::AutoLockMinutes(0));
    set(&h, SettingChange::ClipboardClearSeconds(4));
    set(
        &h,
        SettingChange::GlobalShortcut(chord(false, false, Key::Char('a'))),
    );
    assert_eq!(store.attempts(), 1, "a refused change writes nothing");
    assert_eq!(store.value("auto_lock_minutes").as_deref(), Some("30"));
}

#[test]
fn shortcuts_with_odd_keys_survive_a_restart() {
    for shortcut in [
        chord(true, false, Key::Char('=')),
        chord(true, false, Key::Char('#')),
        chord(false, true, Key::Char('è')),
        chord(true, false, Key::Char(' ')),
        chord(true, true, Key::F(12)),
        chord(true, false, Key::PageDown),
    ] {
        let store = FakeSettingsStore::default();
        let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
        h.start();
        set(&h, SettingChange::GlobalShortcut(shortcut));
        assert_eq!(values(&h).global_shortcut, shortcut);
        let again = restart(&store, FakeLocale::default());
        assert_eq!(
            values(&again).global_shortcut,
            shortcut,
            "{:?}",
            store.text()
        );
    }
}

// ---- the save-automatically setting ------------------------------------------------------------

fn open_standard(store: &FakeSettingsStore) -> Harness {
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn delete(h: &Harness, title: &str) {
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry(title))));
}

#[test]
fn without_the_setting_changes_wait_and_with_it_every_change_is_saved_at_once() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    delete(&h, "Bank");
    assert!(unsaved(&h));
    assert_eq!(h.app(|a| a.save_counts()), (0, 0), "off by default");

    // turning it on saves what is already waiting (D63/185) ...
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    assert!(!unsaved(&h));
    // ... and the next change is saved as well
    delete(&h, "Shop");
    assert_eq!(h.app(|a| a.save_counts()), (2, 2));
    assert!(!unsaved(&h));
    assert_eq!(store.value("save_automatically").as_deref(), Some("true"));

    // turning it off stops it at once
    set(&h, SettingChange::SaveAutomatically(false));
}

#[test]
fn turning_it_on_with_nothing_unsaved_saves_nothing_and_neither_does_turning_it_off_or_on_again() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (0, 0), "nothing was unsaved");
    // off: changes wait, and turning it off saves nothing
    set(&h, SettingChange::SaveAutomatically(false));
    delete(&h, "Bank");
    assert!(unsaved(&h));
    // on again: saved at once (once)
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    // on while already on: nothing
    delete(&h, "Shop");
    assert_eq!(h.app(|a| a.save_counts()), (2, 2));
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (2, 2));
}

#[test]
fn setting_it_off_with_unsaved_changes_and_on_while_already_on_do_not_save() {
    let store = FakeSettingsStore::with_text(
        "save_automatically = true
",
    );
    let h = open_standard(&store);
    // already on: delete saves at once; then off, a change waits
    set(&h, SettingChange::SaveAutomatically(false));
    delete(&h, "Bank");
    assert!(unsaved(&h));
    set(&h, SettingChange::SaveAutomatically(false));
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
    assert!(unsaved(&h));
}

#[test]
fn turning_it_on_does_not_apply_a_draft_and_does_nothing_when_locked() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    // an editor draft is not a change until applied
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
    assert!(!unsaved(&h));
    h.send(Action::Editor(EditorAction::Cancel));
    set(&h, SettingChange::SaveAutomatically(false));

    // a database-settings draft is not a change either
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    h.send(Action::DatabaseSettings(DatabaseSettingsAction::SetName(
        "Draft".into(),
    )));
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
    assert!(!unsaved(&h));

    // locked app: no database, no save, no panic
    let locked = Harness::with_parts(
        AppConfig::default(),
        FakeSettingsStore::default(),
        FakeLocale::default(),
    );
    locked.start();
    set(&locked, SettingChange::SaveAutomatically(true));
    assert_eq!(locked.app(|a| a.save_counts()), (0, 0));
}

#[test]
fn turning_it_on_goes_through_the_ordinary_save_queue_read_only_and_changed_on_disk() {
    // a read-only file: the usual explanation, nothing written
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let path = h.dir.join("std.kdbx");
    delete(&h, "Bank");
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(
        h.ui.top_dialog().map(|d| d.kind),
        Some(DialogKind::ReadOnlyFile)
    );
    assert_eq!(h.app(|a| a.save_counts()), (0, 0));
    assert!(unsaved(&h));
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    permissions.set_readonly(false);
    std::fs::set_permissions(&path, permissions).unwrap();

    // a file changed on disk: the usual question, no forced overwrite
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let path = h.dir.join("std.kdbx");
    delete(&h, "Bank");
    common::change_on_disk(&path, |vault| {
        let root = vault.root().id();
        vault
            .create_entry(
                root,
                &aegis_core::vault::EntryFields::new().title("External"),
            )
            .unwrap();
    });
    set(&h, SettingChange::SaveAutomatically(true));
    assert_eq!(
        h.ui.top_dialog().map(|d| d.kind),
        Some(DialogKind::FileChangedOnDisk)
    );
    assert_eq!(h.app(|a| a.save_counts()), (1, 0));
    assert!(unsaved(&h));
}

#[test]
fn the_setting_off_again_stops_the_automatic_saves() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    set(&h, SettingChange::SaveAutomatically(true));
    delete(&h, "Bank");
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    set(&h, SettingChange::SaveAutomatically(false));
    delete(&h, "Shop");
    assert!(unsaved(&h));
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
    // and it is kept for the next start
    let again = restart(&store, FakeLocale::default());
    assert!(!values(&again).save_automatically);
}

#[test]
fn the_setting_kept_in_the_file_is_in_force_at_the_next_start() {
    let store = FakeSettingsStore::with_text("save_automatically = true\n");
    let h = open_standard(&store);
    delete(&h, "Bank");
    assert_eq!(h.app(|a| a.save_counts()), (1, 1));
}

// ---- the database remembered ---------------------------------------------------------------------

#[test]
fn the_database_opened_is_remembered_and_proposed_at_the_next_start() {
    let store = FakeSettingsStore::default();
    let h = open_standard(&store);
    let path = h.dir.join("std.kdbx").display().to_string();
    assert_eq!(
        store.value("last_database"),
        Some(format!("\"{}\"", path.replace('\\', "\\\\")))
    );
    assert!(store.value("last_key_file").is_none());
    let again = restart(&store, FakeLocale::default());
    assert_eq!(unlock_screen(&again), (path, None));
    assert_eq!(again.ui.lifecycle(), Some(Lifecycle::Locked));
}

#[test]
fn a_key_file_is_remembered_with_its_database_and_dropped_when_the_next_one_has_none() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let key_path = h.dir.join("my.key");
    KeyFile::generate().unwrap().write_new(&key_path).unwrap();
    let keyed = h.dir.join("keyed.kdbx");
    VaultFile::create(
        &keyed,
        "Keyed",
        Credentials::new()
            .with_password(PASSWORD)
            .with_key_file_path(&key_path)
            .unwrap(),
        &fast_crypto(),
        &aegis_core::vault::CreateOptions::new(),
    )
    .unwrap();
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        keyed.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        key_path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(PASSWORD)),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    let again = restart(&store, FakeLocale::default());
    assert_eq!(
        unlock_screen(&again),
        (
            keyed.display().to_string(),
            Some(key_path.display().to_string())
        )
    );

    // another database, no key file: the old key file is no longer proposed (question 186)
    let (plain, _) = standard_db(&h.dir, "plain.kdbx");
    h.send(Action::App(AppAction::Lock));
    h.send(Action::Unlock(UnlockAction::ClearKeyFile));
    h.unlock(&plain, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    let third = restart(&store, FakeLocale::default());
    assert_eq!(unlock_screen(&third), (plain.display().to_string(), None));
}

#[test]
fn a_failed_open_remembers_nothing_and_keeps_what_was_remembered() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let (good, _) = standard_db(&h.dir, "good.kdbx");
    let (other, _) = standard_db(&h.dir, "other.kdbx");

    // nothing remembered yet: a wrong password, a missing file and a missing key file leave no file
    h.unlock(&good, "wrong password");
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    h.unlock(&h.dir.join("absent.kdbx"), PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(!store.exists(), "{:?}", store.text());

    // a database is remembered; a later failure does not change it
    h.unlock(&good, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    let remembered = store.text().unwrap();
    h.send(Action::App(AppAction::Lock));
    h.unlock(&other, "wrong password");
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(store.text().unwrap(), remembered);
    let again = restart(&store, FakeLocale::default());
    assert_eq!(unlock_screen(&again).0, good.display().to_string());
}

#[test]
fn a_new_database_becomes_the_remembered_one() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let target = h.dir.join("brand new.kdbx");
    let key_target = h.dir.join("brand new.key");
    h.send(Action::Unlock(UnlockAction::StartCreate));
    let form = h.snapshot().unlock.unwrap().create.unwrap();
    h.send(Action::Unlock(UnlockAction::CreateSetCrypto(CryptoForm {
        kdf: KdfChoice::AesKdf,
        aes_rounds: 1,
        ..form.crypto
    })));
    h.send(Action::Unlock(UnlockAction::CreateSetPath(
        target.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSetKeyFile(
        KeyFileChoice::Generate(key_target.display().to_string()),
    )));
    h.send(Action::Unlock(UnlockAction::CreateSubmit {
        password: Some(SecretText::copy_of("created-secret")),
        confirmation: Some(SecretText::copy_of("created-secret")),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    let again = restart(&store, FakeLocale::default());
    assert_eq!(
        unlock_screen(&again),
        (
            target.display().to_string(),
            Some(key_target.display().to_string())
        )
    );
    assert!(!store.text().unwrap().contains("created-secret"));
}

#[test]
fn a_path_given_by_the_caller_wins_over_the_remembered_one() {
    let store = FakeSettingsStore::with_text(
        "last_database = \"D:\\\\old.kdbx\"\nlast_key_file = \"D:\\\\old.key\"\n",
    );
    let config = AppConfig {
        initial_database: Some("E:\\given.kdbx".into()),
        ..AppConfig::default()
    };
    let h = Harness::with_parts(config, store, FakeLocale::default());
    h.start();
    assert_eq!(unlock_screen(&h), ("E:\\given.kdbx".to_owned(), None));
}

#[test]
fn paths_with_spaces_equals_hash_non_ascii_and_backslashes_come_back_exactly() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let path = make_db(&h.dir, "my db #1 = caffè ü.kdbx", PASSWORD, |_| {});
    h.unlock(&path, PASSWORD);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    let again = restart(&store, FakeLocale::default());
    assert_eq!(unlock_screen(&again).0, path.display().to_string());

    // a path that no file system would give back to us, written by hand into the file
    let nasty = r#"\\server\share\dir with "quotes", = # ; é 日本\end\"#;
    let seeded = FakeSettingsStore::with_text(&format!(
        "last_database = \"{}\"\n",
        nasty.replace('\\', "\\\\").replace('"', "\\\"")
    ));
    let third = restart(&seeded, FakeLocale::default());
    assert_eq!(unlock_screen(&third).0, nasty);
    // saving again keeps it as it was
    set(&third, SettingChange::Theme(Theme::Light));
    let fourth = restart(&seeded, FakeLocale::default());
    assert_eq!(unlock_screen(&fourth).0, nasty);
}

// ---- damaged and foreign files ---------------------------------------------------------------------

#[test]
fn a_damaged_file_never_stops_the_start_and_valid_lines_are_kept() {
    let store = FakeSettingsStore::with_text(
        "# comment\nformat_version = 1\ntheme = light\nauto_lock_minutes = 5000\nclipboard_clear_seconds = soon\n\
         global_shortcut = a\nstart_minimized = yes\nthis line has no equals sign\nclose_minimizes = true\n\
         last_database = \"unterminated\n",
    );
    let h = restart(&store, FakeLocale::default());
    let v = values(&h);
    assert_eq!(v.theme, Theme::Light);
    assert!(v.close_minimizes);
    assert_eq!(v.auto_lock_minutes, 15);
    assert_eq!(v.clipboard_clear_seconds, 15);
    assert_eq!(v.global_shortcut, aegis_app::default_shortcut());
    assert!(!v.start_minimized);
    assert_eq!(unlock_screen(&h), (String::new(), None));
    assert_eq!(store.attempts(), 0, "reading never writes");
    // the next change rewrites a clean file that keeps the valid values
    set(&h, SettingChange::StartAtLogin(true));
    let text = store.text().unwrap();
    assert!(
        text.contains("theme = light\n") && text.contains("close_minimizes = true\n"),
        "{text}"
    );
    assert!(text.contains("auto_lock_minutes = 15\n"), "{text}");
    assert!(
        !text.contains("this line") && !text.contains("unterminated"),
        "{text}"
    );
}

#[test]
fn binary_garbage_and_an_unreadable_file_give_the_defaults() {
    for bytes in [
        &b"\xff\xfe\x00\x01\x02"[..],
        b"\0\0\0",
        b"\x1b[31m=\xff=\n=\n",
    ] {
        let store = FakeSettingsStore::default();
        store.set_bytes(bytes);
        let h = restart(&store, FakeLocale::default());
        assert_eq!(values(&h), Settings::default().values);
    }
    let store = FakeSettingsStore::with_text("theme = light\n");
    store.set_unreadable(true);
    let h = restart(&store, FakeLocale::default());
    assert_eq!(
        values(&h),
        Settings::default().values,
        "unreadable: the defaults"
    );
    // the app works and a change is written
    set(&h, SettingChange::Theme(Theme::Light));
    assert_eq!(store.value("theme").as_deref(), Some("light"));
}

#[test]
fn unknown_keys_and_a_newer_version_are_kept_when_the_file_is_rewritten() {
    let store = FakeSettingsStore::with_text(
        "format_version = 3\nfuture_setting = \"a value\"\ntheme = light\nanother.key = 42\n",
    );
    let h = restart(&store, FakeLocale::default());
    set(&h, SettingChange::StartAtLogin(true));
    let text = store.text().unwrap();
    assert!(text.contains("format_version = 3\n"), "{text}");
    assert!(text.contains("future_setting = \"a value\"\n"), "{text}");
    assert!(text.contains("another.key = 42\n"), "{text}");
    assert!(
        text.contains("theme = light\n") && text.contains("start_at_login = true\n"),
        "{text}"
    );
}

// ---- a failing disk --------------------------------------------------------------------------------

#[test]
fn a_failed_write_is_reported_the_setting_still_applies_and_the_next_change_tries_again() {
    let store = FakeSettingsStore::default();
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    set(&h, SettingChange::StartAtLogin(true));
    let before = store.text().unwrap();

    store.set_failing(true);
    set(&h, SettingChange::Theme(Theme::Light));
    let notice = h.ui.notice().expect("a notice");
    assert_eq!(notice.kind, NoticeKind::Warning);
    assert!(notice.text.contains("disk full"), "{}", notice.text);
    assert_eq!(
        values(&h).theme,
        Theme::Light,
        "the setting applies in memory"
    );
    assert_eq!(h.snapshot().appearance.theme, Theme::Light);
    assert_eq!(store.text().unwrap(), before, "the old file is intact");
    assert_eq!(store.attempts(), 2, "one attempt per change, no loop");
    h.advance(30);
    assert_eq!(store.attempts(), 2);

    store.set_failing(false);
    set(&h, SettingChange::AutoLockMinutes(20));
    let text = store.text().unwrap();
    assert!(
        text.contains("theme = light\n") && text.contains("auto_lock_minutes = 20\n"),
        "{text}"
    );
    assert!(text.contains("start_at_login = true\n"), "{text}");
}

#[test]
fn a_failed_write_when_a_database_opens_does_not_stop_the_unlock() {
    let store = FakeSettingsStore::default();
    store.set_failing(true);
    let h = open_standard(&store);
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.notice().map(|n| n.kind), Some(NoticeKind::Warning));
    assert!(!store.exists());
    delete(&h, "Bank");
    assert!(unsaved(&h));
}

#[test]
fn the_real_store_creates_its_folder_on_the_first_save_and_a_failed_write_leaves_the_old_file() {
    let scratch = TestDir::new();
    let folder = scratch.join("appdata").join("Aegis");
    let config = AppConfig::default;
    let h = Harness::with_store(config(), Box::new(StdSettingsStore::new(&folder)));
    h.start();
    assert!(
        !folder.exists(),
        "nothing is created before something is saved"
    );
    set(&h, SettingChange::Theme(Theme::Light));
    let file = folder.join(SETTINGS_FILE_NAME);
    let written = std::fs::read_to_string(&file).expect("the file exists");
    assert!(written.contains("theme = light\n"), "{written}");

    // a second app reads it
    let h2 = Harness::with_store(config(), Box::new(StdSettingsStore::new(&folder)));
    assert_eq!(values(&h2).theme, Theme::Light);

    // the temporary name is taken by a folder: the write fails, the old file stays
    std::fs::create_dir(folder.join(format!("{SETTINGS_FILE_NAME}.tmp"))).unwrap();
    h.send(Action::Settings(SettingsAction::Set(SettingChange::Theme(
        Theme::Dark,
    ))));
    assert_eq!(h.ui.notice().map(|n| n.kind), Some(NoticeKind::Warning));
    assert_eq!(values(&h).theme, Theme::Dark);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), written);
    assert_no_stray_files(
        &folder,
        &[SETTINGS_FILE_NAME, &format!("{SETTINGS_FILE_NAME}.tmp")],
    );
}

fn assert_no_stray_files(folder: &Path, allowed: &[&str]) {
    for entry in std::fs::read_dir(folder).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(allowed.contains(&name.as_str()), "stray file {name}");
    }
}

// ---- no secret -------------------------------------------------------------------------------------

#[test]
fn the_file_never_holds_a_password_or_key_material() {
    no_secret_in_the_settings_files(FakeSettingsStore::default(), false);
    // a damaged file at the start: the `.bad` copy holds no secret either
    no_secret_in_the_settings_files(
        FakeSettingsStore::with_text("theme = light\nthis line is damaged\n"),
        true,
    );
}

fn no_secret_in_the_settings_files(store: FakeSettingsStore, expect_bad: bool) {
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    let key_path = h.dir.join("secret.key");
    KeyFile::generate().unwrap().write_new(&key_path).unwrap();
    let key_text = std::fs::read_to_string(&key_path).unwrap();
    let data_text = key_text
        .split("<Data")
        .nth(1)
        .and_then(|rest| rest.split_once('>'))
        .and_then(|(_, rest)| rest.split("</Data>").next())
        .expect("the key file has a Data element");
    // the key as the file writes it (groups of 8 hex digits) and as one string
    let groups: Vec<&str> = data_text.split_whitespace().collect();
    let data = groups.concat();
    assert!(groups.len() >= 4 && data.len() >= 32, "{key_text}");
    let password = "correct horse battery staple 9!";
    let db = h.dir.join("keyed.kdbx");
    VaultFile::create(
        &db,
        "Keyed",
        Credentials::new()
            .with_password(password)
            .with_key_file_path(&key_path)
            .unwrap(),
        &fast_crypto(),
        &aegis_core::vault::CreateOptions::new(),
    )
    .unwrap();
    // a wrong password first, then the right one, with the key file
    h.send(Action::Unlock(UnlockAction::SetKeyFilePath(
        key_path.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::SetDatabasePath(
        db.display().to_string(),
    )));
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of("a wrong password 123")),
    }));
    h.run_jobs();
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(password)),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    set(&h, SettingChange::Theme(Theme::Light));
    h.send(Action::App(AppAction::Lock));

    let text = store.text().expect("the file exists");
    assert!(text.contains("last_key_file"), "{text}");
    assert!(text.contains("last_database"), "{text}");
    assert_eq!(store.bad_bytes().is_some(), expect_bad);
    let bad = store
        .bad_bytes()
        .map(|b| String::from_utf8(b).expect("UTF-8"));
    for text in std::iter::once(&text).chain(bad.as_ref()) {
        for secret in [password, "a wrong password 123", data.as_str()] {
            assert!(
                !text.contains(secret),
                "a secret is in the settings file: {text}"
            );
        }
        // the key file's own text is not there either, nor any long run of it
        assert!(
            !text.contains("<KeyFile>") && !text.contains("<Key>"),
            "{text}"
        );
        for group in &groups {
            assert!(!text.contains(group), "{text}");
        }
    }
}

// ---- the damaged file is kept as .bad (D63/187) ----------------------------------------------------

const DAMAGED: &[u8] = b"# my comment\ntheme = light\nauto_lock_minutes = 5000\n";

fn started(store: &FakeSettingsStore) -> Harness {
    restart(store, FakeLocale::default())
}

#[test]
fn a_damaged_file_is_kept_byte_for_byte_before_the_first_save_overwrites_it() {
    let damaged_files: [&[u8]; 6] = [
        DAMAGED,
        b"theme = light\nno equals sign\n",
        b"theme = light\n= no key\n",
        b"theme = light\nauto_lock_minutes = soon\n",
        b"theme = light\nauto_lock_minutes = \xff\xfe\n\x00\x01",
        b"format_version = zero\n",
    ];
    for original in damaged_files {
        let store = FakeSettingsStore::default();
        store.set_bytes(original);
        let h = started(&store);
        assert_eq!(store.keeps(), 0, "reading copies nothing");
        assert!(store.bad_bytes().is_none());
        set(&h, SettingChange::StartAtLogin(true));
        assert_eq!(store.bad_bytes().as_deref(), Some(original), "{original:?}");
        assert_eq!(
            store.saves_at_keep(),
            Some(0),
            "the copy comes before the first write"
        );
        assert_ne!(
            store.bytes().as_deref(),
            Some(original),
            "the file was rewritten"
        );
        // once per run
        set(&h, SettingChange::Theme(Theme::Dark));
        set(&h, SettingChange::StartAtLogin(false));
        assert_eq!(store.keeps(), 1);
        assert_eq!(
            store.bad_bytes().as_deref(),
            Some(original),
            "still the original"
        );
    }
}

#[test]
fn an_unreadable_file_is_kept_and_a_file_over_the_limit_too() {
    let store = FakeSettingsStore::with_text("theme = light\n");
    store.set_unreadable(true);
    let h = started(&store);
    set(&h, SettingChange::Theme(Theme::Light));
    assert_eq!(store.keeps(), 1, "the file exists but could not be read");
    assert_eq!(store.bad_bytes().as_deref(), Some(&b"theme = light\n"[..]));

    // the real store reads a file over the limit as an error, and keeps it
    let scratch = TestDir::new();
    let folder = scratch.join("Aegis");
    std::fs::create_dir_all(&folder).unwrap();
    let big = vec![b'a'; usize::try_from(aegis_app::MAX_SETTINGS_FILE_BYTES).unwrap() + 10];
    std::fs::write(folder.join(SETTINGS_FILE_NAME), &big).unwrap();
    let h = Harness::with_store(
        AppConfig::default(),
        Box::new(StdSettingsStore::new(&folder)),
    );
    h.start();
    set(&h, SettingChange::Theme(Theme::Light));
    assert_eq!(std::fs::read(folder.join(bad_name())).unwrap(), big);
    assert!(
        std::fs::read_to_string(folder.join(SETTINGS_FILE_NAME))
            .unwrap()
            .contains("theme = light")
    );
}

fn bad_name() -> &'static str {
    aegis_app::SETTINGS_BAD_FILE_NAME
}

#[test]
fn clean_files_unknown_keys_newer_versions_and_a_missing_file_never_make_a_bad_copy() {
    let clean: [&[u8]; 5] = [
        b"",
        b"# only a comment\n\n",
        b"format_version = 1\ntheme = light\nauto_lock_minutes = 999\n",
        b"format_version = 9\nfuture_key = \"x\"\ntheme = dark\n",
        b"\xef\xbb\xbftheme = light\r\nlast_database = \"D:\\\\a b.kdbx\"\r\n",
    ];
    for original in clean {
        let store = FakeSettingsStore::default();
        store.set_bytes(original);
        let h = started(&store);
        set(&h, SettingChange::StartAtLogin(true));
        assert_eq!(store.keeps(), 0, "{original:?}");
        assert!(store.bad_bytes().is_none(), "{original:?}");
    }
    let store = FakeSettingsStore::default();
    let h = started(&store);
    set(&h, SettingChange::StartAtLogin(true));
    assert_eq!(store.keeps(), 0);
    assert!(store.bad_bytes().is_none());
}

#[test]
fn without_a_save_the_damaged_file_stays_untouched_and_nothing_is_copied() {
    let store = FakeSettingsStore::default();
    store.set_bytes(DAMAGED);
    let h = started(&store);
    h.send(Action::App(AppAction::OpenSettings));
    h.advance(30);
    assert_eq!(store.keeps(), 0);
    assert_eq!(store.attempts(), 0);
    assert!(store.bad_bytes().is_none());
    assert_eq!(store.bytes().as_deref(), Some(DAMAGED));
}

#[test]
fn if_the_copy_fails_the_settings_are_still_saved_and_the_copy_is_not_retried() {
    let store = FakeSettingsStore::default();
    store.set_bytes(DAMAGED);
    store.set_failing_keep(true);
    let h = started(&store);
    set(&h, SettingChange::Theme(Theme::Dark));
    assert_eq!(store.keeps(), 1);
    assert!(store.bad_bytes().is_none());
    assert_eq!(
        store.value("theme").as_deref(),
        Some("dark"),
        "the settings are saved"
    );
    assert_eq!(
        h.ui.notice()
            .map(|n| n.kind)
            .filter(|k| *k == NoticeKind::Warning),
        None
    );
    store.set_failing_keep(false);
    set(&h, SettingChange::StartAtLogin(true));
    assert_eq!(store.keeps(), 1, "at most once per run");
}

#[test]
fn a_failed_settings_write_after_the_copy_leaves_the_original_and_the_copy() {
    let store = FakeSettingsStore::default();
    store.set_bytes(DAMAGED);
    store.set_failing(true);
    let h = started(&store);
    set(&h, SettingChange::Theme(Theme::Dark));
    assert_eq!(store.bad_bytes().as_deref(), Some(DAMAGED));
    assert_eq!(
        store.bytes().as_deref(),
        Some(DAMAGED),
        "the settings file is untouched"
    );
    assert_eq!(h.ui.notice().map(|n| n.kind), Some(NoticeKind::Warning));
}

#[test]
fn a_second_damaged_start_replaces_the_older_bad_copy() {
    let store = FakeSettingsStore::default();
    store.set_bytes(DAMAGED);
    store.set_bad(b"an older copy");
    let h = started(&store);
    set(&h, SettingChange::Theme(Theme::Dark));
    assert_eq!(store.bad_bytes().as_deref(), Some(DAMAGED));
    // a later start on the clean file leaves the copy alone
    let again = started(&store);
    set(&again, SettingChange::Theme(Theme::Light));
    assert_eq!(store.bad_bytes().as_deref(), Some(DAMAGED));
}

#[test]
fn the_real_store_keeps_the_copy_in_its_folder_and_replaces_an_older_one() {
    let scratch = TestDir::new();
    let folder = scratch.join("Aegis");
    std::fs::create_dir_all(&folder).unwrap();
    let file = folder.join(SETTINGS_FILE_NAME);
    let bad = folder.join(bad_name());
    let mut original = DAMAGED.to_vec();
    original.extend_from_slice(b"\xff\xfe\r\n\x00");
    std::fs::write(&file, &original).unwrap();
    std::fs::write(&bad, b"older").unwrap();

    let h = Harness::with_store(
        AppConfig::default(),
        Box::new(StdSettingsStore::new(&folder)),
    );
    h.start();
    assert_eq!(
        std::fs::read(&file).unwrap(),
        original,
        "reading changes nothing"
    );
    assert_eq!(std::fs::read(&bad).unwrap(), b"older");
    set(&h, SettingChange::Theme(Theme::Light));
    assert_eq!(std::fs::read(&bad).unwrap(), original, "byte for byte");
    let written = std::fs::read_to_string(&file).unwrap();
    assert!(written.contains("theme = light"), "{written}");
    assert_no_stray_files(&folder, &[SETTINGS_FILE_NAME, bad_name()]);

    // the rewritten file is clean: a new start and a save make no new copy
    std::fs::write(&bad, b"marker").unwrap();
    let h2 = Harness::with_store(
        AppConfig::default(),
        Box::new(StdSettingsStore::new(&folder)),
    );
    h2.start();
    set(&h2, SettingChange::Theme(Theme::Dark));
    assert_eq!(std::fs::read(&bad).unwrap(), b"marker");
}

#[test]
fn if_the_real_copy_fails_the_settings_file_is_still_written() {
    let scratch = TestDir::new();
    let folder = scratch.join("Aegis");
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join(SETTINGS_FILE_NAME), DAMAGED).unwrap();
    // the `.bad` name is taken by a folder: the copy cannot replace it
    std::fs::create_dir(folder.join(bad_name())).unwrap();
    let h = Harness::with_store(
        AppConfig::default(),
        Box::new(StdSettingsStore::new(&folder)),
    );
    h.start();
    set(&h, SettingChange::Theme(Theme::Light));
    let written = std::fs::read_to_string(folder.join(SETTINGS_FILE_NAME)).unwrap();
    assert!(written.contains("theme = light"), "{written}");
    assert!(folder.join(bad_name()).is_dir());
    assert_no_stray_files(&folder, &[SETTINGS_FILE_NAME, bad_name()]);
}
