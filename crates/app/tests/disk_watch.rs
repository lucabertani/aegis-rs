//! The file changed on disk while the database is unlocked (D7, step 2.7): the app notices it by
//! itself (timer on the simulated clock, or a hint from a platform watcher), reloads when
//! nothing is unsaved, asks when something is, and never reacts to its own save.

mod common;

use std::path::{Path, PathBuf};

use aegis_app::Event;
use aegis_core::vault::EntryFields;
use aegis_ui_api::{
    Action, AppAction, ChoiceRole, DialogKind, EditorAction, GroupId, Lifecycle, MainAction,
    NoticeKind, Surface,
};
use common::{Harness, change_on_disk, read_db, standard_db};

/// The poll interval of the app, in seconds (`POLL_INTERVAL_MS` in `watch.rs`).
const POLL: u64 = 5;

fn open_standard() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn external_entry(path: &Path, title: &str) {
    let title = title.to_owned();
    change_on_disk(path, move |vault| {
        let root = vault.root().id();
        vault
            .create_entry(root, &EntryFields::new().title(&title))
            .unwrap();
    });
}

fn delete(h: &Harness, title: &str) {
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry(title))));
}

fn unsaved(h: &Harness) -> bool {
    h.snapshot().main.expect("main").header.unsaved
}

fn group(h: &Harness, name: &str) -> GroupId {
    h.snapshot()
        .main
        .expect("main")
        .groups
        .nodes
        .iter()
        .find(|node| node.name == name)
        .unwrap_or_else(|| panic!("no group {name}"))
        .id
}

fn notice_text(h: &Harness) -> String {
    h.ui.notice().map(|n| n.text).unwrap_or_default()
}

fn dialog_count(h: &Harness) -> usize {
    h.ui.dialogs().len()
}

#[test]
fn nothing_happens_while_the_file_is_as_it_was_read() {
    let (h, _) = open_standard();
    let before = h.sent_log().len();
    for _ in 0..20 {
        h.advance(POLL);
    }
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(dialog_count(&h), 0);
    assert!(h.ui.notice().is_none(), "no notice for a quiet poll");
    assert_eq!(h.sent_log().len(), before, "nothing was sent");
}

#[test]
fn a_change_with_nothing_unsaved_is_reloaded_in_the_background_and_the_place_is_kept() {
    let (h, path) = open_standard();
    // the user is looking at the Mail group, an entry selected, the tree expanded
    let mail = group(&h, "Mail");
    h.send(Action::Main(MainAction::SelectGroup(mail)));
    h.send(Action::Main(MainAction::SelectEntry(Some(
        h.entry("Mail account"),
    ))));
    let selected = h.ui.selected_entry();

    external_entry(&path, "External");
    // not before the interval
    h.advance(POLL - 1);
    assert_eq!(h.spawner.pending(), 0);
    // due: the derivation is handed to the spawner, the screen does not change yet
    h.advance(1);
    assert_eq!(h.spawner.pending(), 1);
    assert_eq!(h.ui.main_titles(), ["Mail account"]);
    assert!(h.ui.notice().is_none());
    // another poll while the job runs starts nothing new
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);

    h.run_jobs();
    assert_eq!(dialog_count(&h), 0);
    let notice = h.ui.notice().expect("the user is told");
    assert_eq!(notice.kind, NoticeKind::Success);
    assert!(notice.text.contains("reloaded"), "{}", notice.text);
    let main = h.snapshot().main.unwrap();
    assert_eq!(main.selected_group, Some(mail), "same group");
    assert_eq!(h.ui.selected_entry(), selected, "same entry");
    assert_eq!(h.ui.main_titles(), ["Mail account"]);
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Root"))));
    assert_eq!(
        h.ui.main_titles(),
        ["Bank", "External", "Shop"],
        "the row table was rebuilt"
    );

    // the same file is not read again
    h.advance(POLL);
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn the_window_coming_back_to_the_front_checks_the_file_at_once() {
    let (h, path) = open_standard();
    external_entry(&path, "External");
    // well before the poll is due: the window being activated again is the trigger (D79/262)
    h.advance(1);
    assert_eq!(h.spawner.pending(), 0, "the poll is not due yet");
    h.ui.window_activated();
    assert_eq!(h.spawner.pending(), 1, "the file is read again");
    h.run_jobs();
    assert_eq!(h.ui.notice().expect("told").kind, NoticeKind::Success);
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Root"))));
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
}

#[test]
fn the_window_coming_back_to_the_front_is_silent_when_the_file_is_as_it_was() {
    let (h, _) = open_standard();
    h.ui.window_activated();
    assert_eq!(
        h.spawner.pending(),
        1,
        "background Check::Full confirmation runs off the runner thread"
    );
    h.run_jobs();
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(dialog_count(&h), 0);
    assert!(h.ui.notice().is_none(), "no notice when nothing changed");
}

#[test]
fn window_activated_detects_same_size_same_mtime_change_in_background() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    let orig_meta = std::fs::metadata(&path).unwrap();
    let orig_mtime = orig_meta.modified().unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;
    std::fs::write(&path, &bytes).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(orig_mtime)
        .unwrap();

    // quick poll does not see a same-size, same-mtime edit
    h.advance(POLL);
    assert_eq!(dialog_count(&h), 0);
    assert_eq!(h.spawner.pending(), 0);

    // WindowActivated runs quick check synchronously, then spawns background Check::Full
    h.ui.window_activated();
    assert_eq!(dialog_count(&h), 0, "not blocked synchronously");
    assert_eq!(h.spawner.pending(), 1, "background full check spawned");
    h.run_jobs();
    let dialog =
        h.ui.top_dialog()
            .expect("background full check detected same-size/same-mtime change");
    assert_eq!(dialog.kind, DialogKind::FileChangedOnDisk);
}

#[test]
fn window_activated_background_check_ignores_stale_results_after_lock_and_save() {
    // 1. stale result after lock is dropped
    let (h, path) = open_standard();
    h.ui.window_activated();
    assert_eq!(h.spawner.pending(), 1);
    external_entry(&path, "External");
    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert_eq!(dialog_count(&h), 0);
    assert!(h.ui.notice().is_none());

    // 2. stale result after our own save is dropped (even though the file hash changed)
    let (h, _) = open_standard();
    delete(&h, "Bank");
    h.ui.window_activated();
    assert_eq!(h.spawner.pending(), 1);
    h.send(Action::App(AppAction::Save));
    assert!(!unsaved(&h));
    // run the stale Check::Full job queued before our save
    h.run_jobs();
    assert_eq!(dialog_count(&h), 0, "stale check must not open a dialog");
    assert_eq!(
        h.spawner.pending(),
        0,
        "stale check must not trigger reload"
    );
}

#[test]
fn disk_checks_are_skipped_while_a_save_is_pending() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    external_entry(&path, "External");
    // request a save directly on the app without pumping yet, then trigger checks
    h.app(|app| {
        app.handle(Action::App(AppAction::Save));
        app.handle(Action::App(AppAction::WindowActivated));
        app.handle_event(Event::FileMaybeChanged);
    });
    assert_eq!(dialog_count(&h), 0, "skipped while save is pending");
    assert_eq!(
        h.spawner.pending(),
        0,
        "no background check while save is pending"
    );
}

#[test]
fn the_window_coming_back_to_the_front_asks_when_there_are_unsaved_changes() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    external_entry(&path, "External");
    h.ui.window_activated();
    assert_eq!(
        h.spawner.pending(),
        0,
        "nothing is read over unsaved changes"
    );
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.kind, DialogKind::FileChangedOnDisk);
    // activated again: still one question for the same change
    h.ui.window_activated();
    assert_eq!(dialog_count(&h), 1);
}

#[test]
fn the_window_coming_back_to_the_front_with_no_database_does_nothing() {
    let h = Harness::new();
    h.start();
    h.ui.window_activated();
    assert_eq!(h.spawner.pending(), 0);
    assert!(h.ui.notice().is_none());
}

#[test]
fn the_search_text_and_the_search_index_follow_the_reload() {
    let (h, path) = open_standard();
    h.send(Action::Main(MainAction::Search("bank".into())));
    assert_eq!(h.ui.main_titles(), ["Bank"]);
    external_entry(&path, "Bank two");
    h.advance(POLL);
    h.run_jobs();
    let main = h.snapshot().main.unwrap();
    assert_eq!(main.search_query, "bank");
    assert_eq!(
        h.ui.main_titles(),
        ["Bank", "Bank two"],
        "the index sees the new entry"
    );
}

#[test]
fn the_apps_own_save_is_never_taken_for_a_change() {
    let (h, _) = open_standard();
    delete(&h, "Bank");
    h.send(Action::App(AppAction::Save));
    assert!(!unsaved(&h));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Success);
    // let the "saved" notice go away (D60/158) before counting what is sent
    h.advance(7);
    assert!(h.ui.notice().is_none());
    let log = h.sent_log().len();
    for _ in 0..10 {
        h.advance(POLL);
    }
    assert_eq!(h.spawner.pending(), 0, "no reload after our own save");
    assert_eq!(dialog_count(&h), 0);
    assert_eq!(h.sent_log().len(), log);
    // and a second save, and a check by hand
    delete(&h, "Shop");
    h.send(Action::App(AppAction::Save));
    h.event(Event::FileMaybeChanged);
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn with_unsaved_changes_the_app_asks_once_per_change_with_the_save_dialog() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    external_entry(&path, "External");
    h.advance(POLL);
    assert_eq!(
        h.spawner.pending(),
        0,
        "nothing is read over unsaved changes"
    );
    let dialog = h.ui.top_dialog().expect("a question");
    assert_eq!(dialog.kind, DialogKind::FileChangedOnDisk);
    assert_eq!(dialog.choices.len(), 3);
    let cancel = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Cancel)
        .unwrap();
    assert_eq!(
        dialog.default_choice,
        Some(cancel.id),
        "the safe answer is the default"
    );

    // many polls: still one dialog, never two
    for _ in 0..5 {
        h.advance(POLL);
    }
    assert_eq!(dialog_count(&h), 1);
    // cancelled: the same change is not asked again
    assert!(h.ui.dismiss_top_dialog());
    for _ in 0..5 {
        h.advance(POLL);
    }
    assert_eq!(dialog_count(&h), 0);
    assert!(unsaved(&h));

    // another change: asked again
    external_entry(&path, "External 2");
    h.advance(POLL);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    // the user's own "check now" asks even for a change already answered
    assert!(h.ui.dismiss_top_dialog());
    h.event(Event::CheckFileNow);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.dismiss_top_dialog());
}

#[test]
fn answering_reload_loses_the_local_changes_and_answering_overwrite_keeps_them() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    external_entry(&path, "External");
    h.advance(POLL);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Neutral));
    assert_eq!(h.spawner.pending(), 1, "the reload is a background job");
    h.run_jobs();
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
    assert!(!unsaved(&h));
    assert_eq!(dialog_count(&h), 0);
    assert!(
        notice_text(&h).contains("read again"),
        "{}",
        notice_text(&h)
    );
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 0);

    // again, but overwrite: our state replaces the file and no reload follows
    delete(&h, "Shop");
    external_entry(&path, "External 2");
    h.advance(POLL);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(!unsaved(&h));
    for _ in 0..3 {
        h.advance(POLL);
    }
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(dialog_count(&h), 0);
    let titles: Vec<String> = read_db(&path)
        .vault()
        .entries()
        .filter(|e| !e.in_recycle_bin())
        .map(|e| e.title().to_owned())
        .collect();
    assert!(!titles.contains(&"External 2".to_owned()));
    assert!(!titles.contains(&"Shop".to_owned()));
}

#[test]
fn a_change_found_by_a_save_is_not_asked_again_by_the_timer() {
    let (h, path) = open_standard();
    delete(&h, "Bank");
    external_entry(&path, "External");
    h.send(Action::App(AppAction::Save));
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.dismiss_top_dialog());
    for _ in 0..4 {
        h.advance(POLL);
    }
    assert_eq!(dialog_count(&h), 0, "the answer to this change was given");
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn an_open_editor_with_edits_is_a_local_change_and_one_with_none_is_left_alone() {
    let (h, path) = open_standard();
    // an editor nothing was typed in: the reload waits for it to be closed
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    assert!(h.is_open(Surface::Editor));
    external_entry(&path, "External");
    h.advance(POLL);
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(dialog_count(&h), 0);
    assert!(h.is_open(Surface::Editor));
    h.send(Action::App(AppAction::CloseRequested(Surface::Editor)));
    h.advance(POLL);
    assert_eq!(
        h.spawner.pending(),
        1,
        "picked up once the editor is closed"
    );
    h.run_jobs();
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);

    // an edited draft: asked, and the draft is still there after "cancel"
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    h.send(Action::Editor(EditorAction::SetTitle(
        "Bank renamed".into(),
    )));
    external_entry(&path, "External 2");
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.dismiss_top_dialog());
    assert!(h.is_open(Surface::Editor));
    assert_eq!(h.snapshot().editor.unwrap().title, "Bank renamed");
    h.advance(POLL);
    assert_eq!(dialog_count(&h), 0);

    // "reload and lose my changes" closes the editor
    h.event(Event::CheckFileNow);
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Neutral));
    h.run_jobs();
    assert!(!h.is_open(Surface::Editor));
    assert!(h.ui.main_titles().contains(&"External 2".to_owned()));
}

#[test]
fn a_master_key_changed_elsewhere_locks_with_the_reason_and_leaves_nothing_open() {
    let (h, path) = open_standard();
    change_on_disk(&path, |vault| vault.set_password("a different password"));
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    assert!(h.snapshot().unlock.unwrap().error.is_some());
    assert!(
        h.app(|a| a.next_wakeup()).is_none(),
        "nothing is watched while locked"
    );
    for _ in 0..3 {
        h.advance(POLL);
    }
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn a_deleted_file_is_reported_once_and_with_local_changes_it_is_asked() {
    let (h, path) = open_standard();
    let copy = h.dir.join("copy.kdbx");
    std::fs::copy(&path, &copy).unwrap();
    std::fs::remove_file(&path).unwrap();
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 0);
    let notice = h.ui.notice().expect("told");
    assert_eq!(notice.kind, NoticeKind::Warning);
    // a later message is not overwritten by the same warning again
    h.send(Action::App(AppAction::Save));
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);
    for _ in 0..3 {
        h.advance(POLL);
    }
    // the Info notice went away by itself; the warning did not come back
    assert!(h.ui.notice().is_none());

    // local changes: asked (the file can be forced back with "overwrite", D43)
    delete(&h, "Bank");
    h.advance(POLL);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(!unsaved(&h));
    assert!(path.exists(), "the file is back, written by us");
    for _ in 0..3 {
        h.advance(POLL);
    }
    assert_eq!(h.spawner.pending(), 0);
    assert_eq!(dialog_count(&h), 0);
}

#[cfg(windows)]
#[test]
fn a_file_that_cannot_be_read_is_a_change_that_can_be_forced() {
    use std::os::windows::fs::OpenOptionsExt;

    let (h, path) = open_standard();
    // another program has it open and shares nothing
    let held = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .expect("hold the file");
    // nothing unsaved: told, once, and nothing is touched
    h.event(Event::FileMaybeChanged);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    assert_eq!(h.spawner.pending(), 0);
    h.send(Action::App(AppAction::Save));
    h.event(Event::FileMaybeChanged);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info, "told once");
    // unsaved: asked
    delete(&h, "Bank");
    h.event(Event::FileMaybeChanged);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(h.ui.dismiss_top_dialog());
    drop(held);
    // readable again and as it was: no question any more
    h.event(Event::FileMaybeChanged);
    assert_eq!(dialog_count(&h), 0);
    assert_eq!(h.spawner.pending(), 0);
}

#[test]
fn a_file_that_does_not_open_leaves_the_database_as_it_is_and_is_not_retried_in_a_loop() {
    let (h, path) = open_standard();
    let good = h.dir.join("good.kdbx");
    std::fs::copy(&path, &good).unwrap();
    external_entry(&good, "Recovered");
    // a sync tool leaves a half-written file
    std::fs::write(&path, vec![7u8; 300]).unwrap();
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Warning);
    for _ in 0..4 {
        h.advance(POLL);
    }
    assert_eq!(
        h.spawner.pending(),
        0,
        "the same bad file is not read over and over"
    );

    // the tool finishes: a new state of the file is read
    std::fs::copy(&good, &path).unwrap();
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert_eq!(h.ui.main_titles(), ["Bank", "Recovered", "Shop"]);
}

#[test]
fn a_hint_from_the_platform_is_silent_when_nothing_changed_and_acts_at_once_otherwise() {
    let (h, path) = open_standard();
    h.event(Event::FileMaybeChanged);
    assert!(h.ui.notice().is_none());
    assert_eq!(h.spawner.pending(), 0);
    // "check now" by the user always answers
    h.event(Event::CheckFileNow);
    assert_eq!(h.ui.notice().unwrap().kind, NoticeKind::Info);

    external_entry(&path, "External");
    h.event(Event::FileMaybeChanged);
    assert_eq!(h.spawner.pending(), 1, "no waiting for the timer");
    h.run_jobs();
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
}

#[test]
fn locking_while_a_reload_runs_drops_its_result() {
    let (h, path) = open_standard();
    external_entry(&path, "External");
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    h.send(Action::App(AppAction::Lock));
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Locked));
    h.run_jobs();
    assert_eq!(
        h.ui.lifecycle(),
        Some(Lifecycle::Locked),
        "the result opened nothing"
    );
    // unlocking later shows the file as it is
    h.unlock(&path, common::PASSWORD);
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
}

#[test]
fn an_edit_made_while_the_file_is_being_read_is_not_thrown_away() {
    let (h, path) = open_standard();
    external_entry(&path, "External");
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    delete(&h, "Bank");
    h.run_jobs();
    assert!(unsaved(&h), "the edit is still there");
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert!(!h.ui.main_titles().contains(&"External".to_owned()));
}

#[test]
fn in_the_tray_the_reload_sends_nothing_and_a_question_waits_for_the_window() {
    let (h, path) = open_standard();
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
    let log = h.sent_log().len();

    // nothing unsaved: reloaded in the background, the released GUI hears nothing
    external_entry(&path, "External");
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert!(h.ui.is_released());
    assert_eq!(
        h.sent_log().len(),
        log,
        "nothing sent to a GUI without windows"
    );
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
    assert!(notice_text(&h).contains("reloaded"));

    // unsaved changes: no window appears by itself; the question comes with the window
    delete(&h, "Shop");
    h.event(Event::HideToTray);
    let log = h.sent_log().len();
    external_entry(&path, "External 2");
    h.advance(POLL);
    h.advance(POLL);
    assert!(h.ui.is_released(), "no window by itself");
    assert_eq!(h.sent_log().len(), log);
    assert_eq!(h.spawner.pending(), 0);
    h.event(Event::ShowMainWindow);
    assert_eq!(
        h.ui.top_dialog().unwrap().kind,
        DialogKind::FileChangedOnDisk
    );
    assert_eq!(dialog_count(&h), 1);
    assert!(h.ui.dismiss_top_dialog());
    h.advance(POLL);
    assert_eq!(dialog_count(&h), 0);
}
