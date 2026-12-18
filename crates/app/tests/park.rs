//! The tray at low memory with a database unlocked (step 4.8, D94/370): the model is released and
//! only the file's bytes and the protected key stay; the database comes back, without any
//! question, when the window or the quick-search popup needs it, and every lock wipes what was
//! kept. Fakes only (the memory protection is a reversible transformation); databases generated.

mod common;

use std::path::{Path, PathBuf};

use aegis_app::{Event, State, Timer};
use aegis_core::vault::EntryFields;
use aegis_platform::{TrayAction, VerificationOutcome, VerifierAvailability};
use aegis_ui_api::{
    Action, AppAction, Credential, Delivery, EditorAction, Lifecycle, MainAction, QuickCommand,
    QuickSearchAction, SecretText, Surface, UnlockAction,
};
use common::{Harness, PASSWORD, assert_timers, change_on_disk, per_system, read_db, standard_db};

/// Seconds between two polls of the file (`watch::POLL_INTERVAL_MS`).
const POLL: u64 = 5;

fn open_standard() -> (Harness, PathBuf) {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    (h, path)
}

fn to_tray(h: &Harness) {
    h.event(Event::HideToTray);
    assert!(h.ui.is_released());
}

fn parked(h: &Harness) -> bool {
    h.app(|a| a.is_parked())
}

fn shortcut(h: &Harness) {
    h.event(Event::GlobalShortcut {
        active_window_title: None,
    });
}

fn popup_titles(h: &Harness) -> Vec<String> {
    h.ui.popup_rows()
        .into_iter()
        .map(|row| row.title().to_owned())
        .collect()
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

fn unlock_error(h: &Harness) -> Option<String> {
    h.snapshot().unlock.expect("the unlock screen").error
}

// ---- parking and coming back -----------------------------------------------------------------

#[test]
fn in_the_tray_the_model_goes_and_only_the_file_and_the_protected_key_stay() {
    let (h, path) = open_standard();
    assert!(!parked(&h));
    let protects = h.memory.protects();
    assert_eq!(h.memory.releases(), 0, "nothing given back while open");
    to_tray(&h);
    assert!(parked(&h));
    assert_eq!(h.memory.protects(), protects + 1, "the key was protected");
    assert_eq!(
        h.memory.releases(),
        1,
        "the working set was trimmed (option A)"
    );
    let len = std::fs::metadata(&path).unwrap().len() as usize;
    assert_eq!(h.app(|a| a.parked_file_bytes()), Some(len));
    // still unlocked for everyone who asks
    assert_eq!(h.app(|a| a.state()), State::Unlocked);
    assert!(h.tray.current().lock_available);
    assert_eq!(h.app(|a| a.snapshot().lifecycle), Lifecycle::Unlocked);
    assert!(!h.app(|a| a.has_unsaved_changes()));
    // the poll of the file and the inactivity lock keep running
    assert_timers(&h, &[Timer::FilePoll, Timer::InactivityLock]);
    // nothing is opened again while nothing needs it
    h.advance(POLL);
    h.advance(POLL);
    assert!(parked(&h));
    assert_eq!(h.memory.unprotects(), 0);
    assert_eq!(h.memory.releases(), 1, "trimmed once, not at every poll");
}

#[test]
fn the_window_comes_back_exactly_as_it_was_without_any_question() {
    let (h, _) = open_standard();
    let mail = h
        .snapshot()
        .main
        .unwrap()
        .groups
        .nodes
        .iter()
        .find(|node| node.name == "Mail")
        .unwrap()
        .id;
    h.send(Action::Main(MainAction::SelectGroup(mail)));
    h.send(Action::Main(MainAction::SelectEntry(Some(
        h.entry("Mail account"),
    ))));
    let before = h.snapshot().main.unwrap();
    to_tray(&h);
    assert!(parked(&h));
    h.event(Event::Tray(TrayAction::Open));
    assert!(!parked(&h));
    assert_eq!(h.memory.unprotects(), 1);
    assert!(h.is_open(Surface::Main));
    assert!(h.snapshot().unlock.is_none(), "no unlock screen");
    let after = h.snapshot().main.unwrap();
    assert_eq!(after.selected_group, before.selected_group);
    assert_eq!(after.groups, before.groups);
    assert_eq!(after.detail, before.detail);
    assert_eq!(after.header, before.header);
    assert_eq!(after.search_query, before.search_query);
    assert_ne!(
        after.list.rows.table.revision, before.list.rows.table.revision,
        "a new table"
    );
    assert_eq!(h.ui.main_titles(), ["Mail account"]);
    // and it parks again on the way back to the tray
    to_tray(&h);
    assert!(parked(&h));
}

#[test]
fn a_search_in_progress_comes_back_too() {
    let (h, _) = open_standard();
    h.send(Action::Main(MainAction::Search("shop".into())));
    assert_eq!(h.ui.main_titles(), ["Shop"]);
    to_tray(&h);
    h.event(Event::ShowMainWindow);
    assert_eq!(h.snapshot().main.unwrap().search_query, "shop");
    assert_eq!(h.ui.main_titles(), ["Shop"]);
}

#[test]
fn the_shortcut_opens_the_popup_from_the_parked_database_and_closing_it_parks_again() {
    let (h, _) = open_standard();
    to_tray(&h);
    shortcut(&h);
    assert!(!parked(&h));
    assert!(h.is_open(Surface::QuickSearch));
    assert!(!h.is_open(Surface::Main), "only the popup");
    assert!(!h.snapshot().quick_search.unwrap().locked);
    assert_eq!(popup_titles(&h), ["Bank", "Mail account", "Shop"]);
    h.send(Action::QuickSearch(QuickSearchAction::Query("mail".into())));
    assert_eq!(popup_titles(&h), ["Mail account"]);
    h.send(Action::QuickSearch(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Password,
        delivery: Delivery::Copy,
    })));
    assert_eq!(h.clipboard.text().as_deref(), Some("mail-secret"));
    assert!(!h.is_open(Surface::QuickSearch));
    assert!(h.ui.is_released());
    assert!(parked(&h), "parked again once the popup is gone");
    // the clipboard is still cleared on time, from the parked state
    h.advance(u64::from(
        h.app(|a| a.settings().values.clipboard_clear_seconds),
    ));
    assert_eq!(h.clipboard.text(), None);
    assert!(parked(&h));
}

#[test]
fn the_popup_closed_with_the_shortcut_parks_again_too() {
    let (h, _) = open_standard();
    to_tray(&h);
    shortcut(&h);
    assert!(!parked(&h));
    shortcut(&h);
    assert!(!h.is_open(Surface::QuickSearch));
    assert!(parked(&h));
}

#[test]
fn a_reopened_database_keeps_its_master_password_for_saves() {
    let (h, path) = open_standard();
    to_tray(&h);
    h.event(Event::ShowMainWindow);
    let shop = h.entry("Shop");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(shop)));
    h.send(Action::App(AppAction::Save));
    h.app(|a| a.pump());
    assert!(!h.app(|a| a.has_unsaved_changes()));
    assert_eq!(
        h.app(|a| a.save_counts()),
        (1, 1),
        "no question, no failure"
    );
    // written with the master password (a new key derivation salt): the password opens it
    let file = read_db(&path);
    assert!(
        !file
            .vault()
            .entries()
            .any(|e| e.title() == "Shop" && !e.in_recycle_bin())
    );
}

// ---- what keeps the model --------------------------------------------------------------------

#[test]
fn unsaved_changes_keep_the_model_until_they_are_saved() {
    let (h, _) = open_standard();
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    assert!(h.app(|a| a.has_unsaved_changes()));
    to_tray(&h);
    assert!(!parked(&h), "unsaved changes keep the model (D96/431)");
    assert_eq!(h.memory.releases(), 1, "but the memory is still trimmed");
    // further inputs in the tray do not trim again
    h.advance(POLL);
    assert_eq!(h.memory.releases(), 1);
    h.event(Event::ShowMainWindow);
    h.send(Action::App(AppAction::Save));
    h.app(|a| a.pump());
    to_tray(&h);
    assert!(parked(&h));
}

#[test]
fn an_open_editor_keeps_the_model_even_with_nothing_typed() {
    let (h, _) = open_standard();
    h.send(Action::Main(MainAction::EditEntry(h.entry("Bank"))));
    assert!(h.is_open(Surface::Editor));
    to_tray(&h);
    assert!(!parked(&h), "an open draft keeps the model (D96/431)");
    assert_eq!(h.memory.releases(), 1, "but the memory is still trimmed");
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Editor));
    h.send(Action::Editor(EditorAction::Cancel));
    assert!(!h.is_open(Surface::Editor));
    to_tray(&h);
    assert!(parked(&h));
}

#[test]
fn open_database_settings_keep_the_model() {
    let (h, _) = open_standard();
    h.send(Action::App(AppAction::OpenDatabaseSettings));
    assert!(h.is_open(Surface::DatabaseSettings));
    to_tray(&h);
    assert!(!parked(&h), "an open draft keeps the model (D96/431)");
    assert_eq!(h.memory.releases(), 1, "but the memory is still trimmed");
    // out of the tray and back: trimmed again, once
    h.event(Event::ShowMainWindow);
    to_tray(&h);
    assert_eq!(h.memory.releases(), 2);
}

#[test]
fn in_the_tray_without_a_database_nothing_is_trimmed() {
    let h = Harness::new();
    h.start();
    h.event(Event::HideToTray);
    h.advance(POLL);
    assert_eq!(h.memory.releases(), 0, "D96/434");
}

#[test]
fn a_refused_memory_protection_keeps_the_model_and_nothing_breaks() {
    let (h, _) = open_standard();
    h.memory.set_failing_protect(true);
    to_tray(&h);
    assert!(!parked(&h));
    assert_eq!(h.memory.releases(), 0, "nothing parked, nothing trimmed");
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn a_file_changed_before_the_tray_is_handled_first_and_then_parked() {
    let (h, path) = open_standard();
    external_entry(&path, "External");
    to_tray(&h);
    assert!(!parked(&h), "the bytes on disk are not the vault's");
    h.advance(POLL);
    assert_eq!(h.spawner.pending(), 1, "the reload of step 2.7");
    h.run_jobs();
    assert!(parked(&h));
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
}

// ---- the file on disk while parked -----------------------------------------------------------

#[test]
fn a_file_changed_while_parked_is_read_again_by_the_poll_and_parked_again() {
    let (h, path) = open_standard();
    to_tray(&h);
    external_entry(&path, "External");
    h.advance(POLL);
    assert!(
        parked(&h),
        "stays parked while reloading without decrypting the old vault"
    );
    assert_eq!(h.spawner.pending(), 1, "the reload of step 2.7");
    h.run_jobs();
    assert!(parked(&h), "parked with the new file");
    assert_eq!(
        h.app(|a| a.parked_file_bytes()),
        Some(std::fs::metadata(&path).unwrap().len() as usize)
    );
    h.event(Event::ShowMainWindow);
    assert_eq!(h.ui.main_titles(), ["Bank", "External", "Shop"]);
    let notice = h.ui.notice().expect("the user is told");
    assert!(notice.text.contains("reloaded"), "{}", notice.text);
}

#[test]
fn a_file_changed_while_parked_is_read_again_when_the_popup_opens() {
    let (h, path) = open_standard();
    to_tray(&h);
    external_entry(&path, "External");
    // before the poll: the popup opens on the bytes kept, the reload follows
    shortcut(&h);
    assert_eq!(popup_titles(&h), ["Bank", "Mail account", "Shop"]);
    assert_eq!(h.spawner.pending(), 1);
    h.run_jobs();
    assert_eq!(
        popup_titles(&h),
        ["Bank", "External", "Mail account", "Shop"]
    );
}

#[test]
fn a_file_gone_while_parked_is_reported_once_and_the_database_stays_parked() {
    let (h, path) = open_standard();
    to_tray(&h);
    let kept = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    h.advance(POLL);
    assert_eq!(
        h.memory.unprotects(),
        0,
        "missing file while parked does not unpark the vault"
    );
    let notice = h.app(|a| a.snapshot().notice).expect("the user is told");
    assert_eq!(notice.kind, aegis_ui_api::NoticeKind::Warning);
    assert!(parked(&h), "the database stays parked in the tray");
    h.advance(POLL);
    h.advance(POLL);
    assert_eq!(h.memory.unprotects(), 0);
    assert!(parked(&h));
    h.event(Event::ShowMainWindow);
    assert_eq!(h.memory.unprotects(), 1, "unparked when the window opens");
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    // the file back as it was: parked again on the way to the tray
    std::fs::write(&path, kept).unwrap();
    to_tray(&h);
    assert!(parked(&h));
}

#[cfg(windows)]
#[test]
fn a_file_held_open_elsewhere_delays_parking_only_until_it_can_be_read() {
    use std::os::windows::fs::OpenOptionsExt;

    let hold = |path: &std::path::Path| {
        std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(path)
            .expect("hold the file")
    };
    let (h, path) = open_standard();
    // held exclusively (an antivirus, a sync client) when the window goes to the tray
    let held = hold(&path);
    to_tray(&h);
    assert!(
        !parked(&h),
        "the file cannot be read: the model stays for now"
    );
    drop(held);
    h.advance(POLL);
    assert!(parked(&h), "parked once the file can be read again");
    // held while parked: the poll sees the same file, the database stays parked
    let held = hold(&path);
    h.advance(POLL);
    h.advance(POLL);
    assert!(parked(&h));
    assert_eq!(h.memory.unprotects(), 0);
    drop(held);
}

#[test]
fn a_refused_park_is_not_retried_on_subsequent_idle_ticks_until_reset() {
    // memory protection refusal: tried once per tray stay, never retried every 5s
    let (h, _) = open_standard();
    let protects_before = h.memory.protects();
    h.memory.set_failing_protect(true);
    to_tray(&h);
    assert!(!parked(&h));
    assert_eq!(h.memory.protects(), protects_before + 1);
    for _ in 0..5 {
        h.advance(POLL);
    }
    assert_eq!(
        h.memory.protects(),
        protects_before + 1,
        "must not re-read/re-hash/re-protect on subsequent idle ticks"
    );
    // leaving the tray resets the refusal so the next stay can park once protection works
    h.event(Event::ShowMainWindow);
    h.memory.set_failing_protect(false);
    to_tray(&h);
    assert!(parked(&h));

    // a file whose contents changed but whose size and time did not (the quick poll cannot see
    // it): parking reads and hashes it once, and not again at every tick of this stay
    let (h, path) = open_standard();
    let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();
    let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(modified).unwrap();
    drop(file);
    to_tray(&h);
    assert!(!parked(&h));
    assert_eq!(h.app(|a| a.park_attempts()), 1, "tried once on HideToTray");
    for _ in 0..5 {
        h.advance(POLL);
    }
    assert!(!parked(&h));
    assert_eq!(
        h.app(|a| a.park_attempts()),
        1,
        "must not re-read/re-hash .kdbx on subsequent idle ticks after a FileChanged refusal"
    );

    // a missing file fails fast: tried again at every turn, parked as soon as it is back
    let (h, path) = open_standard();
    let kept = std::fs::read(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    to_tray(&h);
    assert!(!parked(&h));
    h.advance(POLL);
    assert!(!parked(&h));
    std::fs::write(&path, kept).unwrap();
    h.advance(POLL);
    assert!(parked(&h));
}

// ---- locks and quit wipe what was kept -------------------------------------------------------

#[test]
fn every_kind_of_lock_while_parked_wipes_the_bytes_and_the_key() {
    let events = [
        Event::ScreenLocked,
        Event::Suspending,
        Event::InactivityTimeout,
        Event::Tray(TrayAction::Lock),
    ];
    for event in events {
        let (h, _) = open_standard();
        to_tray(&h);
        assert!(parked(&h));
        h.event(event);
        assert!(!parked(&h));
        assert_eq!(h.app(|a| a.state()), State::Locked);
        assert!(h.ui.is_released(), "no window comes up");
        assert_eq!(
            h.memory.unprotects(),
            0,
            "the database was not opened to lock it"
        );
        assert!(!h.tray.current().lock_available);
        // the window shows the unlock screen, and the password is asked
        h.event(Event::ShowMainWindow);
        assert!(h.snapshot().unlock.is_some());
    }
}

#[test]
fn the_inactivity_time_locks_a_parked_database() {
    let (h, _) = open_standard();
    to_tray(&h);
    h.advance(u64::from(h.app(|a| a.settings().values.auto_lock_minutes)) * 60);
    assert_eq!(h.app(|a| a.state()), State::Locked);
    assert!(!parked(&h));
    assert!(h.ui.is_released());
}

#[test]
fn quit_while_parked_keeps_nothing() {
    let (h, _) = open_standard();
    h.verifier.set_availability(VerifierAvailability::Available);
    to_tray(&h);
    h.event(Event::Tray(TrayAction::Quit));
    assert!(h.app(|a| a.should_quit()));
    assert!(!parked(&h));
    assert_eq!(h.memory.unprotects(), 0);
}

#[test]
fn a_lock_while_parked_keeps_the_file_key_for_windows_hello_as_any_lock() {
    let h = Harness::new();
    h.verifier.set_availability(VerifierAvailability::Available);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    to_tray(&h);
    h.event(Event::ScreenLocked);
    h.event(Event::ShowMainWindow);
    assert!(h.snapshot().unlock.unwrap().system_unlock_available);
    h.send(Action::Unlock(UnlockAction::UnlockWithSystem));
    h.answer_verification(VerificationOutcome::Verified);
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn without_windows_hello_a_lock_while_parked_keeps_nothing() {
    let (h, _) = open_standard();
    h.verifier
        .set_availability(VerifierAvailability::NotConfigured);
    to_tray(&h);
    h.event(Event::ScreenLocked);
    h.event(Event::ShowMainWindow);
    assert!(!h.snapshot().unlock.unwrap().system_unlock_available);
}

#[test]
fn a_reopen_that_fails_locks_with_a_message() {
    let (h, _) = open_standard();
    to_tray(&h);
    h.memory.set_failing_unprotect(true);
    h.event(Event::ShowMainWindow);
    assert_eq!(h.app(|a| a.state()), State::Locked);
    assert!(!parked(&h));
    assert_eq!(
        unlock_error(&h).as_deref(),
        Some(per_system(
            "The database could not be opened again after the tray and was locked. Enter the master password.",
            "The database could not be opened again on returning from the menu bar, so it was locked. Enter the master password.",
        ))
    );
    // the master password opens it as usual
    h.memory.set_failing_unprotect(false);
    h.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(PASSWORD)),
    }));
    h.run_jobs();
    assert_eq!(h.ui.lifecycle(), Some(Lifecycle::Unlocked));
}
