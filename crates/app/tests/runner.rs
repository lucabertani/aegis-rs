//! The thread driver: an app on its own thread, fed through the same channels the real
//! executable uses, with a fake GUI that only collects updates.

mod common;

use std::sync::mpsc;
use std::time::Duration;

use aegis_app::runner::{PlatformServices, Runner};
use aegis_app::{AppConfig, Event};
use aegis_ui_api::{
    Action, AppAction, Lifecycle, Mirror, SecretText, UiUpdate, UnlockAction, UpdateSink,
};
use common::{
    FakeAutoType, FakeAutostart, FakeClipboard, FakeClock, FakeFiles, FakeHotkey, FakeKeyProtector,
    FakeLocale, FakeMemoryProtector, FakePicker, FakeSafari, FakeSettingsStore, FakeTray, FakeUrls,
    FakeVerifier, PASSWORD, TestDir, standard_db,
};
use std::sync::Arc;

const WAIT: Duration = Duration::from_secs(20);

fn platform(clock: FakeClock) -> PlatformServices {
    PlatformServices {
        clock: Box::new(clock),
        clipboard: Box::new(FakeClipboard::default()),
        autotype: Box::new(FakeAutoType::default()),
        picker: Box::new(FakePicker::default()),
        urls: Box::new(FakeUrls::default()),
        files: Box::new(FakeFiles::default()),
        settings: Box::new(FakeSettingsStore::default()),
        locale: Box::new(FakeLocale::default()),
        tray: Box::new(FakeTray::default()),
        autostart: Box::new(FakeAutostart::default()),
        hotkey: Box::new(FakeHotkey::default()),
        protector: Box::new(FakeKeyProtector::default()),
        verifier: Box::new(FakeVerifier::default()),
        memory: Box::new(FakeMemoryProtector::default()),
        safari: Box::new(FakeSafari::default()),
    }
}

/// Folds updates into a mirror until `done` holds, or panics after a timeout.
fn pump_until(rx: &mpsc::Receiver<UiUpdate>, mirror: &mut Mirror, done: impl Fn(&Mirror) -> bool) {
    while !done(mirror) {
        let update = rx.recv_timeout(WAIT).expect("the app answers in time");
        mirror.apply(update);
    }
}

#[test]
fn an_app_on_its_own_thread_unlocks_in_the_background_and_quits() {
    let dir = TestDir::new();
    let (path, _) = standard_db(&dir, "std.kdbx");
    let (tx, rx) = mpsc::channel::<UiUpdate>();
    let ui: Arc<dyn UpdateSink> = Arc::new(tx);
    let runner = Runner::start(
        AppConfig::default(),
        platform(FakeClock::new(1_700_000_000)),
        ui,
    );
    let actions = runner.actions();
    let mut mirror = Mirror::new();

    actions.send(Action::App(AppAction::Ready));
    pump_until(&rx, &mut mirror, |m| m.state().is_some());
    assert_eq!(mirror.state().unwrap().lifecycle, Lifecycle::Locked);

    actions.send(Action::Unlock(UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    actions.send(Action::Unlock(UnlockAction::Submit {
        password: Some(SecretText::copy_of(PASSWORD)),
    }));
    // the key derivation ran on a thread of its own and its result came back as an event
    pump_until(&rx, &mut mirror, |m| {
        m.state()
            .is_some_and(|s| s.lifecycle == Lifecycle::Unlocked)
    });
    assert!(mirror.state().unwrap().main.is_some());
    assert_eq!(mirror.rejected(), 0);

    // events from the platform layer reach the app through their own handle
    let events = runner.events();
    events.send(Event::HideToTray);
    pump_until(&rx, &mut mirror, |m| m.state().is_none());
    events.send(Event::ShowMainWindow);
    pump_until(&rx, &mut mirror, |m| m.state().is_some());

    actions.send(Action::App(AppAction::Quit));
    runner.join();
    assert_eq!(mirror.rejected(), 0);
}

#[test]
fn stop_ends_an_idle_thread() {
    let (tx, _rx) = mpsc::channel::<UiUpdate>();
    let ui: Arc<dyn UpdateSink> = Arc::new(tx);
    let runner = Runner::start(AppConfig::default(), platform(FakeClock::new(0)), ui);
    // no input at all: stopping must not hang
    runner.stop();
}
