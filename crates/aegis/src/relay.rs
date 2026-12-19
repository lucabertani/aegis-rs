//! The way back from the platform threads to the app.
//!
//! The services are built before the runner that will receive their events exists, and the
//! runner needs the services to start. The relay breaks the circle: every service handler
//! holds a clone of it, and [`EventRelay::connect`] hands it the runner's sender once the
//! runner is running. An event sent before that waits and is delivered first.
//!
//! The handlers only hand the event over (they run on the platform's own threads and must not
//! do work); the app does the work on its own thread.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_app::Event;
use aegis_platform::{
    ApplicationRequest, Picked, SafariExtensionEvent, SessionNotification, TrayAction, Verification,
};

/// Where connected events go.
type Target = Box<dyn Fn(Event) + Send>;

enum Slot {
    /// Not connected: the events that came meanwhile.
    Waiting(Vec<Event>),
    Connected(Target),
}

/// A cloneable, thread-safe way to send [`Event`]s to the app, usable before it runs.
#[derive(Clone)]
pub struct EventRelay {
    slot: Arc<Mutex<Slot>>,
}

impl EventRelay {
    /// A relay that holds what it gets until [`connect`](Self::connect).
    pub fn new() -> Self {
        Self {
            slot: Arc::new(Mutex::new(Slot::Waiting(Vec::new()))),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends `event` to the app, or keeps it until the app is connected.
    pub fn send(&self, event: Event) {
        match &mut *self.lock() {
            Slot::Waiting(held) => held.push(event),
            Slot::Connected(target) => target(event),
        }
    }

    /// Connects the app: what waited is sent first, in order, then everything that follows.
    pub fn connect(&self, target: impl Fn(Event) + Send + 'static) {
        let mut slot = self.lock();
        if let Slot::Waiting(held) = &mut *slot {
            for event in held.drain(..) {
                target(event);
            }
        }
        *slot = Slot::Connected(Box::new(target));
    }
}

impl Default for EventRelay {
    fn default() -> Self {
        Self::new()
    }
}

/// A later launch of the program asked this one to show its window (D80/266): the same as the
/// tray's "open", which also brings the window out of the tray.
pub fn show_window_event() -> Event {
    Event::ShowMainWindow
}

/// The global shortcut was pressed.
pub fn shortcut_event(active_window_title: Option<String>) -> Event {
    Event::GlobalShortcut {
        active_window_title,
    }
}

/// What the app makes of a session notification: lock (screen lock, D11) or lock (suspend).
pub fn session_event(notification: SessionNotification) -> Event {
    match notification {
        SessionNotification::Locked => Event::ScreenLocked,
        SessionNotification::Suspending => Event::Suspending,
    }
}

/// Windows would not deliver the session notifications: the app warns the user (D79/260).
pub fn session_unavailable_event() -> Event {
    Event::SessionEventsUnavailable
}

/// The session notifications' start-up result: the notifier when it started; when it did not,
/// the app is told (once) and there is nothing to keep. The reason is not passed on: the user
/// gets the same warning whatever it was.
pub fn keep_or_warn<T, E>(started: Result<T, E>, relay: &EventRelay) -> Option<T> {
    match started {
        Ok(notifier) => Some(notifier),
        Err(_) => {
            relay.send(session_unavailable_event());
            None
        }
    }
}

/// The icon font is not installed: the app warns the user (D81/272).
pub fn icon_font_missing_event() -> Event {
    Event::IconFontMissing
}

/// Tells the app, once, that the icon font is missing; says nothing when it is installed.
pub fn warn_if_icon_font_missing(installed: bool, relay: &EventRelay) {
    if !installed {
        relay.send(icon_font_missing_event());
    }
}

/// Tells the app, once, that `exe` is a temporary copy made by macOS, which the browsers cannot be
/// sent to; says nothing when it is not.
pub fn warn_if_temporary_copy(exe: &std::path::Path, relay: &EventRelay) {
    if aegis_platform::nativehost::is_temporary_copy(exe) {
        relay.send(Event::TemporaryCopy);
    }
}

/// The user asked something of the whole program from outside its windows (macOS: the Dock, the
/// Finder, `⌘Q`, the yellow button): the same events as the second launch and the tray's "quit".
pub fn application_event(request: ApplicationRequest) -> Event {
    match request {
        ApplicationRequest::ShowWindow => Event::ShowMainWindow,
        ApplicationRequest::Quit => Event::QuitRequested,
        ApplicationRequest::Minimize => Event::HideToTray,
    }
}

/// The user did something with the tray icon.
pub fn tray_event(action: TrayAction) -> Event {
    Event::Tray(action)
}

/// A file dialog was answered.
pub fn picked_event(picked: Picked) -> Event {
    Event::Picked(picked)
}

/// Windows Hello answered.
pub fn verification_event(verification: Verification) -> Event {
    Event::SystemVerification(verification)
}

/// Safari said something about its extension.
pub fn safari_event(event: SafariExtensionEvent) -> Event {
    Event::SafariExtension(event)
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use aegis_platform::VerificationOutcome;

    use super::*;

    fn collector() -> (impl Fn(Event) + Send + 'static, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel();
        (
            move |event| {
                let _ = tx.send(event);
            },
            rx,
        )
    }

    #[test]
    fn events_before_the_connection_wait_and_come_first_in_order() {
        let relay = EventRelay::new();
        relay.send(Event::ScreenLocked);
        relay.send(Event::Suspending);
        let (target, rx) = collector();
        relay.connect(target);
        relay.send(Event::ShowMainWindow);
        assert!(matches!(rx.try_recv(), Ok(Event::ScreenLocked)));
        assert!(matches!(rx.try_recv(), Ok(Event::Suspending)));
        assert!(matches!(rx.try_recv(), Ok(Event::ShowMainWindow)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn clones_share_the_connection() {
        let relay = EventRelay::new();
        let other = relay.clone();
        let (target, rx) = collector();
        relay.connect(target);
        other.send(Event::HideToTray);
        assert!(matches!(rx.try_recv(), Ok(Event::HideToTray)));
    }

    #[test]
    fn the_relay_crosses_threads() {
        let relay = EventRelay::new();
        let (target, rx) = collector();
        relay.connect(target);
        std::thread::spawn(move || relay.send(Event::Suspending))
            .join()
            .expect("thread");
        assert!(matches!(rx.try_recv(), Ok(Event::Suspending)));
    }

    #[test]
    fn session_notifications_become_the_matching_events() {
        assert!(matches!(
            session_event(SessionNotification::Locked),
            Event::ScreenLocked
        ));
        assert!(matches!(
            session_event(SessionNotification::Suspending),
            Event::Suspending
        ));
    }

    #[test]
    fn a_missing_icon_font_tells_the_app_once_and_an_installed_one_tells_nothing() {
        let relay = EventRelay::new();
        let (target, rx) = collector();
        warn_if_icon_font_missing(true, &relay);
        warn_if_icon_font_missing(false, &relay);
        relay.connect(target);
        assert!(matches!(rx.try_recv(), Ok(Event::IconFontMissing)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_temporary_copy_tells_the_app_once_and_an_installed_one_tells_nothing() {
        let relay = EventRelay::new();
        let (target, rx) = collector();
        for exe in [
            "/Applications/Aegis.app/Contents/MacOS/aegis",
            "/private/var/folders/ab/cd/T/AppTranslocation/0A1B/d/Aegis.app/Contents/MacOS/aegis",
        ] {
            warn_if_temporary_copy(std::path::Path::new(exe), &relay);
        }
        relay.connect(target);
        assert!(matches!(rx.try_recv(), Ok(Event::TemporaryCopy)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_failed_session_start_tells_the_app_once_and_a_good_one_tells_nothing() {
        let relay = EventRelay::new();
        let (target, rx) = collector();
        assert_eq!(keep_or_warn(Ok::<_, ()>(5), &relay), Some(5));
        assert_eq!(keep_or_warn(Err::<u8, _>("refused"), &relay), None);
        // sent before the app was connected: it waits and arrives first
        relay.connect(target);
        assert!(matches!(rx.try_recv(), Ok(Event::SessionEventsUnavailable)));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn a_later_launch_is_a_request_to_show_the_main_window() {
        assert!(matches!(show_window_event(), Event::ShowMainWindow));
        // the same event as the tray's "open": one path in the app for both
        assert!(matches!(
            tray_event(TrayAction::Open),
            Event::Tray(TrayAction::Open)
        ));
    }

    #[test]
    fn the_requests_of_the_dock_are_the_events_of_the_second_launch_and_of_quitting() {
        assert!(matches!(
            application_event(ApplicationRequest::ShowWindow),
            Event::ShowMainWindow
        ));
        assert!(matches!(
            application_event(ApplicationRequest::Quit),
            Event::QuitRequested
        ));
        // whatever the settings: on macOS a minimized window is never in the Dock (M2.13)
        assert!(matches!(
            application_event(ApplicationRequest::Minimize),
            Event::HideToTray
        ));
    }

    #[test]
    fn a_request_that_comes_while_the_program_starts_waits_for_the_app() {
        let relay = EventRelay::new();
        relay.send(show_window_event());
        let (target, rx) = collector();
        relay.connect(target);
        assert!(matches!(rx.try_recv(), Ok(Event::ShowMainWindow)));
    }

    #[test]
    fn the_shortcut_carries_the_window_title() {
        match shortcut_event(Some("Notepad".to_owned())) {
            Event::GlobalShortcut {
                active_window_title,
            } => assert_eq!(active_window_title.as_deref(), Some("Notepad")),
            other => panic!("unexpected {other:?}"),
        }
        assert!(matches!(
            shortcut_event(None),
            Event::GlobalShortcut {
                active_window_title: None
            }
        ));
    }

    #[test]
    fn tray_picker_and_verifier_answers_are_wrapped_untouched() {
        assert!(matches!(
            tray_event(TrayAction::Quit),
            Event::Tray(TrayAction::Quit)
        ));
        match picked_event(Picked {
            token: 7,
            path: None,
        }) {
            Event::Picked(picked) => assert_eq!(picked.token, 7),
            other => panic!("unexpected {other:?}"),
        }
        let answer = Verification {
            token: 3,
            outcome: VerificationOutcome::Cancelled,
        };
        match verification_event(answer.clone()) {
            Event::SystemVerification(got) => assert_eq!(got, answer),
            other => panic!("unexpected {other:?}"),
        }
    }
}
