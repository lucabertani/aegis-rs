//! What the window tells the app on its own, apart from what the user commands: it was minimised,
//! it came back to the front, the user is active.
//!
//! The native events are read by the shell (`shell.rs`, `watch_window_events`); what each means
//! for the app is decided here, in plain Rust, so that it is tested without a window.
//!
//! The rule that matters (D80/269): a key, a click, a scroll or a move of the mouse is sent to the
//! app as [`AppAction::Activity`] **and as nothing else**. What the user commanded with it (select,
//! search, press a button) is sent by its own handler. The app takes [`AppAction::Activity`] for a
//! sign of life and not for an answer to a notice that stays, so a mouse that passes over the
//! window, or a key that does nothing, does not remove the warning the user has not read.

use std::time::{Duration, Instant};

use aegis_ui_api::{Action, AppAction};

/// How often at most the GUI tells the app that the user is active (the contract says about
/// once a second).
pub(crate) const ACTIVITY_INTERVAL: Duration = Duration::from_secs(1);

/// Remembers what the window needs to remember between two native events.
#[derive(Debug, Default)]
pub(crate) struct Signals {
    minimized: bool,
    last_activity: Option<Instant>,
}

impl Signals {
    /// The window was resized. A minimised window is reported with an empty size: the first such
    /// report asks the app to go to the tray if it is set to (once, not for every report).
    #[cfg(test)]
    pub(crate) fn resized(&mut self, width: u32, height: u32) -> Option<Action> {
        self.resized_from(width, height).0
    }

    /// Like [`Signals::resized`], and also says whether the window has just come back from being
    /// minimised (its first real size after an empty one): the shell then forces a full repaint
    /// (D128/860), because the renderer may have spent its own on the empty size.
    pub(crate) fn resized_from(&mut self, width: u32, height: u32) -> (Option<Action>, bool) {
        if width == 0 || height == 0 {
            let first = !std::mem::replace(&mut self.minimized, true);
            (
                first.then_some(Action::App(AppAction::MinimizeRequested)),
                false,
            )
        } else {
            (None, std::mem::replace(&mut self.minimized, false))
        }
    }

    /// The window got or lost the keyboard focus of the system. Getting it back means the window
    /// is in front again: the app looks at the file (D79/262). Not a command: it removes no
    /// notice that stays.
    pub(crate) fn focus_changed(&self, focused: bool) -> Option<Action> {
        focused.then_some(Action::App(AppAction::WindowActivated))
    }

    /// The user pressed a key, clicked, scrolled or moved the mouse at `now`. Sent at most once
    /// per [`ACTIVITY_INTERVAL`], and only as activity.
    pub(crate) fn active(&mut self, now: Instant) -> Option<Action> {
        let due = self
            .last_activity
            .is_none_or(|last| now.duration_since(last) >= ACTIVITY_INTERVAL);
        if due {
            self.last_activity = Some(now);
            Some(Action::App(AppAction::Activity))
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app_action(action: Option<Action>) -> Option<AppAction> {
        match action {
            Some(Action::App(app)) => Some(app),
            Some(other) => panic!("not an app action: {other:?}"),
            None => None,
        }
    }

    #[test]
    fn the_user_being_active_is_activity_and_nothing_else() {
        let mut signals = Signals::default();
        let start = Instant::now();
        // the first sign of life is sent at once, as activity (never as a command)
        assert_eq!(app_action(signals.active(start)), Some(AppAction::Activity));
    }

    #[test]
    fn activity_is_sent_at_most_once_a_second() {
        let mut signals = Signals::default();
        let start = Instant::now();
        assert!(signals.active(start).is_some());
        // a mouse that keeps moving
        for ms in [1, 10, 100, 500, 999] {
            assert!(signals.active(start + Duration::from_millis(ms)).is_none());
        }
        assert_eq!(
            app_action(signals.active(start + Duration::from_secs(1))),
            Some(AppAction::Activity)
        );
        // the second is counted from the last one sent
        assert!(
            signals
                .active(start + Duration::from_millis(1500))
                .is_none()
        );
        assert!(
            signals
                .active(start + Duration::from_millis(2000))
                .is_some()
        );
    }

    #[test]
    fn coming_back_to_the_front_asks_the_app_to_check_the_file() {
        let signals = Signals::default();
        assert_eq!(
            app_action(signals.focus_changed(true)),
            Some(AppAction::WindowActivated)
        );
        // losing the focus says nothing
        assert!(signals.focus_changed(false).is_none());
    }

    #[test]
    fn minimising_is_reported_once_until_the_window_is_back() {
        let mut signals = Signals::default();
        assert!(signals.resized(900, 600).is_none());
        assert_eq!(
            app_action(signals.resized(0, 0)),
            Some(AppAction::MinimizeRequested)
        );
        // Windows reports the empty size more than once
        assert!(signals.resized(0, 0).is_none());
        assert!(signals.resized(0, 40).is_none());
        // restored, and minimised again
        assert!(signals.resized(900, 600).is_none());
        assert_eq!(
            app_action(signals.resized(0, 0)),
            Some(AppAction::MinimizeRequested)
        );
    }

    #[test]
    fn coming_back_from_minimised_is_reported_once() {
        let mut signals = Signals::default();
        assert!(!signals.resized_from(900, 600).1);
        assert!(!signals.resized_from(0, 0).1);
        assert!(!signals.resized_from(0, 0).1);
        assert!(signals.resized_from(900, 600).1);
        // a later resize is not a restore
        assert!(!signals.resized_from(800, 600).1);
    }

    #[test]
    fn the_signals_are_the_actions_the_app_does_not_take_for_an_answer() {
        // What the window sends by itself is activity, the window coming back, and the user's own
        // minimising: never a command of the main window.
        let mut signals = Signals::default();
        let sent = [
            signals.active(Instant::now()),
            signals.focus_changed(true),
            signals.resized(0, 0),
        ];
        for action in sent {
            assert!(
                matches!(
                    action,
                    Some(Action::App(
                        AppAction::Activity
                            | AppAction::WindowActivated
                            | AppAction::MinimizeRequested
                    ))
                ),
                "{action:?}"
            );
        }
    }
}
