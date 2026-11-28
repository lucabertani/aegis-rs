//! The automatic lock after inactivity (D11, step 2.6).
//!
//! While a database is unlocked the app locks it by itself once the configured time
//! ([`AUTO_LOCK_MINUTES`](crate::AUTO_LOCK_MINUTES), default 15, no "off") has passed since the
//! last activity. The count is driven by the injected clock through
//! [`App::tick`] and reported as [`Timer::InactivityLock`](crate::Timer) like every other
//! deadline: no thread, no operating-system code. The lock itself is
//! [`App::lock_automatically`], the one path shared with the screen lock and the suspend
//! (D60/151: try to save, lock anyway, warn if the save failed).
//!
//! # What counts as activity
//!
//! The plan only says "inattività". The most conservative reading is implemented, in one
//! place ([`counts_as_activity`] for actions, [`event_counts_as_activity`] for events): every
//! [`Action`] from the GUI is activity (the user did something in Aegis, the quick-search
//! popup included, D61/172); of the events only the global shortcut is (the user pressed it,
//! D61/172); app-internal events (timers, file polls, job results, the automatic reload) and
//! the platform's tray and file-dialog events are not. A platform layer
//! that wants more (the user is typing elsewhere on the computer) reports it with
//! [`Event::UserActivity`](crate::Event) or [`Event::SystemIdle`](crate::Event); nothing sends
//! them yet (Phase 3).
//!
//! # Clocks
//!
//! The deadline is measured on the monotonic clock. A monotonic clock may stop while the
//! computer sleeps, so [`App::tick`] also compares the wall clock: the idle time is the larger of
//! the two (the safe side: it can only lock earlier). A wall clock that goes backwards counts
//! as no time. The wall clock has whole-second resolution, so one second is not counted, to
//! never lock early because of rounding.

use std::time::Duration;

use aegis_ui_api::Action;

use crate::{App, Event};

/// Whether `action` counts as user activity. The single place that decides (question 168):
/// every action of the GUI does.
fn counts_as_activity(action: &Action) -> bool {
    let _ = action;
    true
}

/// Whether `event` counts as user activity, the twin of [`counts_as_activity`]: the global
/// shortcut does (D61/172). [`Event::UserActivity`] and [`Event::SystemIdle`] report their own
/// activity. Showing the main window from the tray does not (not decided: left as it was).
fn event_counts_as_activity(event: &Event) -> bool {
    matches!(event, Event::GlobalShortcut { .. })
}

impl App {
    /// Records that the user did something now. Activity never moves backwards.
    pub(crate) fn note_activity(&mut self) {
        self.note_activity_ago(Duration::ZERO);
    }

    /// Records activity that happened `ago` before now (never earlier than what is known).
    pub(crate) fn note_activity_ago(&mut self, ago: Duration) {
        let now = self.services.clock.monotonic_ms();
        let unix = self.services.clock.unix_seconds();
        let ago_ms = u64::try_from(ago.as_millis()).unwrap_or(u64::MAX);
        let at = now.saturating_sub(ago_ms);
        if at >= self.last_activity_ms {
            // the two readings move together, so a wall clock that was set back is forgotten
            self.last_activity_ms = at;
            self.last_activity_unix =
                unix.saturating_sub(i64::try_from(ago.as_secs()).unwrap_or(i64::MAX));
        }
    }

    /// An action arrived: if the time was already up, lock first (the action then meets a
    /// locked app); otherwise it counts as activity when [`counts_as_activity`] says so.
    pub(crate) fn on_action_activity(&mut self, action: &Action) {
        self.lock_if_inactive();
        if counts_as_activity(action) {
            self.note_activity();
        }
    }

    /// An event arrived: as for an action, if the time was already up, lock first (the event
    /// then meets a locked app and cannot revive the session); otherwise it counts as activity
    /// when [`event_counts_as_activity`] says so.
    pub(crate) fn on_event_activity(&mut self, event: &Event) {
        if event_counts_as_activity(event) {
            self.lock_if_inactive();
            self.note_activity();
        }
    }

    /// The time of inactivity after which the database locks.
    fn inactivity_limit_ms(&self) -> u64 {
        u64::from(self.settings.values.auto_lock_minutes) * 60_000
    }

    /// When the inactivity lock is due on the monotonic clock; `None` while no database is
    /// unlocked.
    pub(crate) fn inactivity_deadline(&self) -> Option<u64> {
        self.is_unlocked().then(|| {
            self.last_activity_ms
                .saturating_add(self.inactivity_limit_ms())
        })
    }

    /// Milliseconds without activity: the larger of the monotonic and the wall-clock reading.
    fn idle_ms(&self) -> u64 {
        let mono = self
            .services
            .clock
            .monotonic_ms()
            .saturating_sub(self.last_activity_ms);
        let wall_seconds = self
            .services
            .clock
            .unix_seconds()
            .saturating_sub(self.last_activity_unix)
            .saturating_sub(1);
        let wall = u64::try_from(wall_seconds)
            .unwrap_or(0)
            .saturating_mul(1000);
        mono.max(wall)
    }

    /// Locks when a database is unlocked and the time without activity has run out.
    pub(crate) fn lock_if_inactive(&mut self) {
        if self.is_unlocked() && self.idle_ms() >= self.inactivity_limit_ms() {
            self.lock_automatically();
        }
    }
}
