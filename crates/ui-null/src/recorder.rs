//! An [`ActionSink`] that records what it receives.

use std::sync::{Mutex, PoisonError};

use aegis_ui_api::{Action, ActionSink};

/// An [`ActionSink`] that keeps every action, in order, for a test to inspect. Stands in for
/// the app when testing the GUI side alone (and `ui-null` itself); with a real app the app's
/// own sink is used instead.
#[derive(Debug, Default)]
pub struct ActionRecorder {
    actions: Mutex<Vec<Action>>,
}

impl ActionRecorder {
    /// An empty recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Removes and returns the actions received so far, oldest first.
    pub fn take(&self) -> Vec<Action> {
        std::mem::take(&mut *self.actions.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// How many actions are waiting.
    pub fn len(&self) -> usize {
        self.actions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// True when no action is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl ActionSink for ActionRecorder {
    fn send(&self, action: Action) {
        self.actions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(action);
    }
}
