//! How app and GUI talk: two one-way, non-blocking channels.

use std::sync::mpsc;

use crate::{Action, UiUpdate};

/// Implemented by every `ui-*` crate: the object that owns the windows. It lives on the GUI
/// thread and is called only there.
///
/// A frontend must be able to:
/// - build every window from a [`UiUpdate::Snapshot`] at any time, including after a
///   [`UiUpdate::Release`];
/// - on `Release`, destroy every window and drop every framework resource it can (V2), keeping
///   only what it needs to rebuild (this object and its channels);
/// - ignore partial updates while it has no snapshot.
pub trait Frontend {
    /// Applies one update. Must not block.
    fn apply(&mut self, update: UiUpdate);
}

/// The app's handle to send updates to the GUI. Callable from any thread; never blocks.
///
/// A `ui-*` crate implements it by posting to its event loop (Slint: `invoke_from_event_loop`)
/// and calling [`Frontend::apply`] there. `ui-null` implements it by applying the update
/// immediately on the calling thread, so tests run synchronously.
///
/// `send` takes `&self` and the trait is `Send + Sync`, so an implementation needs **interior
/// mutability** (a `Mutex`, a channel sender…) for anything it keeps. A synchronous
/// implementation may call back into the app from inside `send`; the app never holds a lock of
/// its own while it sends, and an implementation must not hold one of its own while it does.
pub trait UpdateSink: Send + Sync {
    /// Queues `update` for the GUI. If the GUI is gone, the update is dropped.
    fn send(&self, update: UiUpdate);
}

/// The GUI's handle to send actions to the app. Callable from the GUI thread (and any other);
/// never blocks: the app handles actions on its own thread, in the order they were sent.
pub trait ActionSink: Send + Sync {
    /// Queues `action` for the app. If the app is gone, the action is dropped.
    fn send(&self, action: Action);
}

impl UpdateSink for mpsc::Sender<UiUpdate> {
    fn send(&self, update: UiUpdate) {
        // A closed receiver means the GUI has shut down: nothing left to update.
        let _ = mpsc::Sender::send(self, update);
    }
}

impl ActionSink for mpsc::Sender<Action> {
    fn send(&self, action: Action) {
        // A closed receiver means the app is shutting down: the action has no one to act on it.
        let _ = mpsc::Sender::send(self, action);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use super::*;
    use crate::{AppAction, SecretText, UnlockAction};

    #[test]
    fn mpsc_senders_deliver_in_order() {
        let (tx, rx) = mpsc::channel::<Action>();
        let sink: Arc<dyn ActionSink> = Arc::new(tx);
        sink.send(Action::App(AppAction::Ready));
        sink.send(Action::Unlock(UnlockAction::Submit {
            password: Some(SecretText::copy_of("pw")),
        }));
        assert!(matches!(rx.recv(), Ok(Action::App(AppAction::Ready))));
        match rx.recv() {
            Ok(Action::Unlock(UnlockAction::Submit { password: Some(pw) })) => {
                assert_eq!(pw.as_str(), "pw");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn sending_to_a_closed_channel_does_not_panic_or_block() {
        let (tx, rx) = mpsc::channel::<UiUpdate>();
        drop(rx);
        UpdateSink::send(&tx, UiUpdate::Release);
        let (tx, rx) = mpsc::channel::<Action>();
        drop(rx);
        ActionSink::send(&tx, Action::App(AppAction::Lock));
    }

    #[test]
    fn sinks_cross_threads() {
        let (tx, rx) = mpsc::channel::<UiUpdate>();
        let sink: Arc<dyn UpdateSink> = Arc::new(tx);
        let worker = std::thread::spawn(move || sink.send(UiUpdate::Release));
        worker.join().expect("worker");
        assert!(matches!(rx.recv(), Ok(UiUpdate::Release)));
    }
}
