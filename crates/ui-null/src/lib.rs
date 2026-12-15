//! Headless fake GUI used by tests of the application logic.
//!
//! `NullUi` draws nothing and decides nothing. It is a [`Frontend`] and an [`UpdateSink`] that
//! applies every update synchronously on the calling thread, keeps the folded state
//! ([`Mirror`]) for a test to read, and models what a real GUI does with the messages it must
//! not keep: revealed secrets and TOTP codes are held only until concealed, hidden or released
//! (and are wiped on drop, being [`SecretText`]); one-off requests (raise a surface, clear the
//! password boxes) are logged as [`TransientEvent`]s, which never contain a secret.
//!
//! It also lets a test act as the user: [`NullUi::send_action`] and a few thin helpers push
//! [`Action`]s into the app's [`ActionSink`]. The helpers read the dialog or snapshot the app
//! sent and send what the user would; none of them contains application logic.
//!
//! # Typical test
//!
//! ```text
//! let ui = NullUi::connected(app_actions);          // actions go to the app
//! app.attach(ui.update_sink());                     // updates come back here
//! ui.ready();                                       // the GUI "built" the first snapshot
//! assert!(ui.is_open(Surface::Unlock));
//! ui.submit_password("correct horse");              // as a user would
//! assert_eq!(ui.lifecycle(), Some(Lifecycle::Unlocked));
//! assert_eq!(ui.main_titles(), ["Bank", "Mail"]);   // rows through RowView
//! ```
//!
//! # Threading
//!
//! The state sits behind a mutex because [`UpdateSink`] takes `&self` and is `Send + Sync`.
//! Every accessor locks briefly and returns owned data, except [`NullUi::with_snapshot`]: do
//! not call the `NullUi` (or anything that may reach it, such as the app) from inside its
//! closure. [`NullUi::send_action`] holds no lock while the action is handed over, so an app
//! that answers synchronously on the same thread may send updates back from inside it.
//!
//! This crate depends only on `aegis-ui-api`; `tests/dependency_graph.rs` enforces it (V8).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_ui_api::{
    Action, ActionSink, AppAction, ChoiceId, ChoiceRole, Dialog, EntryId, EntryRow, Frontend,
    Lifecycle, MainAction, Mirror, Notice, RevealTarget, RowView, SecretText, Snapshot, Surface,
    TotpOwner, Transient, UiUpdate, UnlockAction, UpdateSink, WindowGeometry,
};

mod recorder;

pub use recorder::ActionRecorder;

/// What a GUI did on a [`Transient`] that it does not keep. Never holds a secret: the value of a
/// reveal and the digits of a TOTP code are held in the [`NullUi`] while shown, and read with
/// [`NullUi::revealed_text`] / [`NullUi::totp_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransientEvent {
    /// A secret was shown in place of its mask.
    Revealed(RevealTarget),
    /// One revealed value was masked again.
    Concealed(RevealTarget),
    /// Every revealed value was masked again.
    ConcealedAll,
    /// The password boxes were emptied.
    SecretInputsCleared,
    /// A TOTP code was shown or refreshed.
    TotpShown {
        /// Whose code.
        owner: TotpOwner,
        /// Seconds until it changes.
        seconds_remaining: u32,
        /// Length of a period.
        period: u32,
    },
    /// A TOTP code stopped being shown.
    TotpHidden(TotpOwner),
    /// A surface was brought to the front.
    Raised(Surface),
}

#[derive(Default)]
struct Inner {
    mirror: Mirror,
    released: bool,
    releases: usize,
    revealed: HashMap<RevealTarget, SecretText>,
    totp: HashMap<TotpOwner, (SecretText, u32, u32)>,
    events: Vec<TransientEvent>,
    dropped_transients: usize,
}

impl Inner {
    fn apply(&mut self, update: UiUpdate) {
        let is_release = matches!(update, UiUpdate::Release);
        let is_snapshot = matches!(update, UiUpdate::Snapshot(_));
        let transient = self.mirror.apply(update);
        if is_release {
            // Destroying the windows drops every revealed value and code with them.
            self.released = true;
            self.releases += 1;
            self.revealed.clear();
            self.totp.clear();
        }
        if is_snapshot {
            self.released = false;
        }
        if let Some(transient) = transient {
            self.transient(transient);
        }
    }

    fn transient(&mut self, transient: Transient) {
        // With no windows (before the first snapshot, after a release) there is nothing to show
        // a secret in or to raise: a real GUI drops the message, and so does this one.
        let drawing = self.mirror.state().is_some();
        match transient {
            Transient::Reveal { target, value } => {
                if drawing {
                    self.revealed.insert(target, value);
                    self.events.push(TransientEvent::Revealed(target));
                } else {
                    self.dropped_transients += 1;
                }
            }
            Transient::Conceal(target) => {
                self.revealed.remove(&target);
                self.events.push(TransientEvent::Concealed(target));
            }
            Transient::ConcealAll => {
                self.revealed.clear();
                self.events.push(TransientEvent::ConcealedAll);
            }
            Transient::ClearSecretInputs => self.events.push(TransientEvent::SecretInputsCleared),
            Transient::TotpCode(code) => {
                if drawing {
                    self.events.push(TransientEvent::TotpShown {
                        owner: code.owner,
                        seconds_remaining: code.seconds_remaining,
                        period: code.period,
                    });
                    self.totp
                        .insert(code.owner, (code.code, code.seconds_remaining, code.period));
                } else {
                    self.dropped_transients += 1;
                }
            }
            Transient::TotpHidden(owner) => {
                self.totp.remove(&owner);
                self.events.push(TransientEvent::TotpHidden(owner));
            }
            Transient::Raise(surface) => {
                if drawing {
                    self.events.push(TransientEvent::Raised(surface));
                } else {
                    self.dropped_transients += 1;
                }
            }
        }
    }
}

/// The fake GUI. Cheap to clone: every clone is a handle to the same state, so a test keeps one,
/// hands another to the app as its [`UpdateSink`] ([`update_sink`](Self::update_sink)) and
/// passes a third to a helper thread if it wants.
#[derive(Clone, Default)]
pub struct NullUi {
    inner: Arc<Mutex<Inner>>,
    actions: Option<Arc<dyn ActionSink>>,
}

impl fmt::Debug for NullUi {
    /// Shows counts only: nothing the GUI holds, secret or not.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.lock();
        f.debug_struct("NullUi")
            .field("has_state", &inner.mirror.state().is_some())
            .field("released", &inner.released)
            .field("revealed", &inner.revealed.len())
            .field("totp_codes", &inner.totp.len())
            .field("rejected_updates", &inner.mirror.rejected())
            .finish_non_exhaustive()
    }
}

impl NullUi {
    /// A fake GUI with no state and no connection to an app (actions cannot be sent).
    pub fn new() -> Self {
        Self::default()
    }

    /// A fake GUI whose actions go to `actions`.
    pub fn connected(actions: Arc<dyn ActionSink>) -> Self {
        Self {
            inner: Arc::default(),
            actions: Some(actions),
        }
    }

    /// The handle the app uses to send updates; applies them synchronously on the caller's
    /// thread.
    pub fn update_sink(&self) -> Arc<dyn UpdateSink> {
        Arc::new(self.clone())
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic in another test thread must not hide the state from this one.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // ---- the state ---------------------------------------------------------------------

    /// A copy of the current state; `None` before the first snapshot and after a release.
    pub fn snapshot(&self) -> Option<Snapshot> {
        self.lock().mirror.state().cloned()
    }

    /// Runs `read` on the current state without copying it. Do not call the `NullUi` from
    /// inside `read` (see the crate docs).
    pub fn with_snapshot<R>(&self, read: impl FnOnce(&Snapshot) -> R) -> Option<R> {
        self.lock().mirror.state().map(read)
    }

    /// True when there is a state to draw.
    pub fn has_state(&self) -> bool {
        self.lock().mirror.state().is_some()
    }

    /// True after a [`UiUpdate::Release`] until the next snapshot: the GUI has no windows. False
    /// before the first snapshot (never built, not released).
    pub fn is_released(&self) -> bool {
        self.lock().released
    }

    /// How many releases have happened.
    pub fn release_count(&self) -> usize {
        self.lock().releases
    }

    /// Partial updates refused so far (see [`Mirror::rejected`]); 0 with a correct app.
    pub fn rejected_updates(&self) -> usize {
        self.lock().mirror.rejected()
    }

    /// Locked or unlocked, per the current state.
    pub fn lifecycle(&self) -> Option<Lifecycle> {
        self.with_snapshot(|s| s.lifecycle)
    }

    /// True when `surface` is open in the current state (false with no state).
    pub fn is_open(&self, surface: Surface) -> bool {
        self.with_snapshot(|s| s.is_open(surface)).unwrap_or(false)
    }

    /// The open dialogs, the last one on top.
    pub fn dialogs(&self) -> Vec<Dialog> {
        self.with_snapshot(|s| s.dialogs.clone())
            .unwrap_or_default()
    }

    /// The dialog that takes input, if any.
    pub fn top_dialog(&self) -> Option<Dialog> {
        self.with_snapshot(|s| s.dialogs.last().cloned()).flatten()
    }

    /// The status message, if any.
    pub fn notice(&self) -> Option<Notice> {
        self.with_snapshot(|s| s.notice.clone()).flatten()
    }

    /// The rows the main list shows, in display order (empty with no main window).
    pub fn main_rows(&self) -> Vec<EntryRow> {
        self.with_snapshot(|s| s.main.as_ref().map(|m| shown_rows(&m.list.rows)))
            .flatten()
            .unwrap_or_default()
    }

    /// The titles the main list shows, in display order.
    pub fn main_titles(&self) -> Vec<String> {
        self.main_rows()
            .into_iter()
            .map(|row| row.title().to_owned())
            .collect()
    }

    /// The main list row with this title (the first, in display order).
    pub fn find_main_row(&self, title: &str) -> Option<EntryRow> {
        self.main_rows()
            .into_iter()
            .find(|row| row.title() == title)
    }

    /// The selected entry of the main list.
    pub fn selected_entry(&self) -> Option<EntryId> {
        self.with_snapshot(|s| s.main.as_ref().and_then(|m| m.list.selected))
            .flatten()
    }

    /// The rows the quick-search popup shows, in display order (empty when it is closed).
    pub fn popup_rows(&self) -> Vec<EntryRow> {
        self.with_snapshot(|s| s.quick_search.as_ref().map(|p| shown_rows(&p.rows)))
            .flatten()
            .unwrap_or_default()
    }

    // ---- what the GUI holds only while shown -------------------------------------------

    /// The revealed text of `target`, if currently shown. Copies the secret into a plain
    /// `String`: for assertions only.
    pub fn revealed_text(&self, target: RevealTarget) -> Option<String> {
        self.lock()
            .revealed
            .get(&target)
            .map(|secret| secret.as_str().to_owned())
    }

    /// How many values are revealed now.
    pub fn revealed_count(&self) -> usize {
        self.lock().revealed.len()
    }

    /// The TOTP code shown for `owner`, if any. Copies the secret: for assertions only.
    pub fn totp_text(&self, owner: TotpOwner) -> Option<String> {
        self.lock()
            .totp
            .get(&owner)
            .map(|(code, _, _)| code.as_str().to_owned())
    }

    /// `(seconds_remaining, period)` of the TOTP code shown for `owner`.
    pub fn totp_countdown(&self, owner: TotpOwner) -> Option<(u32, u32)> {
        self.lock()
            .totp
            .get(&owner)
            .map(|&(_, left, period)| (left, period))
    }

    /// Every transient received so far that the GUI acted on, oldest first.
    pub fn events(&self) -> Vec<TransientEvent> {
        self.lock().events.clone()
    }

    /// Like [`events`](Self::events), and forgets them.
    pub fn take_events(&self) -> Vec<TransientEvent> {
        std::mem::take(&mut self.lock().events)
    }

    /// How many times the password boxes were emptied.
    pub fn secret_inputs_cleared(&self) -> usize {
        self.lock()
            .events
            .iter()
            .filter(|event| **event == TransientEvent::SecretInputsCleared)
            .count()
    }

    /// Transients dropped because there were no windows to show them in (a reveal, a TOTP code
    /// or a raise that arrived before the first snapshot or after a release).
    pub fn dropped_transients(&self) -> usize {
        self.lock().dropped_transients
    }

    // ---- acting as the user ------------------------------------------------------------

    /// Sends `action` to the app. Panics when this `NullUi` was built with [`new`](Self::new)
    /// and so has nowhere to send it (a bug in the test).
    pub fn send_action(&self, action: Action) {
        let sink = self
            .actions
            .as_ref()
            .expect("NullUi has no action sink: build it with NullUi::connected");
        sink.send(action);
    }

    /// [`AppAction::Ready`]: the GUI is built and drawing.
    pub fn ready(&self) {
        self.send_action(Action::App(AppAction::Ready));
    }

    /// [`AppAction::Activity`].
    pub fn activity(&self) {
        self.send_action(Action::App(AppAction::Activity));
    }

    /// [`AppAction::WindowActivated`]: the main window is in front again (D79/262).
    pub fn window_activated(&self) {
        self.send_action(Action::App(AppAction::WindowActivated));
    }

    /// [`AppAction::WindowPlaced`]: the user resized the main window (D147).
    pub fn window_placed(&self, window: WindowGeometry) {
        self.send_action(Action::App(AppAction::WindowPlaced(window)));
    }

    /// [`AppAction::Lock`].
    pub fn lock_database(&self) {
        self.send_action(Action::App(AppAction::Lock));
    }

    /// Submits the unlock screen with a typed password.
    pub fn submit_password(&self, password: &str) {
        self.send_action(Action::Unlock(UnlockAction::Submit {
            password: Some(SecretText::copy_of(password)),
        }));
    }

    /// Types `query` into the main search box.
    pub fn search(&self, query: &str) {
        self.send_action(Action::Main(MainAction::Search(query.to_owned())));
    }

    /// Selects an entry in the main list.
    pub fn select_entry(&self, entry: EntryId) {
        self.send_action(Action::Main(MainAction::SelectEntry(Some(entry))));
    }

    /// [`Action::Reveal`].
    pub fn reveal(&self, target: RevealTarget) {
        self.send_action(Action::Reveal(target));
    }

    /// [`Action::Conceal`].
    pub fn conceal(&self, target: RevealTarget) {
        self.send_action(Action::Conceal(target));
    }

    /// Answers the top dialog with `choice`. Returns `false`, sending nothing, when no dialog
    /// is open.
    pub fn answer_top_dialog(&self, choice: ChoiceId) -> bool {
        let Some(dialog) = self.top_dialog() else {
            return false;
        };
        self.send_action(Action::Dialog {
            dialog: dialog.id,
            choice,
        });
        true
    }

    /// Answers the top dialog with its first choice of `role`. Returns `false`, sending
    /// nothing, when there is no dialog or no such choice.
    pub fn answer_top_dialog_with_role(&self, role: ChoiceRole) -> bool {
        let Some(dialog) = self.top_dialog() else {
            return false;
        };
        let Some(choice) = dialog.choices.iter().find(|c| c.role == role) else {
            return false;
        };
        self.answer_top_dialog(choice.id)
    }

    /// What Escape or the close button does on the top dialog: answers with its
    /// `cancel_choice`. Returns `false`, sending nothing, when there is no dialog or it cannot
    /// be dismissed that way.
    pub fn dismiss_top_dialog(&self) -> bool {
        match self.top_dialog().and_then(|dialog| dialog.cancel_choice) {
            Some(choice) => self.answer_top_dialog(choice),
            None => false,
        }
    }

    /// What `Enter` does on the top dialog: answers with its `default_choice`. Returns
    /// `false`, sending nothing, when there is no dialog or `Enter` does nothing on it.
    pub fn press_enter_on_dialog(&self) -> bool {
        match self.top_dialog().and_then(|dialog| dialog.default_choice) {
            Some(choice) => self.answer_top_dialog(choice),
            None => false,
        }
    }
}

impl Frontend for NullUi {
    fn apply(&mut self, update: UiUpdate) {
        self.lock().apply(update);
    }
}

impl UpdateSink for NullUi {
    fn send(&self, update: UiUpdate) {
        self.lock().apply(update);
    }
}

/// The rows a view shows, in display order (what a list widget would draw).
pub fn shown_rows(view: &RowView) -> Vec<EntryRow> {
    (0..view.len())
        .filter_map(|i| view.row(i).cloned())
        .collect()
}

#[cfg(test)]
mod tests;
