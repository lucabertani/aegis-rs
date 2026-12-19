//! TEST ONLY: answers the windows of the app from a file (cargo feature `e2e-answer`, off by default,
//! D126, step 7.8).
//!
//! The end-to-end check of `extension/browser-check/e2e-app.mjs` drives a real browser against the
//! real app, and somebody has to click in the confirmation window of a passkey. The script builds
//! **a separate binary** with this feature, in a separate target folder, and uses it only as the
//! app under test; the program the user runs, and the bridge program the browser starts, are built
//! without it and contain none of this (the test `tests/e2e_feature.rs` looks for the variable name
//! below in the executable).
//!
//! How it works: when the variable `AEGIS_E2E_ANSWER_FILE` names a file, a thread looks at it
//! every 150 ms. While the file exists, and 1.5 s after it was first seen (so that the real window
//! is built and drawn on screen), the thread sends to the app, as the GUI would, the actions the
//! file names, one per line: `confirm`, `cancel`, `select <position>` (an account), `group
//! <position>` (the group of a new passkey, step 6.20), `unlock <password>` (the unlock screen) and
//! `approve <code>` (the dialog that approves a browser, only when it shows that confirmation code:
//! what the user is asked to compare), the last two for macOS (M3.4 of `PLAN-MACOS.md`), over and over (an action with no window
//! open does nothing). The check writes the file in one go (a temporary file renamed
//! over the name) before it makes the browser ask, and deletes it when the page has its answer:
//! so the answer does not depend on how long the request takes to arrive.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use aegis_ui_api::{
    Action, ActionSink, ChoiceRole, Dialog, DialogKind, PasskeyAction, SecretText, StateUpdate,
    UiUpdate, UnlockAction, UpdateSink,
};

/// The variable that names the answer file.
const VARIABLE: &str = "AEGIS_E2E_ANSWER_FILE";
/// How long the window is left on screen before the answer is given.
const SHOW_FOR: Duration = Duration::from_millis(1500);

/// The dialogs that are open, as the GUI was told.
pub type Dialogs = Arc<Mutex<Vec<Dialog>>>;

/// Hands every update on to the GUI, after taking note of the dialogs.
struct Watched {
    gui: Arc<dyn UpdateSink>,
    dialogs: Dialogs,
}

impl Watched {
    fn note(&self, update: &StateUpdate) {
        if let StateUpdate::Dialogs(open) = update {
            self.set(open);
        }
    }

    fn set(&self, open: &[Dialog]) {
        *self.dialogs.lock().unwrap_or_else(PoisonError::into_inner) = open.to_vec();
    }
}

impl UpdateSink for Watched {
    fn send(&self, update: UiUpdate) {
        match &update {
            UiUpdate::Snapshot(state) => self.set(&state.dialogs),
            UiUpdate::State(one) => self.note(one),
            UiUpdate::Batch(several) => several.iter().for_each(|one| self.note(one)),
            UiUpdate::Transient(_) | UiUpdate::Release => {}
        }
        self.gui.send(update);
    }
}

/// The way to the GUI to give the app instead of `gui`, and the dialogs seen passing on it.
pub fn watch(gui: Arc<dyn UpdateSink>) -> (Arc<dyn UpdateSink>, Dialogs) {
    let dialogs = Dialogs::default();
    let watched = Watched {
        gui,
        dialogs: dialogs.clone(),
    };
    (Arc::new(watched), dialogs)
}

/// The click on "associate" of the dialog that approves a browser, if it is open and shows `code`.
fn approval(open: &[Dialog], code: &str) -> Option<Action> {
    let dialog = open.iter().find(|dialog| {
        matches!(dialog.kind, DialogKind::BrowserAssociation { .. })
            && dialog.message.contains(code)
    })?;
    let choice = dialog
        .choices
        .iter()
        .find(|choice| choice.role == ChoiceRole::Primary)?;
    Some(Action::Dialog {
        dialog: dialog.id,
        choice: choice.id,
    })
}

/// The action a line of the file names, with the dialogs that are open.
fn parse(line: &str, open: &[Dialog]) -> Option<Action> {
    // the code has a space in the middle (`1234 5678`)
    if let Some(code) = line.trim().strip_prefix("approve ") {
        return approval(open, code.trim());
    }
    let mut words = line.split_whitespace();
    let action = match (words.next()?, words.next()) {
        ("confirm", None) => PasskeyAction::Confirm,
        ("cancel", None) => PasskeyAction::Cancel,
        ("select", Some(position)) => PasskeyAction::Select(position.parse().ok()?),
        ("group", Some(position)) => PasskeyAction::SelectGroup(position.parse().ok()?),
        ("unlock", Some(password)) => {
            return Some(Action::Unlock(UnlockAction::Submit {
                password: Some(SecretText::from_string(password.to_owned())),
            }));
        }
        _ => return None,
    };
    Some(Action::Passkey(action))
}

/// Starts the thread, when the variable is set.
pub fn start(actions: Arc<dyn ActionSink>, dialogs: Dialogs) {
    let Some(path) = std::env::var_os(VARIABLE) else {
        return;
    };
    std::thread::spawn(move || {
        // the content of the file and when it was first seen
        let mut seen: Option<(String, Instant)> = None;
        loop {
            std::thread::sleep(Duration::from_millis(150));
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            if text.trim().is_empty() {
                seen = None;
                continue;
            }
            let since = match &seen {
                Some((known, since)) if *known == text => *since,
                _ => {
                    let now = Instant::now();
                    seen = Some((text.clone(), now));
                    now
                }
            };
            if since.elapsed() >= SHOW_FOR {
                let open = dialogs
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                for action in text.lines().filter_map(|line| parse(line, &open)) {
                    actions.send(action);
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::{ChoiceId, DialogChoice, DialogId};

    use super::*;

    fn passkey(line: &str) -> Option<PasskeyAction> {
        match parse(line, &[]) {
            Some(Action::Passkey(action)) => Some(action),
            None => None,
            Some(_) => panic!("{line} is not about a passkey"),
        }
    }

    #[test]
    fn the_lines_name_the_actions() {
        assert_eq!(passkey("confirm"), Some(PasskeyAction::Confirm));
        assert_eq!(passkey(" cancel "), Some(PasskeyAction::Cancel));
        assert_eq!(passkey("select 2"), Some(PasskeyAction::Select(2)));
        assert_eq!(passkey("group 1"), Some(PasskeyAction::SelectGroup(1)));
        for nothing in [
            "group",
            "select",
            "select x",
            "confirm now",
            "",
            "unlock",
            "approve",
        ] {
            assert_eq!(passkey(nothing), None, "{nothing}");
        }
        assert!(matches!(
            parse("unlock some-password", &[]),
            Some(Action::Unlock(UnlockAction::Submit { password: Some(_) }))
        ));
    }

    fn dialog(kind: DialogKind, message: &str) -> Dialog {
        let choice = |id, role| DialogChoice {
            id: ChoiceId::new(id),
            label: String::new(),
            role,
        };
        Dialog {
            id: DialogId::new(7),
            kind,
            title: String::new(),
            message: message.to_owned(),
            detail: None,
            choices: vec![
                choice(1, ChoiceRole::Cancel),
                choice(2, ChoiceRole::Primary),
            ],
            default_choice: None,
            cancel_choice: None,
        }
    }

    #[test]
    fn a_browser_is_approved_only_with_the_code_the_dialog_shows() {
        struct Nobody;
        impl UpdateSink for Nobody {
            fn send(&self, _update: UiUpdate) {}
        }
        let (sink, seen) = watch(Arc::new(Nobody));
        let browser = || DialogKind::BrowserAssociation {
            browser: "edge".to_owned(),
        };
        let open = vec![
            dialog(DialogKind::Info, "1234 5678"),
            dialog(browser(), "the code is 1234 5678."),
        ];
        sink.send(UiUpdate::Batch(vec![StateUpdate::Dialogs(open)]));
        let open = seen.lock().unwrap().clone();
        assert!(matches!(
            parse("approve 1234 5678", &open),
            Some(Action::Dialog { dialog, choice })
                if dialog == DialogId::new(7) && choice == ChoiceId::new(2)
        ));
        assert!(parse("approve 8765 4321", &open).is_none());
        sink.send(UiUpdate::State(StateUpdate::Dialogs(Vec::new())));
        assert!(parse("approve 1234 5678", &seen.lock().unwrap()).is_none());
    }
}
