//! TEST ONLY: answers the passkey window from a file (cargo feature `e2e-answer`, off by default,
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
//! <position>` (the group of a new passkey, step 6.20), over and over (an action with no window
//! open does nothing). The check writes the file in one go (a temporary file renamed
//! over the name) before it makes the browser ask, and deletes it when the page has its answer:
//! so the answer does not depend on how long the request takes to arrive.

use std::sync::Arc;
use std::time::{Duration, Instant};

use aegis_ui_api::{Action, ActionSink, PasskeyAction};

/// The variable that names the answer file.
const VARIABLE: &str = "AEGIS_E2E_ANSWER_FILE";
/// How long the window is left on screen before the answer is given.
const SHOW_FOR: Duration = Duration::from_millis(1500);

/// The action a line of the file names.
fn parse(line: &str) -> Option<PasskeyAction> {
    let mut words = line.split_whitespace();
    match (words.next()?, words.next()) {
        ("confirm", None) => Some(PasskeyAction::Confirm),
        ("cancel", None) => Some(PasskeyAction::Cancel),
        ("select", Some(position)) => position.parse().ok().map(PasskeyAction::Select),
        ("group", Some(position)) => position.parse().ok().map(PasskeyAction::SelectGroup),
        _ => None,
    }
}

/// Starts the thread, when the variable is set.
pub fn start(actions: Arc<dyn ActionSink>) {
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
                for action in text.lines().filter_map(parse) {
                    actions.send(Action::Passkey(action));
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lines_name_the_actions() {
        assert_eq!(parse("confirm"), Some(PasskeyAction::Confirm));
        assert_eq!(parse(" cancel "), Some(PasskeyAction::Cancel));
        assert_eq!(parse("select 2"), Some(PasskeyAction::Select(2)));
        assert_eq!(parse("group 1"), Some(PasskeyAction::SelectGroup(1)));
        assert_eq!(parse("group"), None);
        assert_eq!(parse("select"), None);
        assert_eq!(parse("select x"), None);
        assert_eq!(parse("confirm now"), None);
        assert_eq!(parse(""), None);
    }
}
