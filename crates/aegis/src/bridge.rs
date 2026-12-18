//! Native-messaging bridge mode (step 8.0, D115).
//!
//! A browser starts the native host with arguments no user types, and this executable is the
//! native host: when the command line is one of the two shapes below the program runs the
//! bridge of the `aegis-nm-host` library on its standard streams and exits, before anything
//! else of the program exists (no single-instance claim, no registry, no settings, no GUI).
//!
//! - Chrome and Edge (documented by Chrome): the origin of the extension, `chrome-extension://<id>/`,
//!   and on Windows also `--parent-window=<decimal handle>`, in that order;
//! - Firefox (documented by MDN): the complete path of the app manifest, then the id of the
//!   add-on (`aegis@aegis.local`).
//!
//! Anything else is a normal start. The shapes are matched exactly, so no option of a normal
//! start (`--data-dir`, ...) can be taken for a browser and the other way round.
//!
//! The channel is always the user's (`aegis_ipc::pipe::channel_path()`), as the separate bridge always
//! did: a browser cannot pass options, so an instance with its own `--data-dir` (D82/278) is not
//! reached by a browser; only `--browser-pipe <path>` at the end of a bridge command line names
//! another one, for tests and measurements, like the option of the same name of a normal start.
//! `--data-dir` is not part of the bridge command line.

use std::ffi::OsString;
use std::process::ExitCode;

use aegis_nm_host::Outcome;

use crate::nativehost::FIREFOX_EXTENSION_ID;

const CHROME_SCHEME: &str = "chrome-extension://";
const PARENT_WINDOW: &str = "--parent-window=";

/// A launch recognised as a browser starting the native host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The channel (pipe or socket) to bridge to: `None` is the user's.
    pub pipe: Option<String>,
}

/// Whether `arguments` (after the program name) are a browser starting the native host.
pub fn detect(arguments: &[OsString]) -> Option<Launch> {
    // a trailing `--browser-pipe <path>` (tests only) is split off first
    let (arguments, pipe) = match arguments {
        [rest @ .., flag, path] if flag == "--browser-pipe" => {
            let path = path.to_str().filter(|path| !path.is_empty())?;
            (rest, Some(path.to_owned()))
        }
        _ => (arguments, None),
    };
    let text: Option<Vec<&str>> = arguments.iter().map(|a| a.to_str()).collect();
    let text = text?;
    let is_browser = match text.as_slice() {
        [origin] => is_chrome_origin(origin),
        [first, second] => {
            (is_chrome_origin(first) && is_parent_window(second)) || is_firefox(first, second)
        }
        _ => false,
    };
    is_browser.then_some(Launch { pipe })
}

/// `chrome-extension://<id>/` (the final slash is part of the origin Chrome passes; MDN writes it
/// without, so both are accepted). The id is not checked here: the manifest of the host decides
/// which extensions the browser lets start it.
fn is_chrome_origin(argument: &str) -> bool {
    let Some(id) = argument.strip_prefix(CHROME_SCHEME) else {
        return false;
    };
    let id = id.strip_suffix('/').unwrap_or(id);
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_parent_window(argument: &str) -> bool {
    argument
        .strip_prefix(PARENT_WINDOW)
        .is_some_and(|handle| !handle.is_empty() && handle.bytes().all(|b| b.is_ascii_digit()))
}

/// Firefox: the path of the manifest (not an option) and the id of our add-on.
fn is_firefox(manifest: &str, id: &str) -> bool {
    !manifest.is_empty() && !manifest.starts_with("--") && id == FIREFOX_EXTENSION_ID
}

/// Runs the bridge on stdin and stdout until a side ends. The process is a Windows-subsystem one,
/// with no console: the standard streams are the handles the browser gave it (a closed or absent
/// one reads as the end of the stream and swallows writes, never a crash).
pub fn run(launch: &Launch) -> ExitCode {
    // with no usable address there is nothing to connect to: the bridge runs anyway, and answers
    // the browser that the app is not there
    let path = launch
        .pipe
        .clone()
        .or_else(aegis_ipc::pipe::channel_path)
        .unwrap_or_default();
    match aegis_nm_host::run_on_stdio(&path) {
        Outcome::BrowserClosed | Outcome::AppClosed => ExitCode::SUCCESS,
        Outcome::Failed => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detect_strs(arguments: &[&str]) -> Option<Launch> {
        let arguments: Vec<OsString> = arguments.iter().map(OsString::from).collect();
        detect(&arguments)
    }

    fn yes() -> Option<Launch> {
        Some(Launch { pipe: None })
    }

    #[test]
    fn chrome_and_edge_arguments_are_a_bridge_launch() {
        let origin = "chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/";
        assert_eq!(detect_strs(&[origin]), yes());
        assert_eq!(detect_strs(&[origin, "--parent-window=0"]), yes());
        assert_eq!(detect_strs(&[origin, "--parent-window=131844"]), yes());
        // MDN writes the origin without the final slash
        assert_eq!(detect_strs(&["chrome-extension://abc"]), yes());
    }

    #[test]
    fn firefox_arguments_are_a_bridge_launch() {
        assert_eq!(
            detect_strs(&[
                r"C:\Users\a b\Aegis\native-messaging\com.aegis.nm.json",
                "aegis@aegis.local"
            ]),
            yes()
        );
    }

    #[test]
    fn the_test_pipe_goes_with_a_bridge_launch_only() {
        let launch = detect_strs(&["chrome-extension://abc/", "--browser-pipe", r"\\.\pipe\x"]);
        assert_eq!(
            launch,
            Some(Launch {
                pipe: Some(r"\\.\pipe\x".to_owned())
            })
        );
        assert_eq!(detect_strs(&["--browser-pipe", "p"]), None);
        assert_eq!(
            detect_strs(&["chrome-extension://abc/", "--browser-pipe", ""]),
            None
        );
    }

    #[test]
    fn a_normal_start_is_never_a_bridge_launch() {
        assert_eq!(detect_strs(&[]), None);
        assert_eq!(detect_strs(&["--data-dir", "d"]), None);
        assert_eq!(detect_strs(&["--data-dir=d"]), None);
        assert_eq!(detect_strs(&["--register-native-host"]), None);
        assert_eq!(
            detect_strs(&["--data-dir", "d", "--browser-pipe", "p"]),
            None
        );
        // an option next to a browser's arguments is not a browser
        assert_eq!(
            detect_strs(&["chrome-extension://abc/", "--data-dir", "d"]),
            None
        );
        assert_eq!(
            detect_strs(&["--data-dir", "chrome-extension://abc/"]),
            None
        );
        assert_eq!(detect_strs(&["chrome-extension://abc/", "extra"]), None);
        assert_eq!(
            detect_strs(&["chrome-extension://abc/", "--parent-window="]),
            None
        );
        assert_eq!(
            detect_strs(&["chrome-extension://abc/", "--parent-window=1x"]),
            None
        );
        assert_eq!(
            detect_strs(&["chrome-extension://", "--parent-window=1"]),
            None
        );
        assert_eq!(detect_strs(&["chrome-extension://a b/"]), None);
        assert_eq!(detect_strs(&["chrome-extension://abc/", "a", "b"]), None);
        assert_eq!(detect_strs(&["C:\\db.kdbx"]), None);
    }

    #[test]
    fn firefox_needs_our_addon_id() {
        assert_eq!(detect_strs(&["m.json", "other@example.org"]), None);
        assert_eq!(detect_strs(&["--data-dir", "aegis@aegis.local"]), None);
        assert_eq!(detect_strs(&["", "aegis@aegis.local"]), None);
        assert_eq!(detect_strs(&["m.json", "aegis@aegis.local", "x"]), None);
    }
}
