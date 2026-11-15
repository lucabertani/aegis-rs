//! Opening an address in the default browser: `ShellExecuteW` with the verb `open`.
//!
//! A password manager must never be made to start an arbitrary file or protocol handler (the
//! `open` verb would run `C:\x.exe`, `file:`, `ms-msdt:` and so on). [`validate_url`] therefore
//! accepts only what is certainly a web address, and runs **before** the system is asked, whatever
//! the caller already filtered:
//!
//! - the scheme is `http://` or `https://`, in any letter case, at the very start (a leading
//!   space or any other character before it is a refusal, not trimmed);
//! - no control character, no whitespace of any kind (an address has neither, and a newline or a
//!   tab is how arguments get smuggled into a command line);
//! - none of `"`, `<`, `>`, `\` (the browser's command line is built around the address: a
//!   double quote could end its argument);
//! - a non-empty host after the scheme, and a bounded length.
//!
//! `ShellExecuteW` runs on a short-lived thread with COM initialised, as its documentation asks;
//! the caller waits for it, which is short (it only hands the address over to the browser).

use std::ffi::c_void;
use std::thread;

use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::{PCWSTR, w};

use super::wide;
use crate::{PlatformError, UrlOpener};

/// The longest address accepted, in characters.
pub(crate) const MAX_URL_CHARS: usize = 8192;

/// Whether `url` may be handed to the system. The address itself is not echoed in the error.
///
/// # Errors
///
/// [`PlatformError`] (kind `Failed`) for anything that is not a plain `http` or `https` address.
pub(crate) fn validate_url(url: &str) -> Result<(), PlatformError> {
    let refuse = |why: &str| Err(PlatformError::failed(format!("address refused: {why}")));
    if url.chars().count() > MAX_URL_CHARS {
        return refuse("too long");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return refuse("it contains a control or white-space character");
    }
    if url.chars().any(|c| matches!(c, '"' | '<' | '>' | '\\')) {
        return refuse("it contains a character that is not allowed");
    }
    let rest = if starts_with_ignore_case(url, "https://") {
        &url["https://".len()..]
    } else if starts_with_ignore_case(url, "http://") {
        &url["http://".len()..]
    } else {
        return refuse("it is not an http or https address");
    };
    // the host is what precedes the first '/', '?' or '#'
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with('@') || authority.starts_with(':') {
        return refuse("no host");
    }
    Ok(())
}

fn starts_with_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// What actually launches an address; the real one is [`shell_open`]. Only ever called with an
/// address [`validate_url`] accepted.
type Launcher = Box<dyn Fn(&str) -> Result<(), PlatformError> + Send>;

/// Opens addresses in the default browser. See the [module documentation](self).
pub struct WindowsUrlOpener {
    launcher: Launcher,
}

impl WindowsUrlOpener {
    /// An opener that uses `ShellExecuteW`.
    pub fn new() -> Self {
        Self {
            launcher: Box::new(shell_open),
        }
    }

    #[cfg(test)]
    fn with_launcher(launcher: Launcher) -> Self {
        Self { launcher }
    }
}

impl Default for WindowsUrlOpener {
    fn default() -> Self {
        Self::new()
    }
}

impl UrlOpener for WindowsUrlOpener {
    fn open(&mut self, url: &str) -> Result<(), PlatformError> {
        validate_url(url)?;
        (self.launcher)(url)
    }
}

/// `ShellExecuteW(NULL, "open", url, ...)` on a thread with COM initialised. The caller has
/// validated `url`.
fn shell_open(url: &str) -> Result<(), PlatformError> {
    let url = wide(url);
    let worker = thread::Builder::new()
        .name("aegis-url-open".to_owned())
        .spawn(move || {
            // SAFETY: initialises COM for this thread only; balanced by `CoUninitialize` below when
            // it succeeded. A failure (for instance a different mode already set) is not fatal.
            let initialised = unsafe {
                CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).is_ok()
            };
            // SAFETY: the verb is a static string, `url` is NUL-terminated and outlives the call,
            // the other arguments are null; no window is given.
            let result = unsafe {
                ShellExecuteW(
                    Some(HWND(std::ptr::null_mut::<c_void>())),
                    w!("open"),
                    PCWSTR(url.as_ptr()),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    SW_SHOWNORMAL,
                )
            };
            if initialised {
                // SAFETY: balances the successful `CoInitializeEx` of this thread.
                unsafe { CoUninitialize() };
            }
            // values above 32 mean success, as documented
            result.0 as usize
        })
        .map_err(|e| PlatformError::failed(format!("the opener thread could not start: {e}")))?;
    let code = worker
        .join()
        .map_err(|_| PlatformError::failed("the opener thread panicked"))?;
    if code > 32 {
        Ok(())
    } else {
        Err(PlatformError::unavailable(format!(
            "the system could not open the address (code {code})"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformErrorKind;
    use std::sync::{Arc, Mutex};

    fn accepted(url: &str) {
        validate_url(url).unwrap_or_else(|e| panic!("{url:?} should pass: {e}"));
    }

    fn refused(url: &str) {
        let error = validate_url(url).expect_err(&format!("{url:?} should be refused"));
        assert_eq!(error.kind, PlatformErrorKind::Failed, "{url:?}");
        assert!(url.len() < 9 || !error.detail.contains(url), "no echo");
    }

    #[test]
    fn plain_web_addresses_pass() {
        accepted("http://example.com");
        accepted("https://example.com");
        accepted("https://example.com/");
        accepted("https://example.com/path/a%20b?x=1&y=2#frag");
        accepted("https://user@example.com:8443/x");
        accepted("http://localhost:3000");
        accepted("http://192.168.1.1/admin");
        accepted("https://[::1]:8080/");
        accepted("https://b\u{fc}cher.example/\u{e9}");
        accepted("https://example.com?q=1");
        accepted("https://example.com#top");
    }

    #[test]
    fn the_scheme_is_case_insensitive() {
        accepted("HTTP://example.com");
        accepted("HtTpS://example.com");
        accepted("Https://Example.COM");
    }

    #[test]
    fn other_schemes_and_paths_are_refused() {
        for url in [
            "",
            "example.com",
            "//example.com",
            "ftp://example.com",
            "file:///C:/Windows/System32/calc.exe",
            "file://server/share/x.exe",
            "C:\\Windows\\System32\\calc.exe",
            "\\\\server\\share\\x.exe",
            "calc.exe",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ms-msdt:/id PCWDiagnostic",
            "mailto:a@b.c",
            "steam://run/1",
            "http:example.com",
            "http:/example.com",
            "https:\\\\example.com",
            "httpx://example.com",
            "xhttp://example.com",
            "http",
            "https://",
            "http://",
        ] {
            refused(url);
        }
    }

    #[test]
    fn leading_and_trailing_blanks_are_refused_not_trimmed() {
        for url in [
            " https://example.com",
            "\thttps://example.com",
            "\nhttps://example.com",
            "\u{a0}https://example.com",
            "\u{feff}https://example.com",
            "https://example.com ",
            "https://example.com\n",
            "https://exa mple.com",
        ] {
            refused(url);
        }
    }

    #[test]
    fn control_characters_anywhere_are_refused() {
        for control in [
            '\0', '\r', '\n', '\t', '\u{1b}', '\u{7f}', '\u{85}', '\u{2028}',
        ] {
            refused(&format!("https://example.com/{control}x"));
            refused(&format!("https://exa{control}mple.com"));
            refused(&format!("https://example.com/x{control}"));
        }
    }

    #[test]
    fn characters_that_could_end_a_command_line_argument_are_refused() {
        for url in [
            "https://example.com/\"",
            "https://example.com/\" --new-window",
            "https://example.com/<script>",
            "https://example.com/a>b",
            "https://example.com\\x",
            "https://example.com/a\\b",
        ] {
            refused(url);
        }
    }

    #[test]
    fn a_missing_host_is_refused() {
        for url in [
            "https:///path",
            "http://?x=1",
            "http://#f",
            "https://@host",
            "https://:80/",
        ] {
            refused(url);
        }
    }

    #[test]
    fn the_length_is_bounded() {
        let long = format!("https://example.com/{}", "a".repeat(MAX_URL_CHARS));
        refused(&long);
        let ok = format!(
            "https://example.com/{}",
            "a".repeat(MAX_URL_CHARS - "https://example.com/".len())
        );
        accepted(&ok);
    }

    #[test]
    fn multibyte_text_near_the_scheme_does_not_panic() {
        // slicing by byte count must never land inside a character
        for url in [
            "h\u{e9}ttps://x",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
            "ht\u{1f600}",
        ] {
            refused(url);
        }
    }

    #[test]
    fn only_a_valid_address_reaches_the_launcher() {
        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let sink = Arc::clone(&seen);
        let mut opener = WindowsUrlOpener::with_launcher(Box::new(move |url| {
            sink.lock().expect("lock").push(url.to_owned());
            Ok(())
        }));
        assert!(opener.open("file:///C:/x.exe").is_err());
        assert!(opener.open(" https://example.com").is_err());
        assert!(opener.open("https://example.com/\"x").is_err());
        assert!(seen.lock().expect("lock").is_empty(), "nothing launched");
        opener.open("HTTPS://example.com/a").expect("launched");
        assert_eq!(*seen.lock().expect("lock"), ["HTTPS://example.com/a"]);
    }

    #[test]
    fn a_launcher_failure_is_passed_on() {
        let mut opener = WindowsUrlOpener::with_launcher(Box::new(|_| {
            Err(PlatformError::unavailable("no browser"))
        }));
        let error = opener.open("https://example.com").expect_err("failed");
        assert_eq!(error.kind, PlatformErrorKind::Unavailable);
    }
}
