//! Opening an address in the default browser: `ShellExecuteW` with the verb `open`.
//!
//! Only what [`validate_url`] accepts reaches the system: the `open` verb would run `C:\x.exe`,
//! `file:`, `ms-msdt:` and so on just as well.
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
use crate::webaddress::validate_url;
use crate::{PlatformError, UrlOpener};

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
