//! Opening an address in the default browser (M2.7 of `PLAN-MACOS.md`): `NSWorkspace`.
//!
//! Only what [`validate_url`] accepts reaches the system, and it is checked again as macOS has
//! read it: `openURL:` would open a file or the program of any other scheme just as well.

use objc2::rc::{Retained, autoreleasepool};
use objc2_app_kit::NSWorkspace;
use objc2_foundation::{NSString, NSURL};

use crate::webaddress::validate_url;
use crate::{PlatformError, UrlOpener};

/// Opens addresses in the default browser. See the [module documentation](self).
#[derive(Debug, Default)]
pub struct MacUrlOpener;

impl MacUrlOpener {
    /// The opener.
    pub fn new() -> Self {
        Self
    }
}

impl UrlOpener for MacUrlOpener {
    fn open(&mut self, url: &str) -> Result<(), PlatformError> {
        autoreleasepool(|_| {
            let address = web_address(url)?;
            // may be called from any thread, as its documentation says
            if NSWorkspace::sharedWorkspace().openURL(&address) {
                Ok(())
            } else {
                Err(PlatformError::unavailable("macOS did not open the address"))
            }
        })
    }
}

/// `url` as macOS reads it. The address is not echoed in the error.
fn web_address(url: &str) -> Result<Retained<NSURL>, PlatformError> {
    validate_url(url)?;
    let refused = || PlatformError::failed("address refused: macOS reads it in another way");
    let address = NSURL::URLWithString(&NSString::from_str(url)).ok_or_else(refused)?;
    let is_web = address.scheme().is_some_and(|scheme| {
        let scheme = scheme.to_string();
        scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
    });
    let has_host = address.host().is_some_and(|host| !host.is_empty());
    if is_web && has_host {
        Ok(address)
    } else {
        Err(refused())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_addresses_are_read_as_they_are() {
        for url in [
            "https://example.com",
            "http://localhost:3000/a?b=c#d",
            "HtTpS://example.com/a%20b",
            "https://user@example.com:8443/x",
            "https://[::1]:8080/",
        ] {
            let address = web_address(url).unwrap_or_else(|e| panic!("{url}: {e}"));
            let read = address.absoluteString().map(|text| text.to_string());
            assert_eq!(read.as_deref(), Some(url));
        }
    }

    #[test]
    fn accents_are_accepted() {
        let address = web_address("https://b\u{fc}cher.example/\u{e9}").expect("accepted");
        assert!(address.host().is_some());
    }

    #[test]
    fn what_is_not_a_web_address_never_reaches_the_system() {
        for url in [
            "",
            "/Applications/Calculator.app",
            "file:///Applications/Calculator.app",
            "x-apple.systempreferences:com.apple.preference.security",
            "javascript:alert(1)",
            "https://",
            " https://example.com",
        ] {
            assert!(web_address(url).is_err(), "{url:?}");
        }
    }
}
