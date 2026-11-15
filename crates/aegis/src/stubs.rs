//! A service that could not start, replaced by one that says so when asked.

use aegis_platform::{GlobalHotkey, Hotkey, PlatformError};

/// The global shortcut when its thread could not start (D68/215): the program runs without it,
/// and the app is told, whenever it asks to register one, that it is unavailable.
#[derive(Debug, Default)]
pub struct UnavailableHotkey;

impl GlobalHotkey for UnavailableHotkey {
    fn register(&mut self, _hotkey: Hotkey) -> Result<(), PlatformError> {
        Err(PlatformError::unavailable(
            "the global shortcut service could not start",
        ))
    }

    fn unregister(&mut self) {}
}

#[cfg(test)]
mod tests {
    use aegis_platform::{HotkeyKey, HotkeyModifiers, PlatformErrorKind};

    use super::*;

    #[test]
    fn registering_reports_unavailable() {
        let mut hotkey = UnavailableHotkey;
        let chord = Hotkey {
            modifiers: HotkeyModifiers {
                ctrl: true,
                alt: false,
                shift: true,
                win: false,
            },
            key: HotkeyKey::Space,
        };
        let error = hotkey.register(chord).expect_err("unavailable");
        assert_eq!(error.kind, PlatformErrorKind::Unavailable);
        hotkey.unregister();
    }
}
