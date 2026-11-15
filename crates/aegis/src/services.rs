//! The real Windows services, wired to the app's [`PlatformServices`].
//!
//! Each service gets a handler that hands its event to the [`EventRelay`] and returns: the work
//! is the app's, on its own thread.

use std::path::PathBuf;

use aegis_app::runner::PlatformServices;
use aegis_app::{StdFiles, StdSettingsStore};
use aegis_platform::{
    ForegroundMemory, PlatformError, WindowsAutoType, WindowsAutostart, WindowsClipboard,
    WindowsFilePicker, WindowsHotkey, WindowsKeyProtector, WindowsLocalTimeZone,
    WindowsMemoryProtector, WindowsSessionEvents, WindowsSystemLocale, WindowsTray,
    WindowsUrlOpener, WindowsUserVerifier,
};

use crate::clock::LocalClock;
use crate::owner::{OwnedDialogs, OwnedPicker, OwnedVerifier, OwnerWindow};
use crate::relay::{
    EventRelay, keep_or_warn, picked_event, session_event, shortcut_event, tray_event,
    verification_event,
};
use crate::stubs::UnavailableHotkey;

impl OwnedDialogs for WindowsFilePicker {
    fn set_owner(&mut self, window: Option<isize>) {
        self.set_owner_window(window);
    }
}

/// Builds every service the app needs. The tray and the autostart are required: without them
/// the program cannot be restored from the tray or aligned with the system, so their failure is
/// an error. The global shortcut is not (D68/215): without it the program runs and the app is
/// told it is unavailable.
///
/// # Errors
///
/// [`PlatformError`] from the tray or the autostart.
pub fn build(
    relay: &EventRelay,
    settings_dir: PathBuf,
    owner: &OwnerWindow,
) -> Result<PlatformServices, PlatformError> {
    let tray_relay = relay.clone();
    let tray = WindowsTray::new(Box::new(move |action| tray_relay.send(tray_event(action))))?;
    let autostart = WindowsAutostart::for_current_executable()?;

    let hotkey_relay = relay.clone();
    let (hotkey, foreground): (Box<dyn aegis_platform::GlobalHotkey>, ForegroundMemory) =
        match WindowsHotkey::new(Box::new(move |title| {
            hotkey_relay.send(shortcut_event(title));
        })) {
            Ok(hotkey) => {
                let memory = hotkey.foreground_memory();
                (Box::new(hotkey), memory)
            }
            Err(_) => (Box::new(UnavailableHotkey), ForegroundMemory::default()),
        };

    let picker_relay = relay.clone();
    let picker = WindowsFilePicker::new(Box::new(move |picked| {
        picker_relay.send(picked_event(picked));
    }));
    let verifier_relay = relay.clone();
    let verifier = WindowsUserVerifier::new(Box::new(move |answer| {
        verifier_relay.send(verification_event(answer));
    }));

    Ok(PlatformServices {
        clock: Box::new(LocalClock::new(WindowsLocalTimeZone)),
        clipboard: Box::new(WindowsClipboard::new()),
        autotype: Box::new(WindowsAutoType::new(foreground)),
        picker: Box::new(OwnedPicker::new(picker, owner.clone())),
        urls: Box::new(WindowsUrlOpener::new()),
        files: Box::new(StdFiles),
        settings: Box::new(StdSettingsStore::new(settings_dir)),
        locale: Box::new(WindowsSystemLocale),
        tray: Box::new(tray),
        autostart: Box::new(autostart),
        hotkey,
        protector: Box::new(WindowsKeyProtector::new()),
        verifier: Box::new(OwnedVerifier::new(verifier, owner.clone())),
        memory: Box::new(WindowsMemoryProtector::new()),
    })
}

/// Starts the session notifications (lock, suspend). A failure leaves the program running
/// without them and tells the app, which warns the user (D79/260): the warning waits in the
/// relay until the app is connected, and in the app until a window shows it.
pub fn session_events(relay: &EventRelay) -> Option<WindowsSessionEvents> {
    let handler_relay = relay.clone();
    keep_or_warn(
        WindowsSessionEvents::new(Box::new(move |notification| {
            handler_relay.send(session_event(notification));
        })),
        relay,
    )
}
