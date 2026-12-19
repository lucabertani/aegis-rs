//! The real services of the system (`aegis_platform::os`), wired to the app's [`PlatformServices`].
//!
//! Each service gets a handler that hands its event to the [`EventRelay`] and returns: the work
//! is the app's, on its own thread.

use std::path::{Path, PathBuf};

use aegis_app::runner::PlatformServices;
use aegis_app::{StdFiles, StdSettingsStore};
use aegis_platform::{GlobalHotkey, PlatformError, os};

use crate::clock::LocalClock;
use crate::owner::{OwnedDialogs, OwnedPicker, OwnedVerifier, OwnerWindow};
use crate::relay::{
    EventRelay, application_event, keep_or_warn, picked_event, safari_event, session_event,
    shortcut_event, tray_event, verification_event,
};
use crate::stubs::UnavailableHotkey;

impl OwnedDialogs for os::FilePicker {
    fn set_owner(&mut self, window: Option<isize>) {
        self.set_owner_window(window);
    }
}

/// Builds every service the app needs. The tray and the autostart are required: without them
/// the program cannot be restored from the tray or aligned with the system, so their failure is
/// an error. The global shortcut is not (D68/215): without it the program runs and the app is
/// told it is unavailable. `explicit_data_dir` is the folder of `--data-dir`, when given: on macOS
/// such an Aegis has a custody key of its own.
///
/// # Errors
///
/// [`PlatformError`] from the tray or the autostart.
pub fn build(
    relay: &EventRelay,
    settings_dir: PathBuf,
    explicit_data_dir: Option<&Path>,
    owner: &OwnerWindow,
) -> Result<PlatformServices, PlatformError> {
    let tray_relay = relay.clone();
    let tray = os::Tray::new(Box::new(move |action| tray_relay.send(tray_event(action))))?;
    let autostart = os::Autostart::for_current_executable()?;

    let hotkey_relay = relay.clone();
    let (hotkey, foreground): (Box<dyn GlobalHotkey>, os::ForegroundMemory) =
        match os::GlobalHotkey::new(Box::new(move |title| {
            hotkey_relay.send(shortcut_event(title));
        })) {
            Ok(hotkey) => {
                let memory = hotkey.foreground_memory();
                (Box::new(hotkey), memory)
            }
            Err(_) => (Box::new(UnavailableHotkey), os::ForegroundMemory::default()),
        };

    let picker_relay = relay.clone();
    let picker = os::FilePicker::new(Box::new(move |picked| {
        picker_relay.send(picked_event(picked));
    }));
    let verifier_relay = relay.clone();
    let verifier = os::UserVerifier::new(Box::new(move |answer| {
        verifier_relay.send(verification_event(answer));
    }));

    let safari_relay = relay.clone();
    let safari = os::SafariExtension::new(Box::new(move |event| {
        safari_relay.send(safari_event(event));
    }));

    Ok(PlatformServices {
        clock: Box::new(LocalClock::new(os::LocalTimeZone)),
        clipboard: Box::new(os::Clipboard::new()),
        autotype: Box::new(os::AutoType::new(foreground)),
        picker: Box::new(OwnedPicker::new(picker, owner.clone())),
        urls: Box::new(os::UrlOpener::new()),
        files: Box::new(StdFiles),
        settings: Box::new(StdSettingsStore::new(settings_dir)),
        locale: Box::new(os::SystemLocale),
        tray: Box::new(tray),
        autostart: Box::new(autostart),
        hotkey,
        protector: Box::new(os::key_protector(explicit_data_dir)),
        verifier: Box::new(OwnedVerifier::new(verifier, owner.clone())),
        memory: Box::new(os::MemoryProtector::new()),
        safari: Box::new(safari),
    })
}

/// Listens to what the user asks of the whole program from outside its windows (on macOS the
/// Dock, the Finder and `⌘Q`; nothing on Windows, where the tray and the second launch do it).
pub fn application_events(relay: &EventRelay) -> os::ApplicationEvents {
    let handler_relay = relay.clone();
    os::ApplicationEvents::new(Box::new(move |request| {
        handler_relay.send(application_event(request));
    }))
}

/// Starts the session notifications (lock, suspend). A failure leaves the program running
/// without them and tells the app, which warns the user (D79/260): the warning waits in the
/// relay until the app is connected, and in the app until a window shows it.
pub fn session_events(relay: &EventRelay) -> Option<os::SessionEvents> {
    let handler_relay = relay.clone();
    keep_or_warn(
        os::SessionEvents::new(Box::new(move |notification| {
            handler_relay.send(session_event(notification));
        })),
        relay,
    )
}
