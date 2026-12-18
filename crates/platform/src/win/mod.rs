//! The Windows implementations. Every `unsafe` block of the crate is in this folder, each one
//! small and with a `SAFETY` comment.

mod autostart;
mod autotype;
mod clipboard;
mod filepicker;
mod fonts;
mod hello;
mod hotkey;
mod instance;
mod keyprotect;
mod memprotect;
mod msgbox;
mod nativehost;
mod pipe;
mod session;
mod sysinfo;
mod timezone;
mod tray;
mod urlopen;
pub(crate) use crate::wipe;

pub use autostart::{RUN_KEY_PATH, RUN_VALUE_NAME, WindowsAutostart};
pub use autotype::WindowsAutoType;
pub use clipboard::WindowsClipboard;
pub use filepicker::WindowsFilePicker;
pub use fonts::fluent_icons_installed;
pub use hello::WindowsUserVerifier;
pub use hotkey::{ForegroundMemory, WindowsHotkey};
pub use instance::{InstanceClaim, SingleInstance};
pub use keyprotect::{KEY_CUSTODY_ENTROPY, WindowsKeyProtector};
pub use memprotect::WindowsMemoryProtector;
pub use msgbox::{show_error_box, show_info_box};
pub use nativehost::{REAL_REGISTRY_ROOT, WindowsNativeHostRegistry};
pub use pipe::WindowsBrowserLink;
pub use session::WindowsSessionEvents;
pub use sysinfo::{WindowsSettingsDirectory, WindowsSystemLocale};
pub use timezone::WindowsLocalTimeZone;
pub use tray::WindowsTray;
pub use urlopen::WindowsUrlOpener;

/// A string as the NUL-terminated UTF-16 the system wants.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
