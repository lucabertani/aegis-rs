//! The Windows implementations. Every `unsafe` block of the crate is in this folder, each one
//! small and with a `SAFETY` comment.

mod autostart;
mod autotype;
mod clipboard;
mod hotkey;
mod keyprotect;
mod tray;
pub(crate) mod wipe;

pub use autostart::{RUN_KEY_PATH, RUN_VALUE_NAME, WindowsAutostart};
pub use autotype::WindowsAutoType;
pub use clipboard::WindowsClipboard;
pub use hotkey::{ForegroundMemory, WindowsHotkey};
pub use keyprotect::{KEY_CUSTODY_ENTROPY, WindowsKeyProtector};
pub use tray::WindowsTray;

/// A string as the NUL-terminated UTF-16 the system wants.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}
