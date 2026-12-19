//! The macOS implementations. Every `unsafe` block of the crate that is for macOS is in this
//! folder, each one small and with a `SAFETY` comment.
//!
//! The services that are not here yet are those of the `portable` module (phase M2 of
//! `PLAN-MACOS.md`); `os.rs` says which is which.

mod alloc;
mod application;
mod autostart;
mod autotype;
mod browserlink;
mod clipboard;
mod crypto;
mod filepicker;
mod hotkey;
mod instance;
mod keyprotect;
mod mainthread;
mod memprotect;
mod msgbox;
mod safari;
mod safariext;
mod session;
mod sysinfo;
mod timezone;
mod touchid;
mod tray;
mod urlopen;

pub use alloc::MacAllocator;
pub use application::MacApplicationEvents;
pub use autostart::MacAutostart;
pub use autotype::MacAutoType;
pub use browserlink::MacBrowserLink;
pub use clipboard::MacClipboard;
pub use filepicker::MacFilePicker;
pub use hotkey::{ForegroundMemory, MacHotkey};
pub use instance::{InstanceClaim, SingleInstance};
pub use keyprotect::{MacKeyProtector, forget_custody_key};
pub use memprotect::MacMemoryProtector;
pub use msgbox::{show_error_box, show_info_box};
pub use safari::{home_folder, serve_safari};
pub use safariext::MacSafariExtension;
pub use session::MacSessionEvents;
pub use sysinfo::MacSystemLocale;
pub use timezone::MacLocalTimeZone;
pub use touchid::MacUserVerifier;
pub use tray::MacTray;
pub use urlopen::MacUrlOpener;
