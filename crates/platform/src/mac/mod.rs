//! The macOS implementations. Every `unsafe` block of the crate that is for macOS is in this
//! folder, each one small and with a `SAFETY` comment.
//!
//! The services that are not here yet are those of the `portable` module (phase M2 of
//! `PLAN-MACOS.md`); `os.rs` says which is which.

mod alloc;
mod application;
mod hotkey;
mod mainthread;
mod memprotect;
mod sysinfo;
mod timezone;
mod tray;

pub use alloc::MacAllocator;
pub use application::MacApplicationEvents;
pub use hotkey::{ForegroundMemory, MacHotkey};
pub use memprotect::MacMemoryProtector;
pub use sysinfo::MacSystemLocale;
pub use timezone::MacLocalTimeZone;
pub use tray::MacTray;
