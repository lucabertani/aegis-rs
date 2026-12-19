//! The services of the system this build is for, under names that are the same on every system: the
//! executable uses these and never names a system.
//!
//! Each name is the implementation of the trait of the crate with the same name, so the two are
//! told apart by the module: `os::Tray` is a type, [`Tray`](crate::Tray) the trait it implements.
//! On Windows they are the `Windows*` types of the crate, on macOS the `Mac*` ones. A service that
//! has no implementation yet is the one of the `portable` module, which answers "not available".

#[cfg(windows)]
pub use crate::win::{
    ForegroundMemory, InstanceClaim, SingleInstance, WindowsAutoType as AutoType,
    WindowsAutostart as Autostart, WindowsBrowserLink as BrowserLink,
    WindowsClipboard as Clipboard, WindowsFilePicker as FilePicker, WindowsHotkey as GlobalHotkey,
    WindowsKeyProtector as KeyProtector, WindowsLocalTimeZone as LocalTimeZone,
    WindowsMemoryProtector as MemoryProtector, WindowsNativeHostRegistry as NativeHostRegistry,
    WindowsSessionEvents as SessionEvents, WindowsSettingsDirectory as SettingsDirectory,
    WindowsSystemLocale as SystemLocale, WindowsTray as Tray, WindowsUrlOpener as UrlOpener,
    WindowsUserVerifier as UserVerifier, fluent_icons_installed as icon_font_installed,
    show_error_box, show_info_box,
};

#[cfg(target_os = "macos")]
pub use crate::mac::{
    ForegroundMemory, InstanceClaim, MacAllocator as Allocator,
    MacApplicationEvents as ApplicationEvents, MacBrowserLink as BrowserLink,
    MacClipboard as Clipboard, MacFilePicker as FilePicker, MacHotkey as GlobalHotkey,
    MacLocalTimeZone as LocalTimeZone, MacMemoryProtector as MemoryProtector,
    MacSessionEvents as SessionEvents, MacSystemLocale as SystemLocale, MacTray as Tray,
    MacUrlOpener as UrlOpener, MacUserVerifier as UserVerifier, SingleInstance, show_error_box,
    show_info_box,
};

/// The allocator of the program: the system's as it is (on Windows the segment heap, chosen by
/// the manifest of the executable).
#[cfg(not(target_os = "macos"))]
pub use std::alloc::System as Allocator;

/// The requests of the Dock, the Finder and `⌘Q`: none on a system without them.
#[cfg(not(target_os = "macos"))]
pub use crate::application::NoApplicationEvents as ApplicationEvents;

#[cfg(not(windows))]
pub use crate::portable::{
    AutoType, Autostart, KeyProtector, NativeHostRegistry, SettingsDirectory, icon_font_installed,
};
#[cfg(not(any(windows, target_os = "macos")))]
pub use crate::portable::{
    BrowserLink, Clipboard, FilePicker, ForegroundMemory, GlobalHotkey, InstanceClaim,
    LocalTimeZone, MemoryProtector, SessionEvents, SingleInstance, SystemLocale, Tray, UrlOpener,
    UserVerifier, show_error_box, show_info_box,
};
