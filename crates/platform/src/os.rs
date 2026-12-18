//! The services of the system this build is for, under names that are the same on every system: the
//! executable uses these and never names a system.
//!
//! Each name is the implementation of the trait of the crate with the same name, so the two are
//! told apart by the module: `os::Tray` is a type, [`Tray`](crate::Tray) the trait it implements.
//! On Windows they are the `Windows*` types of the crate; on a system that has no implementation
//! yet they are those of the `portable` module, where the services answer "not available".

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

#[cfg(not(windows))]
pub use crate::portable::{
    AutoType, Autostart, BrowserLink, Clipboard, FilePicker, ForegroundMemory, GlobalHotkey,
    InstanceClaim, KeyProtector, LocalTimeZone, MemoryProtector, NativeHostRegistry, SessionEvents,
    SettingsDirectory, SingleInstance, SystemLocale, Tray, UrlOpener, UserVerifier,
    icon_font_installed, show_error_box, show_info_box,
};
