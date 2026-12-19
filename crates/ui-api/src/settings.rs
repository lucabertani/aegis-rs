//! Settings window, About screen and database settings.

use crate::{Bounds, CryptoForm, CryptoLimits, KeyChord, Language, Theme};

/// An approved browser shown in the application settings window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedBrowser {
    /// Pairing identifier (hex), opaque to the GUI.
    pub id: String,
    /// Display name of the browser (e.g. "Firefox", "Chrome", "Edge").
    pub name: String,
    /// Browser version (e.g. "136.0"), or "—" when unknown.
    pub version: String,
    /// Date and time when the browser was added, formatted for the user (or "—" when unknown).
    pub added_at: String,
}

/// The application settings window (step 2.4 list).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettingsWindow {
    /// Current values.
    pub values: SettingsValues,
    /// Accepted auto-lock time in minutes (D11).
    pub auto_lock_minutes: Bounds,
    /// Accepted clipboard clearing time in seconds (D17).
    pub clipboard_clear_seconds: Bounds,
    /// The global shortcut as shown, e.g. "Ctrl+Shift+Space".
    pub global_shortcut_text: String,
    /// The GUI is recording a new global shortcut: the next key chord it sees is sent as
    /// [`SettingChange::GlobalShortcut`](crate::SettingChange::GlobalShortcut) (the app
    /// suspends the current global shortcut meanwhile).
    pub capturing_shortcut: bool,
    /// Approved browsers, ordered by date added.
    pub approved_browsers: Vec<ApprovedBrowser>,
    /// The state of the extension for Safari, translated, shown with a button that sends
    /// [`SettingsAction::OpenSafariSettings`](crate::SettingsAction::OpenSafariSettings). `None`
    /// when this Aegis has no such extension: nothing is shown.
    pub safari_extension: Option<String>,
    /// Why the last change was refused (e.g. a shortcut taken by another program), translated.
    pub error: Option<String>,
}

/// Values of the application settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SettingsValues {
    /// Start when the user logs in to the operating system ("start with Windows").
    pub start_at_login: bool,
    /// Start minimized.
    pub start_minimized: bool,
    /// The window's close button minimizes instead of quitting.
    pub close_minimizes: bool,
    /// Minimizing goes to the tray (and releases the GUI, V2).
    pub minimize_to_tray: bool,
    /// Shortcut that opens the quick-search popup (D14).
    pub global_shortcut: KeyChord,
    /// Minutes of inactivity before locking (D11).
    pub auto_lock_minutes: u32,
    /// Seconds before a copied value is cleared from the clipboard (D17).
    pub clipboard_clear_seconds: u32,
    /// Interface language.
    pub language: Language,
    /// Colour theme.
    pub theme: Theme,
    /// Save the database after every change instead of only on request (D60/152). Off by
    /// default.
    pub save_automatically: bool,
    /// Start already unlocked: the key of the database Aegis opens at start is kept, protected
    /// by the Windows account, and used only when the program starts (D10, D38, D74). Off by
    /// default (D74/234).
    pub key_custody: bool,
    /// Unlock with Windows Hello after a lock (D11, D76): while a database is locked its file key
    /// stays in the program's memory, protected by Windows, and Windows Hello is the
    /// confirmation. On by default (D76/247); has effect only where the system has Windows Hello
    /// set up.
    pub hello_unlock: bool,
}

/// The About screen. The GUI adds what its framework requires (Slint's "About Slint", D34).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AboutScreen {
    /// Application version, e.g. "0.1.0".
    pub version: String,
    /// Further lines (licences, credits), translated.
    pub details: Vec<String>,
}

/// The database settings window (D13, D55).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseSettings {
    /// Database name.
    pub name: String,
    /// Description.
    pub description: String,
    /// User name proposed for new entries.
    pub default_username: String,
    /// The groups an entry saved from the browser can go to, by readable path, root first (the
    /// recycle bin is not offered; step 6.20, D137).
    pub browser_groups: Vec<String>,
    /// The position in [`browser_groups`](Self::browser_groups) of the default group for the
    /// entries saved from the browser.
    pub browser_group: usize,
    /// Deleted entries go to the recycle bin.
    pub recycle_bin_enabled: bool,
    /// Maximum history versions per entry; `None` for no limit.
    pub history_max_items: Option<u32>,
    /// Maximum history size per entry in MiB; `None` for no limit.
    pub history_max_size_mib: Option<u64>,
    /// Encryption settings.
    pub crypto: CryptoForm,
    /// Limits of the encryption settings.
    pub crypto_limits: CryptoLimits,
    /// The master key includes a password.
    pub has_password: bool,
    /// The master key includes a key file.
    pub has_key_file: bool,
    /// File format, for display ("KDBX 4.1").
    pub format: String,
    /// The master password, the key file and the encryption settings cannot change in this
    /// session (the database was opened from key custody or Windows Hello, not with the master
    /// password; D75/240, D94/330): the GUI disables them in advance. The app refuses the
    /// changes anyway.
    pub credentials_locked: bool,
    /// The window holds changes not applied yet.
    pub dirty: bool,
    /// The settings are being applied (key derivation, save).
    pub busy: bool,
    /// Why the last change was refused, translated.
    pub error: Option<String>,
}
