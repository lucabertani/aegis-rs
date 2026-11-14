//! OS services: tray, global hotkey, autostart, auto-type, clipboard, key custody, Windows Hello.
//!
//! Phase 3 fills this crate with the real implementations. Today it holds only the **traits**
//! that `aegis-app` needs to deliver a value (clipboard, auto-type) and to ask the user for a
//! file (file picker), with no operating-system code at all. They live here, and not in
//! `aegis-app`, so that the dependency points the right way: `aegis-app` depends on this crate
//! for the traits and the executable plugs in the implementations; a platform implementation
//! never has to depend on the application logic.
//!
//! None of these services ever goes through a GUI: a value to copy or type travels from the
//! core, through the app, to these traits, and a GUI never sees it.

use std::fmt;
use std::path::PathBuf;

/// Why a platform service could not do what was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformError {
    /// What went wrong, coarsely.
    pub kind: PlatformErrorKind,
    /// Technical detail for logs and for the "show details" part of a message; never a secret.
    pub detail: String,
}

/// Coarse reason of a [`PlatformError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PlatformErrorKind {
    /// The service does not exist on this system or in this build.
    Unavailable,
    /// The service exists but the operation failed (clipboard busy, target window gone…).
    Failed,
}

impl PlatformError {
    /// An error of kind [`PlatformErrorKind::Unavailable`].
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::Unavailable,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::Failed`].
    pub fn failed(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::Failed,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for PlatformError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for PlatformError {}

/// The system clipboard.
///
/// The app decides *when* to clear it (the configured number of seconds after a copy, D17) and
/// calls [`clear`](Clipboard::clear); an implementation keeps track of what it put there so
/// that `clear` only removes **its own** content, never something the user copied since, and
/// keeps the value out of the clipboard history (step 3.4).
pub trait Clipboard: Send {
    /// Puts `text` on the clipboard, replacing its content. `sensitive` is true for secrets
    /// (password, TOTP code), which must be kept out of any clipboard history.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the clipboard cannot be written.
    fn copy(&mut self, text: &str, sensitive: bool) -> Result<(), PlatformError>;

    /// Removes what [`copy`](Self::copy) last put there, if it is still there. Does nothing when
    /// the user has copied something else since.
    fn clear(&mut self);
}

/// Types text into the window that had the keyboard focus before Aegis took it (auto-type,
/// step 3.3).
///
/// The app closes the quick-search popup *before* calling [`type_text`](AutoType::type_text), so
/// that the focus has gone back to the target; an implementation waits for that if it needs to.
pub trait AutoType: Send {
    /// Types `text` as keystrokes.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when there is nowhere to type or the keystrokes cannot be sent.
    fn type_text(&mut self, text: &str) -> Result<(), PlatformError>;
}

/// Opens an address in the default browser. The app only hands it `http` and `https` addresses.
pub trait UrlOpener: Send {
    /// Opens `url`.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when no browser can be started.
    fn open(&mut self, url: &str) -> Result<(), PlatformError>;
}

/// What the user is asked to pick with a native file dialog (D58/140).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickRequest {
    /// An existing database (`.kdbx`).
    OpenDatabase,
    /// Where to create a new database.
    SaveNewDatabase,
    /// An existing key file.
    OpenKeyFile,
    /// Where to write a new key file.
    SaveNewKeyFile,
    /// A file to attach to an entry.
    OpenAttachment,
    /// Where to save an attachment; the suggested file name is given.
    SaveAttachment {
        /// File name to propose.
        suggested_name: String,
    },
    /// A PNG image for a custom icon.
    OpenIcon,
}

/// Identifies a file-picker request; the answer carries the same token.
pub type PickToken = u64;

/// Native file dialogs. Asking never blocks: the answer comes back later, as an event of the
/// app, with the token given here (`None` when the user cancelled).
pub trait FilePicker: Send {
    /// Shows a dialog for `request`; the app is told the outcome with `token`.
    fn request(&mut self, token: PickToken, request: PickRequest);
}

/// A path chosen by the user, with the token of the request it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Picked {
    /// The request this answers.
    pub token: PickToken,
    /// The chosen path; `None` when the dialog was cancelled.
    pub path: Option<PathBuf>,
}

/// The language of the operating system's user interface (D60/153).
///
/// Only read when no settings file says which language the user chose. The app maps the tag to
/// one of the two languages it has (Italian if it names Italian, otherwise English).
pub trait SystemLocale: Send {
    /// The user's interface language as a locale tag (`"it-IT"`, `"en-US"`, `"it_IT"`), or
    /// `None` when the system does not say.
    fn language_tag(&self) -> Option<String>;
}

/// Where the settings file lives (D61/168): the per-user application data folder of the system,
/// with the `Aegis` folder inside it (`%APPDATA%\Aegis` on Windows).
///
/// The application logic never reads environment variables: the executable asks this trait for
/// the folder and hands it to the settings store. The folder may not exist yet; the app creates
/// it when it first saves.
pub trait SettingsDirectory: Send {
    /// The folder for the settings file, or `None` when the system has no such folder (then the
    /// settings are not kept between runs).
    fn settings_dir(&self) -> Option<PathBuf>;
}
