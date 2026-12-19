//! OS services: tray, global hotkey, autostart, auto-type, clipboard, key custody, Windows Hello, file dialogs, URL opening, session events.
//!
//! Phase 3 fills this crate with the real implementations. It holds the **traits**
//! that `aegis-app` needs to deliver a value (clipboard, auto-type) and to ask the user for a
//! file (file picker). They live here, and not in
//! `aegis-app`, so that the dependency points the right way: `aegis-app` depends on this crate
//! for the traits and the executable plugs in the implementations; a platform implementation
//! never has to depend on the application logic.
//!
//! The Windows implementations (from step 3.1: the tray icon and start with Windows; from 3.2: the global shortcut; from 3.5: the key custody's protection, DPAPI; from 3.6: Windows Hello and the in-memory protection of the key kept while locked) are in the
//! private `win` module, behind `cfg(windows)`, and use only the `windows` crate (D66); the macOS
//! ones are in `mac` and use Apple's frameworks through the `objc2` crates (C2 of
//! `PLAN-MACOS.md`). The only place of the project where `unsafe` is allowed is this crate. The executable reaches them
//! through [`os`], whose names are the same on every system.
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
    /// A global key combination is already registered by another program (or by another part of
    /// this one).
    AlreadyInUse,
    /// Auto-type: there is no window to type into (none remembered, it is gone, or it did not
    /// have the foreground in time). Nothing was typed.
    NoTarget,
    /// Auto-type: Ctrl, Shift, Alt or Win stayed held for too long. Nothing was typed.
    KeysHeld,
    /// Auto-type: the target window belongs to a process of higher integrity (started as
    /// administrator) or one that cannot be inspected; the system would drop the keys.
    TargetElevated,
    /// Auto-type: the user has not allowed Aegis to type into other programs (macOS asks for it).
    /// Nothing was typed; [`AutoType::open_permission_settings`] leads to where it is allowed.
    PermissionNeeded,
}

impl PlatformError {
    /// An error of kind [`PlatformErrorKind::Unavailable`].
    pub fn unavailable(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::Unavailable,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::AlreadyInUse`].
    pub fn already_in_use(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::AlreadyInUse,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::NoTarget`].
    pub fn no_target(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::NoTarget,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::KeysHeld`].
    pub fn keys_held(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::KeysHeld,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::PermissionNeeded`].
    pub fn permission_needed(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::PermissionNeeded,
            detail: detail.into(),
        }
    }

    /// An error of kind [`PlatformErrorKind::TargetElevated`].
    pub fn target_elevated(detail: impl Into<String>) -> Self {
        Self {
            kind: PlatformErrorKind::TargetElevated,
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

    /// Opens the page of the system's settings where the user allows Aegis to type, after an
    /// error of kind [`PlatformErrorKind::PermissionNeeded`].
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the page cannot be opened, or the system has no such permission.
    fn open_permission_settings(&mut self) -> Result<(), PlatformError> {
        Err(PlatformError::unavailable(
            "this system asks for no permission to type",
        ))
    }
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

/// The texts of one file dialog, already translated: this crate has no visible string of its own
/// (D79/258). They travel with every request, so a change of language needs no other call.
///
/// The names of the file types are all given, whatever the request: the implementation uses the
/// ones the request's dialog lists (see the file types of each [`PickRequest`]). A name left empty
/// is replaced by the pattern itself (`*.kdbx`); an empty title keeps the system's default one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PickTexts {
    /// Title of the dialog.
    pub title: String,
    /// Name of the file type "KeePass database" (`*.kdbx`).
    pub database_filter: String,
    /// Name of the file type "key file" (`*.keyx`, `*.key`).
    pub key_file_filter: String,
    /// Name of the file type "PNG image" (`*.png`).
    pub png_filter: String,
    /// Name of the file type "all files" (`*.*`).
    pub all_files_filter: String,
}

/// Native file dialogs. Asking never blocks: the answer comes back later, as an event of the
/// app, with the token given here (`None` when the user cancelled).
pub trait FilePicker: Send {
    /// Shows a dialog for `request`, with the title and the file-type names of `texts`; the app
    /// is told the outcome with `token`.
    fn request(&mut self, token: PickToken, request: PickRequest, texts: PickTexts);
}

/// Receives the outcome of each file-picker request, from a thread of the picker: it must only
/// hand the answer over (to the app's mailbox) and return.
pub type PickHandler = Box<dyn Fn(Picked) + Send>;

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

/// The time zone of the user's computer, as the offset that held **on the date being shown**
/// (D80/271).
///
/// The app formats every date with it: a date in July gets the summer offset and a date in
/// January the winter one, whatever the season now. It is asked each time, never cached, so that
/// a change of the zone while the program runs is followed.
pub trait LocalTimeZone: Send {
    /// Seconds the local time was ahead of UTC at `unix_seconds` (negative to the west), daylight
    /// saving time included. `0` when the system does not say.
    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32;
}

/// Called, on a thread of the platform, each time a later launch of the program asks the first one
/// to show its window (D80/266). It must only hand the request over and return.
pub type InstanceHandler = Box<dyn Fn() + Send>;

/// Something that happened to the user's session or to the machine, which the app answers by
/// locking the database (D11). The executable turns each one into an event of the app; this crate
/// does not know the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionNotification {
    /// The Windows session was locked (Win+L, or the screen saver with a password).
    Locked,
    /// The machine is about to go to sleep or hibernate.
    Suspending,
}

/// Receives each [`SessionNotification`]. Called from the notifier's own thread, so it must only
/// hand the notification over (to the app's mailbox) and return.
pub type SessionHandler = Box<dyn Fn(SessionNotification) + Send>;

/// Which of the two tray icons to show. They have the same shape and differ only by colour; the
/// drawings are provisional until the GUI step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayIcon {
    /// The shield in blue.
    Active,
    /// The same shield in neutral grey.
    Inactive,
}

/// What the system tray shows: the icon, the tooltip, the three menu labels, and whether "lock"
/// can be chosen. Every text arrives from the app already translated: this crate has no visible
/// string of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrayView {
    /// Which icon to show.
    pub icon: TrayIcon,
    /// Text shown when the pointer rests on the icon. The system keeps at most 127 UTF-16 units
    /// of it; an implementation cuts a longer text.
    pub tooltip: String,
    /// Label of the menu item that opens the main window.
    pub open_label: String,
    /// Label of the menu item that locks the database.
    pub lock_label: String,
    /// Label of the menu item that quits.
    pub quit_label: String,
    /// Whether the "lock" item can be chosen (a database is unlocked).
    pub lock_available: bool,
}

/// What the user did with the tray icon, as plain data. The executable turns each one into an
/// event of the app (as it does with [`Picked`]); this crate does not know the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrayAction {
    /// The "open" menu item was chosen.
    Open,
    /// The "lock" menu item was chosen.
    Lock,
    /// The "quit" menu item was chosen.
    Quit,
    /// The icon was clicked with the left button.
    Click,
}

/// Receives what the user does with the tray icon. Called from the tray's own thread, so it must
/// only hand the action over (to the app's mailbox) and return.
pub type TrayHandler = Box<dyn Fn(TrayAction) + Send>;

/// The icon in the system tray (notification area) with its menu.
///
/// The app tells it what to show; what the user does comes back through the [`TrayHandler`] the
/// implementation was given when it was made.
pub trait Tray: Send {
    /// Shows `view`. Called whenever any part of it changes; cheap to call again with the same
    /// value.
    fn set(&mut self, view: &TrayView);
}

/// Start with the operating system (the program is started when the user logs in).
pub trait Autostart: Send {
    /// Makes the program start at login, for the current user.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system refuses or the program's own path is not known.
    fn enable(&mut self) -> Result<(), PlatformError>;

    /// Stops the program from starting at login. Not an error when it was not set to.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system refuses.
    fn disable(&mut self) -> Result<(), PlatformError>;

    /// Whether the program is set to start at login **as this executable**: an entry that
    /// starts some other program (or another copy of this one) counts as "no".
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system cannot be asked.
    fn is_enabled(&self) -> Result<bool, PlatformError>;
}

/// Modifier keys of a [`Hotkey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct HotkeyModifiers {
    /// Control.
    pub ctrl: bool,
    /// Alt.
    pub alt: bool,
    /// Shift.
    pub shift: bool,
    /// The Windows key.
    pub win: bool,
}

/// The key of a [`Hotkey`]. The same keys the application's key chord can express; this crate does
/// not know that type, so the application converts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HotkeyKey {
    /// A letter (lowercase `a` to `z`) or a digit (`0` to `9`).
    Char(char),
    /// Enter.
    Enter,
    /// Escape.
    Escape,
    /// Space bar.
    Space,
    /// Tab.
    Tab,
    /// Backspace.
    Backspace,
    /// Delete.
    Delete,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// Function key, 1 to 24.
    F(u8),
}

/// A global key combination: modifiers and one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Hotkey {
    /// Modifier keys held.
    pub modifiers: HotkeyModifiers,
    /// The key pressed.
    pub key: HotkeyKey,
}

/// Receives each press of the registered global shortcut, with the title of the window that had
/// the foreground at that moment (`None` when there was none or it has no title). Called from the
/// hotkey's own thread, so it must only hand the press over (to the app's mailbox) and return.
pub type HotkeyHandler = Box<dyn Fn(Option<String>) + Send>;

/// A system-wide keyboard shortcut. At most one combination is registered at a time; the presses
/// come back through the [`HotkeyHandler`] the implementation was given when it was made.
pub trait GlobalHotkey: Send {
    /// Registers `hotkey`, replacing the previous one.
    ///
    /// When this fails the previous registration, if any, is **left in place and working**.
    /// Registering the combination that is already registered is not an error.
    ///
    /// # Errors
    ///
    /// [`PlatformErrorKind::AlreadyInUse`] when another program holds the combination;
    /// another [`PlatformError`] when the key cannot be expressed or the system refuses.
    fn register(&mut self, hotkey: Hotkey) -> Result<(), PlatformError>;

    /// Removes the registration, if any, freeing the combination.
    fn unregister(&mut self);
}

/// Bytes of a secret handed back by a platform service (the key that
/// [`KeyProtector::unprotect`] recovers).
///
/// The bytes are overwritten with zeros when the value is dropped (best effort: volatile writes;
/// copies the system or the allocator made earlier are out of reach). `Debug` does not
/// show them and the type is not `Clone`, so a copy exists only where one is made on purpose.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    /// Takes `bytes` over; they are wiped when the value is dropped.
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// The bytes. Whoever reads them is responsible for any copy they make.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Number of bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no bytes.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Overwrites the bytes with zeros now (what dropping does).
    fn wipe_now(&mut self) {
        wipe::wipe(&mut self.0);
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        self.wipe_now();
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<{} bytes redacted>)", self.0.len())
    }
}

/// Protects a secret with a key the operating system keeps for the current user (key custody,
/// D38 and D74: the file key of the database, so that it opens at program start with no prompt).
///
/// What [`protect`](Self::protect) returns is meant to be stored on disk: it is useless on
/// another account or another computer, and [`unprotect`](Self::unprotect) gives the secret back
/// only to a program running as the same user. It is **not** protection against such a program:
/// anything that runs in the user's account can ask the system to unprotect the blob (accepted
/// limit, D74/234). On macOS the system also checks which program asks.
///
/// Neither call shows anything to the user on Windows. On macOS the system may ask, after an update,
/// whether the new program may use the key (Q18 of `PLAN-MACOS.md`): the call then waits for the
/// answer.
pub trait KeyProtector: Send {
    /// Encrypts `secret` for the current user. The result holds no readable copy of it.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system refuses (or `secret` is empty). The detail never
    /// contains the secret.
    fn protect(&mut self, secret: &[u8]) -> Result<Vec<u8>, PlatformError>;

    /// Decrypts a blob made by [`protect`](Self::protect) for the current user.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] for an empty, truncated, damaged or foreign blob (another user, another
    /// computer, another program's): never a panic.
    fn unprotect(&mut self, blob: &[u8]) -> Result<SecretBytes, PlatformError>;
}

/// Whether the system can verify the user (Windows Hello: face, fingerprint or PIN), as the
/// cheap query of [`UserVerifier::availability`] answers. Only [`Available`](Self::Available)
/// means that a request may succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerifierAvailability {
    /// A verification can be requested.
    Available,
    /// No device that can verify the user (no camera, reader or PIN provider).
    DeviceNotPresent,
    /// The user has not set Windows Hello up.
    NotConfigured,
    /// A policy of the system forbids it.
    DisabledByPolicy,
    /// The device is in use right now.
    DeviceBusy,
    /// The system did not say: an error, no answer in time, an answer this code does not know,
    /// or a system without the service. Treated as not available.
    Unknown,
}

impl VerifierAvailability {
    /// True only for [`Available`](Self::Available).
    pub fn is_available(self) -> bool {
        self == Self::Available
    }
}

/// Identifies a verification request; the answer carries the same token.
pub type VerifyToken = u64;

/// How a verification ended. **Only [`Verified`](Self::Verified) means that the user proved who
/// they are**; every other value, an error included, means "not verified".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// The system verified the user (Windows Hello said `Verified`).
    Verified,
    /// The user dismissed the prompt.
    Cancelled,
    /// Verification cannot be used on this system at all (no device, not set up, forbidden by a
    /// policy); asking again will not help. The detail is technical, never shown as it stands.
    Unavailable(String),
    /// This attempt failed (device busy, too many attempts, an error, an answer not known to
    /// this code); a later attempt may work. The detail is technical.
    Failed(String),
}

impl VerificationOutcome {
    /// True only for [`Verified`](Self::Verified).
    pub fn is_verified(&self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// The answer to a verification request, as plain data: the executable turns it into an event of
/// the app (as it does with [`Picked`]); this crate does not know the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The request this answers.
    pub token: VerifyToken,
    /// How it ended.
    pub outcome: VerificationOutcome,
}

/// Receives the answer of each verification request. Called from a thread of the verifier, so it
/// must only hand the answer over (to the app's mailbox) and return.
pub type VerificationHandler = Box<dyn Fn(Verification) + Send>;

/// Verification of the user by the operating system (Windows Hello, D11 and D76): the system's
/// own prompt (face, fingerprint or PIN, as the system offers), with a message given by the app.
///
/// Asking never blocks the caller: [`request`](Self::request) returns at once and the answer
/// comes back later through the [`VerificationHandler`] the implementation was given when it was
/// made, carrying the token of the request. The token lets the app recognise an answer it no
/// longer waits for (the database was locked meanwhile, the user typed the password): the same
/// model as the file pickers' [`Picked`], with the handler of [`Tray`] and [`GlobalHotkey`] as
/// the way back, because the answer is produced on a thread of the implementation.
pub trait UserVerifier: Send {
    /// Whether a verification can be requested now. Shows nothing; may wait briefly for the
    /// system (an implementation bounds the wait and answers [`VerifierAvailability::Unknown`]
    /// when it runs out).
    fn availability(&mut self) -> VerifierAvailability;

    /// Shows the system's verification prompt with `message` (already translated: this crate has
    /// no visible string), attached to the window `window` when one is given (a window handle as
    /// an integer: `HWND` on Windows, the window number on macOS). The answer arrives through the handler with `token`.
    ///
    /// One request at a time: while one is pending another one is refused.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the request cannot start (one is already pending, the thread
    /// cannot be started); the handler is then not called for `token`.
    fn request(
        &mut self,
        token: VerifyToken,
        message: &str,
        window: Option<isize>,
    ) -> Result<(), PlatformError>;
}

/// What Safari says of the extension inside the application, as plain data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SafariExtensionEvent {
    /// The user has it on.
    On,
    /// Safari knows it, and the user has it off.
    Off,
    /// Safari does not know it (yet), or does not answer.
    Unknown,
    /// [`SafariExtension::open_settings`] opened nothing.
    SettingsNotOpened,
}

/// Receives what Safari says. Called from any thread, so it must only hand the event over (to the
/// app's mailbox) and return.
pub type SafariExtensionHandler = Box<dyn Fn(SafariExtensionEvent) + Send + Sync>;

/// The extension for Safari that may be inside the application (macOS, M5 of `PLAN-MACOS.md`).
/// Only the user turns it on, in Safari's settings. Nothing here blocks: the answers come back
/// through the [`SafariExtensionHandler`].
pub trait SafariExtension: Send {
    /// Whether this copy of Aegis has the extension in it. The public one does not.
    fn is_included(&self) -> bool;

    /// While `on`, asks Safari for the state: at once, and each time the user comes back to Aegis,
    /// as after turning it on.
    fn watch(&mut self, on: bool);

    /// Opens Safari's settings on the page of the extension.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when there is no extension; a failure of Safari is
    /// [`SafariExtensionEvent::SettingsNotOpened`].
    fn open_settings(&mut self) -> Result<(), PlatformError>;
}

/// The extension on a system without Safari.
#[derive(Debug)]
pub struct NoSafariExtension(());

impl NoSafariExtension {
    /// Takes `handler` and never calls it.
    pub fn new(handler: SafariExtensionHandler) -> Self {
        drop(handler);
        Self(())
    }
}

impl SafariExtension for NoSafariExtension {
    fn is_included(&self) -> bool {
        false
    }

    fn watch(&mut self, _on: bool) {}

    fn open_settings(&mut self) -> Result<(), PlatformError> {
        Err(PlatformError::unavailable("no extension for Safari"))
    }
}

/// Block size of [`MemoryProtector`]: the length of every buffer it works on is a multiple of it
/// (the size the Windows API requires, `CRYPTPROTECTMEMORY_BLOCK_SIZE`).
pub const MEMORY_PROTECTION_BLOCK: usize = 16;

/// Encrypts a buffer **in place**, with a key the operating system keeps for this process only
/// (Windows: `CryptProtectMemory` with `CRYPTPROTECTMEMORY_SAME_PROCESS`). Used for the file key
/// Aegis keeps in memory while a database is locked, so that Windows Hello can open it again
/// (D76/246).
///
/// What it does: the bytes in the buffer are not the secret while protected, so a copy of the
/// process memory taken while the database is locked (a crash dump, the page file, a dump made by
/// a tool) does not show the key as it is, and the protected bytes cannot be turned back by
/// another process. What it does **not** do: anything that runs inside Aegis's process (or can
/// make it run code, such as a debugger) can unprotect the bytes as Aegis does, and while a
/// database is unlocked the vault is in memory anyway (the limit accepted in D76/246). The key
/// is lost when the process ends.
///
/// The buffer's length must be a non-zero multiple of [`MEMORY_PROTECTION_BLOCK`]. On **any**
/// failure (a wrong length included) the buffer is overwritten with zeros: whatever it held is
/// gone, and no plaintext is left behind.
pub trait MemoryProtector: Send {
    /// Encrypts `buffer` in place.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] for a length that is not a non-zero multiple of the block size or when
    /// the system refuses; the buffer is then all zeros.
    fn protect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError>;

    /// Decrypts in place a buffer [`protect`](Self::protect) encrypted in this process.
    ///
    /// # Errors
    ///
    /// As [`protect`](Self::protect); the buffer is then all zeros.
    fn unprotect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError>;

    /// Gives the memory the process no longer uses back to the system and takes its pages out of
    /// the working set (step 4.8, option A of D94/370: the tray with a database parked). Nothing
    /// is lost: a page used again comes back on its first access (from the standby list, or from
    /// the page file, where only what was in memory already can go: ciphertext and protected
    /// bytes while parked). Best effort, no error; the default does nothing (fakes, other
    /// systems).
    fn release_unused(&mut self) {}
}

/// The length of a protection buffer able to hold `len` bytes: `len` rounded up to a multiple of
/// [`MEMORY_PROTECTION_BLOCK`], at least one block.
pub fn memory_protection_len(len: usize) -> usize {
    len.max(1).div_ceil(MEMORY_PROTECTION_BLOCK) * MEMORY_PROTECTION_BLOCK
}

mod application;
pub mod browser;
#[cfg(any(windows, target_os = "macos"))]
mod filedialog;
pub mod icon;
pub mod nativehost;
pub mod os;

#[cfg(target_os = "macos")]
mod mac;

#[cfg(target_os = "macos")]
pub use mac::{home_folder, serve_safari};

#[cfg(any(not(windows), test))]
#[cfg_attr(
    any(windows, target_os = "macos"),
    allow(
        dead_code,
        unreachable_pub,
        reason = "only what `os` takes from it is used"
    )
)]
mod portable;
#[cfg(any(windows, target_os = "macos"))]
mod typing;
#[cfg(any(windows, target_os = "macos"))]
mod webaddress;
#[cfg(windows)]
mod win;
mod wipe;

pub use application::{ApplicationHandler, ApplicationRequest};

#[cfg(windows)]
pub use win::{
    ForegroundMemory, InstanceClaim, KEY_CUSTODY_ENTROPY, REAL_REGISTRY_ROOT, RUN_KEY_PATH,
    RUN_VALUE_NAME, SingleInstance, WindowsAutoType, WindowsAutostart, WindowsBrowserLink,
    WindowsClipboard, WindowsFilePicker, WindowsHotkey, WindowsKeyProtector, WindowsLocalTimeZone,
    WindowsMemoryProtector, WindowsNativeHostRegistry, WindowsSessionEvents,
    WindowsSettingsDirectory, WindowsSystemLocale, WindowsTray, WindowsUrlOpener,
    WindowsUserVerifier, fluent_icons_installed, show_error_box, show_info_box,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_are_wiped_and_never_shown() {
        let mut secret = SecretBytes::new(vec![0xA5; 32]);
        assert_eq!(secret.len(), 32);
        assert!(!format!("{secret:?}").contains("165"));
        assert!(!format!("{secret:?}").to_lowercase().contains("a5"));
        secret.wipe_now();
        assert_eq!(secret.expose(), &[0u8; 32][..]);
        assert_eq!(secret.len(), 32, "wiped in place, not shortened");
    }

    #[test]
    fn only_verified_is_verified_and_only_available_is_available() {
        assert!(VerificationOutcome::Verified.is_verified());
        for other in [
            VerificationOutcome::Cancelled,
            VerificationOutcome::Unavailable("x".into()),
            VerificationOutcome::Failed("x".into()),
        ] {
            assert!(!other.is_verified(), "{other:?}");
        }
        assert!(VerifierAvailability::Available.is_available());
        for other in [
            VerifierAvailability::DeviceNotPresent,
            VerifierAvailability::NotConfigured,
            VerifierAvailability::DisabledByPolicy,
            VerifierAvailability::DeviceBusy,
            VerifierAvailability::Unknown,
        ] {
            assert!(!other.is_available(), "{other:?}");
        }
    }

    #[test]
    fn protection_lengths_are_whole_blocks() {
        assert_eq!(memory_protection_len(0), 16);
        assert_eq!(memory_protection_len(1), 16);
        assert_eq!(memory_protection_len(16), 16);
        assert_eq!(memory_protection_len(17), 32);
        assert_eq!(memory_protection_len(32), 32);
        assert_eq!(memory_protection_len(33), 48);
    }
}
