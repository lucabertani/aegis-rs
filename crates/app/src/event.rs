//! Inputs of the app that do not come from the GUI: what the platform reports and what
//! background work returns.

use std::fmt;
use std::io;
use std::path::PathBuf;
use std::time::Duration;

use aegis_core::vault::{self as core, VaultFile};
use aegis_platform::{Picked, SafariExtensionEvent, TrayAction, Verification};
use aegis_ui_api::SecretText;

/// Something that happened outside the GUI, handed to [`App::handle_event`](crate::App).
#[derive(Debug)]
pub enum Event {
    /// The user asked to see the main window (tray icon, a second launch of the program, on macOS
    /// the icon in the Dock).
    ShowMainWindow,
    /// The user asked to hide to the tray (tray menu).
    HideToTray,
    /// The system asked the program to quit for the user, from outside its windows: on macOS
    /// `⌘Q` and "Quit" in the menu of the application or of the Dock. The same path as "Quit" in
    /// the tray: unsaved changes are asked about first.
    QuitRequested,
    /// The operating system locked the screen (D11): the database is locked.
    ScreenLocked,
    /// The system is going to sleep (D11): the database is locked.
    Suspending,
    /// The inactivity time ran out (D11): locks like the screen lock does. The app counts the
    /// time itself (step 2.6, see `inactivity`); this is for a platform layer that knows better.
    InactivityTimeout,
    /// The platform saw the user do something, in Aegis or anywhere on the computer (Phase 3).
    /// Counts as activity for the inactivity lock; nothing sends it yet.
    UserActivity,
    /// The platform reports how long the whole system has had no input (Phase 3). The last
    /// activity becomes "now minus this", unless something more recent is known: it never
    /// shortens what the app already knows. Nothing sends it yet.
    SystemIdle(Duration),
    /// The global shortcut was pressed: open (or close) the quick-search popup. The title of the
    /// window that was active is given as plain text (D16); the real lookup is Phase 3. Counts as
    /// activity for the inactivity lock (D61/172), after a lock that was already due.
    GlobalShortcut {
        /// Title of the active window, if known.
        active_window_title: Option<String>,
    },
    /// Windows would not deliver the lock-screen and sleep notices when the program started
    /// (D79/260): the app will not lock by itself in those cases, and says so with a warning.
    /// Sent at most once; the warning waits for the main window if none is on screen.
    SessionEventsUnavailable,
    /// The system font of the icons, "Segoe Fluent Icons", is not installed (D81/272): some icons
    /// may be missing (the GUI falls back on an older font, and on the texts). The app shows a
    /// warning. Sent at most once; the warning waits for the main window if none is on screen,
    /// and gives way to the lock-screen warning if both are owed (that one is about security).
    IconFontMissing,
    /// macOS is running a temporary copy of the program, which the browsers cannot find
    /// (M3.3 of `PLAN-MACOS.md`): the app asks the user to move it to Applications. Shown like
    /// [`IconFontMissing`](Self::IconFontMissing), which gives way to it.
    TemporaryCopy,
    /// The user did something with the tray icon (D67): the platform layer reports it as
    /// plain data. Open and left click show the main window, lock and quit follow the same
    /// paths as the buttons of the window.
    Tray(TrayAction),
    /// A file dialog was answered.
    Picked(Picked),
    /// Windows Hello answered a request of the app ([`UserVerifier`](aegis_platform::UserVerifier)
    /// handler): only the answer to the request the app is waiting for, with its token, and only
    /// `Verified`, opens the database (D76/248).
    SystemVerification(Verification),
    /// "Check the file now": compare the file on disk with the one that was read (the timer of step 2.7
    /// does it on its own, silently).
    CheckFileNow,
    /// A file watcher of the platform layer (Phase 3) saw the database file change, or the
    /// platform has a reason to look again (the window got the focus). Silent when there is
    /// nothing to say; the app checks the file and decides (reload, ask, or nothing). The app
    /// also polls by itself, so a platform without a watcher needs no event at all.
    FileMaybeChanged,
    /// Something happened on the browser link (step 5.2): a client connected, bytes arrived, a
    /// client left. The app answers the extension on its own thread, whether the window is
    /// shown or in the tray.
    Browser(aegis_platform::browser::BrowserLinkEvent),
    /// Safari said something about its extension ([`SafariExtension`](aegis_platform::SafariExtension)
    /// handler): shown in the settings window, when it is open.
    SafariExtension(SafariExtensionEvent),
    /// A background job finished.
    JobDone(JobDone),
}

/// The result of a background job. Opaque: made by the app's own jobs and handed back through
/// [`Event::JobDone`].
pub struct JobDone(pub(crate) JobOutcome);

impl fmt::Debug for JobDone {
    /// Shows which job finished, never what it holds.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match &self.0 {
            JobOutcome::Opened { .. } => "Opened",
            JobOutcome::OpenedFromKey { origin, .. } => match origin {
                crate::custody::KeyOrigin::Custody => "OpenedFromCustody",
                crate::custody::KeyOrigin::Hello => "OpenedFromHello",
            },
            JobOutcome::Created { .. } => "Created",
            JobOutcome::Reloaded { .. } => "Reloaded",
            JobOutcome::DiskChecked { .. } => "DiskChecked",
        };
        f.debug_tuple("JobDone").field(&what).finish()
    }
}

/// The credentials the user gave, kept so that the file can be read again (D7 reload) without
/// asking. Wiped when dropped.
pub(crate) struct CredentialMemo {
    pub(crate) password: Option<SecretText>,
    pub(crate) key_file: Option<PathBuf>,
}

impl CredentialMemo {
    /// Builds core credentials from the memo, reading the key file now.
    pub(crate) fn credentials(&self) -> io::Result<core::Credentials> {
        let mut credentials = core::Credentials::new();
        if let Some(password) = &self.password {
            credentials = credentials.with_password(password.as_str());
        }
        if let Some(path) = &self.key_file {
            credentials = credentials.with_key_file_path(path)?;
        }
        Ok(credentials)
    }
}

/// Why a database could not be opened or created.
pub(crate) enum Failure {
    /// The core refused (wrong credentials, damaged file, …).
    Core(core::Error),
    /// The key file could not be read.
    KeyFile(io::Error),
    /// The key file of a new database could not be written.
    KeyFileWrite(io::Error),
}

pub(crate) enum JobOutcome {
    Opened {
        ticket: u64,
        memo: CredentialMemo,
        result: Result<Box<VaultFile>, Failure>,
    },
    Created {
        ticket: u64,
        memo: CredentialMemo,
        result: Result<Box<VaultFile>, Failure>,
    },
    /// The database was opened from a kept file key, without the password: at the start from key
    /// custody, or after a lock from the key kept for Windows Hello.
    OpenedFromKey {
        ticket: u64,
        flags: crate::custody::KeyFlags,
        origin: crate::custody::KeyOrigin,
        result: Result<Box<VaultFile>, Failure>,
    },
    /// The open database was read again with the credentials kept for it (step 2.7), or with its
    /// file key when it was opened from key custody.
    Reloaded {
        ticket: u64,
        result: Result<Box<VaultFile>, Failure>,
    },
    /// A background full content check (`Check::Full`) triggered on window activation finished.
    DiskChecked { ticket: u64, state: core::DiskState },
}
