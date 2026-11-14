//! Inputs of the app that do not come from the GUI: what the platform reports and what
//! background work returns.

use std::fmt;
use std::io;
use std::path::PathBuf;

use aegis_core::vault::{self as core, VaultFile};
use aegis_platform::Picked;
use aegis_ui_api::SecretText;

/// Something that happened outside the GUI, handed to [`App::handle_event`](crate::App).
#[derive(Debug)]
pub enum Event {
    /// The user asked to see the main window (tray icon, a second launch of the program).
    ShowMainWindow,
    /// The user asked to hide to the tray (tray menu).
    HideToTray,
    /// The operating system locked the screen (D11): the database is locked.
    ScreenLocked,
    /// The system is going to sleep (D11): the database is locked.
    Suspending,
    /// The inactivity time ran out (D11). The timer itself is step 2.6; the hook is here.
    InactivityTimeout,
    /// The global shortcut was pressed: open (or close) the quick-search popup. The title of the
    /// window that was active is given as plain text (D16); the real lookup is Phase 3.
    GlobalShortcut {
        /// Title of the active window, if known.
        active_window_title: Option<String>,
    },
    /// A file dialog was answered.
    Picked(Picked),
    /// "Check the file now": compare the file on disk with the one that was read (the timer or
    /// file watcher that sends it on its own is step 2.7).
    CheckFileNow,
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
            JobOutcome::Created { .. } => "Created",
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
}
