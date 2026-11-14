//! What the app needs from outside itself, as traits, so that every test runs with fakes and no
//! operating-system code: time, file reading and writing for attachments, icons and key files,
//! background work, and (from `aegis-platform`) clipboard, auto-type and file pickers.
//!
//! Real implementations of the platform traits arrive in Phase 3; [`SystemClock`], [`StdFiles`]
//! and the thread spawner of the runner are the real ones that need no OS-specific code.

use std::io::{self, Read};
use std::path::Path;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aegis_platform::{AutoType, Clipboard, FilePicker, UrlOpener};
use zeroize::Zeroizing;

use crate::event::Event;

/// Time, injectable so that tests control it. The app never reads a system clock itself.
pub trait Clock: Send {
    /// Seconds since 1970-01-01T00:00:00Z. Used for TOTP codes, expiry and "modified" times.
    fn unix_seconds(&self) -> i64;
    /// Milliseconds on a clock that only moves forward. Used for every timer (auto-conceal,
    /// TOTP refresh, clipboard clearing, save retries).
    fn monotonic_ms(&self) -> u64;
    /// Seconds the local time is ahead of UTC (negative to the west), to show and read dates.
    fn utc_offset_seconds(&self) -> i32;
}

/// The system clock. The local offset is 0 (dates shown in UTC) until Phase 3 supplies the
/// operating system's own.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// A clock whose monotonic time starts now.
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn unix_seconds(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .unwrap_or(0)
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn utc_offset_seconds(&self) -> i32 {
        0
    }
}

/// Reading and writing the files the user picks for attachments, icons and key files. The
/// database file itself is read and written by the core.
pub trait Files: Send {
    /// Reads a file of at most `max_len` bytes; a longer one is an error of kind
    /// [`io::ErrorKind::InvalidData`]. The buffer is wiped when dropped (attachments may be
    /// secret).
    ///
    /// # Errors
    ///
    /// The I/O error, or `InvalidData` for a file that is too long.
    fn read(&self, path: &Path, max_len: u64) -> io::Result<Zeroizing<Vec<u8>>>;

    /// Writes `data` to `path`, replacing the file if it exists.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()>;
}

/// [`Files`] on the standard library's file system.
#[derive(Debug, Default, Clone, Copy)]
pub struct StdFiles;

impl Files for StdFiles {
    fn read(&self, path: &Path, max_len: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        let file = std::fs::File::open(path)?;
        let capacity = file
            .metadata()
            .ok()
            .and_then(|m| usize::try_from(m.len().min(max_len)).ok())
            .unwrap_or(0);
        let mut data = Zeroizing::new(Vec::with_capacity(capacity.saturating_add(1)));
        // one byte more than allowed, to tell "exactly at the limit" from "too long"
        file.take(max_len.saturating_add(1))
            .read_to_end(&mut data)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > max_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the file is too large",
            ));
        }
        Ok(data)
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        std::fs::write(path, data)
    }
}

/// A piece of slow work (the key derivation of an open or a create) that finishes with an
/// [`Event`] for the app.
pub type Job = Box<dyn FnOnce() -> Event + Send>;

/// Runs [`Job`]s off the app's thread. The runner's implementation starts a thread per job and
/// posts the resulting event to the app's mailbox; tests keep the jobs and run them when they
/// choose (the integration tests' `ManualSpawner`).
pub trait Spawner: Send {
    /// Starts `job`; its event must reach the app through [`App::handle_event`](crate::App).
    fn spawn(&mut self, job: Job);
}

/// Everything the app uses from the outside world.
pub struct Services {
    /// Time.
    pub clock: Box<dyn Clock>,
    /// The system clipboard.
    pub clipboard: Box<dyn Clipboard>,
    /// Auto-type.
    pub autotype: Box<dyn AutoType>,
    /// Native file dialogs.
    pub picker: Box<dyn FilePicker>,
    /// The default browser.
    pub urls: Box<dyn UrlOpener>,
    /// Attachment, icon and key-file I/O.
    pub files: Box<dyn Files>,
    /// Background work.
    pub spawner: Box<dyn Spawner>,
}
