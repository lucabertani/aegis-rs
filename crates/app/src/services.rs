//! What the app needs from outside itself, as traits, so that every test runs with fakes and no
//! operating-system code: time, file reading and writing for attachments, icons and key files,
//! background work, and (from `aegis-platform`) clipboard, auto-type and file pickers.
//!
//! Real implementations of the platform traits arrive in Phase 3 (the tray and the autostart
//! are in `aegis-platform` since step 3.1, the global shortcut since 3.2); [`SystemClock`], [`StdFiles`]
//! and the thread spawner of the runner are the real ones that need no OS-specific code.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aegis_platform::{
    AutoType, Autostart, Clipboard, FilePicker, GlobalHotkey, KeyProtector, MemoryProtector,
    SafariExtension, SystemLocale, Tray, UrlOpener, UserVerifier,
};
use zeroize::Zeroizing;

use crate::event::Event;

/// Time, injectable so that tests control it. The app never reads a system clock itself.
pub trait Clock: Send {
    /// Seconds since 1970-01-01T00:00:00Z. Used for TOTP codes, expiry and "modified" times.
    fn unix_seconds(&self) -> i64;
    /// Milliseconds on a clock that only moves forward. Used for every timer (auto-conceal,
    /// TOTP refresh, clipboard clearing, save retries).
    fn monotonic_ms(&self) -> u64;
    /// Seconds the local time was ahead of UTC (negative to the west) at `unix_seconds`, to show
    /// and read the dates: the offset of **that** day, daylight saving time included (D80/271),
    /// not the one of today.
    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32;
}

/// The system clock. The local offset is always 0 (dates in UTC): the app never asks the
/// system for its time zone. The executable wraps this clock with the operating system's offset
/// of each date (steps 3.11 and 3.12).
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

    fn utc_offset_seconds_at(&self, _unix_seconds: i64) -> i32 {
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

/// Name of the settings file inside the settings folder (D61/168).
pub const SETTINGS_FILE_NAME: &str = "settings.conf";

/// Name of the copy kept of a damaged settings file (D63/187).
pub const SETTINGS_BAD_FILE_NAME: &str = "settings.conf.bad";

/// The largest settings file that is read (the real one is a few hundred bytes).
pub const MAX_SETTINGS_FILE_BYTES: u64 = 256 * 1024;

/// Name of the key custody file inside the settings folder (D74/233): the protected key of the
/// database Aegis opens at start. Its format is the app's (`custody` module); the store only
/// keeps the bytes.
pub const KEY_CUSTODY_FILE_NAME: &str = "key-custody.bin";

/// The largest key custody file that is read (the real one is well under a kilobyte, plus the
/// path of the database).
pub const MAX_KEY_CUSTODY_FILE_BYTES: u64 = 64 * 1024;

/// Where the app keeps its settings file: reading it, and replacing it as a whole.
///
/// The app builds the text and hands the bytes over; the store knows the place. A fake in memory
/// serves the tests.
pub trait SettingsStore: Send {
    /// The content of the settings file, or `None` when there is no file yet.
    ///
    /// # Errors
    ///
    /// The I/O error, or `InvalidData` for a file larger than [`MAX_SETTINGS_FILE_BYTES`].
    fn load(&self) -> io::Result<Option<Vec<u8>>>;

    /// Replaces the settings file with `data`, atomically: afterwards the file holds either all
    /// the old content or all the new one, never a mixture. Creates the folder when it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// The I/O error; the previous file is then untouched.
    fn save(&self, data: &[u8]) -> io::Result<()>;

    /// Keeps the current settings file, byte for byte, as `settings.conf.bad` in the same
    /// folder, replacing an older `.bad` (D63/187). The settings file itself is not touched, so
    /// there is always a `settings.conf` whatever happens. Nothing to do (and no error) when
    /// there is no settings file.
    ///
    /// # Errors
    ///
    /// The I/O error; any previous `.bad` is then untouched.
    fn keep_damaged(&self) -> io::Result<()>;

    /// The content of the key custody file (`key-custody.bin` in the same folder), or `None`
    /// when there is none.
    ///
    /// # Errors
    ///
    /// The I/O error, or `InvalidData` for a file larger than [`MAX_KEY_CUSTODY_FILE_BYTES`].
    fn load_custody(&self) -> io::Result<Option<Vec<u8>>>;

    /// Replaces the key custody file with `data`, atomically, as [`save`](Self::save) does.
    ///
    /// # Errors
    ///
    /// The I/O error; the previous file is then untouched.
    fn save_custody(&self, data: &[u8]) -> io::Result<()>;

    /// Deletes the key custody file, and any temporary file a write interrupted left behind. Not
    /// an error when there is none.
    ///
    /// # Errors
    ///
    /// The I/O error of a file that is there and cannot be deleted.
    fn remove_custody(&self) -> io::Result<()>;
}

/// [`SettingsStore`] on the standard library's file system, in a folder handed in by the
/// executable (`%APPDATA%\Aegis` on Windows, found by the platform layer: this crate reads no
/// environment variable).
#[derive(Debug, Clone)]
pub struct StdSettingsStore {
    dir: PathBuf,
}

impl StdSettingsStore {
    /// A store whose file is `dir/settings.conf`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// The path of the settings file.
    pub fn file_path(&self) -> PathBuf {
        self.dir.join(SETTINGS_FILE_NAME)
    }
}

impl SettingsStore for StdSettingsStore {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match std::fs::File::open(self.file_path()) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut data = Vec::new();
        file.take(MAX_SETTINGS_FILE_BYTES + 1)
            .read_to_end(&mut data)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_SETTINGS_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the settings file is too large",
            ));
        }
        Ok(Some(data))
    }

    fn save(&self, data: &[u8]) -> io::Result<()> {
        write_atomic(&self.dir, SETTINGS_FILE_NAME, data)
    }

    /// A copy, not a rename: `settings.conf` stays in place until the save that follows replaces
    /// it atomically, so a failure halfway never leaves the folder without it. The copy goes to
    /// a temporary name first and is renamed over the old `.bad`, so a half-made copy never
    /// replaces a good one.
    fn keep_damaged(&self) -> io::Result<()> {
        let temporary = self.dir.join(format!("{SETTINGS_BAD_FILE_NAME}.tmp"));
        let copied = match std::fs::copy(self.file_path(), &temporary) {
            Ok(_) => std::fs::rename(&temporary, self.dir.join(SETTINGS_BAD_FILE_NAME)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => Err(error),
        };
        if copied.is_err() {
            // nothing to tell if even this fails: the error that matters is the one returned
            let _ = std::fs::remove_file(&temporary);
        }
        copied
    }

    fn load_custody(&self) -> io::Result<Option<Vec<u8>>> {
        let file = match std::fs::File::open(self.dir.join(KEY_CUSTODY_FILE_NAME)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut data = Vec::new();
        file.take(MAX_KEY_CUSTODY_FILE_BYTES + 1)
            .read_to_end(&mut data)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_KEY_CUSTODY_FILE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the key custody file is too large",
            ));
        }
        Ok(Some(data))
    }

    fn save_custody(&self, data: &[u8]) -> io::Result<()> {
        write_atomic(&self.dir, KEY_CUSTODY_FILE_NAME, data)
    }

    fn remove_custody(&self) -> io::Result<()> {
        let leftover = self.dir.join(format!("{KEY_CUSTODY_FILE_NAME}.tmp"));
        match std::fs::remove_file(&leftover) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        match std::fs::remove_file(self.dir.join(KEY_CUSTODY_FILE_NAME)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

/// Writes `dir/name` through a temporary file in the same folder and a rename, creating the
/// folder first. A failure removes the temporary file and leaves the old `dir/name` as it was.
pub(crate) fn write_atomic(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let temporary = dir.join(format!("{name}.tmp"));
    let target = dir.join(name);
    let written = (|| {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temporary, &target)
    })();
    if written.is_err() {
        // nothing to tell if even this fails: the error that matters is the one returned
        let _ = std::fs::remove_file(&temporary);
    }
    written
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
    /// The settings file.
    pub settings: Box<dyn SettingsStore>,
    /// The language of the system, for the first start (D60/153).
    pub locale: Box<dyn SystemLocale>,
    /// The tray icon and its menu.
    pub tray: Box<dyn Tray>,
    /// Start with the operating system.
    pub autostart: Box<dyn Autostart>,
    /// The global keyboard shortcut.
    pub hotkey: Box<dyn GlobalHotkey>,
    /// The protection of the key kept for the start already unlocked (key custody, D74/233).
    pub protector: Box<dyn KeyProtector>,
    /// Windows Hello (D11, D76): its answers come back as
    /// [`Event::SystemVerification`](crate::Event::SystemVerification).
    pub verifier: Box<dyn UserVerifier>,
    /// The in-memory protection of the key kept for Windows Hello while locked (D76/246).
    pub memory: Box<dyn MemoryProtector>,
    /// The extension for Safari inside the application; what Safari says comes back as
    /// [`Event::SafariExtension`](crate::Event::SafariExtension).
    pub safari: Box<dyn SafariExtension>,
    /// Background work.
    pub spawner: Box<dyn Spawner>,
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("aegis-app-store-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_missing_file_is_none_and_the_folder_is_created_by_the_first_save() {
        let dir = Dir::new("create");
        let store = StdSettingsStore::new(dir.0.join("nested").join("Aegis"));
        assert!(store.load().unwrap().is_none());
        store.save(b"one").unwrap();
        assert_eq!(store.load().unwrap().as_deref(), Some(&b"one"[..]));
        store.save(b"two").unwrap();
        assert_eq!(store.load().unwrap().as_deref(), Some(&b"two"[..]));
        let leftovers: Vec<_> = std::fs::read_dir(dir.0.join("nested").join("Aegis"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(
            leftovers,
            vec![std::ffi::OsString::from(SETTINGS_FILE_NAME)]
        );
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_intact() {
        let dir = Dir::new("atomic");
        let store = StdSettingsStore::new(&dir.0);
        store.save(b"old content").unwrap();
        // the temporary name is taken by a folder: the write cannot even start
        std::fs::create_dir(dir.0.join(format!("{SETTINGS_FILE_NAME}.tmp"))).unwrap();
        assert!(store.save(b"new content").is_err());
        assert_eq!(store.load().unwrap().as_deref(), Some(&b"old content"[..]));
    }

    #[test]
    fn a_failed_rename_leaves_the_old_target_and_no_temporary_file() {
        let dir = Dir::new("rename");
        std::fs::create_dir_all(&dir.0).unwrap();
        // the target is a folder: the data is written to the temporary file, the rename fails
        std::fs::create_dir(dir.0.join(SETTINGS_FILE_NAME)).unwrap();
        let store = StdSettingsStore::new(&dir.0);
        assert!(store.save(b"data").is_err());
        assert!(!dir.0.join(format!("{SETTINGS_FILE_NAME}.tmp")).exists());
        assert!(dir.0.join(SETTINGS_FILE_NAME).is_dir());
    }

    #[test]
    fn keep_damaged_copies_the_bytes_replaces_the_older_copy_and_leaves_the_file() {
        let dir = Dir::new("keep");
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = StdSettingsStore::new(&dir.0);
        // no file: nothing to keep, no error, nothing created
        store.keep_damaged().unwrap();
        assert!(!dir.0.join(SETTINGS_BAD_FILE_NAME).exists());
        let original = b"\xff\xfe bad \r\n\x00 bytes".to_vec();
        std::fs::write(store.file_path(), &original).unwrap();
        std::fs::write(dir.0.join(SETTINGS_BAD_FILE_NAME), b"older").unwrap();
        store.keep_damaged().unwrap();
        assert_eq!(
            std::fs::read(dir.0.join(SETTINGS_BAD_FILE_NAME)).unwrap(),
            original
        );
        assert_eq!(std::fs::read(store.file_path()).unwrap(), original);
        let mut names: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, [SETTINGS_FILE_NAME, SETTINGS_BAD_FILE_NAME]);
    }

    #[test]
    fn a_failed_copy_keeps_the_old_copy_and_the_file_and_leaves_no_temporary() {
        let dir = Dir::new("keepfail");
        std::fs::create_dir_all(&dir.0).unwrap();
        let store = StdSettingsStore::new(&dir.0);
        std::fs::write(store.file_path(), b"data").unwrap();
        // the target name is a folder: the rename fails
        std::fs::create_dir(dir.0.join(SETTINGS_BAD_FILE_NAME)).unwrap();
        assert!(store.keep_damaged().is_err());
        assert!(!dir.0.join(format!("{SETTINGS_BAD_FILE_NAME}.tmp")).exists());
        assert_eq!(std::fs::read(store.file_path()).unwrap(), b"data");
    }

    #[test]
    fn the_custody_file_is_written_atomically_read_back_and_removed() {
        let dir = Dir::new("custody");
        let store = StdSettingsStore::new(dir.0.join("Aegis"));
        assert!(store.load_custody().unwrap().is_none());
        // removing what is not there is not an error, even without the folder
        store.remove_custody().unwrap();
        store.save_custody(b"one").unwrap();
        assert_eq!(store.load_custody().unwrap().as_deref(), Some(&b"one"[..]));
        store.save_custody(b"two").unwrap();
        assert_eq!(store.load_custody().unwrap().as_deref(), Some(&b"two"[..]));
        // the settings file is another file
        assert!(store.load().unwrap().is_none());
        // a temporary file left by an interrupted write goes too
        std::fs::write(
            dir.0
                .join("Aegis")
                .join(format!("{KEY_CUSTODY_FILE_NAME}.tmp")),
            b"half",
        )
        .unwrap();
        store.remove_custody().unwrap();
        assert!(store.load_custody().unwrap().is_none());
        let left: Vec<_> = std::fs::read_dir(dir.0.join("Aegis"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_custody_file_over_the_limit_is_an_error_not_a_read() {
        let dir = Dir::new("custodybig");
        std::fs::create_dir_all(&dir.0).unwrap();
        let big = vec![b'a'; usize::try_from(MAX_KEY_CUSTODY_FILE_BYTES).unwrap() + 1];
        std::fs::write(dir.0.join(KEY_CUSTODY_FILE_NAME), big).unwrap();
        let error = StdSettingsStore::new(&dir.0).load_custody().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn a_file_over_the_limit_is_an_error_not_a_read() {
        let dir = Dir::new("big");
        std::fs::create_dir_all(&dir.0).unwrap();
        let big = vec![b'a'; usize::try_from(MAX_SETTINGS_FILE_BYTES).unwrap() + 1];
        std::fs::write(dir.0.join(SETTINGS_FILE_NAME), big).unwrap();
        let error = StdSettingsStore::new(&dir.0).load().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
