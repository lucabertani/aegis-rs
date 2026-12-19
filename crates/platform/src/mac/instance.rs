//! One running Aegis per user (M2.12 of `PLAN-MACOS.md`): a locked file tells who came first, and
//! a Unix socket carries "show your window" from a later launch to the first one.
//!
//! The Finder and the Dock never start a second copy by themselves; a terminal, `open -n` or a
//! second copy of the program in another folder do.
//!
//! - Both are in the data folder of the app. The temporary folder would not do: macOS empties it
//!   of what has not been used for some days, also while the program runs.
//! - The lock belongs to the process: macOS frees it when the process ends, however it ends. The
//!   files stay where they are and mean nothing by themselves, so after a crash the next launch
//!   is the first again.
//! - The first process listens on the socket and answers each request with one byte after it has
//!   called the handler. A later launch waits for that byte: without it the first is ending (or
//!   has not opened the socket yet), and everything is tried again, the lock included.
//! - Dropping the first value stops the thread and frees the lock.
//!
//! Nothing but the request to show the window travels on the socket, and only the user can open
//! it.

use std::fs::{DirBuilder, File, OpenOptions, Permissions, TryLockError};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::portable::SettingsDirectory;
use crate::{InstanceHandler, PlatformError, SettingsDirectory as _};

/// How long a later launch tries to reach the first one.
const PATIENCE: Duration = Duration::from_secs(5);
/// The pause between two attempts.
const PAUSE: Duration = Duration::from_millis(20);
/// The answer of the first process: the window is on its way.
const HEARD: u8 = 1;

/// The answer to [`SingleInstance::claim`].
#[derive(Debug)]
pub enum InstanceClaim {
    /// Nobody else runs: keep this value for as long as the program runs.
    First(SingleInstance),
    /// Another Aegis already runs and was asked to show its window: exit now.
    Second,
}

/// The claim of the first Aegis. See the [module documentation](self).
#[derive(Debug)]
pub struct SingleInstance {
    /// `None` when the socket could not be made (a home folder with a very long path): the lock
    /// holds all the same, a later launch only cannot ask for the window.
    ///
    /// Before the lock, because fields are dropped in this order: once the lock is free the
    /// socket may be the one of the next Aegis, and is no longer ours to take away.
    _requests: Option<Requests>,
    /// Locked as long as it is open.
    _lock: File,
}

#[derive(Debug)]
struct Requests {
    socket: PathBuf,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl SingleInstance {
    /// Claims `name` for this process. `on_request` is called, on a thread of ours, each time a
    /// later launch asks this one to show its window; it must only hand the request over.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the file cannot be made or locked, or another Aegis runs and does
    /// not answer: starting a second one could damage the database.
    pub fn claim(name: &str, on_request: InstanceHandler) -> Result<InstanceClaim, PlatformError> {
        let folder = SettingsDirectory
            .settings_dir()
            .ok_or_else(|| PlatformError::failed("the user has no home folder"))?;
        Self::claim_in(&folder, name, on_request, PATIENCE)
    }

    fn claim_in(
        folder: &Path,
        name: &str,
        on_request: InstanceHandler,
        patience: Duration,
    ) -> Result<InstanceClaim, PlatformError> {
        let failed = |e: std::io::Error| PlatformError::failed(format!("the instance file: {e}"));
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)
            .map_err(failed)?;
        // one made by an earlier version, or copied from another Mac
        let _ = std::fs::set_permissions(folder, Permissions::from_mode(0o700));
        let name = name.replace('/', "_");
        let socket = folder.join(format!("{name}.sock"));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(folder.join(format!("{name}.lock")))
            .map_err(failed)?;
        let start = Instant::now();
        loop {
            match lock.try_lock() {
                Ok(()) => {
                    return Ok(InstanceClaim::First(Self {
                        _requests: listen(socket, on_request).ok(),
                        _lock: lock,
                    }));
                }
                Err(TryLockError::Error(e)) => return Err(failed(e)),
                Err(TryLockError::WouldBlock) if ask(&socket) => return Ok(InstanceClaim::Second),
                Err(TryLockError::WouldBlock) if start.elapsed() >= patience => {
                    return Err(PlatformError::failed(
                        "another Aegis is running and does not answer",
                    ));
                }
                Err(TryLockError::WouldBlock) => thread::sleep(PAUSE),
            }
        }
    }
}

impl Drop for Requests {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        // the thread waits for a request: this one tells it to look at the flag
        let woken = UnixStream::connect(&self.socket).is_ok();
        let _ = std::fs::remove_file(&self.socket);
        if let Some(thread) = self.thread.take()
            && woken
        {
            let _ = thread.join();
        }
    }
}

/// Listens on `socket` and calls `on_request` at each request. Only for who has the lock: what is
/// left of an earlier process is taken away.
fn listen(socket: PathBuf, on_request: InstanceHandler) -> std::io::Result<Requests> {
    match std::fs::remove_file(&socket) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, Permissions::from_mode(0o600))?;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = Arc::clone(&stop);
    let thread = thread::Builder::new()
        .name("aegis-instance".to_owned())
        .spawn(move || {
            for request in listener.incoming() {
                if stopped.load(Ordering::Acquire) {
                    return;
                }
                match request {
                    Ok(mut request) => {
                        on_request();
                        let _ = request.write_all(&[HEARD]);
                    }
                    // too many open files, say: not a reason to take a whole core
                    Err(_) => thread::sleep(PAUSE),
                }
            }
        })?;
    Ok(Requests {
        socket,
        stop,
        thread: Some(thread),
    })
}

/// Asks the process that listens on `socket` to show its window; true when it has answered.
fn ask(socket: &Path) -> bool {
    let Ok(mut first) = UnixStream::connect(socket) else {
        return false;
    };
    let mut answer = [0];
    first.set_read_timeout(Some(Duration::from_secs(2))).is_ok()
        && first.read_exact(&mut answer).is_ok()
        && answer == [HEARD]
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::sync::atomic::AtomicU32;
    use std::sync::mpsc;

    use super::*;

    /// A folder of its own for each test, short enough for a socket.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!(
                "aegis-instance-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            );
            Self(std::env::temp_dir().join(name))
        }

        fn claim(
            &self,
            handler: InstanceHandler,
            patience: Duration,
        ) -> Result<InstanceClaim, PlatformError> {
            SingleInstance::claim_in(&self.0, "test", handler, patience)
        }

        fn first(&self, handler: InstanceHandler) -> SingleInstance {
            match self.claim(handler, PATIENCE).expect("claimed") {
                InstanceClaim::First(instance) => instance,
                InstanceClaim::Second => panic!("somebody else runs"),
            }
        }

        fn is_second(&self) -> bool {
            matches!(
                self.claim(Box::new(|| panic!("not the first")), PATIENCE),
                Ok(InstanceClaim::Second)
            )
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_later_launch_asks_the_first_to_show_its_window() {
        let folder = Folder::new();
        let (sender, asked) = mpsc::channel();
        let first = folder.first(Box::new(move || sender.send(()).expect("the test waits")));
        assert!(asked.try_recv().is_err(), "nobody asked yet");
        for _ in 0..3 {
            assert!(folder.is_second());
            assert!(asked.try_recv().is_ok(), "asked before the answer came");
            assert!(asked.try_recv().is_err(), "once");
        }
        drop(first);
        assert!(asked.try_recv().is_err());
    }

    #[test]
    fn the_place_is_free_again_when_the_first_ends() {
        let folder = Folder::new();
        for _ in 0..3 {
            drop(folder.first(Box::new(|| {})));
        }
    }

    #[test]
    fn a_first_that_ends_leaves_the_socket_of_the_next_alone() {
        let folder = Folder::new();
        for _ in 0..50 {
            let ending = folder.first(Box::new(|| {}));
            let ending = thread::spawn(move || drop(ending));
            // asks the one that is ending, or takes its place: then it must be reachable
            if let Ok(InstanceClaim::First(_next)) = folder.claim(Box::new(|| {}), PATIENCE) {
                ending.join().expect("ended");
                assert!(folder.is_second());
            } else {
                ending.join().expect("ended");
            }
        }
    }

    #[test]
    fn what_a_crash_leaves_behind_does_not_stop_the_next_launch() {
        let folder = Folder::new();
        std::fs::create_dir_all(&folder.0).expect("folder");
        std::fs::write(folder.0.join("test.lock"), b"").expect("the file of the lock");
        // a socket nobody listens on any more
        drop(UnixListener::bind(folder.0.join("test.sock")).expect("a socket"));
        let (sender, asked) = mpsc::channel();
        let _first = folder.first(Box::new(move || sender.send(()).expect("the test waits")));
        assert!(folder.is_second());
        assert!(asked.try_recv().is_ok());
    }

    #[test]
    fn a_launch_while_the_first_is_ending_takes_its_place() {
        let folder = Folder::new();
        std::fs::create_dir_all(&folder.0).expect("folder");
        // the lock without the socket: what a process that is ending has
        let lock = File::create(folder.0.join("test.lock")).expect("file");
        lock.lock().expect("locked");
        let ending = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            drop(lock);
        });
        let _first = folder.first(Box::new(|| {}));
        ending.join().expect("ended");
    }

    #[test]
    fn an_aegis_that_does_not_answer_is_an_error_not_a_second_aegis() {
        let folder = Folder::new();
        std::fs::create_dir_all(&folder.0).expect("folder");
        let lock = File::create(folder.0.join("test.lock")).expect("file");
        lock.lock().expect("locked");
        let claim = folder.claim(Box::new(|| {}), Duration::from_millis(100));
        assert!(claim.is_err());
    }

    #[test]
    fn a_path_too_long_for_a_socket_does_not_stop_the_first() {
        let folder = Folder::new();
        let deep = folder.0.join("x".repeat(120));
        let claim = SingleInstance::claim_in(&deep, "test", Box::new(|| {}), PATIENCE);
        assert!(matches!(claim, Ok(InstanceClaim::First(_))));
        let later =
            SingleInstance::claim_in(&deep, "test", Box::new(|| {}), Duration::from_millis(50));
        assert!(later.is_err(), "and there is still only one");
    }

    #[test]
    fn only_the_user_can_reach_the_files() {
        let folder = Folder::new();
        std::fs::create_dir(&folder.0).expect("folder");
        std::fs::set_permissions(&folder.0, Permissions::from_mode(0o755)).expect("open to all");
        let _first = folder.first(Box::new(|| {}));
        let mode = |path: &Path| {
            let metadata = std::fs::metadata(path).expect("there");
            metadata.permissions().mode() & 0o777
        };
        assert_eq!(mode(&folder.0), 0o700);
        let mut names: Vec<_> = std::fs::read_dir(&folder.0)
            .expect("folder")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        names.sort();
        assert_eq!(names, [OsStr::new("test.lock"), OsStr::new("test.sock")]);
        for name in names {
            assert_eq!(mode(&folder.0.join(&name)), 0o600, "{}", name.display());
        }
    }
}
