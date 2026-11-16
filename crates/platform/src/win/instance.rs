//! One running Aegis per Windows session (D80/266): a named mutex tells who came first, and a
//! named event carries "show your window" from a later launch to the first one.
//!
//! - [`SingleInstance::claim`] creates the event, then the mutex, both named in the session's
//!   namespace (`Local\`): two users, or two sessions of the same user, each have their own
//!   Aegis. Whoever creates the mutex is the first. Creating the event first means that a later
//!   process, finding the mutex, always finds the event too.
//! - The first process starts a thread that waits for the event and calls the handler each time
//!   it is set (the executable turns that into the app's "show the main window", which also
//!   brings it out of the tray).
//! - A later process sets the event, allows the first one to take the foreground
//!   (`AllowSetForegroundWindow`: the system lets only the process that has the user's input do
//!   it, and that is the later one), and gets [`InstanceClaim::Second`]: it is to exit.
//! - Dropping the first value stops the thread and frees the names.
//!
//! The name decides what counts as "the same Aegis": the executable gives one name for every
//! launch. Nothing here knows about folders or settings.

use std::ffi::c_void;
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, WAIT_EVENT, WAIT_OBJECT_0,
};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, INFINITE, SetEvent, WaitForMultipleObjects,
};
use windows::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
use windows::core::PCWSTR;

use super::wide;
use crate::{InstanceHandler, PlatformError};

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
    /// The handles as integers so that the struct is `Send`.
    mutex: isize,
    show: isize,
    stop: isize,
    thread: Option<JoinHandle<()>>,
}

/// The name of an object of the session's namespace; a backslash would be a path separator.
fn object_name(name: &str, what: &str) -> Vec<u16> {
    let name = name.replace('\\', "_");
    wide(&format!("Local\\Aegis.{name}.{what}"))
}

fn handle(raw: isize) -> HANDLE {
    HANDLE(raw as *mut c_void)
}

impl SingleInstance {
    /// Claims `name` for this process. `on_request` is called, on a thread of ours, each time a
    /// later launch asks this one to show its window; it must only hand the request over.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when Windows refuses to create the objects or the thread (then it is
    /// not known whether another Aegis runs, and starting a second one could damage the file).
    pub fn claim(name: &str, on_request: InstanceHandler) -> Result<InstanceClaim, PlatformError> {
        let event_name = object_name(name, "show");
        // SAFETY: the name is a NUL-terminated UTF-16 string that outlives the call; no
        // attributes (the handle is not inherited); an auto-reset event, not signaled.
        let show = unsafe { CreateEventW(None, false, false, PCWSTR(event_name.as_ptr())) }
            .map_err(|e| PlatformError::failed(format!("the instance event: {e}")))?;
        let mutex_name = object_name(name, "mutex");
        // SAFETY: as above; not owned at creation, there is nothing to release.
        let mutex = match unsafe { CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) } {
            Ok(mutex) => mutex,
            Err(e) => {
                close(show);
                return Err(PlatformError::failed(format!("the instance mutex: {e}")));
            }
        };
        // SAFETY: read right after the call that sets it.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if existed {
            // the first process holds the same event: signal it, and let it take the foreground
            // SAFETY: `show` is our handle to the named event. If the permission is refused the
            // window is shown but may only flash in the taskbar.
            let signaled = unsafe {
                let _ = AllowSetForegroundWindow(ASFW_ANY);
                SetEvent(show)
            };
            close(show);
            close(mutex);
            return signaled
                .map(|()| InstanceClaim::Second)
                .map_err(|e| PlatformError::failed(format!("the first instance: {e}")));
        }

        // SAFETY: unnamed manual-reset event, not signaled: the signal to stop the thread.
        let stop = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
            Ok(stop) => stop,
            Err(e) => {
                close(show);
                close(mutex);
                return Err(PlatformError::failed(format!("the instance event: {e}")));
            }
        };
        let (show_raw, stop_raw) = (show.0 as isize, stop.0 as isize);
        let spawned = thread::Builder::new()
            .name("aegis-instance".to_owned())
            .spawn(move || wait_for_requests(show_raw, stop_raw, &on_request));
        match spawned {
            Ok(thread) => Ok(InstanceClaim::First(Self {
                mutex: mutex.0 as isize,
                show: show_raw,
                stop: stop_raw,
                thread: Some(thread),
            })),
            Err(e) => {
                close(show);
                close(stop);
                close(mutex);
                Err(PlatformError::failed(format!(
                    "the instance thread could not start: {e}"
                )))
            }
        }
    }
}

impl Drop for SingleInstance {
    fn drop(&mut self) {
        // SAFETY: `stop` is our event, open until the end of this function.
        let _ = unsafe { SetEvent(handle(self.stop)) };
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left that we could clean up
            let _ = thread.join();
        }
        close(handle(self.show));
        close(handle(self.stop));
        close(handle(self.mutex));
    }
}

fn close(handle: HANDLE) {
    // SAFETY: the handle is ours and is closed exactly once; a failure leaves nothing to do.
    let _ = unsafe { CloseHandle(handle) };
}

/// Calls `on_request` once per signal of `show`, until `stop` is signaled.
fn wait_for_requests(show: isize, stop: isize, on_request: &InstanceHandler) {
    let handles = [handle(show), handle(stop)];
    loop {
        // SAFETY: both handles stay open until this thread is joined (see `Drop`).
        let woken: WAIT_EVENT = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
        if woken == WAIT_OBJECT_0 {
            on_request();
        } else {
            // stop, or a failed wait: nothing more to wait for
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    /// A name no other test, and no running Aegis, uses.
    fn unique_name() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        )
    }

    fn collector() -> (InstanceHandler, mpsc::Receiver<()>) {
        let (tx, rx) = mpsc::channel();
        (
            Box::new(move || {
                let _ = tx.send(());
            }),
            rx,
        )
    }

    fn first(name: &str) -> (SingleInstance, mpsc::Receiver<()>) {
        let (handler, rx) = collector();
        match SingleInstance::claim(name, handler).expect("claim") {
            InstanceClaim::First(instance) => (instance, rx),
            InstanceClaim::Second => panic!("nobody else had {name}"),
        }
    }

    #[test]
    fn the_first_claim_wins_and_hears_nothing_by_itself() {
        let (_instance, requests) = first(&unique_name());
        assert!(requests.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn a_second_claim_is_told_it_is_second_and_the_first_gets_the_request() {
        let name = unique_name();
        let (_instance, requests) = first(&name);
        let (handler, own_requests) = collector();
        let claim = SingleInstance::claim(&name, handler).expect("claim");
        assert!(matches!(claim, InstanceClaim::Second), "{claim:?}");
        requests
            .recv_timeout(Duration::from_secs(5))
            .expect("the first instance was asked");
        // the second never listens
        assert!(
            own_requests
                .recv_timeout(Duration::from_millis(100))
                .is_err()
        );
    }

    #[test]
    fn every_later_launch_is_a_request() {
        let name = unique_name();
        let (_instance, requests) = first(&name);
        for _ in 0..3 {
            let (handler, _) = collector();
            assert!(matches!(
                SingleInstance::claim(&name, handler).expect("claim"),
                InstanceClaim::Second
            ));
            requests
                .recv_timeout(Duration::from_secs(5))
                .expect("one request per launch");
        }
    }

    #[test]
    fn different_names_are_different_programs() {
        let (_one, _) = first(&unique_name());
        let (_two, _) = first(&unique_name());
    }

    #[test]
    fn after_the_first_is_gone_the_next_claim_is_first_again() {
        let name = unique_name();
        let (instance, _) = first(&name);
        drop(instance);
        let (_again, _) = first(&name);
    }

    #[test]
    fn a_backslash_in_the_name_does_not_make_a_path() {
        let name = format!("{}\\x", unique_name());
        let (_instance, requests) = first(&name);
        let (handler, _) = collector();
        assert!(matches!(
            SingleInstance::claim(&name, handler).expect("claim"),
            InstanceClaim::Second
        ));
        requests
            .recv_timeout(Duration::from_secs(5))
            .expect("asked");
    }

    #[test]
    fn the_object_names_are_in_the_session_namespace() {
        let name = String::from_utf16(&object_name("Aegis", "mutex")).expect("utf16");
        assert_eq!(name, "Local\\Aegis.Aegis.mutex\0");
    }
}
