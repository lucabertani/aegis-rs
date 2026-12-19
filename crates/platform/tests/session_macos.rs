//! The notices of screen lock, sleep and change of user, as macOS delivers them. The test posts
//! them itself: those of `NSWorkspace` stay inside this process, and the one of the screen lock,
//! which would reach every program of the user, has a name of its own. The screen is not locked.
//!
//! The notices arrive on the main thread, so this test has its own `main`, which serves it while
//! the checks run on another thread.

#[cfg(target_os = "macos")]
fn main() {
    macos::main();
}

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
mod macos {
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread;
    use std::time::Duration;

    use aegis_platform::SessionNotification::{self, Locked, Suspending};
    use aegis_platform::os::SessionEvents;
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceDidWakeNotification, NSWorkspaceSessionDidResignActiveNotification,
        NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDate, NSDefaultRunLoopMode, NSDistributedNotificationCenter, NSNotificationName,
        NSRunLoop, NSString,
    };

    /// Longer than any notice takes; only a failure waits for it.
    const LONG: Duration = Duration::from_secs(10);
    /// Enough to see that nothing comes.
    const SHORT: Duration = Duration::from_millis(300);

    type Work = Box<dyn FnOnce() + Send>;

    pub fn main() {
        let (on_main, work) = mpsc::channel::<Work>();
        let checks = thread::spawn(move || checks(&on_main));
        while !checks.is_finished() {
            while let Ok(work) = work.try_recv() {
                work();
            }
            let soon = NSDate::dateWithTimeIntervalSinceNow(0.01);
            // SAFETY: a constant of Foundation.
            let mode = unsafe { NSDefaultRunLoopMode };
            NSRunLoop::currentRunLoop().runMode_beforeDate(mode, &soon);
        }
        if checks.join().is_err() {
            std::process::exit(1);
        }
        println!("session_macos: all the checks passed");
    }

    /// Posts a notice of `NSWorkspace`, which no other program sees, from the main thread: it is
    /// delivered on the thread it is posted from, and macOS posts it there.
    fn post(on_main: &Sender<Work>, name: &'static NSNotificationName) {
        let name = name.to_string();
        let work = move || {
            let centre = NSWorkspace::sharedWorkspace().notificationCenter();
            // SAFETY: a notice without an object.
            unsafe { centre.postNotificationName_object(&NSString::from_str(&name), None) };
        };
        on_main.send(Box::new(work)).expect("the main thread runs");
    }

    fn start(lock_notice: &str) -> (SessionEvents, Receiver<SessionNotification>) {
        let (sender, notices) = mpsc::channel();
        let events = SessionEvents::with_lock_notice(
            lock_notice,
            Box::new(move |notice| {
                let _ = sender.send(notice);
            }),
        )
        .expect("started");
        (events, notices)
    }

    fn checks(on_main: &Sender<Work>) {
        // SAFETY: constants of AppKit.
        let (switched, sleeping, woken) = unsafe {
            (
                NSWorkspaceSessionDidResignActiveNotification,
                NSWorkspaceWillSleepNotification,
                NSWorkspaceDidWakeNotification,
            )
        };
        let name = format!("io.github.lucabertani.aegis.test.{}", std::process::id());
        let lock = || {
            let centre = NSDistributedNotificationCenter::defaultCenter();
            // SAFETY: a notice without an object nor other data, delivered at once.
            unsafe {
                centre.postNotificationName_object_userInfo_deliverImmediately(
                    &NSString::from_str(&name),
                    None,
                    None,
                    true,
                );
            }
        };

        let (events, notices) = start(&name);
        // the observer is added by the main thread in its turn: until then nothing is heard
        let first = (0..100).find_map(|_| {
            post(on_main, sleeping);
            notices.recv_timeout(Duration::from_millis(50)).ok()
        });
        assert_eq!(first, Some(Suspending));
        while notices.recv_timeout(SHORT).is_ok() {}

        post(on_main, switched);
        assert_eq!(notices.recv_timeout(LONG), Ok(Locked), "another user");
        lock();
        assert_eq!(notices.recv_timeout(LONG), Ok(Locked), "the screen lock");
        post(on_main, sleeping);
        assert_eq!(notices.recv_timeout(LONG), Ok(Suspending));
        post(on_main, woken);
        assert!(
            notices.recv_timeout(SHORT).is_err(),
            "nothing for a wake up, and each notice once"
        );

        drop(events);
        // taken out by the main thread in its turn, after which nobody can send any more
        assert_eq!(
            notices.recv_timeout(LONG),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
        post(on_main, sleeping);
        lock();
    }
}
