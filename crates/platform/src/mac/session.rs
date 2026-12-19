//! The notices of screen lock, sleep and change of user (M2.10 of `PLAN-MACOS.md`).
//!
//! - **Screen lock**: the notice `com.apple.screenIsLocked`, which macOS sends to every program
//!   (`⌃⌘Q`, the lid, the screen saver or the display going off, once the lock takes hold). Apple
//!   does not document it; password managers have relied on it for years. It is asked for also
//!   while Aegis is not the active program: by default AppKit would keep it until it is again.
//! - **Sleep**: `NSWorkspaceWillSleepNotification`, before the Mac sleeps.
//! - **Change of user**: `NSWorkspaceSessionDidResignActiveNotification`: the session goes on
//!   behind the one of the other user. It counts as a lock.
//!
//! The end of the session is not here: the program is closed.
//!
//! The notices arrive on the main thread, whose event loop runs as long as the program.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Sel};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSWorkspace, NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
};
use objc2_foundation::{
    NSDistributedNotificationCenter, NSNotification, NSNotificationSuspensionBehavior, NSObject,
    NSObjectProtocol, NSString,
};

use super::mainthread::on_main_thread;
use crate::{PlatformError, SessionHandler, SessionNotification};

/// What macOS sends to every program when the screen is locked.
const SCREEN_IS_LOCKED: &str = "com.apple.screenIsLocked";

struct Ivars {
    handler: SessionHandler,
}

define_class!(
    // SAFETY: `NSObject` has no rule for subclasses, and the class has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "AegisSessionObserver"]
    #[ivars = Ivars]
    struct Observer;

    // SAFETY: `NSObjectProtocol` asks nothing.
    unsafe impl NSObjectProtocol for Observer {}

    impl Observer {
        // SAFETY: the method of an observer: the notice as its argument, nothing returned.
        #[unsafe(method(screenLocked:))]
        fn screen_locked(&self, _notice: &NSNotification) {
            (self.ivars().handler)(SessionNotification::Locked);
        }

        // SAFETY: as above.
        #[unsafe(method(goingToSleep:))]
        fn going_to_sleep(&self, _notice: &NSNotification) {
            (self.ivars().handler)(SessionNotification::Suspending);
        }
    }
);

thread_local! {
    /// The observer of the service that lives; only the main thread has one.
    static OBSERVER: RefCell<Option<Retained<Observer>>> = const { RefCell::new(None) };
}

/// Tells when the screen is locked, when the Mac is about to sleep and when another user takes
/// its place, for as long as it lives. One at a time. See the [module documentation](self).
#[derive(Debug)]
pub struct MacSessionEvents(());

impl MacSessionEvents {
    /// Sends each notice to `handler`, on the main thread, from when the event loop runs; this
    /// returns at once.
    ///
    /// # Errors
    ///
    /// None for now: macOS has no way to refuse. The signature is that of the other systems.
    pub fn new(handler: SessionHandler) -> Result<Self, PlatformError> {
        Self::with_lock_notice(SCREEN_IS_LOCKED, handler)
    }

    /// As [`new`](Self::new), with another name for the notice of the screen lock: for the tests,
    /// as sending the real one would lock the other password managers of the user.
    ///
    /// # Errors
    ///
    /// None for now.
    pub fn with_lock_notice(name: &str, handler: SessionHandler) -> Result<Self, PlatformError> {
        let name = name.to_owned();
        on_main_thread(move |main_thread| {
            forget();
            let observer = observe(&name, handler, main_thread);
            OBSERVER.with(|cell| *cell.borrow_mut() = Some(observer));
        });
        Ok(Self(()))
    }
}

impl Drop for MacSessionEvents {
    /// Stops the notices.
    fn drop(&mut self) {
        on_main_thread(|_| forget());
    }
}

/// Asks macOS for the notices.
fn observe(
    lock_notice: &str,
    handler: SessionHandler,
    main_thread: MainThreadMarker,
) -> Retained<Observer> {
    let this = Observer::alloc(main_thread).set_ivars(Ivars { handler });
    // SAFETY: `init` of `NSObject`, on an object just allocated.
    let observer: Retained<Observer> = unsafe { msg_send![super(this), init] };
    let object: &AnyObject = observer.as_ref();
    let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
    let on_lock: Sel = sel!(screenLocked:);
    // SAFETY: the methods are those of `Observer` and take the notice; the observer is taken out
    // of both centres before it goes away (`forget`); the names are constants of AppKit.
    unsafe {
        NSDistributedNotificationCenter::defaultCenter()
            .addObserver_selector_name_object_suspensionBehavior(
                object,
                on_lock,
                Some(&NSString::from_str(lock_notice)),
                None,
                NSNotificationSuspensionBehavior::DeliverImmediately,
            );
        workspace.addObserver_selector_name_object(
            object,
            on_lock,
            Some(NSWorkspaceSessionDidResignActiveNotification),
            None,
        );
        workspace.addObserver_selector_name_object(
            object,
            sel!(goingToSleep:),
            Some(NSWorkspaceWillSleepNotification),
            None,
        );
    }
    observer
}

/// Takes the observer out of both centres, if there is one.
fn forget() {
    if let Some(observer) = OBSERVER.with(|cell| cell.borrow_mut().take()) {
        let object: &AnyObject = observer.as_ref();
        // SAFETY: the object that was added by `observe`.
        unsafe {
            NSDistributedNotificationCenter::defaultCenter().removeObserver(object);
            NSWorkspace::sharedWorkspace()
                .notificationCenter()
                .removeObserver(object);
        }
    }
}
