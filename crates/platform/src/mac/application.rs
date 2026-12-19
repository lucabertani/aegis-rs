//! The requests of the Dock, the Finder and the menu of the application (M2.1 of `PLAN-MACOS.md`):
//! `⌘Q` and "Quit", the click on the icon in the Dock, a second opening from the Finder.
//!
//! AppKit asks them of the delegate of the application, which is winit's, and winit answers
//! neither: `⌘Q` quit at once, without asking about unsaved changes, and the icon in the Dock did
//! nothing. Once the event loop runs, the two answers are added to the class of that delegate
//! with the Objective-C runtime; if a later winit has its own, it keeps them (`class_addMethod`
//! adds nothing over a method that is there).
//!
//! A window being minimized is told to nobody in time: it goes in the Dock, and winit says only
//! that it is not in sight. So `-[NSWindow miniaturize:]`, where the yellow button, `⌘M` and the
//! double click on the title bar all arrive, asks the app first (M2.13).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use objc2::ffi::{NSUInteger, class_addMethod};
use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool, Imp, Sel};
use objc2::{ClassType, MainThreadMarker, msg_send, sel};
use objc2_app_kit::{NSApplication, NSApplicationTerminateReply, NSWindow};
use objc2_foundation::{NSAppleEventDescriptor, NSAppleEventManager};

use super::mainthread::on_main_thread;
use crate::{ApplicationHandler, ApplicationRequest};

/// Where the requests go while an [`MacApplicationEvents`] lives; `None` before and after.
static HANDLER: Mutex<Option<ApplicationHandler>> = Mutex::new(None);

fn handler() -> MutexGuard<'static, Option<ApplicationHandler>> {
    HANDLER.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The requests of the Dock, the Finder, `⌘Q` and the yellow button, for as long as it lives. One at a time: a second
/// one takes the requests from the first.
#[derive(Debug)]
pub struct MacApplicationEvents(());

impl MacApplicationEvents {
    /// Sends each request to `handler`, on the main thread. The answers are added to the delegate
    /// of the application when the event loop runs; this returns at once.
    pub fn new(handler_of_requests: ApplicationHandler) -> Self {
        *handler() = Some(handler_of_requests);
        on_main_thread(install);
        Self(())
    }
}

impl Drop for MacApplicationEvents {
    /// From here the requests are not taken: `⌘Q` quits and the yellow button minimizes as AppKit
    /// does by itself.
    fn drop(&mut self) {
        *handler() = None;
    }
}

/// Adds the two answers to the class of the delegate of the application.
fn install(main_thread: MainThreadMarker) {
    let app = NSApplication::sharedApplication(main_thread);
    let Some(delegate) = app.delegate() else {
        return;
    };
    let object: &AnyObject = (*delegate).as_ref();
    let class = object.class();
    let terminate: extern "C" fn(*mut AnyObject, Sel, *mut AnyObject) -> NSUInteger =
        should_terminate;
    let reopen: extern "C" fn(*mut AnyObject, Sel, *mut AnyObject, Bool) -> Bool = should_reopen;
    // SAFETY: each function has the arguments and the result the selector has in AppKit, written
    // in its type encoding (`Q` NSUInteger, `B` BOOL, `@` object, `:` selector); the runtime calls
    // an `Imp` only through the types of the encoding.
    unsafe {
        add(
            class,
            sel!(applicationShouldTerminate:),
            std::mem::transmute::<
                extern "C" fn(*mut AnyObject, Sel, *mut AnyObject) -> NSUInteger,
                Imp,
            >(terminate),
            c"Q@:@",
        );
        add(
            class,
            sel!(applicationShouldHandleReopen:hasVisibleWindows:),
            std::mem::transmute::<
                extern "C" fn(*mut AnyObject, Sel, *mut AnyObject, Bool) -> Bool,
                Imp,
            >(reopen),
            c"B@:@B",
        );
    }
    // AppKit may note at `setDelegate:` which answers the delegate has: it is given again
    app.setDelegate(Some(&delegate));
    install_miniaturize();
}

/// What `-[NSWindow miniaturize:]` did before [`install_miniaturize`].
static MINIATURIZE_OF_APPKIT: OnceLock<Imp> = OnceLock::new();

/// Puts [`miniaturize`] in the place of the method of `NSWindow`, once for the process. It is done
/// on `NSWindow` because the class winit makes for its windows exists only from the first window,
/// and Aegis may start without one.
fn install_miniaturize() {
    let Some(method) = NSWindow::class().instance_method(sel!(miniaturize:)) else {
        return;
    };
    MINIATURIZE_OF_APPKIT.get_or_init(|| {
        let ours: extern "C" fn(*mut AnyObject, Sel, *mut AnyObject) = miniaturize;
        // SAFETY: the function has the arguments and the result of `miniaturize:`, and the runtime
        // calls it only as that method.
        unsafe {
            method.set_implementation(std::mem::transmute::<
                extern "C" fn(*mut AnyObject, Sel, *mut AnyObject),
                Imp,
            >(ours))
        }
    });
}

/// Adds `imp` as `selector` to `class`, unless the class has it already.
///
/// # Safety
///
/// `imp` and `types` must be right for `selector`.
unsafe fn add(class: &AnyClass, selector: Sel, imp: Imp, types: &std::ffi::CStr) {
    // SAFETY: a live class; the caller vouches for `imp` and `types`. The runtime keeps its own
    // copy of the method, and the class lives as long as the process.
    let _ = unsafe {
        class_addMethod(
            std::ptr::from_ref(class).cast_mut(),
            selector,
            imp,
            types.as_ptr(),
        )
    };
}

/// Gives `request` to the handler. False when there is none.
fn ask(request: ApplicationRequest) -> bool {
    let guard = handler();
    let Some(handler) = guard.as_ref() else {
        return false;
    };
    // a panic must not go into AppKit: the request is then lost, the program goes on
    let _ = catch_unwind(AssertUnwindSafe(|| handler(request)));
    true
}

/// `applicationShouldTerminate:`. The system is told no and the app quits by its own path, after
/// asking about unsaved changes; when the session ends, or nobody listens, it is told yes.
extern "C" fn should_terminate(
    _this: *mut AnyObject,
    _selector: Sel,
    _sender: *mut AnyObject,
) -> NSUInteger {
    let reply = if session_is_ending() || !ask(ApplicationRequest::Quit) {
        NSApplicationTerminateReply::TerminateNow
    } else {
        NSApplicationTerminateReply::TerminateCancel
    };
    reply.0
}

/// `applicationShouldHandleReopen:hasVisibleWindows:`: the main window is asked for, and AppKit
/// also does what it does by itself (a window in the Dock comes back).
extern "C" fn should_reopen(
    _this: *mut AnyObject,
    _selector: Sel,
    _sender: *mut AnyObject,
    _visible_windows: Bool,
) -> Bool {
    ask(ApplicationRequest::ShowWindow);
    Bool::YES
}

/// `-[NSWindow miniaturize:]`. The app puts the window away by itself, out of the Dock; when nobody
/// listens AppKit does what it always did. Only the main window can be minimized.
extern "C" fn miniaturize(window: *mut AnyObject, selector: Sel, sender: *mut AnyObject) {
    if ask(ApplicationRequest::Minimize) {
        return;
    }
    if let Some(appkit) = MINIATURIZE_OF_APPKIT.get() {
        // SAFETY: it is the method of AppKit this function took the place of, called with what
        // AppKit gave for it.
        unsafe {
            std::mem::transmute::<Imp, extern "C" fn(*mut AnyObject, Sel, *mut AnyObject)>(*appkit)(
                window, selector, sender,
            );
        }
    }
}

/// A four-character code of the Apple Events.
const fn code(text: &[u8; 4]) -> u32 {
    u32::from_be_bytes(*text)
}

/// `kAEQuitReason`: why the system asks the program to quit.
const QUIT_REASON: u32 = code(b"why?");

/// Whether a quit with the reason `reason` is the end of the session: log out, restart and shut
/// down, asked or confirmed (`kAELogOut`, `kAEReallyLogOut`, `kAEShowRestartDialog`,
/// `kAEShowShutdownDialog`, `kAERestart`, `kAEShutDown`). Those the program does not stop: on
/// Windows too the session ends without it asking.
fn ends_session(reason: u32) -> bool {
    [b"logo", b"rlgo", b"rrst", b"rsdn", b"rest", b"shut"]
        .iter()
        .any(|text| code(text) == reason)
}

/// Whether the Apple Event being answered is the quit of a session that ends. `⌘Q` comes with no
/// event, "Quit" in the Dock with no reason.
fn session_is_ending() -> bool {
    let Some(event) = NSAppleEventManager::sharedAppleEventManager().currentAppleEvent() else {
        return false;
    };
    // SAFETY: `attributeDescriptorForKeyword:` takes an `AEKeyword` (a 32-bit code) and returns a
    // descriptor or nil; `enumCodeValue` returns an `OSType` (32 bits), 0 for a descriptor that
    // is not an enumeration.
    let reason: Option<Retained<NSAppleEventDescriptor>> =
        unsafe { msg_send![&*event, attributeDescriptorForKeyword: QUIT_REASON] };
    reason.is_some_and(|reason| {
        // SAFETY: as above, `enumCodeValue` takes nothing and returns 32 bits.
        let value: u32 = unsafe { msg_send![&*reason, enumCodeValue] };
        ends_session(value)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn only_the_end_of_the_session_is_let_through() {
        for reason in [b"logo", b"rlgo", b"rrst", b"rsdn", b"rest", b"shut"] {
            assert!(ends_session(code(reason)), "{reason:?}");
        }
        for reason in [b"quit", b"aevt", b"\0\0\0\0"] {
            assert!(!ends_session(code(reason)), "{reason:?}");
        }
        assert_eq!(QUIT_REASON, 0x7768_793F);
    }

    // One test for the handler: it is one for the process.
    #[test]
    fn requests_go_to_the_handler_while_it_lives_then_quitting_is_let_through() {
        let (sender, receiver) = mpsc::channel();
        let events = MacApplicationEvents::new(Box::new(move |request| {
            sender.send(request).unwrap();
        }));
        let nothing = std::ptr::null_mut();
        assert_eq!(
            should_terminate(nothing, sel!(applicationShouldTerminate:), nothing),
            NSApplicationTerminateReply::TerminateCancel.0
        );
        assert_eq!(receiver.try_recv(), Ok(ApplicationRequest::Quit));
        assert_eq!(
            should_reopen(nothing, sel!(dummy), nothing, Bool::NO),
            Bool::YES
        );
        assert_eq!(receiver.try_recv(), Ok(ApplicationRequest::ShowWindow));
        miniaturize(nothing, sel!(miniaturize:), nothing);
        assert_eq!(receiver.try_recv(), Ok(ApplicationRequest::Minimize));
        drop(events);
        // with nobody listening it is AppKit's own, which is not replaced in this test
        miniaturize(nothing, sel!(miniaturize:), nothing);
        assert_eq!(
            should_terminate(nothing, sel!(applicationShouldTerminate:), nothing),
            NSApplicationTerminateReply::TerminateNow.0
        );
        assert!(receiver.try_recv().is_err());
    }
}
