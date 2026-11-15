//! Session and power notifications: a hidden window on a thread of its own with a message loop.
//!
//! - `WTSRegisterSessionNotification` (this session only) makes the system send
//!   `WM_WTSSESSION_CHANGE` to the window; `WTS_SESSION_LOCK` becomes
//!   [`SessionNotification::Locked`]. Every other session change (unlock, logon, remote connect…)
//!   is ignored.
//! - Top-level windows receive `WM_POWERBROADCAST` without any registration;
//!   `PBT_APMSUSPEND` becomes [`SessionNotification::Suspending`]. The handler runs inside the
//!   message, so it should return quickly (the system waits only a short time before sleeping).
//!   Resume events are ignored.
//! - Dropping the value closes the window; destroying it unregisters from the session
//!   notifications and ends the loop, and the thread is waited for.
//!
//! The mapping from a message to a notification is the pure [`notification_for`], tested by
//! posting messages to a window of our own; the tests never lock the session or suspend the
//! machine.

use std::ffi::c_void;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, MSG, PBT_APMSUSPEND, PostMessageW, PostQuitMessage, RegisterClassW,
    SetWindowLongPtrW, TranslateMessage, WM_CLOSE, WM_DESTROY, WM_POWERBROADCAST,
    WM_WTSSESSION_CHANGE, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::w;

use crate::{PlatformError, SessionHandler, SessionNotification};

/// `WTS_SESSION_LOCK` of `wtsapi32.h` (the `windows` crate does not export it): the `wParam` of
/// `WM_WTSSESSION_CHANGE` when the session was locked.
const WTS_SESSION_LOCK: u32 = 7;

/// The notification a window message stands for, if any.
pub(crate) fn notification_for(message: u32, wparam: usize) -> Option<SessionNotification> {
    match message {
        WM_WTSSESSION_CHANGE if wparam == WTS_SESSION_LOCK as usize => {
            Some(SessionNotification::Locked)
        }
        WM_POWERBROADCAST if wparam == PBT_APMSUSPEND as usize => {
            Some(SessionNotification::Suspending)
        }
        _ => None,
    }
}

/// Tells when the Windows session is locked and when the machine is about to suspend. See the
/// [module documentation](self).
pub struct WindowsSessionEvents {
    /// The window, as an integer so that the struct is `Send`.
    hwnd: isize,
    thread: Option<JoinHandle<()>>,
}

impl WindowsSessionEvents {
    /// Starts the thread and registers for the notifications. `handler` is called, on that
    /// thread, for each one.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the window cannot be created or the system refuses the
    /// registration (then the locking of the session would go unnoticed: better to know).
    pub fn new(handler: SessionHandler) -> Result<Self, PlatformError> {
        let (ready_tx, ready_rx) = mpsc::channel::<Result<isize, PlatformError>>();
        let thread = thread::Builder::new()
            .name("aegis-session".to_owned())
            .spawn(move || run(handler, &ready_tx))
            .map_err(|e| {
                PlatformError::failed(format!("the session thread could not start: {e}"))
            })?;
        match ready_rx.recv() {
            Ok(Ok(hwnd)) => Ok(Self {
                hwnd,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(PlatformError::failed(
                    "the session thread stopped before it was ready",
                ))
            }
        }
    }

    fn window(&self) -> HWND {
        HWND(self.hwnd as *mut c_void)
    }
}

impl Drop for WindowsSessionEvents {
    fn drop(&mut self) {
        // WM_CLOSE makes the window destroy itself; WM_DESTROY unregisters and ends the loop.
        // SAFETY: posting to a window of another thread is allowed; if it is gone the call fails
        // and there is nothing left to stop.
        let _ = unsafe { PostMessageW(Some(self.window()), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left that we could clean up
            let _ = thread.join();
        }
    }
}

fn run(handler: SessionHandler, ready: &mpsc::Sender<Result<isize, PlatformError>>) {
    let (hwnd, state) = match build(handler) {
        Ok(built) => built,
        Err(error) => {
            // `new` is waiting for this
            let _ = ready.send(Err(error));
            return;
        }
    };
    let _ = ready.send(Ok(hwnd.0 as isize));

    let mut message = MSG::default();
    loop {
        // SAFETY: `message` is a valid place for the result; no filter.
        let got = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if got.0 <= 0 {
            break;
        }
        // SAFETY: `message` was filled in by `GetMessageW` just above.
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    // SAFETY: `state` came from `Box::into_raw` in `build`; the window is destroyed, so the
    // window procedure can no longer reach it, and this is the only place that frees it.
    drop(unsafe { Box::from_raw(state) });
}

/// What the window procedure needs; lives as long as the window.
struct WindowState {
    handler: SessionHandler,
}

fn build(handler: SessionHandler) -> Result<(HWND, *mut WindowState), PlatformError> {
    // SAFETY: no pointer is passed; a null module name asks for this executable's handle.
    let instance = unsafe { GetModuleHandleW(None) }
        .map_err(|e| PlatformError::failed(format!("module handle: {e}")))?;
    let class = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: instance.into(),
        lpszClassName: w!("AegisSessionWindow"),
        ..WNDCLASSW::default()
    };
    // SAFETY: `class` is fully initialised; the class name is a static string and the procedure
    // lives for the whole run.
    let atom = unsafe { RegisterClassW(&class) };
    // SAFETY: reads the calling thread's last error, just after the call that may have set it.
    if atom == 0 && unsafe { GetLastError() } != ERROR_CLASS_ALREADY_EXISTS {
        return Err(PlatformError::failed(
            "the session window class could not be registered",
        ));
    }
    // An ordinary top-level window that is never shown: `WM_POWERBROADCAST` is not sent to
    // message-only windows.
    // SAFETY: the class is registered; no parent, menu or creation data.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            w!("AegisSessionWindow"),
            w!("Aegis session"),
            WS_POPUP,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(instance.into()),
            None,
        )
    }
    .map_err(|e| PlatformError::failed(format!("the session window could not be created: {e}")))?;
    // SAFETY: `hwnd` is our window; it is unregistered in WM_DESTROY.
    if let Err(error) = unsafe { WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) } {
        // SAFETY: the window is ours and has no state yet.
        let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::DestroyWindow(hwnd) };
        return Err(PlatformError::failed(format!(
            "the session notifications could not be registered: {error}"
        )));
    }
    let state = Box::into_raw(Box::new(WindowState { handler }));
    // SAFETY: the window is ours and lives on this thread. The pointer stays valid until the
    // loop in `run` ends, after the window is gone.
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize) };
    Ok((hwnd, state))
}

/// # Safety
///
/// Called by the system, on the session thread, with a window of our class.
unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: the user data is either 0 (before `build` stored the state) or the pointer made in
    // `build`, which outlives the window; it is only read through a shared reference.
    let state = unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState).as_ref() };
    if message == WM_DESTROY {
        // SAFETY: unregisters our window (it may already be unregistered: the call then fails,
        // which is fine) and ends the loop of this thread.
        unsafe {
            let _ = WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
        }
        return LRESULT(0);
    }
    if let (Some(state), Some(notification)) = (state, notification_for(message, wparam.0)) {
        (state.handler)(notification);
        // WM_POWERBROADCAST: TRUE grants the request; WM_WTSSESSION_CHANGE: 0
        return LRESULT(isize::from(message == WM_POWERBROADCAST));
    }
    // SAFETY: the arguments are the ones we were called with.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn only_the_lock_and_the_suspend_map_to_a_notification() {
        assert_eq!(
            notification_for(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize),
            Some(SessionNotification::Locked)
        );
        assert_eq!(
            notification_for(WM_POWERBROADCAST, PBT_APMSUSPEND as usize),
            Some(SessionNotification::Suspending)
        );
        // WTS_SESSION_UNLOCK (8), WTS_CONSOLE_CONNECT (1), WTS_SESSION_LOGON (5)
        for other in [0, 1, 2, 5, 6, 8, 9] {
            assert_eq!(
                notification_for(WM_WTSSESSION_CHANGE, other),
                None,
                "{other}"
            );
        }
        // PBT_APMRESUMEAUTOMATIC (18), PBT_APMRESUMESUSPEND (7), PBT_APMPOWERSTATUSCHANGE (10),
        // PBT_POWERSETTINGCHANGE (32787)
        for other in [0, 7, 10, 18, 32787] {
            assert_eq!(notification_for(WM_POWERBROADCAST, other), None, "{other}");
        }
        // the suspend code under the session message and the other way round
        assert_eq!(notification_for(WM_WTSSESSION_CHANGE, 4), None);
        assert_eq!(notification_for(WM_POWERBROADCAST, 7), None);
        // another message with a matching wparam
        assert_eq!(notification_for(WM_CLOSE, 7), None);
        assert_eq!(notification_for(WM_CLOSE, 4), None);
    }

    #[test]
    fn posted_messages_reach_the_handler_and_dropping_stops_the_thread() {
        let (tx, rx) = mpsc::channel();
        let events = WindowsSessionEvents::new(Box::new(move |n| {
            let _ = tx.send(n);
        }))
        .expect("the window and the registration work");
        let post = |message: u32, wparam: usize| {
            // SAFETY: integers only, to our own window. Posted by hand: nothing is locked and the
            // machine does not suspend.
            unsafe { PostMessageW(Some(events.window()), message, WPARAM(wparam), LPARAM(0)) }
                .expect("posted");
        };
        post(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize);
        post(WM_POWERBROADCAST, PBT_APMSUSPEND as usize);
        // ignored ones, in between
        post(WM_WTSSESSION_CHANGE, 8);
        post(WM_POWERBROADCAST, 18);
        post(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK as usize);
        let wait = Duration::from_secs(10);
        assert_eq!(rx.recv_timeout(wait), Ok(SessionNotification::Locked));
        assert_eq!(rx.recv_timeout(wait), Ok(SessionNotification::Suspending));
        assert_eq!(rx.recv_timeout(wait), Ok(SessionNotification::Locked));
        drop(events);
        // the handler (and its sender) is gone with the thread: nothing more can arrive
        assert_eq!(
            rx.recv_timeout(wait),
            Err(mpsc::RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn two_instances_can_live_at_once() {
        let a = WindowsSessionEvents::new(Box::new(|_| {})).expect("first");
        let b = WindowsSessionEvents::new(Box::new(|_| {})).expect("second");
        drop(a);
        drop(b);
    }
}
