//! The global shortcut: `RegisterHotKey` on a thread of its own with its own message loop.
//!
//! - A hotkey belongs to the thread that registered it and its `WM_HOTKEY` goes to that thread's
//!   queue, so every registration and unregistration is executed **on the hotkey thread**: the
//!   caller sends a request, wakes the thread with a thread message and waits for the answer.
//! - A replacement registers the new combination first and unregisters the old one only after that
//!   worked, so a failure (typically: another program holds the new combination) leaves the old
//!   shortcut registered and working. The two combinations use two ids (1 and 2) in turn.
//! - `MOD_NOREPEAT` is always set: holding the keys down does not fire again and again.
//! - When the shortcut is pressed the title of the foreground window is read and the handle of
//!   that window is remembered (see [`ForegroundMemory`]) before the handler is called.
//! - Dropping the value unregisters the combination, ends the loop and waits for the thread.

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{ERROR_HOTKEY_ALREADY_REGISTERED, HWND, LPARAM, WPARAM};
use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThreadId};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    HOT_KEY_MODIFIERS, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey,
    UnregisterHotKey, VK_BACK, VK_DELETE, VK_DOWN, VK_END, VK_ESCAPE, VK_F1, VK_HOME, VK_LEFT,
    VK_NEXT, VK_PRIOR, VK_RETURN, VK_RIGHT, VK_SPACE, VK_TAB, VK_UP,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetMessageW, GetWindowTextLengthW, GetWindowTextW,
    GetWindowThreadProcessId, IsWindow, MSG, PM_NOREMOVE, PeekMessageW, PostThreadMessageW, WM_APP,
    WM_HOTKEY,
};

use crate::{GlobalHotkey, Hotkey, HotkeyHandler, HotkeyKey, HotkeyModifiers, PlatformError};

/// Posted to the hotkey thread: there is a request in its queue.
const WAKE_MESSAGE: u32 = WM_APP + 1;
/// The two ids a registration uses, in turn (see the module documentation).
const IDS: [i32; 2] = [1, 2];

/// The handle of the window that had the foreground when the shortcut was last pressed, kept by
/// [`WindowsHotkey`] and shared with whoever needs it later (step 3.3: auto-type into the window
/// that had the focus before the popup took it). Cheap to clone; all clones see the same value.
///
/// The handle is an integer so that the type is `Send` and free of `windows` types; an `HWND` is
/// `HWND(value as *mut c_void)`. The window may be gone by the time it is used: whoever uses it
/// must check (`IsWindow`).
#[derive(Debug, Clone, Default)]
pub struct ForegroundMemory(Arc<AtomicIsize>);

impl ForegroundMemory {
    /// The remembered window handle, or `None` when the shortcut was not pressed yet or no window
    /// had the foreground at that moment.
    pub fn get(&self) -> Option<isize> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            handle => Some(handle),
        }
    }

    /// Remembers the window that has the foreground now, as the shortcut does when pressed (a
    /// window of this process is not remembered; the previous value stays). Returns the title of
    /// the remembered window. Lets a program or a manual test set the target without the
    /// shortcut.
    pub fn capture_current(&self) -> Option<String> {
        capture_foreground(self)
    }

    fn set(&self, handle: isize) {
        self.0.store(handle, Ordering::Release);
    }
}

enum Request {
    Register {
        modifiers: u32,
        key: u32,
        hotkey: Hotkey,
        reply: mpsc::Sender<Result<(), PlatformError>>,
    },
    Unregister {
        reply: mpsc::Sender<()>,
    },
    Shutdown,
}

/// The global shortcut of Windows. See the [module documentation](self).
pub struct WindowsHotkey {
    thread_id: u32,
    requests: mpsc::Sender<Request>,
    foreground: ForegroundMemory,
    thread: Option<JoinHandle<()>>,
}

impl WindowsHotkey {
    /// Starts the hotkey thread; nothing is registered until [`GlobalHotkey::register`] is called.
    /// `handler` is called, on that thread, at every press.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the thread cannot be started.
    pub fn new(handler: HotkeyHandler) -> Result<Self, PlatformError> {
        let (request_tx, request_rx) = mpsc::channel::<Request>();
        let (ready_tx, ready_rx) = mpsc::channel::<u32>();
        let foreground = ForegroundMemory::default();
        let thread_foreground = foreground.clone();
        let thread = thread::Builder::new()
            .name("aegis-hotkey".to_owned())
            .spawn(move || run(&request_rx, &handler, &thread_foreground, &ready_tx))
            .map_err(|e| {
                PlatformError::failed(format!("the hotkey thread could not start: {e}"))
            })?;
        match ready_rx.recv() {
            Ok(thread_id) => Ok(Self {
                thread_id,
                requests: request_tx,
                foreground,
                thread: Some(thread),
            }),
            Err(_) => {
                let _ = thread.join();
                Err(PlatformError::failed(
                    "the hotkey thread stopped before it was ready",
                ))
            }
        }
    }

    /// The window that had the foreground at the last press of the shortcut; see
    /// [`ForegroundMemory`]. The returned value stays connected to this object.
    pub fn foreground_memory(&self) -> ForegroundMemory {
        self.foreground.clone()
    }

    /// Wakes the thread so that it reads its requests. False when the thread is gone.
    fn wake(&self) -> bool {
        // SAFETY: posting a thread message takes only integers; if the thread has ended the call
        // just fails.
        unsafe { PostThreadMessageW(self.thread_id, WAKE_MESSAGE, WPARAM(0), LPARAM(0)) }.is_ok()
    }
}

impl GlobalHotkey for WindowsHotkey {
    fn register(&mut self, hotkey: Hotkey) -> Result<(), PlatformError> {
        let key = virtual_key(hotkey.key)?;
        let modifiers = modifier_flags(hotkey.modifiers);
        let (reply, answer) = mpsc::channel();
        let gone = || PlatformError::failed("the hotkey thread is not running");
        self.requests
            .send(Request::Register {
                modifiers,
                key,
                hotkey,
                reply,
            })
            .map_err(|_| gone())?;
        if !self.wake() {
            return Err(gone());
        }
        answer.recv().map_err(|_| gone())?
    }

    fn unregister(&mut self) {
        let (reply, answer) = mpsc::channel();
        if self.requests.send(Request::Unregister { reply }).is_ok() && self.wake() {
            // a thread that is gone has nothing registered any more
            let _ = answer.recv();
        }
    }
}

impl Drop for WindowsHotkey {
    fn drop(&mut self) {
        if self.requests.send(Request::Shutdown).is_ok() {
            self.wake();
        }
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left that we could clean up
            let _ = thread.join();
        }
    }
}

// ---- key mapping ---------------------------------------------------------------------------

/// The virtual-key code of `key`.
///
/// # Errors
///
/// [`PlatformError`] for a character that is not a lowercase ASCII letter or a digit, and for a
/// function key outside F1 to F24.
pub(crate) fn virtual_key(key: HotkeyKey) -> Result<u32, PlatformError> {
    let code = match key {
        // the virtual-key codes of letters and digits are their upper-case ASCII codes
        HotkeyKey::Char(c @ 'a'..='z') => u32::from(c.to_ascii_uppercase()),
        HotkeyKey::Char(c @ '0'..='9') => u32::from(c),
        HotkeyKey::Char(c) => {
            return Err(PlatformError::failed(format!(
                "the character {c:?} has no virtual key"
            )));
        }
        HotkeyKey::Enter => u32::from(VK_RETURN.0),
        HotkeyKey::Escape => u32::from(VK_ESCAPE.0),
        HotkeyKey::Space => u32::from(VK_SPACE.0),
        HotkeyKey::Tab => u32::from(VK_TAB.0),
        HotkeyKey::Backspace => u32::from(VK_BACK.0),
        HotkeyKey::Delete => u32::from(VK_DELETE.0),
        HotkeyKey::Up => u32::from(VK_UP.0),
        HotkeyKey::Down => u32::from(VK_DOWN.0),
        HotkeyKey::Left => u32::from(VK_LEFT.0),
        HotkeyKey::Right => u32::from(VK_RIGHT.0),
        HotkeyKey::Home => u32::from(VK_HOME.0),
        HotkeyKey::End => u32::from(VK_END.0),
        HotkeyKey::PageUp => u32::from(VK_PRIOR.0),
        HotkeyKey::PageDown => u32::from(VK_NEXT.0),
        // F1 to F24 are consecutive
        HotkeyKey::F(n @ 1..=24) => u32::from(VK_F1.0) + u32::from(n) - 1,
        HotkeyKey::F(n) => {
            return Err(PlatformError::failed(format!("F{n} is not a function key")));
        }
    };
    Ok(code)
}

/// The `RegisterHotKey` modifier flags of `modifiers`, without `MOD_NOREPEAT`.
pub(crate) fn modifier_flags(modifiers: HotkeyModifiers) -> u32 {
    let mut flags = 0;
    if modifiers.ctrl {
        flags |= MOD_CONTROL.0;
    }
    if modifiers.alt {
        flags |= MOD_ALT.0;
    }
    if modifiers.shift {
        flags |= MOD_SHIFT.0;
    }
    if modifiers.win {
        flags |= MOD_WIN.0;
    }
    flags
}

// ---- the hotkey thread ---------------------------------------------------------------------

/// What the thread has registered at the moment.
#[derive(Clone, Copy)]
struct Registered {
    hotkey: Hotkey,
    id: i32,
}

fn run(
    requests: &mpsc::Receiver<Request>,
    handler: &HotkeyHandler,
    foreground: &ForegroundMemory,
    ready: &mpsc::Sender<u32>,
) {
    // a thread has no message queue until it first uses one; `PostThreadMessageW` needs it, so it
    // is created before the caller is told that the thread is ready
    let mut message = MSG::default();
    // SAFETY: `message` is a valid place for the result; the range holds no real message and
    // `PM_NOREMOVE` leaves the queue alone.
    let _ = unsafe { PeekMessageW(&mut message, None, WM_APP, WM_APP, PM_NOREMOVE) };
    // SAFETY: no arguments.
    let thread_id = unsafe { GetCurrentThreadId() };
    // `new` is waiting for this
    let _ = ready.send(thread_id);

    let mut current: Option<Registered> = None;
    loop {
        // SAFETY: `message` is a valid place for the result; no window and no filter.
        let got = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if got.0 <= 0 {
            break;
        }
        match message.message {
            WM_HOTKEY => {
                if current.is_some_and(|c| usize::try_from(c.id) == Ok(message.wParam.0)) {
                    let title = capture_foreground(foreground);
                    handler(title);
                }
            }
            WAKE_MESSAGE if !serve(requests, &mut current) => break,
            _ => {}
        }
    }
    if let Some(registered) = current {
        unregister(registered.id);
    }
}

/// Executes the queued requests. False when the thread has to end.
fn serve(requests: &mpsc::Receiver<Request>, current: &mut Option<Registered>) -> bool {
    while let Ok(request) = requests.try_recv() {
        match request {
            Request::Register {
                modifiers,
                key,
                hotkey,
                reply,
            } => {
                // the caller may have stopped waiting; nothing to do then
                let _ = reply.send(replace(current, hotkey, modifiers, key));
            }
            Request::Unregister { reply } => {
                if let Some(registered) = current.take() {
                    unregister(registered.id);
                }
                let _ = reply.send(());
            }
            Request::Shutdown => return false,
        }
    }
    true
}

/// Registers `hotkey` and only then lets go of the previous one.
fn replace(
    current: &mut Option<Registered>,
    hotkey: Hotkey,
    modifiers: u32,
    key: u32,
) -> Result<(), PlatformError> {
    if current.is_some_and(|c| c.hotkey == hotkey) {
        return Ok(());
    }
    let id = match current {
        Some(c) if c.id == IDS[0] => IDS[1],
        _ => IDS[0],
    };
    let flags = HOT_KEY_MODIFIERS(modifiers | MOD_NOREPEAT.0);
    // SAFETY: no window (the hotkey belongs to this thread); only integers are passed.
    let result = unsafe { RegisterHotKey(None, id, flags, key) };
    if let Err(error) = result {
        return Err(
            if error.code() == ERROR_HOTKEY_ALREADY_REGISTERED.to_hresult() {
                PlatformError::already_in_use(format!("the combination is taken: {error}"))
            } else {
                PlatformError::failed(format!("the shortcut could not be registered: {error}"))
            },
        );
    }
    if let Some(old) = current.replace(Registered { hotkey, id }) {
        unregister(old.id);
    }
    Ok(())
}

fn unregister(id: i32) {
    // SAFETY: as in `replace`. Failing means it is already gone, which is what we want.
    let _ = unsafe { UnregisterHotKey(None, id) };
}

/// What the memory holds after a capture (D68/217): the foreground window, unless it is one of
/// ours (the popup, the main window), in which case the previous value stays, so that the last
/// window that is **not ours** is the one remembered.
pub(crate) fn memory_after(
    foreground: isize,
    foreground_is_ours: bool,
    remembered: isize,
) -> isize {
    if foreground_is_ours {
        remembered
    } else {
        foreground
    }
}

/// Reads the foreground window and remembers its handle, except when the window is ours (see
/// [`memory_after`]). Returns the title of the remembered window (`None` when there is none, it is
/// gone, or it has no title).
fn capture_foreground(memory: &ForegroundMemory) -> Option<String> {
    // SAFETY: no arguments; the result may be null.
    let window = unsafe { GetForegroundWindow() };
    let ours = !window.0.is_null() && belongs_to_us(window);
    let remembered = memory.0.load(Ordering::Acquire);
    let kept = memory_after(window.0 as isize, ours, remembered);
    memory.set(kept);
    let shown = HWND(kept as *mut std::ffi::c_void);
    if shown.0.is_null() {
        return None;
    }
    // SAFETY: a stale handle is allowed; the call then returns false.
    if !unsafe { IsWindow(Some(shown)) }.as_bool() {
        return None;
    }
    window_title(shown)
}

/// Whether `window` was created by a thread of this process.
fn belongs_to_us(window: HWND) -> bool {
    let mut pid = 0_u32;
    // SAFETY: `pid` is a valid place for the result; a stale handle gives 0 and leaves it alone.
    unsafe { GetWindowThreadProcessId(window, Some(&mut pid)) };
    // SAFETY: no arguments.
    pid != 0 && pid == unsafe { GetCurrentProcessId() }
}

fn window_title(window: HWND) -> Option<String> {
    // SAFETY: `window` may be stale; the call then returns 0.
    let length = unsafe { GetWindowTextLengthW(window) };
    let length = usize::try_from(length).ok().filter(|&n| n > 0)?;
    let mut buffer = vec![0_u16; length + 1];
    // SAFETY: the buffer is valid for writes and its length is passed along, NUL included.
    let copied = unsafe { GetWindowTextW(window, &mut buffer) };
    let copied = usize::try_from(copied).ok().filter(|&n| n > 0)?;
    Some(String::from_utf16_lossy(
        &buffer[..copied.min(buffer.len())],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformErrorKind;

    fn vk(key: HotkeyKey) -> u32 {
        virtual_key(key).expect("a virtual key")
    }

    #[test]
    fn letters_map_to_their_uppercase_ascii_codes() {
        assert_eq!(vk(HotkeyKey::Char('a')), 0x41);
        assert_eq!(vk(HotkeyKey::Char('k')), 0x4B);
        assert_eq!(vk(HotkeyKey::Char('z')), 0x5A);
    }

    #[test]
    fn digits_map_to_their_ascii_codes() {
        assert_eq!(vk(HotkeyKey::Char('0')), 0x30);
        assert_eq!(vk(HotkeyKey::Char('9')), 0x39);
    }

    #[test]
    fn named_keys_map_to_the_documented_codes() {
        let table = [
            (HotkeyKey::Backspace, 0x08),
            (HotkeyKey::Tab, 0x09),
            (HotkeyKey::Enter, 0x0D),
            (HotkeyKey::Escape, 0x1B),
            (HotkeyKey::Space, 0x20),
            (HotkeyKey::PageUp, 0x21),
            (HotkeyKey::PageDown, 0x22),
            (HotkeyKey::End, 0x23),
            (HotkeyKey::Home, 0x24),
            (HotkeyKey::Left, 0x25),
            (HotkeyKey::Up, 0x26),
            (HotkeyKey::Right, 0x27),
            (HotkeyKey::Down, 0x28),
            (HotkeyKey::Delete, 0x2E),
        ];
        for (key, code) in table {
            assert_eq!(vk(key), code, "{key:?}");
        }
    }

    #[test]
    fn function_keys_one_to_twenty_four_map_to_consecutive_codes() {
        assert_eq!(vk(HotkeyKey::F(1)), 0x70);
        assert_eq!(vk(HotkeyKey::F(12)), 0x7B);
        assert_eq!(vk(HotkeyKey::F(13)), 0x7C);
        assert_eq!(vk(HotkeyKey::F(24)), 0x87);
    }

    #[test]
    fn keys_without_a_virtual_key_are_errors() {
        for key in [
            HotkeyKey::F(0),
            HotkeyKey::F(25),
            HotkeyKey::Char('A'),
            HotkeyKey::Char(','),
            HotkeyKey::Char('\u{e8}'),
            HotkeyKey::Char(' '),
        ] {
            let error = virtual_key(key).expect_err("no virtual key");
            assert_eq!(error.kind, PlatformErrorKind::Failed, "{key:?}");
        }
    }

    #[test]
    fn every_modifier_has_its_own_flag() {
        let none = HotkeyModifiers::default();
        assert_eq!(modifier_flags(none), 0);
        let one = |ctrl, alt, shift, win| {
            modifier_flags(HotkeyModifiers {
                ctrl,
                alt,
                shift,
                win,
            })
        };
        assert_eq!(one(true, false, false, false), 0x0002);
        assert_eq!(one(false, true, false, false), 0x0001);
        assert_eq!(one(false, false, true, false), 0x0004);
        assert_eq!(one(false, false, false, true), 0x0008);
        assert_eq!(one(true, true, true, true), 0x000F);
        assert_eq!(MOD_NOREPEAT.0, 0x4000, "the flag that is always added");
    }

    #[test]
    fn a_window_of_ours_leaves_the_memory_unchanged() {
        assert_eq!(
            memory_after(0x20, true, 0x10),
            0x10,
            "ours: keep the old one"
        );
        assert_eq!(
            memory_after(0x20, true, 0),
            0,
            "ours and nothing before: still nothing"
        );
        assert_eq!(memory_after(0x20, false, 0x10), 0x20, "not ours: replaced");
        assert_eq!(
            memory_after(0, false, 0x10),
            0,
            "no window: replaced by none"
        );
    }

    #[test]
    fn capturing_from_a_process_without_a_foreground_of_ours_never_panics() {
        // whatever has the foreground while the tests run, capturing must not fail; nothing is
        // asserted about the value
        let memory = ForegroundMemory::default();
        let _ = memory.capture_current();
    }

    #[test]
    fn a_posted_hotkey_message_reaches_the_handler_and_is_remembered() {
        let (tx, rx) = mpsc::channel();
        let mut hotkey = WindowsHotkey::new(Box::new(move |title| {
            let _ = tx.send(title);
        }))
        .expect("the thread starts");
        let combination = Hotkey {
            modifiers: HotkeyModifiers {
                ctrl: true,
                alt: true,
                shift: true,
                win: false,
            },
            key: HotkeyKey::F(19),
        };
        hotkey
            .register(combination)
            .expect("an unusual combination is free");
        let memory = hotkey.foreground_memory();
        // what the system posts at a press: `wParam` is the id of the registration. Posted by hand
        // so that no key is ever pressed on the user's desktop.
        // SAFETY: integers only, to our own thread.
        unsafe {
            PostThreadMessageW(
                hotkey.thread_id,
                WM_HOTKEY,
                WPARAM(IDS[0] as usize),
                LPARAM(0),
            )
            .expect("posted");
        }
        let title = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("a press");
        if let Some(title) = &title {
            assert!(!title.is_empty());
            assert!(
                memory.get().is_some(),
                "a window with a title is remembered"
            );
        }
        // a message for an id that is not ours is ignored
        // SAFETY: as above.
        unsafe {
            PostThreadMessageW(hotkey.thread_id, WM_HOTKEY, WPARAM(99), LPARAM(0)).expect("posted");
        }
        hotkey.unregister();
        // the thread handled the ignored message before the unregister request
        assert!(rx.try_recv().is_err());
        drop(hotkey);
        assert!(
            rx.recv_timeout(std::time::Duration::from_secs(10)).is_err(),
            "handler dropped"
        );
    }
}
