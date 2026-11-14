//! The tray icon: `Shell_NotifyIconW`, a hidden window that receives its messages, and a message
//! loop on a thread of its own, so the app's thread never waits for the shell.
//!
//! - The icon is drawn by [`crate::icon`] at the size of a small icon of the system.
//! - A right click shows the menu the standard way (the window is brought to the foreground
//!   first and a `WM_NULL` follows, so the menu closes when the user clicks elsewhere).
//! - When Explorer restarts it broadcasts `TaskbarCreated`; the icon is added again. A message-only
//!   window would never receive that broadcast, so the window is an ordinary one that is never
//!   shown and has no taskbar button.
//! - Dropping the tray closes the window, which removes the icon, and waits for the thread.

use std::ffi::c_void;
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{
    ERROR_CLASS_ALREADY_EXISTS, GetLastError, HWND, LPARAM, LRESULT, POINT, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, HGDIOBJ,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFY_ICON_MESSAGE,
    NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DispatchMessageW, GWLP_USERDATA, GetCursorPos, GetMessageW, GetSystemMetrics,
    GetWindowLongPtrW, HICON, ICONINFO, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SM_CXSMICON, SetForegroundWindow,
    SetMenuDefaultItem, SetWindowLongPtrW, TPM_BOTTOMALIGN, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    TrackPopupMenuEx, TranslateMessage, WM_APP, WM_CLOSE, WM_DESTROY, WM_LBUTTONUP, WM_NULL,
    WM_RBUTTONUP, WNDCLASSW, WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{PCWSTR, w};

use super::wide;
use crate::icon::icon_bgra;
use crate::{PlatformError, Tray, TrayAction, TrayHandler, TrayIcon, TrayView};

/// The shell sends this to the window for events on the icon (mouse messages in `lParam`).
const CALLBACK_MESSAGE: u32 = WM_APP + 1;
/// Posted by [`Tray::set`] to the tray thread: the view changed.
const UPDATE_MESSAGE: u32 = WM_APP + 2;
/// Identifies our one icon of the window.
const ICON_ID: u32 = 1;
const ID_OPEN: usize = 1;
const ID_LOCK: usize = 2;
const ID_QUIT: usize = 3;
/// The tooltip of a notification icon holds at most this many UTF-16 units besides the NUL.
const MAX_TIP_UNITS: usize = 127;

/// What the window procedure needs; lives on the heap for as long as the window does, and is
/// only touched by the tray thread (the view is shared with [`WindowsTray::set`] through the
/// mutex).
struct WindowState {
    view: Arc<Mutex<TrayView>>,
    handler: TrayHandler,
    /// Both icons, made once in `build` and destroyed once when the loop ends; a change of icon
    /// only picks the other handle, so nothing leaks however often it changes.
    active_icon: HICON,
    inactive_icon: HICON,
    /// The id the system gave to the `TaskbarCreated` broadcast.
    taskbar_created: u32,
}

/// The tray icon of Windows. See the [module documentation](self).
pub struct WindowsTray {
    /// The window, as an integer so that the struct is `Send` (a handle is a raw pointer).
    hwnd: isize,
    view: Arc<Mutex<TrayView>>,
    thread: Option<JoinHandle<()>>,
}

impl WindowsTray {
    /// Starts the tray thread and shows the icon, with an empty tooltip and empty menu labels
    /// until [`Tray::set`] is called. `handler` is called, on the tray thread, for everything
    /// the user does with the icon.
    ///
    /// Not being able to add the icon to the notification area at once (Explorer is not
    /// running yet, as can happen early at login) is not an error: the icon appears when the
    /// shell announces itself.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the window or the icon image cannot be created.
    pub fn new(handler: TrayHandler) -> Result<Self, PlatformError> {
        let view = Arc::new(Mutex::new(TrayView {
            icon: TrayIcon::Active,
            tooltip: String::new(),
            open_label: String::new(),
            lock_label: String::new(),
            quit_label: String::new(),
            lock_available: false,
        }));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<isize, PlatformError>>();
        let thread_view = Arc::clone(&view);
        let thread = thread::Builder::new()
            .name("aegis-tray".to_owned())
            .spawn(move || run(thread_view, handler, &ready_tx))
            .map_err(|e| PlatformError::failed(format!("the tray thread could not start: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok(hwnd)) => Ok(Self {
                hwnd,
                view,
                thread: Some(thread),
            }),
            Ok(Err(error)) => {
                let _ = thread.join();
                Err(error)
            }
            Err(_) => {
                let _ = thread.join();
                Err(PlatformError::failed(
                    "the tray thread stopped before it was ready",
                ))
            }
        }
    }

    fn window(&self) -> HWND {
        HWND(self.hwnd as *mut c_void)
    }
}

impl Tray for WindowsTray {
    fn set(&mut self, view: &TrayView) {
        {
            let mut current = lock(&self.view);
            if *current == *view {
                return;
            }
            current.clone_from(view);
        }
        // SAFETY: posting a message to a window of another thread is allowed; if the window is
        // already gone the call just fails, and nobody is left to be told.
        let _ = unsafe { PostMessageW(Some(self.window()), UPDATE_MESSAGE, WPARAM(0), LPARAM(0)) };
    }
}

impl Drop for WindowsTray {
    fn drop(&mut self) {
        // WM_CLOSE makes the window destroy itself; WM_DESTROY removes the icon and ends the loop.
        // SAFETY: as in `set`.
        let _ = unsafe { PostMessageW(Some(self.window()), WM_CLOSE, WPARAM(0), LPARAM(0)) };
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left to clean up that we could do
            let _ = thread.join();
        }
    }
}

fn lock(view: &Mutex<TrayView>) -> MutexGuard<'_, TrayView> {
    view.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- the tray thread -----------------------------------------------------------------------

/// Body of the tray thread: build the window and the icon, report the window (or the failure) to
/// [`WindowsTray::new`], then run the message loop until the window is destroyed.
fn run(
    view: Arc<Mutex<TrayView>>,
    handler: TrayHandler,
    ready: &mpsc::Sender<Result<isize, PlatformError>>,
) {
    let built = build(view, handler);
    let (hwnd, state) = match built {
        Ok(built) => built,
        Err(error) => {
            // `new` is waiting for this
            let _ = ready.send(Err(error));
            return;
        }
    };
    // the first add may fail when the shell is not up; `TaskbarCreated` retries
    let _ = notify(NIM_ADD, hwnd, state_ref(state));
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
    let state = unsafe { Box::from_raw(state) };
    // SAFETY: both icons were made by `create_icon` and belong to `state` alone.
    unsafe {
        let _ = DestroyIcon(state.active_icon);
        let _ = DestroyIcon(state.inactive_icon);
    }
}

fn state_ref<'a>(state: *mut WindowState) -> &'a WindowState {
    // SAFETY: only called on the tray thread while the state is alive (between `build` and the
    // end of the loop), and nothing takes a mutable reference to it.
    unsafe { &*state }
}

/// Registers the window class, makes the icon image and the hidden window, and hands the state
/// to the window (through its user data).
fn build(
    view: Arc<Mutex<TrayView>>,
    handler: TrayHandler,
) -> Result<(HWND, *mut WindowState), PlatformError> {
    // SAFETY: no pointer is passed; a null module name asks for this executable's handle.
    let instance = unsafe { GetModuleHandleW(None) }
        .map_err(|e| PlatformError::failed(format!("module handle: {e}")))?;
    let class = WNDCLASSW {
        lpfnWndProc: Some(window_proc),
        hInstance: instance.into(),
        lpszClassName: w!("AegisTrayWindow"),
        ..WNDCLASSW::default()
    };
    // SAFETY: `class` is fully initialised; the class name is a static string and the procedure
    // lives for the whole run.
    let atom = unsafe { RegisterClassW(&class) };
    // SAFETY: reads the calling thread's last error, just after the call that may have set it.
    if atom == 0 && unsafe { GetLastError() } != ERROR_CLASS_ALREADY_EXISTS {
        return Err(PlatformError::failed(
            "the tray window class could not be registered",
        ));
    }
    let size = small_icon_size();
    let active_icon = create_icon(size, TrayIcon::Active)?;
    let inactive_icon = match create_icon(size, TrayIcon::Inactive) {
        Ok(icon) => icon,
        Err(error) => {
            // SAFETY: the first icon is ours and not used by anything.
            let _ = unsafe { DestroyIcon(active_icon) };
            return Err(error);
        }
    };
    // SAFETY: the class is registered; no parent, menu or creation data.
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            w!("AegisTrayWindow"),
            w!("Aegis"),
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
    };
    let hwnd = match hwnd {
        Ok(hwnd) => hwnd,
        Err(error) => {
            // SAFETY: the icons are ours and not used by anything.
            unsafe {
                let _ = DestroyIcon(active_icon);
                let _ = DestroyIcon(inactive_icon);
            }
            return Err(PlatformError::failed(format!(
                "the tray window could not be created: {error}"
            )));
        }
    };
    // SAFETY: a plain registration of a string, no pointers kept.
    let taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
    let state = Box::into_raw(Box::new(WindowState {
        view,
        handler,
        active_icon,
        inactive_icon,
        taskbar_created,
    }));
    // SAFETY: the window is ours and lives on this thread. The pointer stays valid until the
    // loop in `run` ends, after the window is gone.
    unsafe { SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize) };
    Ok((hwnd, state))
}

// ---- the window procedure ------------------------------------------------------------------

/// # Safety
///
/// Called by the system, on the tray thread, with a window of our class.
unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: the user data is either 0 (before `build` stored the state) or the pointer made
    // in `build`, which outlives the window; it is only read through a shared reference.
    let state = unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowState).as_ref() };
    if let Some(state) = state {
        match message {
            CALLBACK_MESSAGE => {
                // the legacy callback form: the mouse message is in the low word of `lParam`
                match (lparam.0 as u32) & 0xFFFF {
                    WM_LBUTTONUP => (state.handler)(TrayAction::Click),
                    WM_RBUTTONUP => {
                        if let Some(action) = show_menu(hwnd, state) {
                            (state.handler)(action);
                        }
                    }
                    _ => {}
                }
                return LRESULT(0);
            }
            UPDATE_MESSAGE => {
                // a failed modify means the icon is not there (the shell restarted unnoticed)
                if !notify(NIM_MODIFY, hwnd, state) {
                    let _ = notify(NIM_ADD, hwnd, state);
                }
                return LRESULT(0);
            }
            WM_DESTROY => {
                let _ = notify(NIM_DELETE, hwnd, state);
                // SAFETY: ends the loop of this thread.
                unsafe { PostQuitMessage(0) };
                return LRESULT(0);
            }
            other if other == state.taskbar_created && other != 0 => {
                // Explorer restarted and its tray is empty: put the icon back
                let _ = notify(NIM_ADD, hwnd, state);
                return LRESULT(0);
            }
            _ => {}
        }
    }
    // SAFETY: the arguments are the ones we were called with.
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

/// Shows the context menu at the pointer and returns what the user chose.
fn show_menu(hwnd: HWND, state: &WindowState) -> Option<TrayAction> {
    let view = lock(&state.view).clone();
    // SAFETY: no arguments; the menu is destroyed below.
    let menu = unsafe { CreatePopupMenu() }.ok()?;
    let open = wide(&view.open_label);
    let lock_label = wide(&view.lock_label);
    let quit = wide(&view.quit_label);
    let lock_flags = if view.lock_available {
        MF_STRING
    } else {
        MF_STRING | MF_GRAYED
    };
    // SAFETY: `menu` is a valid menu; the labels are NUL-terminated and outlive the calls (the
    // system copies them).
    let chosen = unsafe {
        let _ = AppendMenuW(menu, MF_STRING, ID_OPEN, PCWSTR(open.as_ptr()));
        let _ = AppendMenuW(menu, lock_flags, ID_LOCK, PCWSTR(lock_label.as_ptr()));
        let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
        let _ = AppendMenuW(menu, MF_STRING, ID_QUIT, PCWSTR(quit.as_ptr()));
        // left click does the same as "open", so it is the default (bold) item
        let _ = SetMenuDefaultItem(menu, ID_OPEN as u32, 0);
        let mut at = POINT::default();
        let _ = GetCursorPos(&mut at);
        // without this the menu does not close when the user clicks somewhere else
        let _ = SetForegroundWindow(hwnd);
        let command = TrackPopupMenuEx(
            menu,
            (TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_BOTTOMALIGN).0,
            at.x,
            at.y,
            hwnd,
            None,
        );
        // the other half of the same workaround
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        let _ = DestroyMenu(menu);
        command.0
    };
    match usize::try_from(chosen).ok()? {
        ID_OPEN => Some(TrayAction::Open),
        ID_LOCK => Some(TrayAction::Lock),
        ID_QUIT => Some(TrayAction::Quit),
        _ => None,
    }
}

// ---- the icon in the notification area -----------------------------------------------------

/// The tooltip as the fixed array of the shell: cut to [`MAX_TIP_UNITS`] units (never in the middle
/// of a surrogate pair), NUL-terminated.
fn tip_units(text: &str) -> [u16; 128] {
    let mut units = [0_u16; 128];
    let mut used = 0;
    for character in text.chars() {
        let mut buffer = [0_u16; 2];
        let encoded = character.encode_utf16(&mut buffer);
        if used + encoded.len() > MAX_TIP_UNITS {
            break;
        }
        units[used..used + encoded.len()].copy_from_slice(encoded);
        used += encoded.len();
    }
    units
}

/// Sends `message` (add, modify, delete) about our icon to the shell. False when it refused.
fn notify(message: NOTIFY_ICON_MESSAGE, hwnd: HWND, state: &WindowState) -> bool {
    let (icon, tooltip) = {
        let view = lock(&state.view);
        (view.icon, tip_units(&view.tooltip))
    };
    let data = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: CALLBACK_MESSAGE,
        hIcon: match icon {
            TrayIcon::Active => state.active_icon,
            TrayIcon::Inactive => state.inactive_icon,
        },
        szTip: tooltip,
        ..NOTIFYICONDATAW::default()
    };
    // SAFETY: `data` is fully initialised, with the right size, and outlives the call.
    unsafe { Shell_NotifyIconW(message, &data) }.as_bool()
}

/// The side, in pixels, of a small icon on this system (what the notification area shows).
fn small_icon_size() -> u32 {
    // SAFETY: no pointers.
    let metric = unsafe { GetSystemMetrics(SM_CXSMICON) };
    u32::try_from(metric).unwrap_or(16).clamp(16, 64)
}

/// Builds an icon of `size` x `size` pixels from the drawing of [`icon_bgra`].
fn create_icon(size: u32, which: TrayIcon) -> Result<HICON, PlatformError> {
    let side = i32::try_from(size).unwrap_or(16);
    let pixels = icon_bgra(size, which);
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: side,
            // negative: rows from the top, as the drawing has them
            biHeight: -side,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..BITMAPINFOHEADER::default()
        },
        ..BITMAPINFO::default()
    };
    let mut bits: *mut c_void = std::ptr::null_mut();
    // SAFETY: `info` describes a 32-bit top-down bitmap; `bits` is a valid place for the pointer
    // to the pixels the system allocates and owns.
    let color = unsafe { CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) }
        .map_err(|e| PlatformError::failed(format!("the icon image could not be created: {e}")))?;
    if bits.is_null() {
        // SAFETY: the bitmap was just made and is ours.
        let _ = unsafe { DeleteObject(HGDIOBJ(color.0)) };
        return Err(PlatformError::failed("the icon image has no pixels"));
    }
    // SAFETY: the system allocated `size * size * 4` bytes for the bitmap, `pixels` has exactly
    // that many, and the two do not overlap.
    unsafe { std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits.cast::<u8>(), pixels.len()) };
    // the monochrome mask is ignored for an image with alpha, but it must exist; rows of 16 bits
    let mask_bytes = vec![0_u8; size.div_ceil(16) as usize * 2 * size as usize];
    // SAFETY: the buffer holds the rows of a `size` x `size` 1-bit bitmap and is copied.
    let mask = unsafe { CreateBitmap(side, side, 1, 1, Some(mask_bytes.as_ptr().cast())) };
    let icon_info = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask,
        hbmColor: color,
    };
    // SAFETY: both bitmaps are valid; the system copies them.
    let icon = unsafe { CreateIconIndirect(&icon_info) };
    // SAFETY: the icon has its own copies, so the two bitmaps are ours to free, once.
    unsafe {
        let _ = DeleteObject(HGDIOBJ(color.0));
        let _ = DeleteObject(HGDIOBJ(mask.0));
    }
    icon.map_err(|e| PlatformError::failed(format!("the icon could not be created: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_tooltip_is_copied_and_terminated() {
        let units = tip_units("Aegis — locked");
        let text: Vec<u16> = "Aegis — locked".encode_utf16().collect();
        assert_eq!(&units[..text.len()], &text[..]);
        assert!(units[text.len()..].iter().all(|&u| u == 0));
    }

    #[test]
    fn a_long_tooltip_is_cut_to_127_units_and_stays_terminated() {
        let units = tip_units(&"a".repeat(300));
        assert!(units[..127].iter().all(|&u| u == u16::from(b'a')));
        assert_eq!(units[127], 0);
    }

    #[test]
    fn a_tooltip_is_never_cut_inside_a_surrogate_pair() {
        // 126 units, then a character of two units: it does not fit and is dropped whole
        let text = format!("{}\u{1F512}", "a".repeat(126));
        let units = tip_units(&text);
        assert_eq!(units[126], 0, "{:x}", units[126]);
        assert_eq!(units[127], 0);
        // exactly 127 fit
        let text = format!("{}\u{1F512}", "a".repeat(125));
        let units = tip_units(&text);
        assert_ne!(units[125], 0);
        assert_ne!(units[126], 0);
        assert_eq!(units[127], 0);
    }

    fn view(unlocked: bool) -> TrayView {
        TrayView {
            icon: if unlocked {
                TrayIcon::Active
            } else {
                TrayIcon::Inactive
            },
            tooltip: "Aegis test".to_owned(),
            open_label: "Open".to_owned(),
            lock_label: "Lock".to_owned(),
            quit_label: "Quit".to_owned(),
            lock_available: unlocked,
        }
    }

    #[test]
    fn a_left_click_message_reaches_the_handler_and_dropping_ends_the_thread() {
        let (tx, rx) = mpsc::channel();
        let mut tray = WindowsTray::new(Box::new(move |action| {
            let _ = tx.send(action);
        }))
        .expect("the tray starts");
        tray.set(&view(true));
        // what the shell sends for a left click on the icon
        // SAFETY: posting to our own window.
        unsafe {
            PostMessageW(
                Some(tray.window()),
                CALLBACK_MESSAGE,
                WPARAM(0),
                LPARAM(WM_LBUTTONUP as isize),
            )
            .expect("posted");
        }
        let action = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("an action");
        assert_eq!(action, TrayAction::Click);
        // the shell announcing itself again must not break anything
        // SAFETY: as above; `RegisterWindowMessageW` only takes a static string.
        unsafe {
            let id = RegisterWindowMessageW(w!("TaskbarCreated"));
            PostMessageW(Some(tray.window()), id, WPARAM(0), LPARAM(0)).expect("posted");
        }
        tray.set(&view(false));
        drop(tray);
        // the handler was dropped with the thread: the channel is closed
        assert!(rx.recv_timeout(std::time::Duration::from_secs(10)).is_err());
    }

    #[test]
    fn the_icon_can_be_made_at_the_usual_sizes() {
        for size in [16, 24, 32, 48] {
            for which in [TrayIcon::Active, TrayIcon::Inactive] {
                let icon = create_icon(size, which).expect("an icon");
                // SAFETY: the icon was just made by `create_icon` and is destroyed once.
                let _ = unsafe { DestroyIcon(icon) };
            }
        }
    }

    #[test]
    fn changing_the_icon_again_and_again_works() {
        let mut tray = WindowsTray::new(Box::new(|_| {})).expect("the tray starts");
        for round in 0..20 {
            tray.set(&view(round % 2 == 0));
        }
        // the shell announcing itself again restores the icon of the last view
        // SAFETY: as above.
        unsafe {
            let id = RegisterWindowMessageW(w!("TaskbarCreated"));
            PostMessageW(Some(tray.window()), id, WPARAM(0), LPARAM(0)).expect("posted");
        }
        drop(tray);
    }
}
