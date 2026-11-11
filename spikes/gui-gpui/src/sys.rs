//! Win32 glue: tray icon (own thread + message-only window), minimize interception, timing, trim.

use std::mem::size_of;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::OnceLock;

use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{FILETIME, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Memory::{SetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS};
use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
use windows::Win32::UI::Shell::{
    DefSubclassProc, SetWindowSubclass, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD,
    NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, LoadIconW, PostMessageW,
    RegisterClassW, TranslateMessage, HWND_MESSAGE, IDI_APPLICATION, MSG, SC_MINIMIZE,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_LBUTTONUP, WM_SYSCOMMAND, WNDCLASSW,
};

pub enum Msg {
    Minimize,
    TrayRestore,
}

static TX: OnceLock<async_channel::Sender<Msg>> = OnceLock::new();
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);

const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
const WM_TRAY_ADD: u32 = WM_APP + 2;
const WM_TRAY_DEL: u32 = WM_APP + 3;

fn send(m: Msg) {
    if let Some(tx) = TX.get() {
        let _ = tx.try_send(m);
    }
}

/// Starts the tray thread. Messages are delivered to `tx`.
pub fn init(tx: async_channel::Sender<Msg>) {
    let _ = TX.set(tx);
    std::thread::spawn(tray_thread);
}

fn nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut d = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY_CALLBACK,
        ..Default::default()
    };
    d.hIcon = unsafe { LoadIconW(None, IDI_APPLICATION) }.unwrap_or_default();
    for (i, c) in "Aegis spike - gpui".encode_utf16().enumerate() {
        d.szTip[i] = c;
    }
    d
}

unsafe extern "system" fn tray_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY_ADD => {
            let d = nid(hwnd);
            let _ = Shell_NotifyIconW(NIM_ADD, &d);
            LRESULT(0)
        }
        WM_TRAY_DEL => {
            let d = nid(hwnd);
            let _ = Shell_NotifyIconW(NIM_DELETE, &d);
            LRESULT(0)
        }
        WM_TRAY_CALLBACK => {
            if (lp.0 as u32 & 0xFFFF) == WM_LBUTTONUP {
                send(Msg::TrayRestore);
            }
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wp, lp),
    }
}

fn tray_thread() {
    unsafe {
        let Ok(hinst) = GetModuleHandleW(PCWSTR::null()) else { return };
        let class = w!("AegisSpikeGpuiTray");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(tray_proc),
            hInstance: hinst.into(),
            lpszClassName: class,
            ..Default::default()
        };
        RegisterClassW(&wc);
        let Ok(hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            class,
            w!("tray"),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            Some(hinst.into()),
            None,
        ) else {
            return;
        };
        TRAY_HWND.store(hwnd.0 as isize, Ordering::SeqCst);
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn post_tray(msg: u32) {
    let h = TRAY_HWND.load(Ordering::SeqCst);
    if h != 0 {
        unsafe {
            let _ = PostMessageW(Some(HWND(h as *mut _)), msg, WPARAM(0), LPARAM(0));
        }
    }
}

pub fn tray_show() {
    post_tray(WM_TRAY_ADD);
}

pub fn tray_hide() {
    post_tray(WM_TRAY_DEL);
}

unsafe extern "system" fn minimize_hook(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    _id: usize,
    _ref: usize,
) -> LRESULT {
    if msg == WM_SYSCOMMAND && (wp.0 & 0xFFF0) == SC_MINIMIZE as usize {
        send(Msg::Minimize);
        return LRESULT(0);
    }
    DefSubclassProc(hwnd, msg, wp, lp)
}

/// Intercepts SC_MINIMIZE on the given window. Must be called on the window's thread.
pub fn hook_minimize(hwnd: isize) {
    unsafe {
        let _ = SetWindowSubclass(HWND(hwnd as *mut _), Some(minimize_hook), 1, 0);
    }
}

fn ft(f: FILETIME) -> u64 {
    ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64
}

/// Milliseconds since this process was created.
pub fn process_age_ms() -> u128 {
    unsafe {
        let (mut c, mut e, mut k, mut u) =
            (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let _ = GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
        let now = GetSystemTimeAsFileTime();
        (ft(now).saturating_sub(ft(c)) / 10_000) as u128
    }
}

pub fn trim_working_set() {
    unsafe {
        let _ = SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            usize::MAX,
            usize::MAX,
            SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
        );
    }
}
