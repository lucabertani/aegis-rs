//! Tray icon: hidden message-only window on its own thread, Shell_NotifyIconW.
use iced::futures::channel::mpsc::{unbounded, UnboundedReceiver, UnboundedSender};
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, OnceLock};
use windows::core::w;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::*;

const WM_TRAY: u32 = WM_APP + 10;
const WM_TRAY_SHOW: u32 = WM_APP + 1;
const WM_TRAY_HIDE: u32 = WM_APP + 2;

static HWND_RAW: AtomicIsize = AtomicIsize::new(0);
static TX: OnceLock<UnboundedSender<()>> = OnceLock::new();
static RX: Mutex<Option<UnboundedReceiver<()>>> = Mutex::new(None);

/// Stream of left-click events (taken once by the iced subscription).
pub fn click_receiver() -> UnboundedReceiver<()> {
    RX.lock().unwrap().take().unwrap_or_else(|| unbounded().1)
}

fn nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut d = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        ..Default::default()
    };
    unsafe { d.hIcon = LoadIconW(None, IDI_APPLICATION).unwrap_or_default() };
    for (i, c) in "Aegis spike - iced".encode_utf16().enumerate() {
        d.szTip[i] = c;
    }
    d
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY_SHOW => {
            let d = nid(hwnd);
            unsafe { let _ = Shell_NotifyIconW(NIM_ADD, &d); }
            LRESULT(0)
        }
        WM_TRAY_HIDE => {
            let d = nid(hwnd);
            unsafe { let _ = Shell_NotifyIconW(NIM_DELETE, &d); }
            LRESULT(0)
        }
        WM_TRAY => {
            if (lp.0 as u32 & 0xFFFF) == WM_LBUTTONUP {
                if let Some(tx) = TX.get() {
                    let _ = tx.unbounded_send(());
                }
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

/// Spawns the tray thread and waits until its message-only window exists.
pub fn start() {
    let (tx, rx) = unbounded();
    let _ = TX.set(tx);
    *RX.lock().unwrap() = Some(rx);
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<()>();
    std::thread::Builder::new()
        .name("tray".into())
        .stack_size(256 * 1024)
        .spawn(move || unsafe {
            let hinst = GetModuleHandleW(None).unwrap();
            let class = w!("AegisSpikeIcedTray");
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinst.into(),
                lpszClassName: class,
                ..Default::default()
            };
            RegisterClassW(&wc);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0), class, w!("tray"), WINDOW_STYLE(0), 0, 0, 0, 0,
                Some(HWND_MESSAGE), None, Some(hinst.into()), None,
            )
            .unwrap();
            HWND_RAW.store(hwnd.0 as isize, Ordering::SeqCst);
            let _ = ready_tx.send(());
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })
        .unwrap();
    let _ = ready_rx.recv();
}

fn post(m: u32) {
    let h = HWND(HWND_RAW.load(Ordering::SeqCst) as *mut _);
    unsafe { let _ = PostMessageW(Some(h), m, WPARAM(0), LPARAM(0)); }
}
pub fn show() { post(WM_TRAY_SHOW); }
pub fn hide() { post(WM_TRAY_HIDE); }
