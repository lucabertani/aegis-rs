//! Thin Win32 layer: process queries, window enumeration, posted messages.
//! Only `PostMessageW` is used to talk to windows (no input injection, no focus changes).

use crate::report::{Mem, Sample};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, LPARAM, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GW_OWNER, GWL_EXSTYLE, GetWindow, GetWindowLongPtrW, GetWindowRect,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE, WM_MOUSEWHEEL,
    WM_SYSCOMMAND, WS_EX_TOOLWINDOW,
};
use windows::core::PWSTR;

const SC_MINIMIZE: usize = 0xF020;
const STILL_ACTIVE: u32 = 259;

struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by OpenProcess and is closed exactly once here.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open(pid: u32) -> Result<Owned, String> {
    // SAFETY: plain FFI call; the returned handle is wrapped in `Owned`.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
        .map(Owned)
        .map_err(|e| format!("OpenProcess({pid}) failed: {e}"))
}

/// True while the process has not exited.
pub fn is_running(pid: u32) -> bool {
    let Ok(h) = open(pid) else { return false };
    let mut code = 0u32;
    // SAFETY: `h` is a valid process handle and `code` a valid out pointer.
    unsafe { GetExitCodeProcess(h.0, &mut code) }.is_ok() && code == STILL_ACTIVE
}

/// Memory counters of one process.
pub fn mem(pid: u32) -> Result<Mem, String> {
    let h = open(pid)?;
    let mut c = PROCESS_MEMORY_COUNTERS_EX2::default();
    let cb = size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
    c.cb = cb;
    // SAFETY: EX2 starts with the PROCESS_MEMORY_COUNTERS layout; `cb` tells the API the
    // real (larger) size of the buffer we pass.
    unsafe {
        GetProcessMemoryInfo(
            h.0,
            (&mut c as *mut PROCESS_MEMORY_COUNTERS_EX2).cast::<PROCESS_MEMORY_COUNTERS>(),
            cb,
        )
    }
    .map_err(|e| format!("GetProcessMemoryInfo({pid}) failed: {e}"))?;
    Ok(Mem {
        private_ws: c.PrivateWorkingSetSize as u64,
        ws: c.WorkingSetSize as u64,
        commit: c.PrivateUsage as u64,
        peak_ws: c.PeakWorkingSetSize as u64,
    })
}

fn processes() -> Vec<(u32, u32, String)> {
    let mut out = Vec::new();
    // SAFETY: snapshot handle is closed below; entry is properly sized before use.
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut e = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut e).is_ok();
        while ok {
            let len = e
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(e.szExeFile.len());
            out.push((
                e.th32ProcessID,
                e.th32ParentProcessID,
                String::from_utf16_lossy(&e.szExeFile[..len]),
            ));
            ok = Process32NextW(snap, &mut e).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// Pids of all processes whose image name equals `name` (case-insensitive).
pub fn pids_by_name(name: &str) -> Vec<u32> {
    processes()
        .into_iter()
        .filter(|(_, _, n)| n.eq_ignore_ascii_case(name))
        .map(|(p, _, _)| p)
        .collect()
}

/// Root pid followed by all of its descendants.
pub fn tree_pids(root: u32) -> Vec<u32> {
    let procs = processes();
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let parent = out[i];
        for (p, pp, _) in &procs {
            if *pp == parent && *p != parent && !out.contains(p) {
                out.push(*p);
            }
        }
        i += 1;
    }
    out
}

/// Full image path of a process.
pub fn image_path(pid: u32) -> Option<String> {
    let h = open(pid).ok()?;
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    // SAFETY: buffer and length describe valid writable memory.
    unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

/// Takes a sample of the root process and its tree. Children that cannot be queried are skipped.
pub fn sample(root: u32) -> Result<Sample, String> {
    let root_mem = mem(root)?;
    let mut tree = root_mem;
    let mut count = 1;
    for pid in tree_pids(root).into_iter().skip(1) {
        if let Ok(m) = mem(pid) {
            tree.private_ws += m.private_ws;
            tree.ws += m.ws;
            tree.commit += m.commit;
            tree.peak_ws += m.peak_ws;
            count += 1;
        }
    }
    Ok(Sample {
        root: root_mem,
        tree,
        tree_count: count,
    })
}

struct Enum<'a> {
    pids: &'a [u32],
    best: Option<(i64, HWND)>,
}

unsafe extern "system" fn enum_cb(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
    // SAFETY: lparam is the `&mut Enum` passed by `main_window`, alive for the whole call.
    let st = unsafe { &mut *(lparam.0 as *mut Enum) };
    // SAFETY: all calls below take a valid window handle supplied by EnumWindows.
    unsafe {
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));
        if !st.pids.contains(&pid) || !IsWindowVisible(hwnd).as_bool() {
            return true.into();
        }
        if GetWindowLongPtrW(hwnd, GWL_EXSTYLE) as u32 & WS_EX_TOOLWINDOW.0 != 0 {
            return true.into();
        }
        if GetWindow(hwnd, GW_OWNER).is_ok_and(|o| !o.is_invalid()) {
            return true.into();
        }
        let mut cloaked = 0u32;
        if DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            (&mut cloaked as *mut u32).cast(),
            size_of::<u32>() as u32,
        )
        .is_ok()
            && cloaked != 0
        {
            return true.into();
        }
        let mut r = RECT::default();
        if GetWindowRect(hwnd, &mut r).is_err() {
            return true.into();
        }
        let (w, h) = ((r.right - r.left) as i64, (r.bottom - r.top) as i64);
        if w <= 0 || h <= 0 {
            return true.into();
        }
        let area = w * h;
        if st.best.is_none_or(|(a, _)| area > a) {
            st.best = Some((area, hwnd));
        }
    }
    true.into()
}

/// Main window among the given pids: visible, not a tool window, unowned, not cloaked,
/// non-empty; the one with the largest area wins.
pub fn main_window(pids: &[u32]) -> Option<HWND> {
    let mut st = Enum { pids, best: None };
    // SAFETY: the callback only dereferences the pointer during this synchronous call.
    unsafe {
        let _ = EnumWindows(
            Some(enum_cb),
            LPARAM((&mut st as *mut Enum).cast::<()>() as isize),
        );
    }
    st.best.map(|(_, h)| h)
}

/// Posts `notches` wheel messages (delta +/-120) to the window, aimed at its centre.
pub fn post_wheel(hwnd: HWND, down: bool) {
    let mut r = RECT::default();
    // SAFETY: valid window handle and out pointer.
    if unsafe { GetWindowRect(hwnd, &mut r) }.is_err() {
        return;
    }
    let x = ((r.left + r.right) / 2) as i16 as u16 as usize;
    let y = ((r.top + r.bottom) / 2) as i16 as u16 as usize;
    let delta: i16 = if down { -120 } else { 120 };
    let wparam = (delta as u16 as usize) << 16;
    // SAFETY: PostMessageW is safe to call with any handle; failure is ignored.
    unsafe {
        let _ = PostMessageW(
            Some(hwnd),
            WM_MOUSEWHEEL,
            WPARAM(wparam),
            LPARAM(((y << 16) | x) as isize),
        );
    }
}

/// Posts SC_MINIMIZE to the window.
pub fn post_minimize(hwnd: HWND) {
    // SAFETY: see `post_wheel`.
    unsafe {
        let _ = PostMessageW(Some(hwnd), WM_SYSCOMMAND, WPARAM(SC_MINIMIZE), LPARAM(0));
    }
}

/// Posts WM_CLOSE to every visible-or-not top-level window of the given pids.
pub fn post_close(pids: &[u32]) {
    struct Close<'a>(&'a [u32]);
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> windows::core::BOOL {
        // SAFETY: lparam is the `&Close` passed below, alive for the whole call.
        let st = unsafe { &*(lparam.0 as *const Close) };
        let mut pid = 0u32;
        // SAFETY: valid window handle from EnumWindows.
        unsafe {
            GetWindowThreadProcessId(hwnd, Some(&mut pid));
            if st.0.contains(&pid) {
                let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        true.into()
    }
    let st = Close(pids);
    // SAFETY: synchronous enumeration; the pointer outlives the call.
    unsafe {
        let _ = EnumWindows(
            Some(cb),
            LPARAM((&st as *const Close).cast::<()>() as isize),
        );
    }
}
