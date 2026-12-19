//! Thin macOS layer: process queries (`libproc`) and the list of windows (CoreGraphics).
//!
//! The metric is the physical footprint (`ri_phys_footprint`, Activity Monitor's "Memory"
//! column), kept in the `private_ws` field of [`Mem`]; `ws` is the resident size, `peak_ws` the
//! lifetime peak of the footprint. macOS has no separate commit charge: the footprint already
//! counts the memory compressed or swapped out, so `commit` repeats it.
//!
//! Nothing here sends input to the program: macOS lets a process do that only with the
//! Accessibility permission. So there is no scroll and no minimize phase ([`CAN_DRIVE`] is false):
//! do them by hand, then measure with `attach --no-scroll --no-minimize`. A launched program is
//! asked to close with `SIGTERM`.

use std::ffi::c_void;

use crate::report::{Mem, Sample};

/// A window: its number in the window server (`kCGWindowNumber`).
pub type Window = u32;

/// Whether the scroll and minimize phases can be driven on this system.
pub const CAN_DRIVE: bool = false;

/// `kCGWindowListOptionOnScreenOnly`
const ON_SCREEN_ONLY: u32 = 1 << 0;
/// `kCGWindowListOptionIncludingWindow`
const INCLUDING_WINDOW: u32 = 1 << 3;
/// `kCGWindowListExcludeDesktopElements`
const EXCLUDE_DESKTOP: u32 = 1 << 4;
/// `kCFNumberSInt64Type`
const SINT64: isize = 4;
/// `kCFNumberFloat64Type`
const FLOAT64: isize = 6;

#[repr(C)]
#[derive(Default)]
struct Rect {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFArrayGetCount(array: *const c_void) -> isize;
    fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
    fn CFDictionaryGetValue(dict: *const c_void, key: *const c_void) -> *const c_void;
    fn CFNumberGetValue(number: *const c_void, kind: isize, value: *mut c_void) -> bool;
    fn CFRelease(object: *const c_void);
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGWindowListCopyWindowInfo(option: u32, relative_to: u32) -> *const c_void;
    fn CGRectMakeWithDictionaryRepresentation(dict: *const c_void, rect: *mut Rect) -> bool;
    static kCGWindowNumber: *const c_void;
    static kCGWindowOwnerPID: *const c_void;
    static kCGWindowLayer: *const c_void;
    static kCGWindowAlpha: *const c_void;
    static kCGWindowBounds: *const c_void;
}

/// What `proc_pidinfo` says of a process: its parent and whether it has exited.
fn bsd_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let pid = i32::try_from(pid).ok()?;
    // SAFETY: an all-zero proc_bsdinfo is valid (plain integers and byte arrays).
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = i32::try_from(size_of::<libc::proc_bsdinfo>()).ok()?;
    // SAFETY: the buffer is a proc_bsdinfo of the size given, the flavor's own structure.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    (written == size).then_some(info)
}

/// True while the process has not exited (a zombie has).
pub fn is_running(pid: u32) -> bool {
    bsd_info(pid).is_some_and(|info| info.pbi_status != libc::SZOMB)
}

/// Memory counters of one process.
pub fn mem(pid: u32) -> Result<Mem, String> {
    let id = i32::try_from(pid).map_err(|_| format!("pid {pid} out of range"))?;
    // SAFETY: an all-zero rusage_info_v4 is valid (plain integers).
    let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: the buffer is the structure of the flavor asked for; the call only fills it.
    let status = unsafe {
        libc::proc_pid_rusage(
            id,
            libc::RUSAGE_INFO_V4,
            (&raw mut usage).cast::<libc::rusage_info_t>(),
        )
    };
    if status != 0 {
        return Err(format!(
            "proc_pid_rusage({pid}) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(Mem {
        private_ws: usage.ri_phys_footprint,
        ws: usage.ri_resident_size,
        commit: usage.ri_phys_footprint,
        // macOS reads the two one after the other: in a process that is growing the peak can come
        // out a little lower than the footprint of now, which is a peak too
        peak_ws: usage
            .ri_lifetime_max_phys_footprint
            .max(usage.ri_phys_footprint),
    })
}

/// Every process id the system lists now.
fn all_pids() -> Vec<u32> {
    // SAFETY: a null buffer asks only for the number of processes.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    let Ok(count) = usize::try_from(count) else {
        return Vec::new();
    };
    // room for the processes started in between
    let mut pids = vec![0_i32; count + 64];
    let Ok(bytes) = i32::try_from(pids.len() * size_of::<i32>()) else {
        return Vec::new();
    };
    // SAFETY: the buffer holds `bytes` bytes of pids.
    let found = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
    let found = usize::try_from(found).unwrap_or(0).min(pids.len());
    pids.truncate(found);
    pids.into_iter()
        .filter_map(|pid| u32::try_from(pid).ok())
        .collect()
}

/// Pids of all processes whose executable's file name equals `name` (case-insensitive).
pub fn pids_by_name(name: &str) -> Vec<u32> {
    all_pids()
        .into_iter()
        .filter(|pid| {
            image_path(*pid).is_some_and(|path| {
                std::path::Path::new(&path)
                    .file_name()
                    .is_some_and(|file| file.to_string_lossy().eq_ignore_ascii_case(name))
            })
        })
        .collect()
}

/// Root pid followed by all of its descendants.
pub fn tree_pids(root: u32) -> Vec<u32> {
    let parents: Vec<(u32, u32)> = all_pids()
        .into_iter()
        .filter_map(|pid| bsd_info(pid).map(|info| (pid, info.pbi_ppid)))
        .collect();
    let mut out = vec![root];
    let mut i = 0;
    while i < out.len() {
        let parent = out[i];
        for (pid, ppid) in &parents {
            if *ppid == parent && *pid != parent && !out.contains(pid) {
                out.push(*pid);
            }
        }
        i += 1;
    }
    out
}

/// Full path of a process's executable.
pub fn image_path(pid: u32) -> Option<String> {
    let id = i32::try_from(pid).ok()?;
    let size = usize::try_from(libc::PROC_PIDPATHINFO_MAXSIZE).ok()?;
    let mut buf = vec![0_u8; size];
    // SAFETY: the buffer holds `size` bytes.
    let len = unsafe {
        libc::proc_pidpath(
            id,
            buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(size).ok()?,
        )
    };
    let len = usize::try_from(len).ok().filter(|len| *len > 0)?;
    Some(String::from_utf8_lossy(&buf[..len.min(size)]).into_owned())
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

/// One window of the list: number, owner, layer, opacity and bounds.
struct Listed {
    number: u32,
    owner: u32,
    layer: i64,
    alpha: f64,
    bounds: Rect,
}

/// Reads one number of a window's dictionary.
///
/// # Safety
///
/// `dict` must be a live `CFDictionary` and `key` one of the `kCGWindow…` keys.
unsafe fn read_number<T: Default>(
    dict: *const c_void,
    key: *const c_void,
    kind: isize,
) -> Option<T> {
    // SAFETY: as the caller promises; a missing key gives null.
    let value = unsafe { CFDictionaryGetValue(dict, key) };
    if value.is_null() {
        return None;
    }
    let mut out = T::default();
    // SAFETY: the value of these keys is a CFNumber, and `out` has the size of `kind`.
    unsafe { CFNumberGetValue(value, kind, (&raw mut out).cast::<c_void>()) }.then_some(out)
}

/// The windows the window server lists with `option`, relative to window `relative_to`.
fn list(option: u32, relative_to: u32) -> Vec<Listed> {
    let mut out = Vec::new();
    // SAFETY: a plain query; the array it returns is released below.
    let array = unsafe { CGWindowListCopyWindowInfo(option, relative_to) };
    if array.is_null() {
        return out;
    }
    // SAFETY: `array` is a live CFArray of CFDictionary until the release below; the keys are the
    // documented constants of CoreGraphics.
    unsafe {
        for index in 0..CFArrayGetCount(array) {
            let dict = CFArrayGetValueAtIndex(array, index);
            let (Some(number), Some(owner)) = (
                read_number::<i64>(dict, kCGWindowNumber, SINT64),
                read_number::<i64>(dict, kCGWindowOwnerPID, SINT64),
            ) else {
                continue;
            };
            let mut bounds = Rect::default();
            let bounds_dict = CFDictionaryGetValue(dict, kCGWindowBounds);
            if bounds_dict.is_null()
                || !CGRectMakeWithDictionaryRepresentation(bounds_dict, &raw mut bounds)
            {
                continue;
            }
            let (Ok(number), Ok(owner)) = (u32::try_from(number), u32::try_from(owner)) else {
                continue;
            };
            out.push(Listed {
                number,
                owner,
                layer: read_number::<i64>(dict, kCGWindowLayer, SINT64).unwrap_or(0),
                alpha: read_number::<f64>(dict, kCGWindowAlpha, FLOAT64).unwrap_or(1.0),
                bounds,
            });
        }
        CFRelease(array);
    }
    out
}

/// Main window among the given pids: on screen, in the normal layer, not transparent,
/// non-empty; the one with the largest area wins.
pub fn main_window(pids: &[u32]) -> Option<Window> {
    list(ON_SCREEN_ONLY | EXCLUDE_DESKTOP, 0)
        .into_iter()
        .filter(|w| pids.contains(&w.owner) && w.layer == 0 && w.alpha > 0.0)
        .map(|w| (w.bounds.width * w.bounds.height, w.number))
        .filter(|(area, _)| *area > 0.0)
        .max_by(|a, b| a.0.total_cmp(&b.0))
        .map(|(_, number)| number)
}

/// True while `window` still names a window.
pub fn window_exists(window: Window) -> bool {
    list(INCLUDING_WINDOW, window)
        .iter()
        .any(|w| w.number == window)
}

/// Not available on macOS (see [`CAN_DRIVE`]).
pub fn post_wheel(_window: Window, _down: bool) {}

/// Not available on macOS (see [`CAN_DRIVE`]).
pub fn post_minimize(_window: Window) {}

/// Asks the process that owns `window` to quit: `SIGTERM`, as a window cannot be closed from
/// outside without the Accessibility permission.
pub fn post_close_window(window: Window) {
    let owner = list(INCLUDING_WINDOW, window)
        .into_iter()
        .find(|w| w.number == window)
        .and_then(|w| i32::try_from(w.owner).ok());
    if let Some(pid) = owner {
        // SAFETY: a signal to a process; no memory is involved.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn this_process_is_measured_and_running() {
        let me = std::process::id();
        assert!(is_running(me));
        let m = mem(me).unwrap();
        assert!(m.private_ws > 100_000, "footprint {}", m.private_ws);
        assert!(m.ws > 100_000, "resident {}", m.ws);
        assert!(m.peak_ws >= m.private_ws);
        assert!(sample(me).unwrap().root.private_ws > 0);
    }

    #[test]
    fn a_child_is_in_the_tree_and_stops_running_once_reaped() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(tree_pids(std::process::id()).contains(&pid));
        assert!(is_running(pid));
        assert!(image_path(pid).is_some_and(|p| p.ends_with("/sleep")));
        assert!(pids_by_name("SLEEP").contains(&pid));
        child.kill().unwrap();
        // killed but not reaped: a zombie, which has exited
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(!is_running(pid));
        child.wait().unwrap();
        assert!(!is_running(pid));
    }

    #[test]
    fn nothing_is_found_for_a_process_without_windows() {
        assert_eq!(main_window(&[std::process::id()]), None);
        assert!(!window_exists(0));
        assert!(mem(u32::MAX).is_err());
        assert!(!is_running(u32::MAX));
    }

    #[test]
    fn the_window_list_can_be_read() {
        // the menu bar and the Dock are always there for a logged-in user
        assert!(!list(ON_SCREEN_ONLY, 0).is_empty());
    }
}
