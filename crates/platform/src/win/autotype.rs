//! Auto-type: `SendInput` with `KEYEVENTF_UNICODE` into the window the shortcut remembered.
//!
//! - The text is sent as Unicode characters, not as virtual keys: the keyboard layout does not
//!   matter. Each UTF-16 unit is a key down plus a key up; a character outside the basic plane is
//!   two units, sent together in one `SendInput` call. Nothing is pressed after the value (no Tab,
//!   no Enter); a Tab or a new line inside the value is typed like any other character.
//! - A fixed pause ([`CHAR_PAUSE_MS`](crate::typing::CHAR_PAUSE_MS)) follows every character.
//! - Before typing: the target must exist, must not run at a higher integrity level than we do (the
//!   system silently drops injected keys then), Ctrl/Shift/Alt/Win must be released (we wait,
//!   never release them ourselves) and the target must be the foreground window (we wait, never
//!   activate it). Before **every character** the last two conditions are checked again; if one
//!   fails, typing stops with an error.
//! - The text is a secret: it is never logged nor put in an error, and the buffers built from it
//!   are overwritten with zeros before they are dropped (best effort, see [`Wiped`]).
//!
//! The rules are in [`crate::typing`], shared with macOS; here are the calls of Windows.

use std::ffi::c_void;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL,
    TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RWIN, VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowThreadProcessId, IsWindow,
};

use super::hotkey::ForegroundMemory;
use super::wipe::{Wiped, wipe};
use crate::typing::{Key, System, type_into};
use crate::{AutoType, PlatformError};

/// Types into the window remembered by the global shortcut. See the [module
/// documentation](self).
#[derive(Debug)]
pub struct WindowsAutoType {
    target: ForegroundMemory,
}

impl WindowsAutoType {
    /// An auto-typer that aims at the window held by `target` (see
    /// [`WindowsHotkey::foreground_memory`](super::WindowsHotkey::foreground_memory)), read anew at
    /// every call of [`type_text`](AutoType::type_text).
    pub fn new(target: ForegroundMemory) -> Self {
        Self { target }
    }
}

impl AutoType for WindowsAutoType {
    fn type_text(&mut self, text: &str) -> Result<(), PlatformError> {
        type_into(&mut RealSystem, self.target.get(), text)
    }
}

// ---- the real system -----------------------------------------------------------------------

struct RealSystem;

fn hwnd(window: isize) -> HWND {
    HWND(window as *mut c_void)
}

impl System for RealSystem {
    fn modifiers_held(&mut self) -> bool {
        [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN]
            .into_iter()
            .any(|key| {
                // SAFETY: takes only an integer. The high bit of the result says "down now".
                let state = unsafe { GetAsyncKeyState(i32::from(key.0)) };
                state < 0
            })
    }

    fn target_exists(&mut self, window: isize) -> bool {
        // SAFETY: a stale or invalid handle is allowed; the call then returns false.
        unsafe { IsWindow(Some(hwnd(window))) }.as_bool()
    }

    fn foreground(&mut self) -> isize {
        // SAFETY: no arguments; the result may be null.
        unsafe { GetForegroundWindow() }.0 as isize
    }

    fn check_allowed(&mut self, window: isize) -> Result<(), PlatformError> {
        let mut pid = 0_u32;
        // SAFETY: `pid` is a valid place for the result; a stale window gives 0.
        let thread = unsafe { GetWindowThreadProcessId(hwnd(window), Some(&mut pid)) };
        if thread == 0 || pid == 0 {
            return Err(PlatformError::no_target(
                "the process of the target window is not known",
            ));
        }
        let ours = integrity_of_current_process().map_err(|e| {
            PlatformError::failed(format!("our own integrity level is not known: {e}"))
        })?;
        match integrity_of_process(pid) {
            Ok(theirs) if theirs <= ours => Ok(()),
            Ok(_) => Err(PlatformError::target_elevated(
                "the target window's process runs at a higher integrity level",
            )),
            Err(e) => Err(PlatformError::target_elevated(format!(
                "the target window's process cannot be inspected, so it is treated as elevated: {e}"
            ))),
        }
    }

    fn send(&mut self, keys: &[Key]) -> Result<(), PlatformError> {
        let mut inputs = Wiped(keys.iter().map(|key| keyboard_input(*key)).collect());
        let size = i32::try_from(std::mem::size_of::<INPUT>()).unwrap_or(i32::MAX);
        // SAFETY: `inputs` is a valid slice of initialised `INPUT` values and `size` is the size
        // of one element, as the call requires.
        let sent = unsafe { SendInput(&inputs.0, size) };
        let wanted = inputs.0.len();
        wipe(&mut inputs.0);
        if usize::try_from(sent).ok() == Some(wanted) {
            Ok(())
        } else {
            Err(PlatformError::failed(format!(
                "the system accepted {sent} of {wanted} keyboard events (input blocked?)"
            )))
        }
    }

    fn sleep(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

fn keyboard_input(key: Key) -> INPUT {
    let mut flags = KEYEVENTF_UNICODE;
    if key.up {
        flags |= KEYEVENTF_KEYUP;
    }
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(0),
                wScan: key.unit,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

/// A process handle closed on drop.
struct Handle(HANDLE);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by us and is closed once, here.
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn integrity_of_current_process() -> windows::core::Result<u32> {
    // SAFETY: no arguments; the pseudo handle needs no closing.
    let process = unsafe { GetCurrentProcess() };
    integrity_of_handle(process)
}

fn integrity_of_process(pid: u32) -> windows::core::Result<u32> {
    // SAFETY: only integers are passed; a process that cannot be opened gives an error.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }?;
    let process = Handle(process);
    integrity_of_handle(process.0)
}

/// The integrity level (the last sub-authority of the token's integrity SID) of the process.
fn integrity_of_handle(process: HANDLE) -> windows::core::Result<u32> {
    let mut token = HANDLE::default();
    // SAFETY: `token` is a valid place for the handle; `process` is a valid handle.
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }?;
    let token = Handle(token);
    let mut needed = 0_u32;
    // SAFETY: the first call only asks for the size; a null buffer of length 0 is allowed and the
    // call fails with "insufficient buffer", which is the expected outcome and is ignored.
    let _ = unsafe { GetTokenInformation(token.0, TokenIntegrityLevel, None, 0, &mut needed) };
    if needed == 0 {
        return Err(windows::core::Error::from_thread());
    }
    // u64 elements: the buffer is aligned for `TOKEN_MANDATORY_LABEL`
    let mut buffer = vec![0_u64; (needed as usize).div_ceil(8)];
    // SAFETY: the buffer is valid for writes of at least `needed` bytes and aligned.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenIntegrityLevel,
            Some(buffer.as_mut_ptr().cast::<c_void>()),
            needed,
            &mut needed,
        )
    }?;
    // SAFETY: the call above filled the buffer with a `TOKEN_MANDATORY_LABEL` whose SID points
    // into the same buffer, which outlives these reads.
    let rid = unsafe {
        let label = &*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>();
        let sid = label.Label.Sid;
        let count = *GetSidSubAuthorityCount(sid);
        if count == 0 {
            return Err(windows::core::Error::from_thread());
        }
        *GetSidSubAuthority(sid, u32::from(count) - 1)
    };
    Ok(rid)
}
