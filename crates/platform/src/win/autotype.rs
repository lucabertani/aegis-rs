//! Auto-type: `SendInput` with `KEYEVENTF_UNICODE` into the window the shortcut remembered.
//!
//! - The text is sent as Unicode characters, not as virtual keys: the keyboard layout does not
//!   matter. Each UTF-16 unit is a key down plus a key up; a character outside the basic plane is
//!   two units, sent together in one `SendInput` call. Nothing is pressed after the value (no Tab,
//!   no Enter); a Tab or a new line inside the value is typed like any other character.
//! - A fixed pause ([`CHAR_PAUSE_MS`]) follows every character.
//! - Before typing: the target must exist, must not run at a higher integrity level than we do (the
//!   system silently drops injected keys then), Ctrl/Shift/Alt/Win must be released (we wait,
//!   never release them ourselves) and the target must be the foreground window (we wait, never
//!   activate it). Before **every character** the last two conditions are checked again; if one
//!   fails, typing stops with an error.
//! - The text is a secret: it is never logged nor put in an error, and the buffers built from it
//!   are overwritten with zeros before they are dropped (best effort, see [`Wiped`]).
//!
//! Everything but the operating-system calls is written against the private trait [`System`], so
//! the tests drive it with a fake system and a fake clock and no key is ever sent in a test.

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
use crate::{AutoType, PlatformError};

/// Pause after every typed character. Fixed on purpose (D70): some applications lose characters
/// that arrive with no pause at all, and a setting for it would be one more thing to explain.
pub(crate) const CHAR_PAUSE_MS: u64 = 5;
/// How long to wait for Ctrl, Shift, Alt and Win to be released before giving up.
pub(crate) const KEYS_RELEASE_MAX_MS: u64 = 2000;
/// How long to wait for the target window to become the foreground window (the popup that had it
/// has just closed) before giving up.
pub(crate) const FOREGROUND_MAX_MS: u64 = 1000;
/// Interval between two looks at the keyboard or at the foreground window while waiting.
pub(crate) const POLL_MS: u64 = 20;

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

// ---- the text as keys ----------------------------------------------------------------------

/// One keyboard event: a UTF-16 unit going down or up.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Key {
    pub unit: u16,
    pub up: bool,
}

/// The events that type `text`: for each UTF-16 unit a key down and a key up, in order.
pub(crate) fn keys_for(text: &str) -> Wiped<Key> {
    let mut keys = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        keys.push(Key { unit, up: false });
        keys.push(Key { unit, up: true });
    }
    Wiped(keys)
}

/// The events of the character that starts at `keys[start]`: one unit (down, up), or two for a
/// surrogate pair. Returns the end (exclusive).
fn character_end(keys: &[Key], start: usize) -> usize {
    let high = (0xD800..0xDC00).contains(&keys[start].unit);
    let end = if high { start + 4 } else { start + 2 };
    end.min(keys.len())
}

/// A buffer that is overwritten with zeros when it is dropped, whatever the way out (return,
/// error, panic).
///
/// Best effort: the writes are volatile and followed by a fence so that the compiler does not
/// drop them, but a copy made earlier by the system or by the allocator (a `Vec` that grew, for
/// instance) is outside our reach; that is why buffers are created with their final size.
#[derive(Debug)]
pub(crate) struct Wiped<T: Copy + Default>(pub Vec<T>);

impl<T: Copy + Default> Drop for Wiped<T> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrites every element with its default (zero) value.
pub(crate) fn wipe<T: Copy + Default>(buffer: &mut [T]) {
    for slot in buffer.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, exclusive reference to an initialised `T`; the write
        // is volatile only so that the compiler cannot remove it as a dead store.
        unsafe { std::ptr::write_volatile(slot, T::default()) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---- the decision logic --------------------------------------------------------------------

/// What the logic needs from the system. The real one calls Windows; the tests use a fake.
pub(crate) trait System {
    /// Whether any of Ctrl, Shift, Alt, Win is held down now.
    fn modifiers_held(&mut self) -> bool;
    /// Whether `window` still exists.
    fn window_exists(&mut self, window: isize) -> bool;
    /// The foreground window (0 when none).
    fn foreground(&mut self) -> isize;
    /// `Ok` when keys sent to `window` will be delivered; the dedicated error when its process
    /// is at a higher integrity level than ours or cannot be inspected.
    fn check_integrity(&mut self, window: isize) -> Result<(), PlatformError>;
    /// Sends the events as one `SendInput` call.
    fn send(&mut self, keys: &[Key]) -> Result<(), PlatformError>;
    /// Waits.
    fn sleep(&mut self, ms: u64);
}

/// Polls `condition` every [`POLL_MS`] until it holds or `max_ms` have gone by. The time is
/// counted from the sleeps, so a fake `sleep` is a fake clock.
fn wait_until<S: System + ?Sized>(
    system: &mut S,
    max_ms: u64,
    mut condition: impl FnMut(&mut S) -> bool,
) -> bool {
    let mut waited = 0;
    loop {
        if condition(system) {
            return true;
        }
        if waited >= max_ms {
            return false;
        }
        system.sleep(POLL_MS);
        waited += POLL_MS;
    }
}

/// Types `text` into `target` through `system`; see the module documentation for the rules.
pub(crate) fn type_into<S: System + ?Sized>(
    system: &mut S,
    target: Option<isize>,
    text: &str,
) -> Result<(), PlatformError> {
    if text.is_empty() {
        return Ok(());
    }
    let Some(target) = target else {
        return Err(PlatformError::no_target(
            "no window was remembered at the last shortcut press",
        ));
    };
    if !system.window_exists(target) {
        return Err(PlatformError::no_target(
            "the remembered window no longer exists",
        ));
    }
    system.check_integrity(target)?;
    if !wait_until(system, KEYS_RELEASE_MAX_MS, |s| !s.modifiers_held()) {
        return Err(keys_held());
    }
    if !wait_until(system, FOREGROUND_MAX_MS, |s| s.foreground() == target) {
        return Err(no_foreground());
    }
    let keys = keys_for(text);
    let mut at = 0;
    while at < keys.0.len() {
        // checked before every character: the user may have switched window or pressed a modifier
        if system.foreground() != target {
            return Err(no_foreground());
        }
        if system.modifiers_held() {
            return Err(keys_held());
        }
        let end = character_end(&keys.0, at);
        system.send(&keys.0[at..end])?;
        system.sleep(CHAR_PAUSE_MS);
        at = end;
    }
    Ok(())
}

fn keys_held() -> PlatformError {
    PlatformError::keys_held("Ctrl, Shift, Alt or Win is still held down")
}

fn no_foreground() -> PlatformError {
    PlatformError::no_target("the target window is not the foreground window")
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

    fn window_exists(&mut self, window: isize) -> bool {
        // SAFETY: a stale or invalid handle is allowed; the call then returns false.
        unsafe { IsWindow(Some(hwnd(window))) }.as_bool()
    }

    fn foreground(&mut self) -> isize {
        // SAFETY: no arguments; the result may be null.
        unsafe { GetForegroundWindow() }.0 as isize
    }

    fn check_integrity(&mut self, window: isize) -> Result<(), PlatformError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformErrorKind;

    const TARGET: isize = 0x1234;
    const OTHER: isize = 0x9999;

    /// A system in memory: scripted answers and a record of what was sent and slept.
    struct Fake {
        exists: bool,
        integrity: Result<(), PlatformError>,
        /// `modifiers_held` answers true this many times, then false; `u32::MAX` = always.
        held_for: u32,
        /// The answers of `foreground`, in order; the last one repeats.
        foreground: Vec<isize>,
        foreground_calls: usize,
        /// `send` fails from this call (0-based) on.
        sent: Vec<Vec<Key>>,
        slept: u64,
        pauses: Vec<u64>,
    }

    impl Fake {
        fn ready() -> Self {
            Self {
                exists: true,
                integrity: Ok(()),
                held_for: 0,
                foreground: vec![TARGET],
                foreground_calls: 0,
                sent: Vec::new(),
                slept: 0,
                pauses: Vec::new(),
            }
        }

        fn units_sent(&self) -> Vec<u16> {
            self.sent
                .iter()
                .flatten()
                .filter(|k| !k.up)
                .map(|k| k.unit)
                .collect()
        }
    }

    impl System for Fake {
        fn modifiers_held(&mut self) -> bool {
            if self.held_for == 0 {
                return false;
            }
            if self.held_for != u32::MAX {
                self.held_for -= 1;
            }
            true
        }
        fn window_exists(&mut self, _: isize) -> bool {
            self.exists
        }
        fn foreground(&mut self) -> isize {
            let i = self.foreground_calls.min(self.foreground.len() - 1);
            self.foreground_calls += 1;
            self.foreground[i]
        }
        fn check_integrity(&mut self, _: isize) -> Result<(), PlatformError> {
            self.integrity.clone()
        }
        fn send(&mut self, keys: &[Key]) -> Result<(), PlatformError> {
            self.sent.push(keys.to_vec());
            Ok(())
        }
        fn sleep(&mut self, ms: u64) {
            self.slept += ms;
            self.pauses.push(ms);
        }
    }

    fn run(fake: &mut Fake, text: &str) -> Result<(), PlatformError> {
        type_into(fake, Some(TARGET), text)
    }

    fn pair(unit: u16) -> [Key; 2] {
        [Key { unit, up: false }, Key { unit, up: true }]
    }

    #[test]
    fn ascii_text_is_a_down_and_an_up_per_unit() {
        let keys = keys_for("ab");
        let mut expected = Vec::new();
        expected.extend(pair(u16::from(b'a')));
        expected.extend(pair(u16::from(b'b')));
        assert_eq!(keys.0, expected);
    }

    #[test]
    fn accented_letters_are_one_unit_each() {
        let keys = keys_for("\u{e0}\u{20ac}");
        let mut expected = Vec::new();
        expected.extend(pair(0x00E0));
        expected.extend(pair(0x20AC));
        assert_eq!(keys.0, expected);
    }

    #[test]
    fn a_character_outside_the_basic_plane_is_two_units() {
        // U+1F600 is D83D DE00
        let keys = keys_for("\u{1F600}");
        let mut expected = Vec::new();
        expected.extend(pair(0xD83D));
        expected.extend(pair(0xDE00));
        assert_eq!(keys.0, expected);
        assert_eq!(character_end(&keys.0, 0), 4, "one character, four events");
    }

    #[test]
    fn empty_text_is_no_events() {
        assert!(keys_for("").0.is_empty());
    }

    #[test]
    fn characters_are_split_at_the_right_places() {
        let keys = keys_for("a\u{1F600}b");
        assert_eq!(character_end(&keys.0, 0), 2);
        assert_eq!(character_end(&keys.0, 2), 6);
        assert_eq!(character_end(&keys.0, 6), 8);
    }

    #[test]
    fn a_lone_high_surrogate_at_the_end_does_not_overrun() {
        let keys = Wiped(vec![
            Key {
                unit: 0xD83D,
                up: false,
            },
            Key {
                unit: 0xD83D,
                up: true,
            },
        ]);
        assert_eq!(character_end(&keys.0, 0), 2);
    }

    #[test]
    fn wiping_zeroes_the_buffer() {
        let mut units = vec![0x1234_u16, 0xFFFF, 7];
        wipe(&mut units);
        assert_eq!(units, [0, 0, 0]);
        let mut keys = keys_for("secret").0.clone();
        wipe(&mut keys);
        assert!(keys.iter().all(|k| *k == Key::default()));
    }

    #[test]
    fn typing_sends_every_character_with_a_pause_after_each() {
        let mut fake = Fake::ready();
        run(&mut fake, "a\u{e8}\u{1F600}").expect("typed");
        assert_eq!(fake.units_sent(), [0x61, 0xE8, 0xD83D, 0xDE00]);
        assert_eq!(fake.sent.len(), 3, "one call per character");
        assert_eq!(fake.sent[2].len(), 4, "the surrogate pair travels together");
        assert_eq!(fake.pauses, [CHAR_PAUSE_MS; 3]);
    }

    #[test]
    fn nothing_is_pressed_after_the_value() {
        let mut fake = Fake::ready();
        run(&mut fake, "x").expect("typed");
        assert_eq!(fake.units_sent(), [u16::from(b'x')]);
        assert_eq!(fake.sent.len(), 1);
    }

    #[test]
    fn empty_text_types_nothing_and_succeeds() {
        let mut fake = Fake::ready();
        run(&mut fake, "").expect("nothing to do");
        assert!(fake.sent.is_empty());
    }

    #[test]
    fn modifiers_released_in_time_let_it_proceed() {
        let mut fake = Fake::ready();
        fake.held_for = 5;
        run(&mut fake, "ab").expect("typed");
        assert_eq!(fake.units_sent().len(), 2);
        assert_eq!(fake.slept, 5 * POLL_MS + 2 * CHAR_PAUSE_MS);
    }

    #[test]
    fn modifiers_held_past_the_maximum_give_up_and_type_nothing() {
        let mut fake = Fake::ready();
        fake.held_for = u32::MAX;
        let error = run(&mut fake, "ab").expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::KeysHeld);
        assert!(fake.sent.is_empty());
        assert_eq!(fake.slept, KEYS_RELEASE_MAX_MS);
    }

    #[test]
    fn a_modifier_pressed_midway_stops_the_typing() {
        let mut fake = Fake::ready();
        // released for the wait (1 call), then free for the first character, then held
        struct Late(Fake, u32);
        impl System for Late {
            fn modifiers_held(&mut self) -> bool {
                self.1 += 1;
                self.1 > 2
            }
            fn window_exists(&mut self, w: isize) -> bool {
                self.0.window_exists(w)
            }
            fn foreground(&mut self) -> isize {
                self.0.foreground()
            }
            fn check_integrity(&mut self, w: isize) -> Result<(), PlatformError> {
                self.0.check_integrity(w)
            }
            fn send(&mut self, k: &[Key]) -> Result<(), PlatformError> {
                self.0.send(k)
            }
            fn sleep(&mut self, ms: u64) {
                self.0.sleep(ms);
            }
        }
        fake.held_for = 0;
        let mut late = Late(fake, 0);
        let error = type_into(&mut late, Some(TARGET), "abc").expect_err("stopped");
        assert_eq!(error.kind, PlatformErrorKind::KeysHeld);
        assert_eq!(late.0.units_sent(), [u16::from(b'a')]);
    }

    #[test]
    fn no_remembered_window_types_nothing() {
        let mut fake = Fake::ready();
        let error = type_into(&mut fake, None, "ab").expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
        assert!(fake.sent.is_empty());
    }

    #[test]
    fn a_window_that_is_gone_types_nothing() {
        let mut fake = Fake::ready();
        fake.exists = false;
        let error = run(&mut fake, "ab").expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
        assert!(fake.sent.is_empty());
    }

    #[test]
    fn a_window_that_never_gets_the_foreground_types_nothing() {
        let mut fake = Fake::ready();
        fake.foreground = vec![OTHER];
        let error = run(&mut fake, "ab").expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
        assert!(fake.sent.is_empty());
        assert_eq!(fake.slept, FOREGROUND_MAX_MS);
    }

    #[test]
    fn a_window_that_gets_the_foreground_in_time_is_typed_into() {
        let mut fake = Fake::ready();
        fake.foreground = vec![OTHER, OTHER, OTHER, TARGET];
        run(&mut fake, "a").expect("typed");
        assert_eq!(fake.units_sent(), [u16::from(b'a')]);
        assert_eq!(fake.slept, 3 * POLL_MS + CHAR_PAUSE_MS);
    }

    #[test]
    fn losing_the_foreground_midway_stops_the_typing() {
        let mut fake = Fake::ready();
        // 1 call for the wait, then one per character: the third character finds another window
        fake.foreground = vec![TARGET, TARGET, TARGET, OTHER];
        let error = run(&mut fake, "abcd").expect_err("stopped");
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
        assert_eq!(fake.units_sent(), [0x61, 0x62], "nothing after the change");
    }

    #[test]
    fn an_elevated_target_types_nothing() {
        let mut fake = Fake::ready();
        fake.integrity = Err(PlatformError::target_elevated("higher"));
        let error = run(&mut fake, "ab").expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::TargetElevated);
        assert!(fake.sent.is_empty());
        assert_eq!(fake.slept, 0, "refused before any waiting");
    }

    #[test]
    fn errors_never_carry_the_text() {
        let secret = "hunter2-\u{e0}";
        type Setup = Box<dyn Fn(&mut Fake)>;
        let cases: Vec<Setup> = vec![
            Box::new(|f| f.exists = false),
            Box::new(|f| f.held_for = u32::MAX),
            Box::new(|f| f.foreground = vec![OTHER]),
            Box::new(|f| f.integrity = Err(PlatformError::target_elevated("x"))),
            Box::new(|f| f.foreground = vec![TARGET, OTHER]),
        ];
        for setup in cases {
            let mut fake = Fake::ready();
            setup(&mut fake);
            let error = run(&mut fake, secret).expect_err("refused");
            assert!(!error.detail.contains("hunter"), "{error}");
        }
    }

    #[test]
    fn the_constants_are_the_documented_ones() {
        assert_eq!(CHAR_PAUSE_MS, 5);
        assert_eq!(KEYS_RELEASE_MAX_MS, 2000);
        assert_eq!(FOREGROUND_MAX_MS, 1000);
    }
}
