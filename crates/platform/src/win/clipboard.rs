//! The clipboard: Unicode text, kept out of the history for secrets, cleared only if still ours.
//!
//! - [`copy`](Clipboard::copy) replaces the clipboard content with the text as `CF_UNICODETEXT`.
//! - Only when `sensitive` is true three more formats are put next to the text, so that the value
//!   stays out of the Windows clipboard history (Win+V) and out of the cloud sync between devices,
//!   and clipboard-monitoring tools skip it: `ExcludeClipboardContentFromMonitorProcessing`,
//!   `CanIncludeInClipboardHistory` (DWORD 0) and `CanUploadToCloudClipboard` (DWORD 0). They are
//!   written **before** the text, so that the text never exists on the clipboard without them. An
//!   ordinary value is an ordinary copy: it may stay in the history even after
//!   [`clear`](Clipboard::clear) (accepted, D71).
//! - A clipboard held open by another program is retried [`BUSY_ATTEMPTS`] times, [`BUSY_PAUSE_MS`]
//!   apart (at most `(BUSY_ATTEMPTS - 1) * BUSY_PAUSE_MS` = 180 ms of waiting), then the call fails.
//!   Nothing else is retried.
//! - After a successful copy the **clipboard sequence number** is remembered. `clear` empties the
//!   clipboard only if the number is still that one (checked while the clipboard is open, so nobody
//!   can change it in between); the content is never read and no copy of the text is kept. After a
//!   `clear` that found the number changed, or emptied the clipboard, nothing is remembered.
//!   If the clipboard stays busy (or cannot be emptied) `clear` gives up silently and the number is
//!   kept, so a later `clear` can still work.
//! - The clipboard is opened with **no owner window** (`OpenClipboard(NULL)`). Then
//!   `EmptyClipboard` succeeds and leaves the clipboard without owner. **Not verified:** the
//!   Microsoft documentation of `EmptyClipboard` warns that `SetClipboardData` fails in that case;
//!   this code relies on the common experience that only a null handle (delayed rendering) fails,
//!   and we always hand over real memory. It was never run against the real clipboard: the manual
//!   `clipboard_demo` is what confirms it. If it fails there, a hidden owner window is needed (as
//!   the tray has). With no owner, no window, no message loop and no thread are needed. The
//!   clipboard is opened and closed inside one call, so it does not matter which thread calls
//!   and the type is `Send` simply because it holds only integers.
//! - The text is a secret: it is never logged nor put in an error, and the UTF-16 copy we make is
//!   overwritten with zeros before it is dropped ([`Wiped`]). What cannot be wiped: the memory
//!   handed to the system once `SetClipboardData` has succeeded (it belongs to the system, which
//!   may have copies of its own), and whatever other programs read from the clipboard.
//!
//! Everything but the operating-system calls is written against the private trait [`System`], so
//! the tests drive it with a fake clipboard and the real one is never touched by a test.

use std::time::Duration;

use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::core::PCWSTR;

use super::wide;
use super::wipe::{Wiped, wipe};
use crate::{Clipboard, PlatformError};

/// How many times a busy clipboard is tried before giving up.
pub(crate) const BUSY_ATTEMPTS: u32 = 10;
/// Pause between two attempts to open a busy clipboard.
pub(crate) const BUSY_PAUSE_MS: u64 = 20;
/// The predefined format of Unicode text (`CF_UNICODETEXT`).
const CF_UNICODETEXT: u32 = 13;

/// The clipboard of Windows. See the [module documentation](self).
#[derive(Debug, Default)]
pub struct WindowsClipboard {
    system: RealSystem,
    /// The sequence number after our last successful copy, if it may still be on the clipboard.
    ours: Option<u32>,
}

impl WindowsClipboard {
    /// A clipboard handle. Nothing is opened until a call is made.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Clipboard for WindowsClipboard {
    fn copy(&mut self, text: &str, sensitive: bool) -> Result<(), PlatformError> {
        copy_into(&mut self.system, &mut self.ours, text, sensitive)
    }

    fn clear(&mut self) {
        clear_with(&mut self.system, &mut self.ours);
    }
}

// ---- the text as the system wants it -------------------------------------------------------

/// The text as UTF-16 with a NUL terminator, in a buffer created with its final size (so that no
/// earlier copy is left behind by a growing `Vec`). Empty text is just the terminator.
pub(crate) fn utf16_for_clipboard(text: &str) -> Wiped<u16> {
    // a UTF-16 unit count never exceeds the UTF-8 byte count
    let mut units = Vec::with_capacity(text.len() + 1);
    units.extend(text.encode_utf16());
    units.push(0);
    Wiped(units)
}

// ---- the decision logic --------------------------------------------------------------------

/// The extra formats of a sensitive copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Extra {
    /// `ExcludeClipboardContentFromMonitorProcessing`: monitoring tools skip the content.
    ExcludeFromMonitor,
    /// `CanIncludeInClipboardHistory`: 0 keeps it out of Win+V.
    CanIncludeInHistory,
    /// `CanUploadToCloudClipboard`: 0 keeps it out of the sync between devices.
    CanUploadToCloud,
}

impl Extra {
    /// In the order they are written.
    pub(crate) const ALL: [Extra; 3] = [
        Extra::ExcludeFromMonitor,
        Extra::CanIncludeInHistory,
        Extra::CanUploadToCloud,
    ];

    /// The name the format is registered under.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Extra::ExcludeFromMonitor => "ExcludeClipboardContentFromMonitorProcessing",
            Extra::CanIncludeInHistory => "CanIncludeInClipboardHistory",
            Extra::CanUploadToCloud => "CanUploadToCloudClipboard",
        }
    }

    /// The DWORD stored in the format. For the first one the content is not looked at, only the
    /// presence of the format; a DWORD 0 is what other programs write there.
    pub(crate) fn value(self) -> u32 {
        0
    }
}

/// What the logic needs from the system. The real one calls Windows; the tests use a fake.
pub(crate) trait System {
    /// Opens the clipboard with no owner window. An error means busy (or refused).
    fn open(&mut self) -> Result<(), PlatformError>;
    /// Closes it; only called after a successful `open`.
    fn close(&mut self);
    /// Empties it (open).
    fn empty(&mut self) -> Result<(), PlatformError>;
    /// Adds the format with a DWORD (open).
    fn set_extra(&mut self, extra: Extra, value: u32) -> Result<(), PlatformError>;
    /// Adds the Unicode text, NUL included (open).
    fn set_text(&mut self, units: &[u16]) -> Result<(), PlatformError>;
    /// The clipboard sequence number (0 when the system does not say).
    fn sequence(&mut self) -> u32;
    /// Waits.
    fn sleep(&mut self, ms: u64);
}

/// The clipboard, open; closed when this is dropped, whatever the way out.
struct Opened<'a, S: System>(&'a mut S);

impl<S: System> Drop for Opened<'_, S> {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl<S: System> std::ops::Deref for Opened<'_, S> {
    type Target = S;
    fn deref(&self) -> &S {
        self.0
    }
}

impl<S: System> std::ops::DerefMut for Opened<'_, S> {
    fn deref_mut(&mut self) -> &mut S {
        self.0
    }
}

/// Opens the clipboard, retrying while it is busy.
fn open_with_retry<S: System>(system: &mut S) -> Result<Opened<'_, S>, PlatformError> {
    let mut attempt = 1;
    loop {
        match system.open() {
            Ok(()) => return Ok(Opened(system)),
            Err(error) if attempt >= BUSY_ATTEMPTS => {
                return Err(PlatformError::failed(format!(
                    "the clipboard stayed busy for {BUSY_ATTEMPTS} attempts: {}",
                    error.detail
                )));
            }
            Err(_) => {
                system.sleep(BUSY_PAUSE_MS);
                attempt += 1;
            }
        }
    }
}

/// Puts the formats on the (open, empty) clipboard: the extras first, the text last.
fn write_all<S: System>(
    system: &mut S,
    units: &[u16],
    sensitive: bool,
) -> Result<(), PlatformError> {
    if sensitive {
        for extra in Extra::ALL {
            system.set_extra(extra, extra.value())?;
        }
    }
    system.set_text(units)
}

/// Copies `text`; see the module documentation for the rules. `ours` is the remembered sequence
/// number.
pub(crate) fn copy_into<S: System>(
    system: &mut S,
    ours: &mut Option<u32>,
    text: &str,
    sensitive: bool,
) -> Result<(), PlatformError> {
    let units = utf16_for_clipboard(text);
    let mut open = open_with_retry(system)?;
    open.empty()?;
    // what was ours is gone now, whatever happens next
    *ours = None;
    if let Err(error) = write_all(&mut *open, &units.0, sensitive) {
        // do not leave a half-written clipboard (a text without its extras, say)
        let _ = open.empty();
        return Err(error);
    }
    drop(open);
    // read after closing; 0 means the system does not say, so nothing can be recognised later
    let number = system.sequence();
    *ours = (number != 0).then_some(number);
    Ok(())
}

/// Empties the clipboard if it is still what we put there; see the module documentation.
pub(crate) fn clear_with<S: System>(system: &mut S, ours: &mut Option<u32>) {
    let Some(expected) = *ours else {
        return;
    };
    let Ok(mut open) = open_with_retry(system) else {
        return;
    };
    if open.sequence() != expected {
        // someone else's content now
        *ours = None;
        return;
    }
    if open.empty().is_ok() {
        *ours = None;
    }
}

// ---- the real system -----------------------------------------------------------------------

/// The registered format ids, looked up when first needed.
#[derive(Debug, Default)]
struct RealSystem {
    ids: [u32; 3],
}

fn os_error(what: &str, error: &windows::core::Error) -> PlatformError {
    PlatformError::failed(format!("{what}: {error}"))
}

impl System for RealSystem {
    fn open(&mut self) -> Result<(), PlatformError> {
        // SAFETY: a null owner is allowed; the call only changes the state of the clipboard.
        unsafe { OpenClipboard(None) }.map_err(|e| os_error("the clipboard cannot be opened", &e))
    }

    fn close(&mut self) {
        // SAFETY: only called after a successful `open` on this thread; nothing to do on failure.
        let _ = unsafe { CloseClipboard() };
    }

    fn empty(&mut self) -> Result<(), PlatformError> {
        // SAFETY: the clipboard is open (the logic only calls this between `open` and `close`).
        unsafe { EmptyClipboard() }.map_err(|e| os_error("the clipboard cannot be emptied", &e))
    }

    fn set_extra(&mut self, extra: Extra, value: u32) -> Result<(), PlatformError> {
        let index = Extra::ALL
            .iter()
            .position(|e| *e == extra)
            .unwrap_or_default();
        if self.ids[index] == 0 {
            let name = wide(extra.name());
            // SAFETY: `name` is a valid NUL-terminated UTF-16 string that outlives the call.
            let id = unsafe { RegisterClipboardFormatW(PCWSTR(name.as_ptr())) };
            if id == 0 {
                return Err(PlatformError::failed(format!(
                    "the clipboard format {} cannot be registered",
                    extra.name()
                )));
            }
            self.ids[index] = id;
        }
        Global::from_slice(&[value])?.give_to_clipboard(self.ids[index])
    }

    fn set_text(&mut self, units: &[u16]) -> Result<(), PlatformError> {
        Global::from_slice(units)?.give_to_clipboard(CF_UNICODETEXT)
    }

    fn sequence(&mut self) -> u32 {
        // SAFETY: no arguments.
        unsafe { GetClipboardSequenceNumber() }
    }

    fn sleep(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// A movable global memory block that we own until it is given to the clipboard. Dropped
/// (error paths), it is overwritten with zeros and freed.
struct Global(HGLOBAL);

impl Global {
    /// A block holding a copy of `data`.
    fn from_slice<T: Copy>(data: &[T]) -> Result<Self, PlatformError> {
        let bytes = std::mem::size_of_val(data);
        // SAFETY: plain allocation; the result is checked.
        let handle = unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes) }
            .map_err(|e| os_error("memory for the clipboard cannot be allocated", &e))?;
        let block = Global(handle);
        // SAFETY: `handle` is a valid block we just allocated.
        let target = unsafe { GlobalLock(block.0) };
        if target.is_null() {
            return Err(PlatformError::failed(
                "memory for the clipboard cannot be locked",
            ));
        }
        // SAFETY: `target` points to `bytes` writable bytes (the block's size), `data` to the
        // same number of readable ones, and they cannot overlap (the block is new).
        unsafe {
            std::ptr::copy_nonoverlapping(data.as_ptr().cast::<u8>(), target.cast::<u8>(), bytes);
        }
        // SAFETY: the block was locked just above. The call reports an error only when it was
        // not locked at all, which is not the case; the result carries nothing to act on.
        let _ = unsafe { GlobalUnlock(block.0) };
        Ok(block)
    }

    /// Hands the block to the clipboard as `format`. On success the system owns it (and we must
    /// not touch or free it); on failure it is still ours and is wiped and freed here.
    fn give_to_clipboard(self, format: u32) -> Result<(), PlatformError> {
        let handle = HANDLE(self.0.0);
        // SAFETY: the clipboard is open and `handle` is a movable global block that holds the
        // data of `format`; on success the system takes ownership of it.
        match unsafe { SetClipboardData(format, Some(handle)) } {
            Ok(_) => {
                std::mem::forget(self);
                Ok(())
            }
            Err(e) => Err(os_error("the clipboard refused the data", &e)),
        }
    }
}

impl Drop for Global {
    fn drop(&mut self) {
        // SAFETY: the block is valid and ours (it was never handed over, or `forget` skipped
        // this); locking gives a pointer to its `GlobalSize` bytes, which we overwrite before
        // unlocking and freeing the block once.
        unsafe {
            let at = GlobalLock(self.0);
            if !at.is_null() {
                let size = GlobalSize(self.0);
                wipe(std::slice::from_raw_parts_mut(at.cast::<u8>(), size));
                let _ = GlobalUnlock(self.0);
            }
            let _ = GlobalFree(Some(self.0));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformErrorKind;

    const SECRET: &str = "hunter2-\u{e0}";

    /// A clipboard in memory with the behaviour of the real one that matters here: opening can be
    /// refused, every change bumps the sequence number, and everything is recorded.
    #[derive(Default)]
    struct Fake {
        busy_for: u32,
        open_calls: u32,
        close_calls: u32,
        opened: bool,
        fail_empty: bool,
        fail_extra: Option<Extra>,
        fail_text: bool,
        sequence: u32,
        text: Option<String>,
        extras: Vec<(Extra, u32)>,
        empties: u32,
        sleeps: Vec<u64>,
        /// Sequence answer 0 ("the system does not say").
        sequence_unknown: bool,
    }

    impl Fake {
        /// Someone else copies something.
        fn user_copies(&mut self, text: &str) {
            self.text = Some(text.to_owned());
            self.extras.clear();
            self.sequence += 2;
        }

        fn empty_now(&self) -> bool {
            self.text.is_none() && self.extras.is_empty()
        }
    }

    impl System for Fake {
        fn open(&mut self) -> Result<(), PlatformError> {
            self.open_calls += 1;
            if self.busy_for > 0 {
                self.busy_for -= 1;
                return Err(PlatformError::failed("busy"));
            }
            assert!(!self.opened, "opened twice");
            self.opened = true;
            Ok(())
        }
        fn close(&mut self) {
            assert!(self.opened, "closed while not open");
            self.opened = false;
            self.close_calls += 1;
        }
        fn empty(&mut self) -> Result<(), PlatformError> {
            assert!(self.opened);
            if self.fail_empty {
                return Err(PlatformError::failed("cannot empty"));
            }
            self.text = None;
            self.extras.clear();
            self.empties += 1;
            self.sequence += 1;
            Ok(())
        }
        fn set_extra(&mut self, extra: Extra, value: u32) -> Result<(), PlatformError> {
            assert!(self.opened);
            if self.fail_extra == Some(extra) {
                return Err(PlatformError::failed("refused"));
            }
            self.extras.push((extra, value));
            self.sequence += 1;
            Ok(())
        }
        fn set_text(&mut self, units: &[u16]) -> Result<(), PlatformError> {
            assert!(self.opened);
            if self.fail_text {
                return Err(PlatformError::failed("refused"));
            }
            assert_eq!(units.last(), Some(&0), "NUL terminated");
            self.text = Some(String::from_utf16_lossy(&units[..units.len() - 1]));
            self.sequence += 1;
            Ok(())
        }
        fn sequence(&mut self) -> u32 {
            if self.sequence_unknown {
                0
            } else {
                self.sequence
            }
        }
        fn sleep(&mut self, ms: u64) {
            self.sleeps.push(ms);
        }
    }

    fn copy(fake: &mut Fake, ours: &mut Option<u32>, text: &str, sensitive: bool) {
        copy_into(fake, ours, text, sensitive).expect("copied");
    }

    #[test]
    fn an_ordinary_copy_sets_the_text_only() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, "hello", false);
        assert_eq!(fake.text.as_deref(), Some("hello"));
        assert!(fake.extras.is_empty());
        assert!(!fake.opened);
        assert_eq!(fake.open_calls, fake.close_calls);
    }

    #[test]
    fn a_sensitive_copy_sets_the_three_formats_with_zero_and_then_the_text() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, SECRET, true);
        assert_eq!(fake.text.as_deref(), Some(SECRET));
        assert_eq!(
            fake.extras,
            [
                (Extra::ExcludeFromMonitor, 0),
                (Extra::CanIncludeInHistory, 0),
                (Extra::CanUploadToCloud, 0)
            ]
        );
        assert_eq!(
            Extra::ALL.map(Extra::name),
            [
                "ExcludeClipboardContentFromMonitorProcessing",
                "CanIncludeInClipboardHistory",
                "CanUploadToCloudClipboard"
            ]
        );
    }

    #[test]
    fn a_copy_replaces_what_was_there() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.user_copies("old");
        copy(&mut fake, &mut ours, "new", false);
        assert_eq!(fake.text.as_deref(), Some("new"));
        assert_eq!(fake.empties, 1);
    }

    #[test]
    fn busy_then_free_within_the_limit_succeeds_after_the_pauses() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.busy_for = BUSY_ATTEMPTS - 1;
        copy(&mut fake, &mut ours, "x", false);
        assert_eq!(fake.open_calls, BUSY_ATTEMPTS);
        assert_eq!(
            fake.sleeps,
            vec![BUSY_PAUSE_MS; (BUSY_ATTEMPTS - 1) as usize]
        );
        assert_eq!(fake.text.as_deref(), Some("x"));
    }

    #[test]
    fn busy_past_the_limit_fails_writes_nothing_and_leaves_nothing_open() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.busy_for = u32::MAX;
        fake.user_copies("theirs");
        let error = copy_into(&mut fake, &mut ours, SECRET, true).expect_err("busy");
        assert_eq!(error.kind, PlatformErrorKind::Failed);
        assert_eq!(fake.open_calls, BUSY_ATTEMPTS);
        assert_eq!(fake.sleeps.len(), (BUSY_ATTEMPTS - 1) as usize);
        assert_eq!(fake.text.as_deref(), Some("theirs"), "untouched");
        assert_eq!(fake.empties, 0);
        assert!(!fake.opened);
        assert_eq!(ours, None);
    }

    #[test]
    fn a_failure_while_writing_closes_empties_again_and_reports() {
        for sensitive in [false, true] {
            let (mut fake, mut ours) = (Fake::default(), None);
            fake.fail_text = true;
            let error = copy_into(&mut fake, &mut ours, SECRET, sensitive).expect_err("refused");
            assert_eq!(error.kind, PlatformErrorKind::Failed);
            assert!(!fake.opened);
            assert_eq!(fake.open_calls, fake.close_calls);
            assert!(fake.empty_now(), "no half-written clipboard");
            assert_eq!(ours, None);
        }
    }

    #[test]
    fn a_failing_extra_format_means_the_text_is_never_written() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.fail_extra = Some(Extra::CanUploadToCloud);
        let error = copy_into(&mut fake, &mut ours, SECRET, true).expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::Failed);
        assert!(fake.empty_now());
        assert!(!fake.opened);
        assert_eq!(ours, None);
    }

    #[test]
    fn a_failing_empty_closes_and_keeps_what_was_remembered() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, "first", false);
        let remembered = ours;
        assert!(remembered.is_some());
        fake.fail_empty = true;
        copy_into(&mut fake, &mut ours, "second", false).expect_err("refused");
        assert!(!fake.opened);
        assert_eq!(fake.text.as_deref(), Some("first"));
        assert_eq!(ours, remembered);
    }

    #[test]
    fn clear_empties_when_the_number_is_unchanged_and_then_forgets() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, SECRET, true);
        clear_with(&mut fake, &mut ours);
        assert!(fake.empty_now());
        assert_eq!(ours, None);
        assert!(!fake.opened);
        // twice: nothing remembered, nothing done
        let (opens, empties) = (fake.open_calls, fake.empties);
        clear_with(&mut fake, &mut ours);
        assert_eq!((fake.open_calls, fake.empties), (opens, empties));
    }

    #[test]
    fn clear_after_someone_else_changed_the_clipboard_does_nothing() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, SECRET, true);
        fake.user_copies("mine");
        clear_with(&mut fake, &mut ours);
        assert_eq!(fake.text.as_deref(), Some("mine"));
        assert_eq!(ours, None, "nothing is remembered after that");
        assert!(!fake.opened);
        clear_with(&mut fake, &mut ours);
        assert_eq!(fake.text.as_deref(), Some("mine"));
    }

    #[test]
    fn clear_with_nothing_remembered_does_not_even_open_the_clipboard() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.user_copies("mine");
        clear_with(&mut fake, &mut ours);
        assert_eq!(fake.open_calls, 0);
        assert_eq!(fake.text.as_deref(), Some("mine"));
    }

    #[test]
    fn clear_while_busy_retries_then_gives_up_silently_and_can_work_later() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, "x", true);
        fake.busy_for = 3;
        clear_with(&mut fake, &mut ours);
        assert!(fake.empty_now(), "free within the limit");
        assert_eq!(fake.sleeps.len(), 3);

        copy(&mut fake, &mut ours, "y", true);
        fake.busy_for = u32::MAX;
        clear_with(&mut fake, &mut ours);
        assert_eq!(fake.text.as_deref(), Some("y"), "still there");
        assert!(ours.is_some(), "still remembered");
        fake.busy_for = 0;
        clear_with(&mut fake, &mut ours);
        assert!(fake.empty_now());
        assert_eq!(ours, None);
    }

    #[test]
    fn clear_that_cannot_empty_keeps_remembering_and_closes() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, "x", false);
        fake.fail_empty = true;
        clear_with(&mut fake, &mut ours);
        assert!(ours.is_some());
        assert!(!fake.opened);
        fake.fail_empty = false;
        clear_with(&mut fake, &mut ours);
        assert!(fake.empty_now());
    }

    #[test]
    fn an_unknown_sequence_number_remembers_nothing() {
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.sequence_unknown = true;
        copy(&mut fake, &mut ours, "x", false);
        assert_eq!(ours, None);
        clear_with(&mut fake, &mut ours);
        assert_eq!(fake.text.as_deref(), Some("x"));
    }

    #[test]
    fn a_second_copy_remembers_the_new_number() {
        let (mut fake, mut ours) = (Fake::default(), None);
        copy(&mut fake, &mut ours, "a", false);
        let first = ours;
        copy(&mut fake, &mut ours, "b", false);
        assert_ne!(ours, first);
        clear_with(&mut fake, &mut ours);
        assert!(fake.empty_now());
    }

    #[test]
    fn errors_never_carry_the_text() {
        type Setup = Box<dyn Fn(&mut Fake)>;
        let cases: Vec<Setup> = vec![
            Box::new(|f| f.busy_for = u32::MAX),
            Box::new(|f| f.fail_empty = true),
            Box::new(|f| f.fail_text = true),
            Box::new(|f| f.fail_extra = Some(Extra::ExcludeFromMonitor)),
        ];
        for setup in cases {
            let (mut fake, mut ours) = (Fake::default(), None);
            setup(&mut fake);
            let error = copy_into(&mut fake, &mut ours, SECRET, true).expect_err("refused");
            assert!(!error.detail.contains("hunter"), "{error}");
        }
    }

    #[test]
    fn utf16_has_a_nul_terminator() {
        assert_eq!(utf16_for_clipboard("ab").0, [0x61, 0x62, 0]);
        assert_eq!(utf16_for_clipboard("\u{e0}\u{20ac}").0, [0xE0, 0x20AC, 0]);
        assert_eq!(utf16_for_clipboard("\u{1F600}").0, [0xD83D, 0xDE00, 0]);
    }

    #[test]
    fn empty_text_is_a_copy_of_the_empty_string_that_replaces_the_content() {
        assert_eq!(utf16_for_clipboard("").0, [0]);
        let (mut fake, mut ours) = (Fake::default(), None);
        fake.user_copies("old secret");
        copy(&mut fake, &mut ours, "", true);
        assert_eq!(fake.text.as_deref(), Some(""));
        assert!(ours.is_some());
    }

    #[test]
    fn the_constants_are_the_documented_ones() {
        assert_eq!(BUSY_ATTEMPTS, 10);
        assert_eq!(BUSY_PAUSE_MS, 20);
    }

    #[test]
    fn a_global_block_holds_a_copy_and_is_freed_when_not_handed_over() {
        // heap memory only: the clipboard is not involved
        let units: Vec<u16> = "ab".encode_utf16().chain([0]).collect();
        let block = Global::from_slice(&units).expect("allocated");
        // SAFETY: the block is valid and ours; read back inside a lock, then unlocked.
        unsafe {
            let at = GlobalLock(block.0).cast::<u16>();
            assert!(!at.is_null());
            assert_eq!(std::slice::from_raw_parts(at, 3), [0x61, 0x62, 0]);
            let _ = GlobalUnlock(block.0);
        }
        drop(block); // wiped and freed by Drop
    }
}
