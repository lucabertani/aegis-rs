//! Auto-type: keyboard events that carry the characters, into the program the shortcut remembered.
//!
//! - The text travels as Unicode inside the events, not as key codes: the keyboard layout does not
//!   matter. Each character is a key down plus a key up; nothing is pressed after the value.
//! - The rules (wait for the modifiers to be released and for the target to be in front, look again
//!   before every character) are those of [`crate::typing`], shared with Windows.
//! - The target is a **program**, not one of its windows: macOS tells which window has the keyboard
//!   only to programs with a wider permission than the one needed here.
//! - macOS lets a program send keys only if the user allowed it, in System Settings > Privacy &
//!   Security > System & App Protection Override (Q15 of `PLAN-MACOS.md`), for every program or
//!   only for some. It is checked for the target before the first character, and without it nothing
//!   is typed. `CGPreflightPostEventAccess` would not do: it keeps its first answer for as long as
//!   the process lives, so a permission given while Aegis is open was seen only after a restart.
//! - macOS is not asked to show its own request (`CGRequestPostEventAccess`): it does not put Aegis
//!   in that list, where the user has to add it with the + button. The app explains it, and
//!   [`MacAutoType::open_permission_settings`] opens the page.
//! - The text is a secret: it is never logged nor put in an error, and the buffer built from it is
//!   overwritten. The copy macOS makes inside an event is out of reach.

use std::ffi::{c_ulong, c_void};
use std::ptr::NonNull;
use std::time::Duration;

use objc2::rc::autoreleasepool;
use objc2_app_kit::{NSRunningApplication, NSWorkspace};
use objc2_foundation::{NSDictionary, NSString, NSURL};

use super::hotkey::ForegroundMemory;
use crate::typing::{Key, System, type_into};
use crate::wipe::Wiped;
use crate::{AutoType, PlatformError};

// ---- Core Graphics ---------------------------------------------------------------------------

/// `kCGEventSourceStatePrivate`: the events do not mix with the keys the user holds.
const PRIVATE_STATE: i32 = -1;
/// `kCGEventSourceStateHIDSystemState`: the keys that are really down.
const HARDWARE_STATE: i32 = 1;
/// `kCGSessionEventTap`: the events enter the login session of the user.
const SESSION: u32 = 1;
/// `kCGEventFlagMaskShift`, `…Control`, `…Alternate` and `…Command`. Caps Lock does not matter: the
/// characters are sent as they are.
const MODIFIERS: u64 = 0x2_0000 | 0x4_0000 | 0x8_0000 | 0x10_0000;

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGEventSourceCreate(state: i32) -> *mut c_void;
    fn CGEventSourceFlagsState(state: i32) -> u64;
    fn CGEventCreateKeyboardEvent(source: *mut c_void, key: u16, down: bool) -> *mut c_void;
    fn CGEventKeyboardSetUnicodeString(event: *mut c_void, length: c_ulong, text: *const u16);
    fn CGEventSetFlags(event: *mut c_void, flags: u64);
    fn CGEventPost(tap: u32, event: *mut c_void);
}

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    /// The programs the question is about: the identifier of one, or the constant below for all.
    /// Since macOS 27.3, which is the oldest Aegis runs on.
    static kAXTrustedCheckOptionTargetBundleIdentifier: &'static NSString;
    static kAXTrustedCheckTargetAllApplications: &'static NSString;

    fn AXIsProcessTrustedWithOptions(options: *const NSDictionary<NSString, NSString>) -> u8;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: *const c_void);
}

/// An object of Core Graphics that is ours, released on drop.
struct Owned(NonNull<c_void>);

impl Owned {
    fn new(object: *mut c_void) -> Result<Self, PlatformError> {
        NonNull::new(object)
            .map(Self)
            .ok_or_else(|| PlatformError::failed("macOS did not make the keyboard event"))
    }

    fn get(&self) -> *mut c_void {
        self.0.as_ptr()
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the object came from a "Create" function, so this reference is ours; it is given
        // back once, here.
        unsafe { CFRelease(self.0.as_ptr()) };
    }
}

/// The page of System Settings with the permission to type. Measured on macOS 27.3: the page still
/// answers to the name it had before, Accessibility.
const PERMISSION_PAGE: &str =
    "x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?Privacy_Accessibility";

// ---- the service -----------------------------------------------------------------------------

/// Types into the program remembered by the global shortcut. See the [module
/// documentation](self).
#[derive(Debug)]
pub struct MacAutoType {
    target: ForegroundMemory,
}

impl MacAutoType {
    /// An auto-typer that aims at the program held by `target` (see
    /// [`MacHotkey::foreground_memory`](super::MacHotkey::foreground_memory)), read anew at every
    /// call of [`type_text`](AutoType::type_text).
    pub fn new(target: ForegroundMemory) -> Self {
        Self { target }
    }
}

impl AutoType for MacAutoType {
    fn type_text(&mut self, text: &str) -> Result<(), PlatformError> {
        let target = self.target.get().and_then(|pid| isize::try_from(pid).ok());
        type_into(&mut RealSystem, target, text)
    }

    fn open_permission_settings(&mut self) -> Result<(), PlatformError> {
        autoreleasepool(|_| {
            let opened = NSURL::URLWithString(&NSString::from_str(PERMISSION_PAGE))
                .is_some_and(|page| NSWorkspace::sharedWorkspace().openURL(&page));
            opened
                .then_some(())
                .ok_or_else(|| PlatformError::failed("macOS did not open System Settings"))
        })
    }
}

/// The characters of `keys`, one for each key down.
fn units(keys: &[Key]) -> Wiped<u16> {
    let mut units = Vec::with_capacity(keys.len());
    units.extend(keys.iter().filter(|key| !key.up).map(|key| key.unit));
    Wiped(units)
}

/// A key down or up that carries `units`, with no modifier.
fn event(source: &Owned, units: &Wiped<u16>, down: bool) -> Result<Owned, PlatformError> {
    // SAFETY: `source` is a live event source; the key code is not used, as the text replaces what
    // it would give. A null result is handled.
    let event = Owned::new(unsafe { CGEventCreateKeyboardEvent(source.get(), 0, down) })?;
    let length = c_ulong::try_from(units.0.len())
        .map_err(|_| PlatformError::failed("the character is too long"))?;
    // SAFETY: the event is live; the pointer is valid for `length` units, which are copied.
    unsafe { CGEventKeyboardSetUnicodeString(event.get(), length, units.0.as_ptr()) };
    // SAFETY: the event is live.
    unsafe { CGEventSetFlags(event.get(), 0) };
    Ok(event)
}

/// The running program with this process, if there is one.
fn is_running(target: isize) -> bool {
    i32::try_from(target).is_ok_and(|pid| {
        autoreleasepool(|_| {
            NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                .is_some_and(|program| !program.isTerminated())
        })
    })
}

/// Whether the user allows Aegis to act on the program with this identifier, or on every program
/// when there is none. Asked anew every time: the permission can change while Aegis is open. It
/// shows nothing to the user.
fn allowed_for(bundle: Option<&NSString>) -> bool {
    // SAFETY: two constants of the framework, strings that live as long as the process.
    let (key, every) = unsafe {
        (
            kAXTrustedCheckOptionTargetBundleIdentifier,
            kAXTrustedCheckTargetAllApplications,
        )
    };
    let options = NSDictionary::from_slices(&[key], &[bundle.unwrap_or(every)]);
    // SAFETY: an `NSDictionary` is a `CFDictionary`; it holds the types the function documents and
    // lives until it returns. The answer is a `Boolean`, one byte.
    unsafe { AXIsProcessTrustedWithOptions(&*options) != 0 }
}

struct RealSystem;

impl System for RealSystem {
    fn modifiers_held(&mut self) -> bool {
        // SAFETY: takes only an integer.
        let flags = unsafe { CGEventSourceFlagsState(HARDWARE_STATE) };
        flags & MODIFIERS != 0
    }

    fn target_exists(&mut self, target: isize) -> bool {
        is_running(target)
    }

    fn foreground(&mut self) -> isize {
        autoreleasepool(|_| {
            NSWorkspace::sharedWorkspace()
                .frontmostApplication()
                .and_then(|program| isize::try_from(program.processIdentifier()).ok())
                .unwrap_or(0)
        })
    }

    fn check_allowed(&mut self, target: isize) -> Result<(), PlatformError> {
        let allowed = autoreleasepool(|_| {
            let bundle = i32::try_from(target)
                .ok()
                .and_then(NSRunningApplication::runningApplicationWithProcessIdentifier)
                .and_then(|program| program.bundleIdentifier());
            allowed_for(bundle.as_deref())
        });
        allowed.then_some(()).ok_or_else(|| {
            PlatformError::permission_needed("macOS does not allow Aegis to type into this program")
        })
    }

    fn send(&mut self, keys: &[Key]) -> Result<(), PlatformError> {
        let units = units(keys);
        // SAFETY: takes only an integer; a null result is handled.
        let source = Owned::new(unsafe { CGEventSourceCreate(PRIVATE_STATE) })?;
        // both made before the first is sent, so that a key is never left down
        let events = [
            event(&source, &units, true)?,
            event(&source, &units, false)?,
        ];
        for event in &events {
            // SAFETY: the event is live and the call does not keep it.
            unsafe { CGEventPost(SESSION, event.get()) };
        }
        Ok(())
    }

    fn sleep(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PlatformErrorKind;
    use crate::typing::keys_for;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventKeyboardGetUnicodeString(
            event: *mut c_void,
            most: c_ulong,
            length: *mut c_ulong,
            text: *mut u16,
        );
        fn CGEventGetFlags(event: *mut c_void) -> u64;
    }

    /// What an event made here carries. The event is never sent.
    fn carried(text: &str, down: bool) -> (String, u64) {
        // SAFETY: takes only an integer.
        let source = Owned::new(unsafe { CGEventSourceCreate(PRIVATE_STATE) }).unwrap();
        let event = event(&source, &units(&keys_for(text).0), down).unwrap();
        let mut buffer = [0_u16; 8];
        let mut length = 0;
        // SAFETY: the event is live, the buffer has room for 8 units and `length` is a valid place.
        unsafe {
            CGEventKeyboardGetUnicodeString(event.get(), 8, &mut length, buffer.as_mut_ptr())
        };
        let length = usize::try_from(length).unwrap();
        // SAFETY: the event is live.
        let flags = unsafe { CGEventGetFlags(event.get()) };
        (String::from_utf16(&buffer[..length]).unwrap(), flags)
    }

    #[test]
    fn an_event_carries_the_character_and_no_modifier() {
        for text in ["a", "A", "\u{e8}", "\u{20ac}", "\u{1F600}", "@", "\t"] {
            for down in [true, false] {
                let (read, flags) = carried(text, down);
                assert_eq!(read, text);
                assert_eq!(flags & MODIFIERS, 0, "{text:?}");
            }
        }
    }

    #[test]
    fn a_character_of_two_units_is_one_text() {
        assert_eq!(units(&keys_for("\u{1F600}").0).0, [0xD83D, 0xDE00]);
        assert_eq!(units(&keys_for("x").0).0, [u16::from(b'x')]);
    }

    #[test]
    fn without_a_target_nothing_is_typed() {
        // neither gets as far as the permission, so macOS is asked nothing
        let mut nowhere = MacAutoType::new(ForegroundMemory::default());
        let error = nowhere.type_text("x").unwrap_err();
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
        let error =
            type_into(&mut RealSystem, Some(isize::from(i16::MAX) * 1000), "x").unwrap_err();
        assert_eq!(error.kind, PlatformErrorKind::NoTarget);
    }

    #[test]
    fn the_permission_is_asked_for_one_program_or_for_all() {
        // what the answer is depends on the Mac; being allowed everywhere covers each program
        let everywhere = allowed_for(None);
        let one = allowed_for(Some(&NSString::from_str("com.apple.TextEdit")));
        assert!(one || !everywhere);
    }

    #[test]
    fn the_page_of_the_permission_is_an_address_of_system_settings() {
        // only read, never opened
        let page = NSURL::URLWithString(&NSString::from_str(PERMISSION_PAGE)).unwrap();
        assert_eq!(
            page.scheme().unwrap().to_string(),
            "x-apple.systempreferences"
        );
    }

    #[test]
    fn the_program_in_front_is_a_running_one() {
        let front = RealSystem.foreground();
        assert!(front == 0 || is_running(front), "{front}");
        assert!(!is_running(0));
    }
}
