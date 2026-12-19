//! The global shortcut (M2.3 of `PLAN-MACOS.md`): `RegisterEventHotKey` of Carbon, the one way to
//! have a system-wide combination without asking the user for a permission.
//!
//! - Carbon is for the main thread. [`GlobalHotkey::register`] must say at once whether the
//!   combination is taken, so it asks there and waits ([`ask_main_thread`]); the rest waits for
//!   nothing.
//! - A replacement registers the new combination first and lets go of the old one only after that
//!   worked, so a failure leaves the old shortcut registered and working.
//! - **Taken** is what macOS can tell: a combination another program asked for alone
//!   (`kEventHotKeyExclusive`, as Aegis does), or one of the shortcuts of the system that are
//!   turned on in its settings. The system registers most of the latter without a word and then
//!   keeps the key for itself, so they are looked up first. A program that registered the same
//!   combination without asking for it alone cannot be seen: the press comes to Aegis, whichever
//!   of the two was first, and no longer goes to that program (tried on macOS 27.3).
//! - Carbon wants the key as a place on the keyboard, the settings have the letter written on it:
//!   the place is looked up in the current layout, so that `⌃⇧Z` is the key with the Z on a German
//!   keyboard too.
//! - When the shortcut is pressed the program in front is remembered (see [`ForegroundMemory`])
//!   before the handler is called, with its name as the title: the title of its window needs a
//!   permission Aegis does not ask for.

use std::cell::RefCell;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_app_kit::{NSRunningApplication, NSWorkspace};
use objc2_foundation::{NSArray, NSData, NSDictionary, NSNumber, NSString};

use super::mainthread::{ask_main_thread, on_main_thread};
use crate::{GlobalHotkey, Hotkey, HotkeyHandler, HotkeyKey, HotkeyModifiers, PlatformError};

/// How long a registration waits for the main thread. It comes to it at once, except at the
/// start, when the window is still on its way.
const ANSWER_LIMIT: Duration = Duration::from_secs(10);

// ---- Carbon ----------------------------------------------------------------------------------

type OsStatus = i32;
type EventTarget = *mut c_void;
type EventRef = *mut c_void;
type HotKeyRef = *mut c_void;
type HandlerFn = unsafe extern "C" fn(*mut c_void, EventRef, *mut c_void) -> OsStatus;

/// `EventHotKeyID`: what a press brings back.
#[repr(C)]
#[derive(Clone, Copy)]
struct HotKeyId {
    signature: u32,
    id: u32,
}

/// `EventTypeSpec`.
#[repr(C)]
struct EventType {
    class: u32,
    kind: u32,
}

const NO_ERR: OsStatus = 0;
const EVENT_NOT_HANDLED: OsStatus = -9874;
const HOT_KEY_EXISTS: OsStatus = -9878;
const EXCLUSIVE: u32 = 1;
const CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
const HOT_KEY_PRESSED: u32 = 5;
const PARAM_DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");
const TYPE_HOT_KEY_ID: u32 = u32::from_be_bytes(*b"hkid");
const SIGNATURE: u32 = u32::from_be_bytes(*b"aegs");

const COMMAND: u32 = 0x0100;
const SHIFT: u32 = 0x0200;
const OPTION: u32 = 0x0800;
const CONTROL: u32 = 0x1000;
/// The `fn` key. Keys such as the arrows and F1 always carry it.
const FUNCTION: u32 = 0x2_0000;

/// `kUCKeyActionDisplay`: the character on the key, nothing is typed.
const ACTION_DISPLAY: u16 = 3;
/// `kUCKeyTranslateNoDeadKeysMask`.
const NO_DEAD_KEYS: u32 = 1;

#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn RegisterEventHotKey(
        code: u32,
        modifiers: u32,
        id: HotKeyId,
        target: EventTarget,
        options: u32,
        reference: *mut HotKeyRef,
    ) -> OsStatus;
    fn UnregisterEventHotKey(reference: HotKeyRef) -> OsStatus;
    fn GetEventDispatcherTarget() -> EventTarget;
    fn InstallEventHandler(
        target: EventTarget,
        handler: HandlerFn,
        count: usize,
        types: *const EventType,
        context: *mut c_void,
        reference: *mut *mut c_void,
    ) -> OsStatus;
    fn GetEventParameter(
        event: EventRef,
        name: u32,
        wanted: u32,
        actual: *mut u32,
        size: usize,
        actual_size: *mut usize,
        data: *mut c_void,
    ) -> OsStatus;
    fn CopySymbolicHotKeys(list: *mut *mut NSArray<NSDictionary<NSString>>) -> OsStatus;
    static kTISPropertyUnicodeKeyLayoutData: *const c_void;
    fn TISCopyCurrentASCIICapableKeyboardLayoutInputSource() -> *mut c_void;
    fn TISGetInputSourceProperty(source: *mut c_void, key: *const c_void) -> *mut c_void;
    fn LMGetKbdType() -> u8;
    fn UCKeyTranslate(
        layout: *const c_void,
        code: u16,
        action: u16,
        modifiers: u32,
        keyboard: u32,
        options: u32,
        dead_keys: *mut u32,
        capacity: usize,
        length: *mut usize,
        text: *mut u16,
    ) -> OsStatus;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(object: *const c_void);
}

// ---- the program in front --------------------------------------------------------------------

/// The program that was in front when the shortcut was last pressed, kept by [`MacHotkey`] and
/// shared with whoever needs it later (auto-type, into the program that had the keyboard before
/// the popup took it). Cheap to clone; all clones see the same value.
///
/// The program may be gone by the time it is used: whoever uses it must check.
#[derive(Debug, Clone, Default)]
pub struct ForegroundMemory(Arc<AtomicI32>);

impl ForegroundMemory {
    /// The process of the remembered program, or `None` when the shortcut was not pressed yet or
    /// nothing was in front at that moment.
    pub fn get(&self) -> Option<i32> {
        match self.0.load(Ordering::Acquire) {
            0 => None,
            pid => Some(pid),
        }
    }

    /// Remembers the program that is in front now, as the shortcut does when pressed (Aegis itself
    /// is not remembered; the previous value stays). Returns the name of the remembered program.
    /// Lets a program or a manual test set the target without the shortcut.
    pub fn capture_current(&self) -> Option<String> {
        let front = NSWorkspace::sharedWorkspace()
            .frontmostApplication()
            .map_or(0, |program| program.processIdentifier());
        let ours = u32::try_from(front).is_ok_and(|pid| pid == std::process::id());
        let kept = memory_after(front, ours, self.0.load(Ordering::Acquire));
        self.0.store(kept, Ordering::Release);
        if kept <= 0 {
            return None;
        }
        NSRunningApplication::runningApplicationWithProcessIdentifier(kept)
            .and_then(|program| program.localizedName())
            .map(|name| name.to_string())
            .filter(|name| !name.is_empty())
    }
}

/// What the memory holds after a capture: the program in front, unless it is Aegis (the popup, the
/// main window), in which case the previous value stays. A program without a process (-1) is none.
fn memory_after(front: i32, front_is_ours: bool, remembered: i32) -> i32 {
    if front_is_ours {
        remembered
    } else {
        front.max(0)
    }
}

// ---- the service -----------------------------------------------------------------------------

/// What a press needs, shared by the service and the main thread.
struct Shared {
    handler: Mutex<HotkeyHandler>,
    foreground: ForegroundMemory,
}

impl Shared {
    fn pressed(&self) {
        let title = self.foreground.capture_current();
        let handler = self.handler.lock().unwrap_or_else(PoisonError::into_inner);
        handler(title);
    }
}

/// The global shortcut of macOS. See the [module documentation](self).
pub struct MacHotkey {
    shared: Arc<Shared>,
}

impl MacHotkey {
    /// The shortcut; nothing is registered until [`GlobalHotkey::register`] is called. `handler`
    /// is called, on the main thread, at every press.
    ///
    /// # Errors
    ///
    /// None here.
    pub fn new(handler: HotkeyHandler) -> Result<Self, PlatformError> {
        Ok(Self {
            shared: Arc::new(Shared {
                handler: Mutex::new(handler),
                foreground: ForegroundMemory::default(),
            }),
        })
    }

    /// The program that was in front at the last press of the shortcut; see [`ForegroundMemory`].
    /// The returned value stays connected to this object.
    pub fn foreground_memory(&self) -> ForegroundMemory {
        self.shared.foreground.clone()
    }
}

impl GlobalHotkey for MacHotkey {
    fn register(&mut self, hotkey: Hotkey) -> Result<(), PlatformError> {
        let shared = Arc::clone(&self.shared);
        ask_main_thread(ANSWER_LIMIT, move |main_thread| {
            replace(&shared, hotkey, main_thread)
        })
        .unwrap_or_else(|| {
            Err(PlatformError::failed(
                "the main thread did not answer in time",
            ))
        })
    }

    fn unregister(&mut self) {
        let shared = Arc::clone(&self.shared);
        if MainThreadMarker::new().is_some() {
            release(&shared);
        } else {
            on_main_thread(move |_| release(&shared));
        }
    }
}

impl Drop for MacHotkey {
    fn drop(&mut self) {
        self.unregister();
    }
}

// ---- on the main thread ----------------------------------------------------------------------

/// A combination that is registered.
struct Registered {
    shared: Arc<Shared>,
    hotkey: Hotkey,
    place: Place,
    id: u32,
    /// Null only in the tests, where nothing is registered.
    reference: HotKeyRef,
}

impl Drop for Registered {
    fn drop(&mut self) {
        if !self.reference.is_null() {
            // SAFETY: the reference of a registration that worked, let go once, on the main thread
            // as the list it was in. Failing means it is already gone, which is what we want.
            let _ = unsafe { UnregisterEventHotKey(self.reference) };
        }
    }
}

/// A combination as Carbon has it: the place of the key and the flags of the modifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    code: u16,
    modifiers: u32,
}

thread_local! {
    /// The combinations registered by this process, one at most for each service. Used only on
    /// the main thread.
    static REGISTERED: RefCell<Vec<Registered>> = const { RefCell::new(Vec::new()) };
    /// Whether the function that receives the presses is in place; it stays.
    static LISTENING: RefCell<bool> = const { RefCell::new(false) };
}

/// Registers `hotkey` and only then lets go of the previous one.
fn replace(
    shared: &Arc<Shared>,
    hotkey: Hotkey,
    main_thread: MainThreadMarker,
) -> Result<(), PlatformError> {
    let current = REGISTERED.with_borrow(|all| {
        all.iter()
            .find(|one| Arc::ptr_eq(&one.shared, shared))
            .map(|one| (one.hotkey, one.place))
    });
    if current.is_some_and(|(registered, _)| registered == hotkey) {
        return Ok(());
    }
    let place = Place {
        code: key_code(hotkey.key, &Layout::current(main_thread))?,
        modifiers: modifier_flags(hotkey.modifiers),
    };
    if current.is_some_and(|(_, registered)| registered == place) {
        // the same key under another name (the layout changed in the meantime)
        REGISTERED.with_borrow_mut(|all| {
            for one in all
                .iter_mut()
                .filter(|one| Arc::ptr_eq(&one.shared, shared))
            {
                one.hotkey = hotkey;
            }
        });
        return Ok(());
    }
    if is_taken_by_the_system(place, &system_shortcuts()) {
        return Err(PlatformError::already_in_use(
            "the combination is a shortcut of macOS",
        ));
    }
    listen()?;

    static NEXT_ID: AtomicU32 = AtomicU32::new(1);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut reference: HotKeyRef = ptr::null_mut();
    // SAFETY: on the main thread; plain values, the target of the process and a valid place for
    // the result.
    let status = unsafe {
        RegisterEventHotKey(
            u32::from(place.code),
            place.modifiers,
            HotKeyId {
                signature: SIGNATURE,
                id,
            },
            GetEventDispatcherTarget(),
            EXCLUSIVE,
            &raw mut reference,
        )
    };
    match status {
        NO_ERR if !reference.is_null() => {}
        HOT_KEY_EXISTS => {
            return Err(PlatformError::already_in_use(format!(
                "the combination is taken (error {status})"
            )));
        }
        _ => {
            return Err(PlatformError::failed(format!(
                "macOS refused the combination (error {status})"
            )));
        }
    }
    release(shared);
    REGISTERED.with_borrow_mut(|all| {
        all.push(Registered {
            shared: Arc::clone(shared),
            hotkey,
            place,
            id,
            reference,
        });
    });
    Ok(())
}

/// Lets go of the combination of `shared`, if it has one.
fn release(shared: &Arc<Shared>) {
    // dropped outside the borrow
    let gone: Vec<Registered> = REGISTERED.with_borrow_mut(|all| {
        all.extract_if(.., |one| Arc::ptr_eq(&one.shared, shared))
            .collect()
    });
    drop(gone);
}

/// Puts in place the function that receives the presses, once.
fn listen() -> Result<(), PlatformError> {
    if LISTENING.with_borrow(|listening| *listening) {
        return Ok(());
    }
    let pressed = EventType {
        class: CLASS_KEYBOARD,
        kind: HOT_KEY_PRESSED,
    };
    // SAFETY: on the main thread; `on_event` has the type Carbon asks for and no context, and the
    // list of one type is copied. The handler stays for the life of the process, so its reference
    // is not wanted.
    let status = unsafe {
        InstallEventHandler(
            GetEventDispatcherTarget(),
            on_event,
            1,
            &raw const pressed,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if status != NO_ERR {
        return Err(PlatformError::failed(format!(
            "macOS does not tell the presses (error {status})"
        )));
    }
    LISTENING.with_borrow_mut(|listening| *listening = true);
    Ok(())
}

/// Receives the presses from Carbon.
unsafe extern "C" fn on_event(
    _next: *mut c_void,
    event: EventRef,
    _context: *mut c_void,
) -> OsStatus {
    let mut id = HotKeyId {
        signature: 0,
        id: 0,
    };
    // SAFETY: `event` is alive during the call; `id` is a valid place of the size given, and the
    // type asked for is the one of `EventHotKeyID`.
    let status = unsafe {
        GetEventParameter(
            event,
            PARAM_DIRECT_OBJECT,
            TYPE_HOT_KEY_ID,
            ptr::null_mut(),
            size_of::<HotKeyId>(),
            ptr::null_mut(),
            (&raw mut id).cast(),
        )
    };
    if status != NO_ERR || id.signature != SIGNATURE {
        return EVENT_NOT_HANDLED;
    }
    // a panic cannot cross into Carbon
    match std::panic::catch_unwind(|| pressed(id.id)) {
        Ok(false) => EVENT_NOT_HANDLED,
        Ok(true) | Err(_) => NO_ERR,
    }
}

/// Hands the press of the registration `id` to its service. False when there is none (any more).
fn pressed(id: u32) -> bool {
    let shared = REGISTERED.with_borrow(|all| {
        all.iter()
            .find(|one| one.id == id)
            .map(|one| Arc::clone(&one.shared))
    });
    // called outside the borrow
    shared.map(|shared| shared.pressed()).is_some()
}

// ---- the shortcuts of the system -------------------------------------------------------------

/// The shortcuts of macOS that are turned on; none when the system does not say.
fn system_shortcuts() -> Vec<Place> {
    let mut list = ptr::null_mut();
    // SAFETY: a valid place for the result, an array the caller owns (toll-free bridged) of
    // dictionaries with strings as keys.
    let list = unsafe {
        if CopySymbolicHotKeys(&raw mut list) != NO_ERR {
            return Vec::new();
        }
        Retained::from_raw(list)
    };
    let Some(list) = list else {
        return Vec::new();
    };
    (0..list.count())
        .filter_map(|at| {
            let shortcut = list.objectAtIndex(at);
            let number = |key: &str| {
                shortcut
                    .objectForKey(&NSString::from_str(key))
                    .and_then(|value| value.downcast::<NSNumber>().ok())
                    .map(|value| value.as_i64())
            };
            if number("kHISymbolicHotKeyEnabled") != Some(1) {
                return None;
            }
            Some(Place {
                // 65535 stands for no key
                code: u16::try_from(number("kHISymbolicHotKeyCode")?)
                    .ok()
                    .filter(|&code| code != u16::MAX)?,
                modifiers: u32::try_from(number("kHISymbolicHotKeyModifiers")?).ok()?,
            })
        })
        .collect()
}

/// Whether `place` is one of `shortcuts`. The flag of the `fn` key counts only for the keys that
/// can be pressed without it: the others always have it there, and never in a [`Hotkey`].
fn is_taken_by_the_system(place: Place, shortcuts: &[Place]) -> bool {
    let mut flags = COMMAND | SHIFT | OPTION | CONTROL;
    if !is_function_key(place.code) {
        flags |= FUNCTION;
    }
    shortcuts
        .iter()
        .any(|taken| taken.code == place.code && taken.modifiers & flags == place.modifiers)
}

/// Whether the key at `code` always has the flag of the `fn` key: F1 to F20, the arrows, Home, End,
/// page up and down and the forward delete.
fn is_function_key(code: u16) -> bool {
    FUNCTION_KEYS.contains(&code) || matches!(code, 0x73..=0x75 | 0x77 | 0x79 | 0x7B..=0x7E)
}

// ---- the keys --------------------------------------------------------------------------------

/// The places of F1 to F20. A Mac has no others.
const FUNCTION_KEYS: [u16; 20] = [
    0x7A, 0x78, 0x63, 0x76, 0x60, 0x61, 0x62, 0x64, 0x65, 0x6D, 0x67, 0x6F, 0x69, 0x6B, 0x71, 0x6A,
    0x40, 0x4F, 0x50, 0x5A,
];
/// The places of the letters from A to Z on an American keyboard.
const LETTERS: [u16; 26] = [
    0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05, 0x04, 0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F, 0x23,
    0x0C, 0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D, 0x07, 0x10, 0x06,
];
/// The places of the digits from 0 to 9 above the letters.
const DIGITS: [u16; 10] = [0x1D, 0x12, 0x13, 0x14, 0x15, 0x17, 0x16, 0x1A, 0x1C, 0x19];
/// The places from 0 to here are those of the characters; the number pad comes after.
const LAST_CHARACTER_KEY: u16 = 0x32;

/// The place of `key` on the keyboard.
///
/// # Errors
///
/// [`PlatformError`] for a character that is not a lowercase ASCII letter or a digit, and for a
/// function key outside F1 to F20.
fn key_code(key: HotkeyKey, layout: &Layout) -> Result<u16, PlatformError> {
    let code = match key {
        HotkeyKey::Char(c) => {
            // the table first says whether the character is one a shortcut can have
            let american = match c {
                'a'..='z' => LETTERS[usize::from(c as u8 - b'a')],
                '0'..='9' => DIGITS[usize::from(c as u8 - b'0')],
                _ => {
                    return Err(PlatformError::failed(format!(
                        "the character {c:?} has no key of its own"
                    )));
                }
            };
            // a French keyboard has the digits with Shift only: their place is the same
            place_of(c, |code| layout.character(code)).unwrap_or(american)
        }
        HotkeyKey::Enter => 0x24,
        HotkeyKey::Escape => 0x35,
        HotkeyKey::Space => 0x31,
        HotkeyKey::Tab => 0x30,
        HotkeyKey::Backspace => 0x33,
        HotkeyKey::Delete => 0x75,
        HotkeyKey::Up => 0x7E,
        HotkeyKey::Down => 0x7D,
        HotkeyKey::Left => 0x7B,
        HotkeyKey::Right => 0x7C,
        HotkeyKey::Home => 0x73,
        HotkeyKey::End => 0x77,
        HotkeyKey::PageUp => 0x74,
        HotkeyKey::PageDown => 0x79,
        HotkeyKey::F(n) => {
            return usize::from(n)
                .checked_sub(1)
                .and_then(|at| FUNCTION_KEYS.get(at).copied())
                .ok_or_else(|| PlatformError::failed(format!("a Mac has no F{n} key")));
        }
    };
    Ok(code)
}

/// The place of the key that has `wanted` on it, by what `character` says of each place.
fn place_of(wanted: char, character: impl Fn(u16) -> Option<char>) -> Option<u16> {
    (0..=LAST_CHARACTER_KEY).find(|&code| character(code) == Some(wanted))
}

/// The flags of Carbon for `modifiers`.
fn modifier_flags(modifiers: HotkeyModifiers) -> u32 {
    let mut flags = 0;
    if modifiers.ctrl {
        flags |= CONTROL;
    }
    if modifiers.alt {
        flags |= OPTION;
    }
    if modifiers.shift {
        flags |= SHIFT;
    }
    if modifiers.win {
        flags |= COMMAND;
    }
    flags
}

/// The current keyboard layout, or the last one with Latin letters when the current has none.
struct Layout(Option<Retained<NSData>>);

impl Layout {
    /// Text Input Services are for the main thread.
    fn current(_main_thread: MainThreadMarker) -> Self {
        // SAFETY: on the main thread. The source is owned by the caller and released at the end;
        // its property is a `CFData` (toll-free bridged) that is not owned, so it is retained
        // before the source goes away.
        unsafe {
            let source = TISCopyCurrentASCIICapableKeyboardLayoutInputSource();
            if source.is_null() {
                return Self(None);
            }
            let data = TISGetInputSourceProperty(source, kTISPropertyUnicodeKeyLayoutData);
            let data = Retained::retain(data.cast::<NSData>());
            CFRelease(source);
            Self(data)
        }
    }

    /// The character the key at `code` writes without modifiers.
    fn character(&self, code: u16) -> Option<char> {
        let layout = self.0.as_ref()?;
        let mut dead_keys = 0;
        let mut text = [0_u16; 4];
        let mut length = 0;
        // SAFETY: the bytes of the data are a `UCKeyboardLayout`, nobody changes them and they live
        // as long as `layout`; `text` is valid for writes of the capacity given, the other two are valid places.
        let status = unsafe {
            UCKeyTranslate(
                layout.as_bytes_unchecked().as_ptr().cast(),
                code,
                ACTION_DISPLAY,
                0,
                u32::from(LMGetKbdType()),
                NO_DEAD_KEYS,
                &raw mut dead_keys,
                text.len(),
                &raw mut length,
                text.as_mut_ptr(),
            )
        };
        if status != NO_ERR {
            return None;
        }
        let mut characters = char::decode_utf16(text.iter().copied().take(length));
        match (characters.next(), characters.next()) {
            (Some(Ok(c)), None) => Some(c),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::PlatformErrorKind;

    /// The American places, as without a layout.
    const NO_LAYOUT: Layout = Layout(None);

    fn code(key: HotkeyKey) -> u16 {
        key_code(key, &NO_LAYOUT).expect("a key")
    }

    fn place(code: u16, modifiers: u32) -> Place {
        Place { code, modifiers }
    }

    #[test]
    fn letters_and_digits_have_the_places_of_an_american_keyboard() {
        for (c, expected) in [
            ('a', 0x00),
            ('k', 0x28),
            ('q', 0x0C),
            ('y', 0x10),
            ('z', 0x06),
            ('0', 0x1D),
            ('1', 0x12),
            ('5', 0x17),
            ('6', 0x16),
            ('9', 0x19),
        ] {
            assert_eq!(code(HotkeyKey::Char(c)), expected, "{c}");
        }
        let mut all: Vec<u16> = LETTERS.iter().chain(&DIGITS).copied().collect();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 36, "no place twice");
        assert!(all.iter().all(|&code| code <= LAST_CHARACTER_KEY));
    }

    #[test]
    fn named_keys_have_the_documented_places() {
        for (key, expected) in [
            (HotkeyKey::Enter, 0x24),
            (HotkeyKey::Tab, 0x30),
            (HotkeyKey::Space, 0x31),
            (HotkeyKey::Backspace, 0x33),
            (HotkeyKey::Escape, 0x35),
            (HotkeyKey::Home, 0x73),
            (HotkeyKey::PageUp, 0x74),
            (HotkeyKey::Delete, 0x75),
            (HotkeyKey::End, 0x77),
            (HotkeyKey::PageDown, 0x79),
            (HotkeyKey::Left, 0x7B),
            (HotkeyKey::Right, 0x7C),
            (HotkeyKey::Down, 0x7D),
            (HotkeyKey::Up, 0x7E),
            (HotkeyKey::F(1), 0x7A),
            (HotkeyKey::F(12), 0x6F),
            (HotkeyKey::F(13), 0x69),
            (HotkeyKey::F(20), 0x5A),
        ] {
            assert_eq!(code(key), expected, "{key:?}");
        }
    }

    #[test]
    fn keys_a_mac_does_not_have_are_errors() {
        for key in [
            HotkeyKey::F(0),
            HotkeyKey::F(21),
            HotkeyKey::F(24),
            HotkeyKey::Char('A'),
            HotkeyKey::Char(','),
            HotkeyKey::Char('\u{e8}'),
            HotkeyKey::Char(' '),
        ] {
            let error = key_code(key, &NO_LAYOUT).expect_err("no such key");
            assert_eq!(error.kind, PlatformErrorKind::Failed, "{key:?}");
        }
    }

    #[test]
    fn a_letter_is_where_the_layout_has_it() {
        // a German keyboard: Z and Y change places
        let german = |code| match code {
            0x06 => Some('y'),
            0x10 => Some('z'),
            0x00 => Some('a'),
            _ => None,
        };
        assert_eq!(place_of('z', german), Some(0x10));
        assert_eq!(place_of('y', german), Some(0x06));
        assert_eq!(place_of('k', german), None);
        // the number pad writes digits too, and is not looked at
        assert_eq!(place_of('1', |code| (code == 0x53).then_some('1')), None);
    }

    #[test]
    fn every_modifier_has_its_own_flag() {
        let flags = |ctrl, alt, shift, win| {
            modifier_flags(HotkeyModifiers {
                ctrl,
                alt,
                shift,
                win,
            })
        };
        assert_eq!(flags(false, false, false, false), 0);
        assert_eq!(flags(true, false, false, false), 0x1000);
        assert_eq!(flags(false, true, false, false), 0x0800);
        assert_eq!(flags(false, false, true, false), 0x0200);
        assert_eq!(flags(false, false, false, true), 0x0100);
        assert_eq!(flags(true, true, true, true), 0x1B00);
    }

    #[test]
    fn a_shortcut_of_the_system_is_taken_with_its_own_modifiers_only() {
        let shortcuts = [
            place(0x31, COMMAND),
            // fn and Q, and the arrow with Control, which has the same flag by itself
            place(0x0C, FUNCTION),
            place(0x7B, FUNCTION | CONTROL),
        ];
        assert!(is_taken_by_the_system(place(0x31, COMMAND), &shortcuts));
        assert!(!is_taken_by_the_system(
            place(0x31, COMMAND | SHIFT),
            &shortcuts
        ));
        assert!(!is_taken_by_the_system(place(0x24, COMMAND), &shortcuts));
        assert!(is_taken_by_the_system(place(0x7B, CONTROL), &shortcuts));
        assert!(!is_taken_by_the_system(place(0x7B, 0), &shortcuts));
        assert!(
            !is_taken_by_the_system(place(0x0C, 0), &shortcuts),
            "Q alone is not fn and Q"
        );
        assert!(!is_taken_by_the_system(place(0x31, CONTROL | SHIFT), &[]));
    }

    #[test]
    fn aegis_in_front_leaves_the_memory_unchanged() {
        assert_eq!(memory_after(20, true, 10), 10, "ours: keep the old one");
        assert_eq!(memory_after(20, true, 0), 0, "nothing before: still none");
        assert_eq!(memory_after(20, false, 10), 20, "not ours: replaced");
        assert_eq!(memory_after(0, false, 10), 0, "nothing in front: none");
        assert_eq!(memory_after(-1, false, 10), 0, "no process: none");
    }

    #[test]
    fn a_press_reaches_the_handler_of_its_registration_only() {
        let (sender, presses) = mpsc::channel();
        let service = MacHotkey::new(Box::new(move |title| {
            sender.send(title).expect("the test waits");
        }))
        .expect("the service");
        let hotkey = Hotkey {
            modifiers: HotkeyModifiers::default(),
            key: HotkeyKey::F(19),
        };
        // as `replace` leaves it, on this thread and without the system
        REGISTERED.with_borrow_mut(|all| {
            all.push(Registered {
                shared: Arc::clone(&service.shared),
                hotkey,
                place: place(0x50, 0),
                id: 7,
                reference: ptr::null_mut(),
            });
        });
        assert!(pressed(7));
        let title = presses.try_recv().expect("a press");
        assert_ne!(title.as_deref(), Some(""));
        assert_eq!(
            title.is_some(),
            service.foreground_memory().get().is_some(),
            "a program with a name is remembered"
        );
        assert!(!pressed(8), "not ours");
        release(&service.shared);
        assert!(!pressed(7), "let go");
        assert!(presses.try_recv().is_err());
    }
}
