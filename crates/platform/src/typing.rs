//! The rules of auto-type, the same on Windows and macOS: what is checked before the first
//! character and before each of the others, and how long to wait.
//!
//! The calls to the operating system are behind the trait [`System`], so the tests drive the rules
//! with a fake system and a fake clock and no key is ever sent in a test. What a target is, and
//! which keys count as modifiers, is the system's business.

use crate::PlatformError;
use crate::wipe::Wiped;
#[cfg(test)]
use crate::wipe::wipe;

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

// ---- the decision logic --------------------------------------------------------------------

/// What the logic needs from the system. The real ones are in `win` and `mac`; the tests use a fake.
pub(crate) trait System {
    /// Whether a modifier key (Ctrl, Shift, Alt or Win; on macOS ⌘, ⌃, ⌥ or ⇧) is held down now.
    fn modifiers_held(&mut self) -> bool;
    /// Whether `target` (a window; on macOS a program) still exists.
    fn target_exists(&mut self, target: isize) -> bool;
    /// The target in the foreground (0 when none).
    fn foreground(&mut self) -> isize;
    /// `Ok` when keys sent to `target` will be delivered; a dedicated error when the system would
    /// drop them ([`TargetElevated`](crate::PlatformErrorKind::TargetElevated) or
    /// [`PermissionNeeded`](crate::PlatformErrorKind::PermissionNeeded)).
    fn check_allowed(&mut self, target: isize) -> Result<(), PlatformError>;
    /// Sends the events of one character, all together.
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
    if !system.target_exists(target) {
        return Err(PlatformError::no_target(
            "the remembered window no longer exists",
        ));
    }
    system.check_allowed(target)?;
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
    PlatformError::keys_held("a modifier key is still held down")
}

fn no_foreground() -> PlatformError {
    PlatformError::no_target("the target window is not the foreground window")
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
        fn target_exists(&mut self, _: isize) -> bool {
            self.exists
        }
        fn foreground(&mut self) -> isize {
            let i = self.foreground_calls.min(self.foreground.len() - 1);
            self.foreground_calls += 1;
            self.foreground[i]
        }
        fn check_allowed(&mut self, _: isize) -> Result<(), PlatformError> {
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
            fn target_exists(&mut self, w: isize) -> bool {
                self.0.target_exists(w)
            }
            fn foreground(&mut self) -> isize {
                self.0.foreground()
            }
            fn check_allowed(&mut self, w: isize) -> Result<(), PlatformError> {
                self.0.check_allowed(w)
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
