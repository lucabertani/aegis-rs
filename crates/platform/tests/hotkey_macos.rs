//! The real global shortcut of macOS, on combinations nobody uses (⌃⌥⇧ with F13 and F16 to F20:
//! F14 and F15 are the brightness of the screen). No key is ever pressed: nothing here sends input
//! to the desktop.
//!
//! The shortcut is registered on the main thread, which the harness of `cargo test` does not leave
//! free: this test has its own `main`, where the main thread serves the system as the window does
//! in the program, and the checks run on another thread as the app does.

#[cfg(not(target_os = "macos"))]
fn main() {}

#[cfg(target_os = "macos")]
fn main() {
    use std::time::Duration;

    let checks = std::thread::spawn(checks::all);
    while !checks.is_finished() {
        checks::serve(Duration::from_millis(10));
    }
    if let Err(panic) = checks.join() {
        // its message is already on the terminal
        std::panic::resume_unwind(panic);
    }
    println!("hotkey_macos: all the checks passed");
}

#[cfg(target_os = "macos")]
mod checks {
    use std::time::Duration;

    use aegis_platform::os::GlobalHotkey as MacHotkey;
    use aegis_platform::{GlobalHotkey, Hotkey, HotkeyKey, HotkeyModifiers, PlatformErrorKind};
    use objc2_foundation::{NSDate, NSDefaultRunLoopMode, NSRunLoop};

    /// Runs what the system has for the main thread, for at most `limit`.
    pub fn serve(limit: Duration) {
        let until = NSDate::dateWithTimeIntervalSinceNow(limit.as_secs_f64());
        // SAFETY: a constant of Foundation.
        let mode = unsafe { NSDefaultRunLoopMode };
        if !NSRunLoop::currentRunLoop().runMode_beforeDate(mode, &until) {
            // nothing to wait for yet
            std::thread::sleep(limit);
        }
    }

    pub fn all() {
        let checks: [(&str, fn()); 6] = [
            (
                "a second service cannot take a combination",
                a_second_service_cannot_take_a_combination,
            ),
            (
                "a failed replacement leaves the old one",
                a_failed_replacement_leaves_the_old_one,
            ),
            (
                "a replacement frees the old combination",
                a_replacement_frees_the_old_combination,
            ),
            (
                "unregister and drop free the combination",
                unregister_and_drop_free_the_combination,
            ),
            (
                "a shortcut of the system is taken",
                a_shortcut_of_the_system_is_taken,
            ),
            (
                "option with a letter is accepted",
                option_with_a_letter_is_accepted,
            ),
        ];
        for (name, check) in checks {
            println!("hotkey_macos: {name}");
            check();
        }
    }

    const ALL_THREE: HotkeyModifiers = HotkeyModifiers {
        ctrl: true,
        alt: true,
        shift: true,
        win: false,
    };

    fn combo(function_key: u8) -> Hotkey {
        Hotkey {
            modifiers: ALL_THREE,
            key: HotkeyKey::F(function_key),
        }
    }

    fn instance() -> MacHotkey {
        MacHotkey::new(Box::new(|_| {})).expect("the service")
    }

    fn is_taken(hotkey: &mut MacHotkey, combination: Hotkey) -> bool {
        match hotkey.register(combination) {
            Ok(()) => {
                hotkey.unregister();
                false
            }
            Err(error) => {
                assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse, "{error}");
                true
            }
        }
    }

    fn a_second_service_cannot_take_a_combination() {
        let (mut first, mut second) = (instance(), instance());
        first.register(combo(20)).expect("free");
        let error = second.register(combo(20)).expect_err("taken");
        assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse);
        // registering it again from the owner is not an error and changes nothing
        first.register(combo(20)).expect("same combination again");
        assert!(is_taken(&mut second, combo(20)), "the first still holds it");
    }

    fn a_failed_replacement_leaves_the_old_one() {
        let (mut mine, mut other, mut probe) = (instance(), instance(), instance());
        mine.register(combo(19)).expect("free");
        other.register(combo(18)).expect("free");
        let error = mine.register(combo(18)).expect_err("taken by the other");
        assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse);
        assert!(is_taken(&mut probe, combo(19)), "still registered");
        assert!(is_taken(&mut probe, combo(18)), "the other is untouched");
        // a key a Mac does not have is refused before anything is touched
        for key in [
            HotkeyKey::F(0),
            HotkeyKey::F(21),
            HotkeyKey::Char('A'),
            HotkeyKey::Char(','),
        ] {
            let bad = Hotkey {
                modifiers: ALL_THREE,
                key,
            };
            assert_eq!(
                mine.register(bad).expect_err("no such key").kind,
                PlatformErrorKind::Failed,
                "{key:?}"
            );
        }
        assert!(is_taken(&mut probe, combo(19)));
    }

    fn a_replacement_frees_the_old_combination() {
        let (mut mine, mut other) = (instance(), instance());
        mine.register(combo(17)).expect("free");
        mine.register(combo(16)).expect("free");
        assert!(is_taken(&mut other, combo(16)));
        other.register(combo(17)).expect("the old one is free now");
        assert!(is_taken(&mut mine, combo(17)));
    }

    fn unregister_and_drop_free_the_combination() {
        let (mut first, mut probe) = (instance(), instance());
        first.register(combo(13)).expect("free");
        assert!(is_taken(&mut probe, combo(13)));
        first.unregister();
        probe.register(combo(13)).expect("freed by unregister");
        probe.unregister();
        // unregistering with nothing registered is harmless
        first.unregister();
        first.register(combo(16)).expect("free");
        assert!(is_taken(&mut probe, combo(16)));
        drop(first);
        probe.register(combo(16)).expect("freed by drop");
    }

    fn a_shortcut_of_the_system_is_taken() {
        // ⌘⇥ changes program and cannot be turned off
        let switcher = Hotkey {
            modifiers: HotkeyModifiers {
                win: true,
                ..HotkeyModifiers::default()
            },
            key: HotkeyKey::Tab,
        };
        assert!(is_taken(&mut instance(), switcher));
    }

    fn option_with_a_letter_is_accepted() {
        // `⌥K` writes `˚`: the shortcut goes by the key and not by what it writes. Held for a
        // moment only; with ⇧ and ⌃ too, so that it takes nothing from who is typing.
        let combination = Hotkey {
            modifiers: ALL_THREE,
            key: HotkeyKey::Char('k'),
        };
        let mut service = instance();
        service.register(combination).expect("a letter with ⌥");
    }
}
