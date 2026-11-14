//! The real global shortcut, on combinations nobody uses (Ctrl+Alt+Shift+F13 to F24). Each test
//! has combinations of its own, because the tests run in parallel and a combination belongs to the
//! whole system. No key is ever pressed: nothing here sends input to the desktop.
#![cfg(windows)]

use aegis_platform::{
    GlobalHotkey, Hotkey, HotkeyKey, HotkeyModifiers, PlatformErrorKind, WindowsHotkey,
};

fn combo(function_key: u8) -> Hotkey {
    Hotkey {
        modifiers: HotkeyModifiers {
            ctrl: true,
            alt: true,
            shift: true,
            win: false,
        },
        key: HotkeyKey::F(function_key),
    }
}

fn instance() -> WindowsHotkey {
    WindowsHotkey::new(Box::new(|_| {})).expect("the hotkey thread starts")
}

fn is_taken(hotkey: &mut WindowsHotkey, combination: Hotkey) -> bool {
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

#[test]
fn a_second_instance_cannot_take_a_combination_and_the_first_keeps_it() {
    let (mut first, mut second) = (instance(), instance());
    first.register(combo(20)).expect("free");
    let error = second.register(combo(20)).expect_err("taken");
    assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse);
    // registering it again from the owner is not an error and changes nothing
    first.register(combo(20)).expect("same combination again");
    assert!(is_taken(&mut second, combo(20)), "the first still holds it");
}

#[test]
fn a_failed_replacement_leaves_the_old_registration_in_place() {
    let (mut mine, mut other, mut probe) = (instance(), instance(), instance());
    mine.register(combo(21)).expect("free");
    other.register(combo(22)).expect("free");
    let error = mine.register(combo(22)).expect_err("taken by the other");
    assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse);
    assert!(
        is_taken(&mut probe, combo(21)),
        "the old one is still registered"
    );
    assert!(
        is_taken(&mut probe, combo(22)),
        "and the other is untouched"
    );
    // an unusable key is refused before anything is touched
    let bad = Hotkey {
        modifiers: combo(21).modifiers,
        key: HotkeyKey::F(30),
    };
    assert_eq!(
        mine.register(bad).expect_err("no such key").kind,
        PlatformErrorKind::Failed
    );
    assert!(is_taken(&mut probe, combo(21)));
}

#[test]
fn a_replacement_frees_the_old_combination() {
    let (mut mine, mut other) = (instance(), instance());
    mine.register(combo(23)).expect("free");
    mine.register(combo(24)).expect("free");
    assert!(is_taken(&mut other, combo(24)));
    other.register(combo(23)).expect("the old one is free now");
    // and back, which reuses the ids in turn
    other.register(combo(13)).expect("free");
    mine.register(combo(23)).expect("free again");
    assert!(is_taken(&mut other, combo(23)));
}

#[test]
fn unregister_and_drop_free_the_combination() {
    let mut probe = instance();
    let mut first = instance();
    first.register(combo(14)).expect("free");
    assert!(is_taken(&mut probe, combo(14)));
    first.unregister();
    probe.register(combo(14)).expect("freed by unregister");
    probe.unregister();
    // unregistering with nothing registered is harmless
    first.unregister();

    first.register(combo(15)).expect("free");
    assert!(is_taken(&mut probe, combo(15)));
    drop(first);
    probe.register(combo(15)).expect("freed by drop");
}

#[test]
fn unsupported_keys_are_refused_before_reaching_the_system() {
    let mut hotkey = instance();
    let modifiers = HotkeyModifiers {
        ctrl: true,
        alt: true,
        shift: true,
        win: false,
    };
    // refused before reaching the system, whatever else is on the machine
    for key in [
        HotkeyKey::Char('A'),
        HotkeyKey::Char(','),
        HotkeyKey::F(0),
        HotkeyKey::F(25),
    ] {
        let error = hotkey
            .register(Hotkey { modifiers, key })
            .expect_err("refused");
        assert_eq!(error.kind, PlatformErrorKind::Failed, "{key:?}");
    }
}
