//! Registers a global shortcut and prints every press with the title of the window that had the
//! foreground. The combination is given as arguments, default Ctrl+Alt+Shift+F23.
//!
//! Run: `cargo run -p aegis-platform --example hotkey_demo -- [--keys ctrl+alt+shift+f23]
//! [--exit-after <seconds>]` (Windows only). `--keys` takes `ctrl`, `alt`, `shift`, `win` and one
//! key (a letter, a digit, `f1` to `f24`, `space`, `enter`, `esc`, `tab`, `backspace`, `delete`,
//! `up`, `down`, `left`, `right`, `home`, `end`, `pageup`, `pagedown`), joined with `+`.
//!
//! The demo never touches the registry or any file. Do not give it a combination you use.

#[cfg(windows)]
fn parse(text: &str) -> Result<aegis_platform::Hotkey, String> {
    use aegis_platform::{Hotkey, HotkeyKey, HotkeyModifiers};

    let mut modifiers = HotkeyModifiers::default();
    let mut key = None;
    for part in text.split('+') {
        let part = part.trim().to_lowercase();
        match part.as_str() {
            "ctrl" => modifiers.ctrl = true,
            "alt" => modifiers.alt = true,
            "shift" => modifiers.shift = true,
            "win" => modifiers.win = true,
            other => {
                let parsed = match other {
                    "space" => HotkeyKey::Space,
                    "enter" => HotkeyKey::Enter,
                    "esc" => HotkeyKey::Escape,
                    "tab" => HotkeyKey::Tab,
                    "backspace" => HotkeyKey::Backspace,
                    "delete" => HotkeyKey::Delete,
                    "up" => HotkeyKey::Up,
                    "down" => HotkeyKey::Down,
                    "left" => HotkeyKey::Left,
                    "right" => HotkeyKey::Right,
                    "home" => HotkeyKey::Home,
                    "end" => HotkeyKey::End,
                    "pageup" => HotkeyKey::PageUp,
                    "pagedown" => HotkeyKey::PageDown,
                    _ => {
                        let mut chars = other.chars();
                        match (chars.next(), chars.next()) {
                            (Some(c), None) if c.is_ascii_alphanumeric() => HotkeyKey::Char(c),
                            (Some('f'), Some(_)) => other[1..]
                                .parse::<u8>()
                                .map(HotkeyKey::F)
                                .map_err(|_| format!("unknown key {other:?}"))?,
                            _ => return Err(format!("unknown key {other:?}")),
                        }
                    }
                };
                if key.replace(parsed).is_some() {
                    return Err("more than one key".to_owned());
                }
            }
        }
    }
    key.map(|key| Hotkey { modifiers, key })
        .ok_or_else(|| "no key given".to_owned())
}

#[cfg(windows)]
fn main() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use aegis_platform::{GlobalHotkey, WindowsHotkey};

    let mut arguments = std::env::args().skip(1);
    let mut exit_after = None;
    let mut keys = "ctrl+alt+shift+f23".to_owned();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--exit-after" => {
                exit_after = arguments
                    .next()
                    .and_then(|seconds| seconds.parse::<u64>().ok())
                    .map(Duration::from_secs);
            }
            "--keys" => {
                if let Some(value) = arguments.next() {
                    keys = value;
                }
            }
            _ => {}
        }
    }
    let hotkey = match parse(&keys) {
        Ok(hotkey) => hotkey,
        Err(why) => {
            eprintln!("bad --keys {keys:?}: {why}");
            std::process::exit(2);
        }
    };

    let (tx, rx) = mpsc::channel::<Option<String>>();
    let mut service = match WindowsHotkey::new(Box::new(move |title| {
        // called on the hotkey thread: hand over and return
        let _ = tx.send(title);
    })) {
        Ok(service) => service,
        Err(error) => {
            eprintln!("the hotkey service could not start: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = service.register(hotkey) {
        eprintln!("could not register {keys}: {error}");
        std::process::exit(1);
    }
    let memory = service.foreground_memory();
    println!("registered {keys}; press it to see the window that has the focus");

    let started = Instant::now();
    loop {
        let wait = match exit_after {
            Some(limit) => {
                let left = (started + limit).saturating_duration_since(Instant::now());
                if left.is_zero() {
                    println!("exit after {limit:?}");
                    break;
                }
                left
            }
            None => Duration::from_secs(3600),
        };
        match rx.recv_timeout(wait) {
            Ok(title) => println!(
                "pressed; foreground window: {title:?}; remembered handle: {:?}",
                memory.get()
            ),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    service.unregister();
    drop(service);
    println!("unregistered");
}

#[cfg(not(windows))]
fn main() {
    eprintln!("the hotkey demo needs Windows");
}
