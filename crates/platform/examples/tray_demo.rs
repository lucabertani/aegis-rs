//! Shows the tray icon with hard-coded demo labels, prints every action the user takes with it,
//! flips "lock available" every few seconds (the icon changes with it: blue while available,
//! grey otherwise; the "lock" menu item turns it grey too), and exits on "quit".
//!
//! Run: `cargo run -p aegis-platform --example tray_demo` (Windows only). Optional argument
//! `--exit-after <seconds>` quits by itself, for checks without a mouse.
//!
//! The demo never touches the registry or any file.

#[cfg(windows)]
fn main() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use aegis_platform::{Tray, TrayAction, TrayIcon, TrayView, WindowsTray};

    let mut arguments = std::env::args().skip(1);
    let mut exit_after = None;
    while let Some(argument) = arguments.next() {
        if argument == "--exit-after" {
            exit_after = arguments
                .next()
                .and_then(|seconds| seconds.parse::<u64>().ok())
                .map(Duration::from_secs);
        }
    }

    let (tx, rx) = mpsc::channel::<TrayAction>();
    let mut tray = match WindowsTray::new(Box::new(move |action| {
        // called on the tray thread: hand over and return
        let _ = tx.send(action);
    })) {
        Ok(tray) => tray,
        Err(error) => {
            eprintln!("the tray could not be created: {error}");
            std::process::exit(1);
        }
    };

    // the icon follows the flag too: blue while "unlocked", grey otherwise
    let view = |unlocked: bool| TrayView {
        icon: if unlocked {
            TrayIcon::Active
        } else {
            TrayIcon::Inactive
        },
        tooltip: format!(
            "Aegis demo - {}",
            if unlocked { "unlocked" } else { "locked" }
        ),
        open_label: "Open Aegis".to_owned(),
        lock_label: "Lock".to_owned(),
        quit_label: "Quit".to_owned(),
        lock_available: unlocked,
    };
    let mut unlocked = true;
    tray.set(&view(unlocked));
    println!("tray icon shown; lock available: {unlocked}");

    let started = Instant::now();
    let mut next_toggle = started + Duration::from_secs(5);
    loop {
        let mut wait = next_toggle.saturating_duration_since(Instant::now());
        if let Some(limit) = exit_after {
            let left = (started + limit).saturating_duration_since(Instant::now());
            if left.is_zero() {
                println!("exit after {limit:?}");
                break;
            }
            wait = wait.min(left);
        }
        match rx.recv_timeout(wait) {
            Ok(action) => {
                println!("action: {action:?}");
                match action {
                    TrayAction::Quit => break,
                    TrayAction::Lock => {
                        unlocked = false;
                        tray.set(&view(unlocked));
                        println!("lock available: {unlocked}");
                    }
                    TrayAction::Open | TrayAction::Click => {}
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if Instant::now() >= next_toggle {
                    unlocked = !unlocked;
                    tray.set(&view(unlocked));
                    println!("lock available: {unlocked}");
                    next_toggle += Duration::from_secs(5);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(tray);
    println!("tray icon removed");
}

#[cfg(not(windows))]
fn main() {
    eprintln!("the tray demo needs Windows");
}
