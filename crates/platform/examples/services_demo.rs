//! Manual test of the small services: prints the settings folder, the language tag and the UTC offset, then
//! waits and prints every session lock and suspend notification.
//!
//! Run: `cargo run --release -p aegis-platform --example services_demo -- [pick-open | pick-save |
//! url] [--exit-after <seconds>]` (Windows only).
//!
//! - no argument: prints the folder and the tag, then waits for notifications (lock the session
//!   with Win+L and unlock it, or let the machine sleep) until Ctrl+C or `--exit-after`;
//! - `pick-open`: shows one "open file" dialog (database filter) and prints the result;
//! - `pick-save`: shows one "save file" dialog (suggested name `demo.txt`) and prints the result;
//! - `url`: opens `https://example.com` in the default browser.
//!
//! The demo never writes a file or the registry: a save dialog only returns a path.

#[cfg(windows)]
fn main() {
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use aegis_platform::{
        FilePicker, LocalTimeZone, PickRequest, PickTexts, SettingsDirectory, SystemLocale,
        UrlOpener, WindowsFilePicker, WindowsLocalTimeZone, WindowsSessionEvents,
        WindowsSettingsDirectory, WindowsSystemLocale, WindowsUrlOpener,
    };

    let mut mode = None;
    let mut exit_after = None;
    let mut arguments = std::env::args().skip(1);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--exit-after" => {
                exit_after = arguments
                    .next()
                    .and_then(|seconds| seconds.parse::<u64>().ok())
                    .map(Duration::from_secs);
            }
            other => mode = Some(other.to_owned()),
        }
    }

    match mode.as_deref() {
        Some("pick-open" | "pick-save") => {
            let (tx, rx) = mpsc::channel();
            let mut picker = WindowsFilePicker::new(Box::new(move |picked| {
                let _ = tx.send(picked);
            }));
            let request = if mode.as_deref() == Some("pick-open") {
                PickRequest::OpenDatabase
            } else {
                PickRequest::SaveAttachment {
                    suggested_name: "demo.txt".to_owned(),
                }
            };
            // the demo's own texts: the real ones are the app's, in the user's language
            let texts = PickTexts {
                title: "Demo dialog title".to_owned(),
                database_filter: "Demo databases (*.kdbx)".to_owned(),
                key_file_filter: "Demo key files (*.keyx, *.key)".to_owned(),
                png_filter: "Demo PNG images (*.png)".to_owned(),
                all_files_filter: "Demo all files (*.*)".to_owned(),
            };
            picker.request(1, request, texts);
            println!("the dialog is open; the program was not blocked by it");
            match rx.recv() {
                Ok(picked) => println!("token {}: {:?}", picked.token, picked.path),
                Err(_) => println!("no answer"),
            }
            return;
        }
        Some("url") => {
            match WindowsUrlOpener::new().open("https://example.com") {
                Ok(()) => println!("handed https://example.com to the default browser"),
                Err(error) => println!("could not open: {error}"),
            }
            return;
        }
        Some(other) => {
            eprintln!("unknown argument {other:?}; use pick-open, pick-save or url");
            std::process::exit(2);
        }
        None => {}
    }

    println!(
        "settings folder: {:?}",
        WindowsSettingsDirectory.settings_dir()
    );
    println!("language tag:    {:?}", WindowsSystemLocale.language_tag());
    // the offset of the day, not of today (D80/271): the two usually differ in a zone with daylight saving time
    for (label, unix) in [
        ("2024-01-15", 1705320000_i64),
        ("2024-07-15", 1721044800_i64),
    ] {
        println!(
            "UTC offset {label}: {} s",
            WindowsLocalTimeZone.utc_offset_seconds_at(unix)
        );
    }

    let (tx, rx) = mpsc::channel();
    let events = match WindowsSessionEvents::new(Box::new(move |notification| {
        // called on the session thread: hand over and return
        let _ = tx.send(notification);
    })) {
        Ok(events) => events,
        Err(error) => {
            eprintln!("the session notifications could not start: {error}");
            std::process::exit(1);
        }
    };
    println!("waiting for session lock and suspend notifications (Ctrl+C to stop)");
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
            Ok(notification) => println!("{:?}: {notification:?}", started.elapsed()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    drop(events);
    println!("stopped");
}

#[cfg(not(windows))]
fn main() {
    eprintln!("the services demo needs Windows");
}
