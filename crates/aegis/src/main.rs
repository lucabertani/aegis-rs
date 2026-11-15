//! Aegis: the password manager. This executable only wires the pieces together: the app
//! (`aegis-app`), the Windows services (`aegis-platform`) and one GUI (a `ui-*` crate chosen by
//! a Cargo feature). It holds no logic.
//!
//! Command line: `--data-dir <folder>` keeps the settings in that folder instead of
//! `%APPDATA%\Aegis`.

#![windows_subsystem = "windows"]

#[cfg(not(feature = "ui-slint"))]
compile_error!("enable one GUI feature: `ui-slint`");

mod args;
#[cfg(windows)]
mod clock;
mod owner;
mod relay;
mod stubs;

#[cfg(feature = "ui-slint")]
mod ui_slint;
#[cfg(feature = "ui-slint")]
use ui_slint as ui;

#[cfg(windows)]
mod services;

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(failure) => {
            // there is no console (windows subsystem): the exit code is what a script sees
            eprintln!("aegis: {}", failure.message);
            std::process::ExitCode::from(failure.code)
        }
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("aegis: this build only supports Windows for now");
}

/// Why the program stopped before or while running.
#[cfg(windows)]
struct Failure {
    code: u8,
    message: String,
}

#[cfg(windows)]
impl Failure {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[cfg(windows)]
fn run() -> Result<(), Failure> {
    use std::sync::mpsc;
    use std::time::Duration;

    use aegis_app::AppConfig;
    use aegis_app::runner::Runner;
    use aegis_platform::{SettingsDirectory, WindowsSettingsDirectory};
    use aegis_ui_api::{Action, AppAction};

    let options = args::parse(std::env::args_os().skip(1))
        .map_err(|e| Failure::new(2, format!("{e}; usage: aegis [--data-dir <folder>]")))?;
    let settings_dir = options
        .data_dir
        .or_else(|| WindowsSettingsDirectory.settings_dir())
        .ok_or_else(|| Failure::new(1, "the settings folder is not known"))?;

    let ui = ui::Ui::new().map_err(|e| Failure::new(1, e))?;
    let relay = relay::EventRelay::new();
    let owner = ui.owner_window();
    let platform = services::build(&relay, settings_dir, &owner)
        .map_err(|e| Failure::new(1, format!("a Windows service could not start: {e}")))?;
    // kept until the end: dropping it stops the notifications
    let session = services::session_events(&relay);

    let runner = Runner::start(AppConfig::default(), platform, ui.updates());
    let events = runner.events();
    relay.connect(move |event| events.send(event));
    let actions = runner.actions();

    // When the app quits its thread ends: it drops the services (the tray icon is removed, the
    // hotkey and session threads are joined) and only then does the GUI loop end.
    let quit = ui.quitter();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let waiter = std::thread::spawn(move || {
        runner.join();
        quit();
        // nobody may be waiting any more
        let _ = done_tx.send(());
    });

    let result = ui.run(actions.clone());
    if let Err(error) = result {
        // the GUI failed while the app runs: ask the app to quit, and do not wait for ever
        // (it may be asking a question nobody can answer any more)
        actions.send(Action::App(AppAction::Quit));
        let _ = done_rx.recv_timeout(Duration::from_secs(3));
        drop(session);
        return Err(Failure::new(1, error));
    }
    let _ = waiter.join();
    drop(session);
    Ok(())
}
