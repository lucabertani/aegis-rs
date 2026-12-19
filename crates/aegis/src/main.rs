//! Aegis: the password manager. This executable only wires the pieces together: the app
//! (`aegis-app`), the services of the system (`aegis-platform`) and one GUI (a `ui-*` crate chosen by
//! a Cargo feature). It holds no logic.
//!
//! Command line: `--data-dir <folder>` keeps the settings in that folder instead of
//! the user's own (`%APPDATA%\Aegis` on Windows, `~/Library/Application Support/Aegis` on macOS);
//! `--uninstall` removes the registrations the program made (step 8.1). The program is also the
//! native-messaging host of the browsers: started by one with its arguments it only runs the
//! bridge to the app and exits (`bridge.rs`).
//!
//! Nothing here names a system: the services are those of `aegis_platform::os`.

#![windows_subsystem = "windows"]

#[cfg(not(feature = "ui-slint"))]
compile_error!("enable one GUI feature: `ui-slint`");

mod args;
mod bridge;
mod browser;
mod clock;
#[cfg(feature = "e2e-answer")]
mod e2e_answer;
mod instance;
mod nativehost;
mod owner;
mod relay;
mod startup;
mod stubs;
mod uninstall;

#[cfg(feature = "ui-slint")]
mod ui_slint;
#[cfg(feature = "ui-slint")]
use ui_slint as ui;

mod services;

/// The allocator of the system this build is for: on macOS one that gives the large blocks back
/// to the system at once (`aegis_platform::os::Allocator`).
#[global_allocator]
static ALLOCATOR: aegis_platform::os::Allocator = aegis_platform::os::Allocator;

fn main() -> std::process::ExitCode {
    // A browser starting the native host (step 8.0, D115): bridge stdio to the app and exit,
    // before anything else of the program (instance claim, registry, settings, GUI).
    let arguments: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if let Some(launch) = bridge::detect(&arguments) {
        return bridge::run(&launch);
    }
    match run() {
        Ok(code) => std::process::ExitCode::from(code),
        Err(failure) => {
            // there may be no console (windows subsystem): the user is told with a message box
            startup::report(&failure);
            std::process::ExitCode::from(failure.code)
        }
    }
}

use startup::Failure;

fn run() -> Result<u8, Failure> {
    use std::sync::mpsc;
    use std::time::Duration;

    use aegis_app::AppConfig;
    use aegis_app::runner::Runner;
    use aegis_platform::SettingsDirectory as _;
    use aegis_platform::os::{self, InstanceClaim, SingleInstance};
    use aegis_ui_api::{Action, AppAction};

    let options =
        args::parse(std::env::args_os().skip(1)).map_err(|e| Failure::bad_arguments(&e))?;

    // `--uninstall` takes away what the program set up, tells the result and exits (step 8.1)
    if options.uninstall {
        let data_dir = options
            .data_dir
            .clone()
            .or_else(|| os::SettingsDirectory.settings_dir())
            .ok_or_else(Failure::no_settings_folder)?;
        return Ok(uninstall::run(&options, &data_dir));
    }

    // `--register-native-host` / `--unregister-native-host` do their one task and exit (step 5.4)
    if let Some(task) = nativehost::one_shot(&options) {
        let data_dir = options
            .data_dir
            .clone()
            .or_else(|| os::SettingsDirectory.settings_dir())
            .ok_or_else(Failure::no_settings_folder)?;
        return nativehost::run_one_shot(&task, &data_dir, options.native_host_root.as_deref())
            .map(|()| 0)
            .map_err(Failure::service);
    }

    // One Aegis per session with the default data folder (D80/266): a later launch has asked the
    // first one to show its window and has nothing else to do. A launch with an explicit
    // `--data-dir` claims nothing and always starts (D82/278). The request that comes while the
    // first is still starting waits in the relay for the app.
    let relay = relay::EventRelay::new();
    // kept until the end: dropping it frees the name
    let _instance = match instance::instance_name(&options) {
        Some(name) => {
            let request_relay = relay.clone();
            let claim = SingleInstance::claim(
                name,
                Box::new(move || request_relay.send(relay::show_window_event())),
            )
            .map_err(Failure::service)?;
            match claim {
                InstanceClaim::First(instance) => Some(instance),
                InstanceClaim::Second => return Ok(0),
            }
        }
        None => None,
    };

    let explicit_data_dir = options.data_dir.clone();
    let aligns_native_host = nativehost::aligns_at_startup(&options);
    let settings_dir = options
        .data_dir
        .or_else(|| os::SettingsDirectory.settings_dir())
        .ok_or_else(Failure::no_settings_folder)?;
    // keep the registration with the browsers right, in the background (D68/211 style); never for
    // a trial instance with its own `--data-dir`
    if aligns_native_host {
        nativehost::align_silently(settings_dir.clone());
        if let Ok(exe) = std::env::current_exe() {
            relay::warn_if_temporary_copy(&exe, &relay);
        }
    }
    // the pipe of the browser extension; without it the program still runs
    let browser = browser::start(
        &relay,
        explicit_data_dir.as_deref(),
        options.browser_pipe.as_deref(),
        &settings_dir,
    );

    let ui = ui::Ui::new().map_err(Failure::gui)?;
    let owner = ui.owner_window();
    let platform = services::build(&relay, settings_dir, explicit_data_dir.as_deref(), &owner)
        .map_err(Failure::service)?;
    // kept until the end: dropping it stops the notifications
    let session = services::session_events(&relay);
    // kept until the end too: from then on `⌘Q` quits as the system does by itself
    let application = services::application_events(&relay);
    // the GUI falls back on older icon fonts: the user is told that some icons may be missing
    relay::warn_if_icon_font_missing(os::icon_font_installed(), &relay);

    let updates = ui.updates();
    // TEST ONLY (feature off by default): the end-to-end check sees which dialog is open
    #[cfg(feature = "e2e-answer")]
    let (updates, dialogs) = e2e_answer::watch(updates);
    let runner = Runner::start_with_browser(AppConfig::default(), platform, updates, browser);
    let events = runner.events();
    relay.connect(move |event| events.send(event));
    let actions = runner.actions();
    // TEST ONLY (feature off by default): the end-to-end check answers the windows of the app
    #[cfg(feature = "e2e-answer")]
    e2e_answer::start(actions.clone(), dialogs);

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
        drop(application);
        drop(session);
        return Err(Failure::gui(error));
    }
    let _ = waiter.join();
    drop(application);
    drop(session);
    Ok(0)
}
