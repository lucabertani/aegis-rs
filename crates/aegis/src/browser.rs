//! The browser link of the executable (step 5.2): the wiring of the pipe server to the app.
//!
//! Only the default, single-instance Aegis serves the browser (D82/278): an explicit
//! `--data-dir` is an instance of its own and does not create the pipe, so a test run never
//! meets the pipe of the Aegis the user is running. The pipe name is `aegis_ipc::pipe::pipe_path()`,
//! the same `nm-host` looks for.

use std::path::Path;

/// Whether this launch serves the browser: only with the default data folder.
pub fn serves_browser(explicit_data_dir: Option<&Path>) -> bool {
    explicit_data_dir.is_none()
}

/// Starts the pipe server and gives the app its link. When the pipe cannot be created (another
/// program holds the name) the program runs without the browser link: it is not essential to the
/// password manager itself.
#[cfg(windows)]
pub fn start(
    relay: &crate::relay::EventRelay,
    explicit_data_dir: Option<&Path>,
    settings_dir: &Path,
) -> Option<aegis_app::runner::BrowserParts> {
    use aegis_platform::WindowsBrowserLink;

    if !serves_browser(explicit_data_dir) {
        return None;
    }
    let relay = relay.clone();
    let link = WindowsBrowserLink::new(
        &aegis_ipc::pipe::pipe_path(),
        Box::new(move |event| relay.send(aegis_app::Event::Browser(event))),
    )
    .ok()?;
    Some(aegis_app::runner::BrowserParts {
        link: Box::new(link),
        storage: Box::new(aegis_app::StdPairingStorage::new(settings_dir)),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn only_the_default_folder_serves_the_browser() {
        assert!(serves_browser(None));
        assert!(!serves_browser(Some(&PathBuf::from("C:/Temp/x"))));
    }
}
