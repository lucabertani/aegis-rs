//! The browser link of the executable (step 5.2): the wiring of the pipe server to the app.
//!
//! Only the default, single-instance Aegis serves the browser (D82/278): an explicit
//! `--data-dir` is an instance of its own and does not create the pipe, so a test run never
//! meets the pipe of the Aegis the user is running. The exception is `--browser-pipe <path>`,
//! for tests and measurements: it serves that pipe instead. The pipe name is `aegis_ipc::pipe::pipe_path()`,
//! the same the native-messaging bridge of `aegis.exe` looks for.

use std::path::Path;

/// The pipe this launch serves, if any: `--browser-pipe` when given (tests and measurements),
/// otherwise the user's pipe, only with the default data folder.
pub fn pipe_to_serve(
    explicit_data_dir: Option<&Path>,
    browser_pipe: Option<&str>,
) -> Option<String> {
    match (browser_pipe, explicit_data_dir) {
        (Some(pipe), _) => Some(if pipe.starts_with(r"\\") {
            pipe.to_owned()
        } else {
            // a bare name is a pipe of the local namespace
            format!(r"\\.\pipe\{pipe}")
        }),
        (None, None) => Some(aegis_ipc::pipe::pipe_path()),
        (None, Some(_)) => None,
    }
}

/// Starts the pipe server and gives the app its link. When the pipe cannot be created (another
/// program holds the name) the program runs without the browser link: it is not essential to the
/// password manager itself.
#[cfg(windows)]
pub fn start(
    relay: &crate::relay::EventRelay,
    explicit_data_dir: Option<&Path>,
    browser_pipe: Option<&str>,
    settings_dir: &Path,
) -> Option<aegis_app::runner::BrowserParts> {
    use aegis_platform::WindowsBrowserLink;

    let pipe = pipe_to_serve(explicit_data_dir, browser_pipe)?;
    let relay = relay.clone();
    let link = WindowsBrowserLink::new(
        &pipe,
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
    fn only_the_default_folder_serves_the_users_pipe_unless_a_pipe_is_given() {
        let folder = PathBuf::from("C:/Temp/x");
        assert_eq!(
            pipe_to_serve(None, None),
            Some(aegis_ipc::pipe::pipe_path())
        );
        assert_eq!(pipe_to_serve(Some(&folder), None), None);
        assert_eq!(
            pipe_to_serve(Some(&folder), Some("p")).as_deref(),
            Some(r"\\.\pipe\p")
        );
        assert_eq!(
            pipe_to_serve(None, Some(r"\\.\pipe\q")).as_deref(),
            Some(r"\\.\pipe\q")
        );
    }
}
