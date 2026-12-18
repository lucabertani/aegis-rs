//! The browser link of the executable (step 5.2): the wiring of the server of the channel (a named
//! pipe on Windows, a Unix socket on macOS) to the app.
//!
//! Only the default, single-instance Aegis serves the browser (D82/278): an explicit
//! `--data-dir` is an instance of its own and does not create the pipe, so a test run never
//! meets the pipe of the Aegis the user is running. The exception is `--browser-pipe <path>`,
//! for tests and measurements: it serves that channel instead. The address is
//! `aegis_ipc::pipe::channel_path()`, the same the native-messaging bridge of the program looks for.

use std::path::Path;

use aegis_ui_api::System;

/// The address for `--browser-pipe <path>`. A full path is taken as it is; a bare name is a pipe of
/// the local namespace on Windows and a socket in `temp_dir` elsewhere.
fn given_channel(system: System, given: &str, temp_dir: &Path) -> String {
    match system {
        System::Windows if given.starts_with(r"\\") => given.to_owned(),
        System::Windows => format!(r"\\.\pipe\{given}"),
        System::MacOs if given.contains('/') => given.to_owned(),
        System::MacOs => format!(
            "{}/{given}",
            temp_dir.display().to_string().trim_end_matches('/')
        ),
    }
}

/// The channel this launch serves, if any: `--browser-pipe` when given (tests and measurements),
/// otherwise the user's, only with the default data folder.
pub fn channel_to_serve(
    explicit_data_dir: Option<&Path>,
    browser_pipe: Option<&str>,
) -> Option<String> {
    match (browser_pipe, explicit_data_dir) {
        (Some(given), _) => Some(given_channel(System::CURRENT, given, &std::env::temp_dir())),
        (None, None) => aegis_ipc::pipe::channel_path(),
        (None, Some(_)) => None,
    }
}

/// Starts the server and gives the app its link. When the channel cannot be created (another
/// program holds the name) the program runs without the browser link: it is not essential to the
/// password manager itself.
pub fn start(
    relay: &crate::relay::EventRelay,
    explicit_data_dir: Option<&Path>,
    browser_pipe: Option<&str>,
    settings_dir: &Path,
) -> Option<aegis_app::runner::BrowserParts> {
    let channel = channel_to_serve(explicit_data_dir, browser_pipe)?;
    let relay = relay.clone();
    let link = aegis_platform::os::BrowserLink::new(
        &channel,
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
    fn only_the_default_folder_serves_the_users_channel_unless_one_is_given() {
        let folder = PathBuf::from("some/folder");
        assert_eq!(
            channel_to_serve(None, None),
            aegis_ipc::pipe::channel_path()
        );
        assert_eq!(channel_to_serve(Some(&folder), None), None);
        let given = channel_to_serve(Some(&folder), Some("p"));
        assert!(given.is_some_and(|channel| channel.ends_with('p') && channel.len() > 1));
        assert_eq!(
            channel_to_serve(None, Some("p")),
            channel_to_serve(Some(&folder), Some("p"))
        );
    }

    #[test]
    fn a_bare_name_is_a_pipe_on_windows_and_a_socket_in_the_temporary_folder_on_macos() {
        let temp = Path::new("/var/folders/ab/T/");
        for (system, given, expected) in [
            (System::Windows, "p", r"\\.\pipe\p"),
            (System::Windows, r"\\.\pipe\q", r"\\.\pipe\q"),
            (System::MacOs, "p", "/var/folders/ab/T/p"),
            (System::MacOs, "/tmp/q.sock", "/tmp/q.sock"),
        ] {
            assert_eq!(given_channel(system, given, temp), expected);
        }
    }
}
