//! Address of the channel between the app and its browser bridge, shared by the server (step 5.2)
//! and `nm-host` (step 5.3): a named pipe on Windows, a Unix socket elsewhere.
//!
//! The browser starts `nm-host` with no way to pass options, so the address the bridge looks for
//! must be derivable from the environment alone: both sides ask [`channel_path`]. It is fixed per
//! user: on Windows the pipe namespace is machine-wide, and two users logged in at once must not
//! meet on one pipe; the socket is in the user's own folder. It does not depend on `--data-dir`:
//! only the default, single-instance Aegis serves the browser (D82); an instance with an explicit
//! data directory is separate and not reachable from the extension.

use std::path::Path;

/// Prefix of the pipe path (the local pipe namespace of Windows).
pub const PIPE_PREFIX: &str = r"\\.\pipe\aegis-nm-";

/// Longest user-name part kept in the pipe name, in characters.
const MAX_USER_LEN: usize = 64;

/// The pipe path for a Windows user name, e.g. `\\.\pipe\aegis-nm-alice`. Characters other
/// than ASCII letters, digits, `-` and `_` become `_`; an empty name becomes `user`. The pipe
/// path is case-insensitive on Windows, so the name is lowercased.
pub fn pipe_path_for_user(user: &str) -> String {
    let mut name: String = user
        .chars()
        .take(MAX_USER_LEN)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    if name.is_empty() {
        name.push_str("user");
    }
    format!("{PIPE_PREFIX}{name}")
}

/// The pipe path for the current user, from the `USERNAME` environment variable. Both the
/// server and the bridge call this, so they agree as long as they run as the same user (they
/// do: the browser starts `nm-host`).
pub fn pipe_path() -> String {
    pipe_path_for_user(&std::env::var("USERNAME").unwrap_or_default())
}

/// The longest path of a Unix socket, in bytes: macOS keeps it in an array of 104 with the final
/// NUL (`sockaddr_un.sun_path`), and refuses a longer one.
pub const MAX_SOCKET_PATH: usize = 103;

/// The socket of the user whose home folder is `home`, in the data folder of the app:
/// `~/Library/Application Support/Aegis/nm.sock`. The temporary folder would be shorter, but the
/// system empties it of what has not been used for some days, also while the program runs.
///
/// `None` when there can be no socket there: `home` is not absolute or not valid Unicode, or the
/// path is longer than [`MAX_SOCKET_PATH`].
pub fn socket_path_for_home(home: &Path) -> Option<String> {
    let home = home.to_str()?;
    if !home.starts_with('/') {
        return None;
    }
    let path = format!(
        "{}/Library/Application Support/Aegis/nm.sock",
        home.trim_end_matches('/')
    );
    (path.len() <= MAX_SOCKET_PATH).then_some(path)
}

/// The address of the channel of the current user on this system: the one place the server and
/// the bridge take it from. `None` when the system gives no usable one (never on Windows): then
/// the app runs without the browsers and the bridge answers that the app is not there.
pub fn channel_path() -> Option<String> {
    if cfg!(windows) {
        Some(pipe_path())
    } else {
        std::env::home_dir().and_then(|home| socket_path_for_home(&home))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_in_the_data_folder_of_the_user() {
        let expected = "/Users/alice/Library/Application Support/Aegis/nm.sock";
        for home in ["/Users/alice", "/Users/alice/"] {
            assert_eq!(
                socket_path_for_home(Path::new(home)).as_deref(),
                Some(expected)
            );
        }
        assert_eq!(socket_path_for_home(Path::new("")), None);
        assert_eq!(socket_path_for_home(Path::new("Users/alice")), None);
    }

    #[test]
    fn a_socket_path_the_system_would_refuse_is_never_given() {
        let tail = "/Library/Application Support/Aegis/nm.sock".len();
        let home = |len: usize| format!("/{}", "x".repeat(len - 1));
        let longest = socket_path_for_home(Path::new(&home(MAX_SOCKET_PATH - tail)));
        assert_eq!(longest.map(|path| path.len()), Some(MAX_SOCKET_PATH));
        assert_eq!(
            socket_path_for_home(Path::new(&home(MAX_SOCKET_PATH - tail + 1))),
            None
        );
        // the limit is in bytes: 35 letters of two bytes each are too many
        assert_eq!(
            socket_path_for_home(Path::new(&format!("/{}", "\u{e8}".repeat(35)))),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn on_windows_the_channel_is_the_pipe_of_the_user() {
        assert_eq!(channel_path(), Some(pipe_path()));
    }

    #[test]
    fn path_is_sanitised() {
        assert_eq!(pipe_path_for_user("Alice"), r"\\.\pipe\aegis-nm-alice");
        assert_eq!(pipe_path_for_user("a b\\c"), r"\\.\pipe\aegis-nm-a_b_c");
        assert_eq!(pipe_path_for_user(""), r"\\.\pipe\aegis-nm-user");
        assert!(pipe_path_for_user(&"x".repeat(500)).len() < 100);
    }
}
