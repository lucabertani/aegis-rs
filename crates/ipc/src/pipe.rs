//! Name of the app's named pipe, shared by the server (step 5.2) and `nm-host` (step 5.3).
//!
//! The browser starts `nm-host` with no way to pass options, so the pipe the bridge looks for
//! must be derivable from the environment alone. The name is fixed per Windows user: the
//! pipe namespace is machine-wide, and two users logged in at once must not meet on one pipe. It
//! does not depend on `--data-dir`: only the default, single-instance Aegis serves the browser
//! (D82); an instance with an explicit data directory is separate and not reachable from the
//! extension.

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_sanitised() {
        assert_eq!(pipe_path_for_user("Alice"), r"\\.\pipe\aegis-nm-alice");
        assert_eq!(pipe_path_for_user("a b\\c"), r"\\.\pipe\aegis-nm-a_b_c");
        assert_eq!(pipe_path_for_user(""), r"\\.\pipe\aegis-nm-user");
        assert!(pipe_path_for_user(&"x".repeat(500)).len() < 100);
    }
}
