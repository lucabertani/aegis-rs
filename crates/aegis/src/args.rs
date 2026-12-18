//! The command line: `--data-dir <folder>`, the one-shot tasks of the native host and of the
//! removal (`--uninstall`), and the options for trial runs.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// What the command line asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The folder of the settings file and the key custody file, instead of `%APPDATA%\Aegis`.
    /// This is how tests and measurements keep away from the real folder.
    pub data_dir: Option<PathBuf>,
    /// `--browser-pipe <path>`: serve the browser link on this pipe (a socket on macOS) even with
    /// an explicit data folder. For tests and measurements only: the normal program serves
    /// `aegis_ipc::pipe::channel_path()` with the default folder and none otherwise (step 5.2).
    pub browser_pipe: Option<String>,
    /// `--register-native-host`: register the native host (`aegis.exe` itself) with the browsers, then exit (step 5.4).
    pub register_native_host: bool,
    /// `--unregister-native-host`: remove that registration, then exit (step 5.4).
    pub unregister_native_host: bool,
    /// `--native-host-root <key>`: for the two options above (and for trial runs), the registry
    /// key under `HKEY_CURRENT_USER` that stands in for `Software` (on macOS the folder that stands
    /// in for `~/Library/Application Support`), so that nothing a real browser reads is written.
    pub native_host_root: Option<String>,
    /// `--uninstall`: take away what the program put in the system (the registrations with the
    /// browsers, the entry that starts it with Windows, the manifests), tell the result, then
    /// exit (step 8.1, D96/462). Databases and the data folder are never removed.
    pub uninstall: bool,
    /// `--quiet`: with `--uninstall`, no message box (for a script): the result goes to stderr
    /// and the exit code only.
    pub quiet: bool,
}

/// Why the command line was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArgsError {
    /// `--data-dir` came with no folder, or an empty one.
    MissingValue,
    /// `--data-dir` was given twice.
    Repeated,
    /// An argument the program does not know.
    Unknown(OsString),
    /// Two of `--register-native-host`, `--unregister-native-host` and `--uninstall` were given.
    ConflictingNativeHost,
    /// `--quiet` was given without `--uninstall`.
    QuietAlone,
    /// `--native-host-root` is only for a trial instance: it needs `--data-dir` and one of the two
    /// options, and with `--data-dir` those options need the root.
    NativeHostRoot,
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue => f.write_str("--data-dir needs a folder"),
            Self::Repeated => f.write_str("--data-dir was given more than once"),
            Self::ConflictingNativeHost => f.write_str(
                "--register-native-host, --unregister-native-host and --uninstall exclude each other",
            ),
            Self::QuietAlone => f.write_str("--quiet goes with --uninstall"),
            Self::NativeHostRoot => f.write_str(
                "--native-host-root goes with --data-dir and --register-native-host, \
                 --unregister-native-host or --uninstall, and those with --data-dir need it",
            ),
            Self::Unknown(argument) => write!(f, "unknown argument {argument:?}"),
        }
    }
}

impl std::error::Error for ArgsError {}

/// Reads the arguments after the program name. `--data-dir <folder>` and `--data-dir=<folder>`
/// are both accepted, and the same for `--browser-pipe`.
///
/// # Errors
///
/// [`ArgsError`] for a missing or repeated value and for any other argument.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Options, ArgsError> {
    let mut options = Options::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if argument == "--register-native-host" {
            options.register_native_host = true;
            continue;
        }
        if argument == "--unregister-native-host" {
            options.unregister_native_host = true;
            continue;
        }
        if argument == "--uninstall" {
            options.uninstall = true;
            continue;
        }
        if argument == "--quiet" {
            options.quiet = true;
            continue;
        }
        if argument == "--native-host-root" {
            let value = arguments.next().ok_or(ArgsError::MissingValue)?;
            let text = value
                .to_str()
                .filter(|text| !text.is_empty())
                .ok_or(ArgsError::MissingValue)?
                .to_owned();
            if options.native_host_root.replace(text).is_some() {
                return Err(ArgsError::Repeated);
            }
            continue;
        }
        let (is_pipe, value) = if argument == "--data-dir" || argument == "--browser-pipe" {
            let value = arguments.next().ok_or(ArgsError::MissingValue)?;
            (argument == "--browser-pipe", value)
        } else if let Some(value) = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--data-dir="))
        {
            (false, OsString::from(value))
        } else if let Some(value) = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--browser-pipe="))
        {
            (true, OsString::from(value))
        } else {
            return Err(ArgsError::Unknown(argument));
        };
        if value.is_empty() {
            return Err(ArgsError::MissingValue);
        }
        let repeated = if is_pipe {
            let text = value.to_str().ok_or(ArgsError::MissingValue)?.to_owned();
            options.browser_pipe.replace(text).is_some()
        } else {
            options.data_dir.replace(PathBuf::from(value)).is_some()
        };
        if repeated {
            return Err(ArgsError::Repeated);
        }
    }
    let one_shot =
        options.register_native_host || options.unregister_native_host || options.uninstall;
    if [
        options.register_native_host,
        options.unregister_native_host,
        options.uninstall,
    ]
    .into_iter()
    .filter(|&asked| asked)
    .count()
        > 1
    {
        return Err(ArgsError::ConflictingNativeHost);
    }
    if options.quiet && !options.uninstall {
        return Err(ArgsError::QuietAlone);
    }
    // an explicit data folder is a trial instance (D82/278): it never writes the real browser
    // keys, so it needs a registry root of its own; and a root only makes sense with both
    if (one_shot && options.data_dir.is_some() && options.native_host_root.is_none())
        || (options.native_host_root.is_some() && (!one_shot || options.data_dir.is_none()))
    {
        return Err(ArgsError::NativeHostRoot);
    }
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_strs(arguments: &[&str]) -> Result<Options, ArgsError> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn no_arguments_use_the_default_folder() {
        assert_eq!(parse_strs(&[]), Ok(Options::default()));
    }

    #[test]
    fn data_dir_with_a_separate_value() {
        let options = parse_strs(&["--data-dir", "C:\\temp\\a b"]).expect("parsed");
        assert_eq!(options.data_dir, Some(PathBuf::from("C:\\temp\\a b")));
    }

    #[test]
    fn browser_pipe_is_read_like_data_dir() {
        let options =
            parse_strs(&["--browser-pipe", "\\\\.\\pipe\\x", "--data-dir=a"]).expect("parsed");
        assert_eq!(options.browser_pipe.as_deref(), Some("\\\\.\\pipe\\x"));
        assert_eq!(
            parse_strs(&["--browser-pipe=p", "--browser-pipe", "q"]),
            Err(ArgsError::Repeated)
        );
        assert_eq!(
            parse_strs(&["--browser-pipe"]),
            Err(ArgsError::MissingValue)
        );
    }

    #[test]
    fn the_native_host_options_are_read() {
        let options = parse_strs(&[
            "--register-native-host",
            "--data-dir",
            "d",
            "--native-host-root",
            r"Software\AegisTest\x",
        ])
        .expect("parsed");
        assert!(options.register_native_host && !options.unregister_native_host);
        assert_eq!(
            options.native_host_root.as_deref(),
            Some(r"Software\AegisTest\x")
        );
        assert!(
            parse_strs(&["--unregister-native-host"])
                .expect("parsed")
                .unregister_native_host
        );
        assert_eq!(
            parse_strs(&["--register-native-host", "--unregister-native-host"]),
            Err(ArgsError::ConflictingNativeHost)
        );
        assert_eq!(
            parse_strs(&["--native-host-root"]),
            Err(ArgsError::MissingValue)
        );
        // a trial folder never reaches the real keys: it needs a root, and a root needs a folder
        assert_eq!(
            parse_strs(&["--register-native-host", "--data-dir", "d"]),
            Err(ArgsError::NativeHostRoot)
        );
        assert_eq!(
            parse_strs(&["--register-native-host", "--native-host-root", "k"]),
            Err(ArgsError::NativeHostRoot)
        );
        assert_eq!(
            parse_strs(&["--data-dir", "d", "--native-host-root", "k"]),
            Err(ArgsError::NativeHostRoot)
        );
        assert!(parse_strs(&["--unregister-native-host"]).is_ok());
    }

    #[test]
    fn uninstall_is_a_task_of_its_own() {
        let options = parse_strs(&["--uninstall", "--quiet"]).expect("parsed");
        assert!(options.uninstall && options.quiet);
        assert!(!parse_strs(&["--uninstall"]).expect("parsed").quiet);
        assert_eq!(
            parse_strs(&["--uninstall", "--register-native-host"]),
            Err(ArgsError::ConflictingNativeHost)
        );
        assert_eq!(
            parse_strs(&["--unregister-native-host", "--uninstall"]),
            Err(ArgsError::ConflictingNativeHost)
        );
        assert_eq!(parse_strs(&["--quiet"]), Err(ArgsError::QuietAlone));
        // like the other one-shot tasks: a trial folder needs a registry root of its own, and
        // the root needs the trial folder
        assert_eq!(
            parse_strs(&["--uninstall", "--data-dir", "d"]),
            Err(ArgsError::NativeHostRoot)
        );
        let trial = parse_strs(&["--uninstall", "--data-dir", "d", "--native-host-root", "k"]);
        assert!(trial.is_ok());
        assert_eq!(
            parse_strs(&["--uninstall", "--native-host-root", "k"]),
            Err(ArgsError::NativeHostRoot)
        );
    }

    #[test]
    fn data_dir_with_an_equals_sign() {
        let options = parse_strs(&["--data-dir=C:\\x=y"]).expect("parsed");
        assert_eq!(options.data_dir, Some(PathBuf::from("C:\\x=y")));
    }

    #[test]
    fn a_missing_or_empty_value_is_refused() {
        assert_eq!(parse_strs(&["--data-dir"]), Err(ArgsError::MissingValue));
        assert_eq!(parse_strs(&["--data-dir="]), Err(ArgsError::MissingValue));
        assert_eq!(
            parse_strs(&["--data-dir", ""]),
            Err(ArgsError::MissingValue)
        );
    }

    #[test]
    fn a_repeated_option_is_refused() {
        assert_eq!(
            parse_strs(&["--data-dir", "a", "--data-dir=b"]),
            Err(ArgsError::Repeated)
        );
    }

    #[test]
    fn an_unknown_argument_is_refused() {
        assert_eq!(
            parse_strs(&["--nope"]),
            Err(ArgsError::Unknown(OsString::from("--nope")))
        );
        assert_eq!(
            parse_strs(&["C:\\db.kdbx"]),
            Err(ArgsError::Unknown(OsString::from("C:\\db.kdbx")))
        );
    }

    #[test]
    fn messages_name_the_problem() {
        assert!(ArgsError::MissingValue.to_string().contains("--data-dir"));
        assert!(
            ArgsError::Unknown(OsString::from("--x"))
                .to_string()
                .contains("--x")
        );
    }
}
