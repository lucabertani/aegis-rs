//! The command line: `--data-dir <folder>` and nothing else.

use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;

/// What the command line asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// The folder of the settings file and the key custody file, instead of `%APPDATA%\Aegis`.
    /// This is how tests and measurements keep away from the real folder.
    pub data_dir: Option<PathBuf>,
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
}

impl fmt::Display for ArgsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingValue => f.write_str("--data-dir needs a folder"),
            Self::Repeated => f.write_str("--data-dir was given more than once"),
            Self::Unknown(argument) => write!(f, "unknown argument {argument:?}"),
        }
    }
}

impl std::error::Error for ArgsError {}

/// Reads the arguments after the program name. `--data-dir <folder>` and `--data-dir=<folder>`
/// are both accepted.
///
/// # Errors
///
/// [`ArgsError`] for a missing or repeated value and for any other argument.
pub fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Options, ArgsError> {
    let mut options = Options::default();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        let value = if argument == "--data-dir" {
            arguments.next().ok_or(ArgsError::MissingValue)?
        } else if let Some(value) = argument
            .to_str()
            .and_then(|text| text.strip_prefix("--data-dir="))
        {
            OsString::from(value)
        } else {
            return Err(ArgsError::Unknown(argument));
        };
        if value.is_empty() {
            return Err(ArgsError::MissingValue);
        }
        if options.data_dir.replace(PathBuf::from(value)).is_some() {
            return Err(ArgsError::Repeated);
        }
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
        assert_eq!(parse_strs(&[]), Ok(Options { data_dir: None }));
    }

    #[test]
    fn data_dir_with_a_separate_value() {
        let options = parse_strs(&["--data-dir", "C:\\temp\\a b"]).expect("parsed");
        assert_eq!(options.data_dir, Some(PathBuf::from("C:\\temp\\a b")));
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
