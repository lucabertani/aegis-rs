//! One Aegis per Windows session (D80/266, D82/278): which launches count as "the same program".
//!
//! This is the one place that decides it. A launch with the default data folder is the one
//! program of the session: a second one brings the first one's window forward and exits. A launch
//! with an explicit `--data-dir` is always a program of its own: it claims nothing, signals
//! nobody and is signalled by nobody (two launches with the same folder both start).

use crate::args::Options;

/// The name the launch claims in the session, or `None` when it claims nothing (an explicit
/// `--data-dir`). Launches with the same name are the same program.
pub fn instance_name(options: &Options) -> Option<&'static str> {
    options.data_dir.is_none().then_some("Aegis")
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn the_default_data_folder_claims_the_one_instance() {
        assert_eq!(instance_name(&Options::default()), Some("Aegis"));
    }

    #[test]
    fn an_explicit_data_folder_claims_nothing_even_when_it_is_the_same() {
        for folder in ["C:/one", "C:/two", "C:/one"] {
            let options = Options {
                data_dir: Some(PathBuf::from(folder)),
                ..Options::default()
            };
            assert_eq!(instance_name(&options), None, "{folder}");
        }
    }
}
