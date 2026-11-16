//! One Aegis per Windows session (D80/266): which launches count as "the same program".
//!
//! This is the one place that decides it. Today every launch is the same program, whatever its
//! `--data-dir`: a second launch always brings the first one's window forward and exits. (Whether
//! launches with different data folders should be separate programs is a question for the user;
//! changing the answer means changing [`instance_name`] and nothing else.)

use crate::args::Options;

/// The name the launch claims in the session. Launches with the same name are the same program.
pub fn instance_name(_options: &Options) -> &'static str {
    "Aegis"
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn every_launch_is_the_same_program_whatever_its_data_folder() {
        let default = Options::default();
        let one = Options {
            data_dir: Some(PathBuf::from("C:/one")),
        };
        let two = Options {
            data_dir: Some(PathBuf::from("C:/two")),
        };
        assert_eq!(instance_name(&default), instance_name(&one));
        assert_eq!(instance_name(&one), instance_name(&two));
        assert!(!instance_name(&default).is_empty());
    }
}
