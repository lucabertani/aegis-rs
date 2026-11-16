//! A failure that stops the program before or while it runs, and how the user hears of it
//! (D80/267).
//!
//! The executable has no console (windows subsystem), so a failure printed to stderr goes
//! nowhere. The user sees a Windows message box instead, with a title and text from the app's
//! catalog of translations, in the language of the system (the settings are not read yet, and
//! may be what failed). The exit code stays for a script that started the program.

use aegis_app::{StartupProblem, Texts};

/// Why the program stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    /// The process's exit code.
    pub code: u8,
    /// What went wrong, for the message box.
    pub problem: StartupProblem,
}

impl Failure {
    /// The command line was refused.
    pub fn bad_arguments(error: &crate::args::ArgsError) -> Self {
        Self {
            code: 2,
            problem: StartupProblem::BadArguments(error.to_string()),
        }
    }

    /// There is no folder for the settings.
    pub fn no_settings_folder() -> Self {
        Self {
            code: 1,
            problem: StartupProblem::NoSettingsFolder,
        }
    }

    /// The window system could not start or stopped.
    pub fn gui(detail: impl Into<String>) -> Self {
        Self {
            code: 1,
            problem: StartupProblem::Gui(detail.into()),
        }
    }

    /// A Windows service the program needs could not start.
    pub fn service(detail: impl std::fmt::Display) -> Self {
        Self {
            code: 1,
            problem: StartupProblem::Service(detail.to_string()),
        }
    }

    /// The title and the text of the message box, in the language of `locale_tag`.
    pub fn texts(&self, locale_tag: Option<&str>) -> (String, String) {
        Texts::for_system(locale_tag).startup(&self.problem)
    }
}

/// Tells the user: a message box in the system's language, and the same text on stderr for a
/// script that has one.
#[cfg(windows)]
pub fn report(failure: &Failure) {
    use aegis_platform::{SystemLocale, WindowsSystemLocale, show_error_box};

    let tag = WindowsSystemLocale.language_tag();
    let (title, text) = failure.texts(tag.as_deref());
    eprintln!("{title}: {text}");
    show_error_box(&title, &text);
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;
    use crate::args::ArgsError;

    #[test]
    fn every_failure_has_a_title_and_a_text_in_english_and_in_italian() {
        let failures = [
            Failure::bad_arguments(&ArgsError::Unknown(OsString::from("--x"))),
            Failure::no_settings_folder(),
            Failure::gui("no renderer"),
            Failure::service("the tray"),
        ];
        for failure in &failures {
            let (en_title, en_text) = failure.texts(Some("en-US"));
            let (it_title, it_text) = failure.texts(Some("it-IT"));
            assert_eq!(en_title, "Aegis could not start");
            assert_eq!(it_title, "Aegis non è partito");
            assert!(!en_text.is_empty() && !it_text.is_empty());
            assert_ne!(en_text, it_text, "{failure:?}");
        }
    }

    #[test]
    fn the_text_carries_what_went_wrong() {
        let (_, text) = Failure::gui("no renderer").texts(None);
        assert!(text.contains("no renderer"), "{text}");
        let (_, text) = Failure::bad_arguments(&ArgsError::MissingValue).texts(None);
        assert!(text.contains("--data-dir needs a folder"), "{text}");
        let (_, text) = Failure::service("the tray").texts(Some("it"));
        assert!(text.contains("the tray"), "{text}");
    }

    #[test]
    fn the_language_is_the_systems_and_english_when_it_does_not_say() {
        let failure = Failure::no_settings_folder();
        assert_eq!(failure.texts(None), failure.texts(Some("en-GB")));
        assert_ne!(failure.texts(None), failure.texts(Some("it-IT")));
    }

    #[test]
    fn exit_codes_are_two_for_the_command_line_and_one_for_the_rest() {
        assert_eq!(Failure::bad_arguments(&ArgsError::Repeated).code, 2);
        assert_eq!(Failure::no_settings_folder().code, 1);
        assert_eq!(Failure::gui("x").code, 1);
        assert_eq!(Failure::service("x").code, 1);
    }
}
