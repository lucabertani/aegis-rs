//! `--uninstall` (step 8.1, D96/462): takes away what the program put in the system, then tells
//! the user what it did.
//!
//! Removed: the native messaging registrations of Firefox, Chrome and Edge, the manifests (and
//! their folder when it is empty), the entry that starts the program with the system and, on macOS,
//! the key of the custody in the Keychain (the custody file is useless from then on). Never
//! removed: the databases, and the data folder (`%APPDATA%\Aegis` on Windows,
//! `~/Library/Application Support/Aegis` on macOS: settings and key custody file);
//! the message says where it is, so that the user can delete it by hand.
//!
//! The executable has no console, so the result is a message box (like the errors of the start,
//! D80/267), plus the same text on stderr for a script; `--quiet` leaves the box out.

use std::path::{Path, PathBuf};

use aegis_platform::nativehost::{
    BrowserOutcome, NativeHostBrowser, NativeHostRegistry, NativeHostSetup,
};
use aegis_platform::{Autostart, PlatformError};
use aegis_ui_api::{Language, System};

/// What the removal did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The data folder: left as it is.
    pub data_dir: PathBuf,
    /// The program that ran, which the user can now delete.
    pub exe: PathBuf,
    /// What happened to each browser.
    pub browsers: Vec<(NativeHostBrowser, BrowserOutcome)>,
    /// Whether the entry that starts the program with the system is gone.
    pub autostart: Result<(), PlatformError>,
    /// Whether the key of the custody is out of the Keychain; `None` where there is no such key
    /// (Windows) and in a trial run with `--native-host-root`, which keeps away from the Keychain.
    pub custody_key: Option<Result<(), PlatformError>>,
}

impl Report {
    /// Whether everything that was asked is done.
    pub fn is_complete(&self) -> bool {
        self.autostart.is_ok()
            && !matches!(self.custody_key, Some(Err(_)))
            && !self
                .browsers
                .iter()
                .any(|(_, outcome)| matches!(outcome, BrowserOutcome::Failed(_)))
    }
}

/// Removes the registrations in `registry`, the manifests of `setup` and the autostart entry.
/// A step that fails does not stop the others. Nothing outside the manifests and the entries is
/// touched: the manifest folder goes only when nothing else is in it. `forget_key` takes the key of
/// the custody away, when there is one to take away.
pub fn remove(
    setup: &NativeHostSetup,
    data_dir: &Path,
    registry: &mut dyn NativeHostRegistry,
    autostart: &mut dyn Autostart,
    forget_key: Option<&dyn Fn() -> Result<(), PlatformError>>,
) -> Report {
    let report = setup.unregister(registry);
    // fails, and is meant to, when the folder holds something else
    let _ = std::fs::remove_dir(&setup.manifest_dir);
    Report {
        data_dir: data_dir.to_path_buf(),
        exe: setup.host_exe.clone(),
        browsers: report.browsers,
        autostart: autostart.disable(),
        custody_key: forget_key.map(|forget| forget()),
    }
}

fn browser_name(browser: NativeHostBrowser) -> &'static str {
    match browser {
        NativeHostBrowser::Firefox => "Firefox",
        NativeHostBrowser::Chrome => "Chrome",
        NativeHostBrowser::Edge => "Edge",
    }
}

/// The title and the text of the message, in `language` and with the names of `system`.
pub fn message(report: &Report, language: Language, system: System) -> (String, String) {
    let it = language == Language::Italian;
    let mut text = String::new();
    text.push_str(if it {
        "Aegis ha tolto quello che aveva predisposto su questo computer:\n\n"
    } else {
        "Aegis has removed what it had set up on this computer:\n\n"
    });
    for (browser, outcome) in &report.browsers {
        let what = match (outcome, it) {
            (BrowserOutcome::Removed, true) => "registrazione rimossa".to_owned(),
            (BrowserOutcome::Removed, false) => "registration removed".to_owned(),
            (BrowserOutcome::Failed(error), true) => format!("non rimossa: {error}"),
            (BrowserOutcome::Failed(error), false) => format!("not removed: {error}"),
            (_, true) => "non era registrato".to_owned(),
            (_, false) => "was not registered".to_owned(),
        };
        text.push_str(&format!("- {}: {what}\n", browser_name(*browser)));
    }
    let autostart = match (&report.autostart, it) {
        (Ok(()), true) => "disattivato".to_owned(),
        (Ok(()), false) => "off".to_owned(),
        (Err(error), true) => format!("non disattivato: {error}"),
        (Err(error), false) => format!("not turned off: {error}"),
    };
    let start = match (system, it) {
        (System::Windows, true) => "Avvio con Windows",
        (System::Windows, false) => "Start with Windows",
        (System::MacOs, true) => "Apri al login",
        (System::MacOs, false) => "Open at login",
    };
    text.push_str(&format!("- {start}: {autostart}\n"));
    match (&report.custody_key, it) {
        (None, _) => {}
        (Some(Ok(())), true) => text.push_str("- Chiave nel Portachiavi: rimossa\n"),
        (Some(Ok(())), false) => text.push_str("- Key in the Keychain: removed\n"),
        (Some(Err(error)), true) => {
            text.push_str(&format!("- Chiave nel Portachiavi: non rimossa: {error}\n"));
        }
        (Some(Err(error)), false) => {
            text.push_str(&format!("- Key in the Keychain: not removed: {error}\n"));
        }
    }
    text.push('\n');
    let (data, exe) = (report.data_dir.display(), report.exe.display());
    if it {
        text.push_str(&format!(
            "Non toccati: i tuoi database e la cartella {data} (impostazioni e file della custodia della chiave). Cancellala a mano se vuoi togliere anche quelli.\n\nPer finire, cancella {exe}. Se Aegis è in esecuzione, chiudilo prima: a ogni avvio normale rimette tutto a posto."
        ));
    } else {
        text.push_str(&format!(
            "Not touched: your databases and the folder {data} (settings and the key custody file). Delete it by hand to remove those too.\n\nTo finish, delete {exe}. If Aegis is running, close it first: every normal start sets everything up again."
        ));
    }
    let title = match (report.is_complete(), it) {
        (true, true) => "Aegis: rimozione completata",
        (true, false) => "Aegis: removal done",
        (false, true) => "Aegis: rimozione incompleta",
        (false, false) => "Aegis: removal incomplete",
    };
    (title.to_owned(), text)
}

/// Runs the task of `options` with the real system (or the trial root of `--native-host-root`),
/// shows the result and returns the exit code.
pub fn run(options: &crate::args::Options, data_dir: &Path) -> u8 {
    use aegis_app::Texts;
    use aegis_platform::{SystemLocale as _, os};

    let tag = os::SystemLocale.language_tag();
    let language = Texts::for_system(tag.as_deref()).language();
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            eprintln!("aegis: the path of the program: {error}");
            return 1;
        }
    };
    let setup = crate::nativehost::setup(&exe, data_dir);
    let root = options.native_host_root.as_deref();
    let mut registry = crate::nativehost::registry(root);
    let mut autostart = match root {
        // a trial run keeps away from the real start-up entry as well: it is under the same root
        Some(root) => os::Autostart::under_root(root, exe),
        None => os::Autostart::for_program(exe),
    };
    // with `--data-dir` the key is the one of that folder: the user's own stays
    let forget = || os::forget_custody_key(options.data_dir.as_deref());
    let forget_key = (cfg!(target_os = "macos") && root.is_none())
        .then_some(&forget as &dyn Fn() -> Result<(), PlatformError>);
    let report = remove(&setup, data_dir, &mut registry, &mut autostart, forget_key);
    let (title, text) = message(&report, language, System::CURRENT);
    eprintln!("{title}\n{text}");
    if !options.quiet {
        if report.is_complete() {
            os::show_info_box(&title, &text);
        } else {
            os::show_error_box(&title, &text);
        }
    }
    u8::from(!report.is_complete())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use aegis_platform::nativehost::FakeNativeHostRegistry;

    use super::*;

    /// An autostart entry in memory, shared so that the test can look at it afterwards.
    #[derive(Clone, Default)]
    struct FakeAutostart {
        enabled: Arc<Mutex<bool>>,
        fail: bool,
    }

    impl Autostart for FakeAutostart {
        fn enable(&mut self) -> Result<(), PlatformError> {
            *self.enabled.lock().unwrap() = true;
            Ok(())
        }

        fn disable(&mut self) -> Result<(), PlatformError> {
            if self.fail {
                return Err(PlatformError::failed("access denied"));
            }
            *self.enabled.lock().unwrap() = false;
            Ok(())
        }

        fn is_enabled(&self) -> Result<bool, PlatformError> {
            Ok(*self.enabled.lock().unwrap())
        }
    }

    /// A data folder with a registered host, a settings file, a key custody file and a database.
    fn registered(tag: &str) -> (PathBuf, NativeHostSetup, FakeNativeHostRegistry) {
        let data_dir =
            std::env::temp_dir().join(format!("aegis-uninstall-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).unwrap();
        for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
            std::fs::write(data_dir.join(name), name).unwrap();
        }
        let exe = std::env::current_exe().unwrap();
        let setup = crate::nativehost::setup(&exe, &data_dir);
        let mut registry = FakeNativeHostRegistry::new();
        setup.register(&mut registry).unwrap();
        assert_eq!(registry.len(), 3);
        assert!(setup.manifest_dir.is_dir());
        (data_dir, setup, registry)
    }

    #[test]
    fn everything_the_program_set_up_is_removed_and_nothing_else() {
        let (data_dir, setup, mut registry) = registered("all");
        let mut autostart = FakeAutostart::default();
        autostart.enable().unwrap();
        let report = remove(&setup, &data_dir, &mut registry, &mut autostart, None);
        assert!(report.is_complete(), "{report:?}");
        assert!(registry.is_empty());
        assert!(!*autostart.enabled.lock().unwrap());
        assert!(
            !setup.manifest_dir.exists(),
            "the empty folder is removed too"
        );
        for (_, outcome) in &report.browsers {
            assert_eq!(outcome, &BrowserOutcome::Removed);
        }
        // the data folder, the settings, the key custody and the database stay
        for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
            assert_eq!(std::fs::read_to_string(data_dir.join(name)).unwrap(), name);
        }
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn a_second_removal_has_nothing_to_do_and_is_not_an_error() {
        let (data_dir, setup, mut registry) = registered("twice");
        let mut autostart = FakeAutostart::default();
        remove(&setup, &data_dir, &mut registry, &mut autostart, None);
        let again = remove(&setup, &data_dir, &mut registry, &mut autostart, None);
        assert!(again.is_complete());
        for (_, outcome) in &again.browsers {
            assert_eq!(outcome, &BrowserOutcome::Unchanged);
        }
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn a_file_of_the_user_in_the_manifest_folder_is_kept_with_the_folder() {
        let (data_dir, setup, mut registry) = registered("foreign");
        let foreign = setup.manifest_dir.join("notes.txt");
        std::fs::write(&foreign, "mine").unwrap();
        let report = remove(
            &setup,
            &data_dir,
            &mut registry,
            &mut FakeAutostart::default(),
            None,
        );
        assert!(report.is_complete());
        assert!(registry.is_empty());
        assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "mine");
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn a_failing_autostart_does_not_stop_the_browsers_and_is_reported() {
        let (data_dir, setup, mut registry) = registered("failing");
        let mut autostart = FakeAutostart {
            fail: true,
            ..FakeAutostart::default()
        };
        let report = remove(&setup, &data_dir, &mut registry, &mut autostart, None);
        assert!(!report.is_complete());
        assert!(registry.is_empty(), "the browsers were done anyway");
        let (title, text) = message(&report, Language::English, System::Windows);
        assert_eq!(title, "Aegis: removal incomplete");
        assert!(
            text.contains("not turned off") && text.contains("access denied"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn the_message_names_the_browsers_the_folder_and_the_program_in_both_languages() {
        let (data_dir, setup, mut registry) = registered("text");
        let report = remove(
            &setup,
            &data_dir,
            &mut registry,
            &mut FakeAutostart::default(),
            None,
        );
        for (language, title, removed, kept) in [
            (
                Language::English,
                "Aegis: removal done",
                "Firefox: registration removed",
                "Not touched: your databases",
            ),
            (
                Language::Italian,
                "Aegis: rimozione completata",
                "Firefox: registrazione rimossa",
                "Non toccati: i tuoi database",
            ),
        ] {
            let (got, text) = message(&report, language, System::CURRENT);
            assert_eq!(got, title);
            for needle in [removed, kept, "Chrome", "Edge"] {
                assert!(text.contains(needle), "{needle} in {text}");
            }
            assert!(text.contains(&data_dir.display().to_string()), "{text}");
            assert!(
                text.contains(&setup.host_exe.display().to_string()),
                "{text}"
            );
        }
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[test]
    fn the_message_speaks_of_the_system_it_runs_on() {
        let report = Report {
            data_dir: PathBuf::from("data"),
            exe: PathBuf::from("aegis"),
            browsers: Vec::new(),
            autostart: Ok(()),
            custody_key: None,
        };
        for (system, language, start) in [
            (
                System::Windows,
                Language::Italian,
                "- Avvio con Windows: disattivato",
            ),
            (
                System::Windows,
                Language::English,
                "- Start with Windows: off",
            ),
            (
                System::MacOs,
                Language::Italian,
                "- Apri al login: disattivato",
            ),
            (System::MacOs, Language::English, "- Open at login: off"),
        ] {
            let (_, text) = message(&report, language, system);
            assert!(text.contains(start), "{text}");
            assert_eq!(text.contains("Windows"), system == System::Windows);
        }
    }
    #[test]
    fn the_key_in_the_keychain_is_taken_away_and_said_only_when_there_is_one() {
        let (data_dir, setup, mut registry) = registered("key");
        let mut autostart = FakeAutostart::default();
        let mut text_of = |forget: Option<&dyn Fn() -> Result<(), PlatformError>>| {
            let report = remove(&setup, &data_dir, &mut registry, &mut autostart, forget);
            let (_, text) = message(&report, Language::English, System::MacOs);
            (report.is_complete(), text)
        };
        let (complete, text) = text_of(None);
        assert!(complete && !text.contains("Keychain"), "{text}");
        let (complete, text) = text_of(Some(&|| Ok(())));
        assert!(
            complete && text.contains("Key in the Keychain: removed"),
            "{text}"
        );
        let (complete, text) = text_of(Some(&|| Err(PlatformError::failed("refused"))));
        assert!(
            !complete && text.contains("not removed") && text.contains("refused"),
            "{text}"
        );
        let _ = std::fs::remove_dir_all(&data_dir);
    }
}
