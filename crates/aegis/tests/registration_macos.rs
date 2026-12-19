//! The registration with the browsers and `--uninstall` of the real executable on macOS (M3.3 of
//! `PLAN-MACOS.md`), against throwaway folders: the real ones of the browsers and the real
//! `~/Library/Application Support/Aegis` are never touched.
#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const EXE: &str = env!("CARGO_BIN_EXE_aegis");

/// Where each browser looks, inside `~/Library/Application Support`, and what its manifest says of
/// who may start the program.
const BROWSERS: [(&str, &str); 3] = [
    ("Mozilla", "\"aegis@aegis.local\""),
    (
        "Google/Chrome",
        "\"chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/\"",
    ),
    (
        "Microsoft Edge",
        "\"chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/\"",
    ),
];

/// A folder for the browsers and a data folder of this test, both deleted at the end.
struct Trial(PathBuf);

impl Trial {
    fn new(tag: &str) -> Self {
        let name = format!("aegis-registration-{}-{tag}", std::process::id());
        let folder = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("data")).unwrap();
        Self(folder)
    }

    fn data(&self) -> PathBuf {
        self.0.join("data")
    }

    fn run(&self, exe: &Path, task: &[&str]) -> String {
        let output: Output = Command::new(exe)
            .args(task)
            .arg("--data-dir")
            .arg(self.data())
            .arg("--native-host-root")
            .arg(self.0.join("browsers"))
            .output()
            .expect("the program starts");
        let said = String::from_utf8_lossy(&output.stderr).into_owned();
        assert!(output.status.success(), "{said}");
        said
    }

    fn manifest(&self, browser: &str) -> PathBuf {
        self.0
            .join("browsers")
            .join(browser)
            .join("NativeMessagingHosts/com.aegis.nm.json")
    }

    /// Every browser finds a manifest that names `exe` and our extension.
    fn assert_registered(&self, exe: &Path) {
        for (browser, extension) in BROWSERS {
            let text = std::fs::read_to_string(self.manifest(browser)).expect(browser);
            assert!(
                text.contains(&format!("\"path\": \"{}\"", exe.display())),
                "{text}"
            );
            assert!(text.contains(extension), "{text}");
        }
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn uninstall_takes_away_the_manifests_and_nothing_else() {
    let trial = Trial::new("all");
    trial.run(Path::new(EXE), &["--register-native-host"]);
    trial.assert_registered(Path::new(EXE));
    let other = trial.manifest("Mozilla").with_file_name("other.json");
    std::fs::write(&other, "of another program").unwrap();
    for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
        std::fs::write(trial.data().join(name), name).unwrap();
    }

    let said = trial.run(Path::new(EXE), &["--uninstall", "--quiet"]);
    assert!(said.contains(&trial.data().display().to_string()), "{said}");
    for (browser, _) in BROWSERS {
        assert!(!trial.manifest(browser).exists(), "{browser}");
    }
    assert_eq!(
        std::fs::read_to_string(other).unwrap(),
        "of another program"
    );
    for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
        let kept = std::fs::read_to_string(trial.data().join(name)).unwrap();
        assert_eq!(kept, name);
    }

    // doing it again is fine
    trial.run(Path::new(EXE), &["--uninstall", "--quiet"]);
}

#[test]
fn a_program_that_was_moved_corrects_the_manifests() {
    let trial = Trial::new("moved");
    trial.run(Path::new(EXE), &["--register-native-host"]);
    let home = trial
        .0
        .join("Applicazioni di Prova è 日本/Aegis.app/Contents/MacOS");
    std::fs::create_dir_all(&home).unwrap();
    let moved = home.join("aegis");
    std::fs::copy(EXE, &moved).unwrap();
    trial.run(&moved, &["--register-native-host"]);
    trial.assert_registered(&moved);
    trial.run(&moved, &["--unregister-native-host"]);
    for (browser, _) in BROWSERS {
        assert!(!trial.manifest(browser).exists(), "{browser}");
    }
}
