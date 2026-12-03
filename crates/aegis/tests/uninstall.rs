//! `--uninstall` of the real executable (step 8.1), against a throwaway registry root and a
//! temporary data folder: the real browser keys, the real `Run` key and the real
//! `%APPDATA%\Aegis` are never touched.
#![cfg(windows)]

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output};

use aegis_platform::nativehost::{NativeHostBrowser, NativeHostRegistry};
use aegis_platform::{Autostart, RUN_VALUE_NAME, WindowsAutostart, WindowsNativeHostRegistry};

const EXE: &str = env!("CARGO_BIN_EXE_aegis");
const HOST: &str = "com.aegis.nm";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// A registry root and a data folder of this test, both deleted at the end.
struct Trial {
    root: String,
    data_dir: PathBuf,
}

impl Trial {
    fn new(tag: &str) -> Self {
        let id = format!("{}-{tag}", std::process::id());
        let data_dir = std::env::temp_dir().join(format!("aegis-uninstall-it-{id}"));
        let _ = std::fs::remove_dir_all(&data_dir);
        std::fs::create_dir_all(&data_dir).unwrap();
        Self {
            root: format!(r"Software\AegisTests\uninstall-{id}"),
            data_dir,
        }
    }

    fn run(&self, task: &[&str]) -> Output {
        Command::new(EXE)
            .args(task)
            .arg("--data-dir")
            .arg(&self.data_dir)
            .args(["--native-host-root", &self.root])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("the program starts")
    }

    fn registry(&self) -> WindowsNativeHostRegistry {
        WindowsNativeHostRegistry::with_root(self.root.clone())
    }

    fn autostart(&self) -> WindowsAutostart {
        WindowsAutostart::with_location(
            format!(r"{}\Microsoft\Windows\CurrentVersion\Run", self.root),
            RUN_VALUE_NAME,
            EXE,
        )
    }

    fn manifests(&self) -> PathBuf {
        self.data_dir.join("native-messaging")
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.data_dir);
        let _ = Command::new("reg")
            .args(["delete", &format!(r"HKCU\{}", self.root), "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        let _ = Command::new("reg")
            .args(["delete", r"HKCU\Software\AegisTests", "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

fn assert_ok(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn uninstall_takes_away_the_registrations_the_manifests_and_the_startup_entry() {
    let trial = Trial::new("all");
    assert_ok(&trial.run(&["--register-native-host"]));
    trial.autostart().enable().unwrap();
    for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
        std::fs::write(trial.data_dir.join(name), name).unwrap();
    }
    for browser in NativeHostBrowser::ALL {
        assert!(trial.registry().get(browser, HOST).unwrap().is_some());
    }
    assert!(trial.manifests().is_dir());

    let output = trial.run(&["--uninstall", "--quiet"]);
    assert_ok(&output);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Firefox"), "{stderr}");
    assert!(
        stderr.contains(&trial.data_dir.display().to_string()),
        "{stderr}"
    );

    for browser in NativeHostBrowser::ALL {
        assert_eq!(trial.registry().get(browser, HOST).unwrap(), None);
    }
    assert!(!trial.autostart().is_enabled().unwrap());
    assert!(!trial.manifests().exists());
    // the settings, the key custody and the database are left where they were
    for name in ["settings.conf", "custody.bin", "Passwords.kdbx"] {
        assert_eq!(
            std::fs::read_to_string(trial.data_dir.join(name)).unwrap(),
            name
        );
    }

    // doing it again is fine
    assert_ok(&trial.run(&["--uninstall", "--quiet"]));
}
