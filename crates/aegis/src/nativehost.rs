//! Registration of the native messaging host with Firefox, Chrome and Edge (step 5.4).
//!
//! The work is in `aegis_platform::nativehost`; this file only holds the names of the project
//! (host, extensions) and decides when to register. The program the manifests name is the
//! running executable itself (step 8.0, D115): it runs the bridge when a browser starts it. Its
//! file name is not fixed (step 8.0a, D116): the manifests hold the real path of the executable
//! that is running, as `std::env::current_exe` gives it, so renaming or moving the file is
//! enough: the next start of the default instance rewrites them. When:
//!
//! - at every start of the default instance, silently, in the background: a manifest or an entry
//!   that is missing or points elsewhere (the program moved) is corrected, like "start with
//!   Windows" (D68/211). A launch with an explicit `--data-dir` is a trial instance (D82/278)
//!   and never touches the browsers' keys;
//! - `--register-native-host` / `--unregister-native-host`: do it once and exit. With a
//!   `--data-dir` they need `--native-host-root`, a registry key of the caller's choice that
//!   stands in for `Software` (on macOS a folder, for `~/Library/Application Support`).

use std::path::{Path, PathBuf};

use aegis_platform::nativehost::NativeHostSetup;
use aegis_platform::os;

/// The host the extension connects to (D94/410).
pub const HOST_NAME: &str = "com.aegis.nm";

/// The Firefox id of the extension until it is published on AMO (D94/411).
pub const FIREFOX_EXTENSION_ID: &str = "aegis@aegis.local";

/// The Chrome / Edge id of the extension: derived from the public `key` in
/// `extension/manifest/chrome.json` and `edge.json` (same key, same id; D97, D103). A test
/// recomputes it from the manifests. The private key is kept outside the repository.
pub const CHROME_EXTENSION_IDS: &[&str] = &["ljjmblabdfpibdlpgpkpekhpckaceede"];

/// The folder, inside the data folder, of the manifest files. Not used on macOS, where each
/// browser reads a folder of its own.
pub const MANIFEST_FOLDER: &str = "native-messaging";

/// What the registration is made of, for the program `exe` (the running executable, whatever its
/// name) and manifests in `data_dir`. A verbatim prefix (`\\?\`) is dropped from `exe`.
pub fn setup(exe: &Path, data_dir: &Path) -> NativeHostSetup {
    NativeHostSetup {
        host_name: HOST_NAME.to_owned(),
        description: "Aegis password manager: bridge between the browser and the app".to_owned(),
        host_exe: aegis_platform::nativehost::plain_program_path(exe),
        manifest_dir: data_dir.join(MANIFEST_FOLDER),
        firefox_extension_ids: vec![FIREFOX_EXTENSION_ID.to_owned()],
        chrome_extension_ids: CHROME_EXTENSION_IDS
            .iter()
            .map(|id| (*id).to_owned())
            .collect(),
    }
}

/// What the command line asked to do once and exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OneShot {
    /// Register, then exit.
    Register,
    /// Remove the registration, then exit.
    Unregister,
}

/// The one-shot task of the command line, if any.
pub fn one_shot(options: &crate::args::Options) -> Option<OneShot> {
    if options.register_native_host {
        Some(OneShot::Register)
    } else if options.unregister_native_host {
        Some(OneShot::Unregister)
    } else {
        None
    }
}

/// Whether a normal start aligns the registration: only the default instance does (D82/278).
pub fn aligns_at_startup(options: &crate::args::Options) -> bool {
    options.data_dir.is_none()
}

/// The running program, by the absolute path it was started from (links are not resolved).
fn running_exe() -> Result<PathBuf, String> {
    std::env::current_exe().map_err(|e| format!("the path of the program: {e}"))
}

/// The registry of the call: the browsers' own places, or the root given with
/// `--native-host-root`.
pub fn registry(root: Option<&str>) -> os::NativeHostRegistry {
    match root {
        Some(root) => os::NativeHostRegistry::with_root(root),
        None => os::NativeHostRegistry::real(),
    }
}

/// Aligns the registration without a word: for the start of the program. Nothing is reported; a
/// browser that cannot be registered is tried again at the next start.
pub fn align_silently(data_dir: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("native-host-registration".to_owned())
        .spawn(move || {
            if let Ok(exe) = running_exe() {
                let _ = setup(&exe, &data_dir).register(&mut registry(None));
            }
        });
}

/// Runs a one-shot task. `data_dir` is the folder of the manifests.
///
/// # Errors
///
/// What went wrong, for the message box: the program is missing, or a browser could not be
/// registered.
pub fn run_one_shot(task: &OneShot, data_dir: &Path, root: Option<&str>) -> Result<(), String> {
    let setup = setup(&running_exe()?, data_dir);
    let mut registry = registry(root);
    let report = match task {
        OneShot::Register => setup.register(&mut registry).map_err(|e| e.to_string())?,
        OneShot::Unregister => setup.unregister(&mut registry),
    };
    match report.first_failure() {
        Some(error) => Err(error.to_string()),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::Options;

    #[test]
    fn the_names_are_the_ones_decided() {
        let setup = setup(Path::new(r"C:\Aegis\aegis.exe"), Path::new(r"C:\Data"));
        assert_eq!(setup.host_name, "com.aegis.nm");
        assert_eq!(setup.firefox_extension_ids, ["aegis@aegis.local"]);
        assert_eq!(setup.host_exe, Path::new(r"C:\Aegis\aegis.exe"));
        assert_eq!(
            setup.manifest_dir,
            Path::new(r"C:\Data").join("native-messaging")
        );
    }

    #[test]
    fn the_program_is_the_one_given_whatever_its_name() {
        let setup = setup(
            Path::new(r"\\?\D:\Programmi è\Il mio Aegis 日本.exe"),
            Path::new(r"C:\Data"),
        );
        assert_eq!(
            setup.host_exe,
            Path::new(r"D:\Programmi è\Il mio Aegis 日本.exe")
        );
    }

    #[test]
    fn the_running_program_is_an_absolute_path_of_this_executable() {
        let exe = running_exe().expect("path");
        assert!(exe.is_absolute());
        assert!(exe.is_file());
        assert_eq!(exe, std::env::current_exe().unwrap());
    }

    #[test]
    fn chrome_and_edge_are_registered_with_the_fixed_id() {
        let setup = setup(Path::new(r"C:\Aegis\aegis.exe"), Path::new(r"C:\Data"));
        let json = setup
            .manifest_json(aegis_platform::nativehost::NativeHostBrowser::Chrome)
            .expect("Chrome has an id");
        assert!(json.contains("chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/"));
    }

    fn manifest_key(name: &str) -> String {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../extension/manifest")
            .join(name);
        let text = std::fs::read_to_string(path).expect("manifest");
        let rest = text.split("\"key\": \"").nth(1).expect("a key field");
        rest.split('"').next().expect("closing quote").to_owned()
    }

    /// The id is what Chrome derives from the `key` of the manifest: the first 32 hex digits of
    /// the SHA-256 of the DER public key, with 0-f written as a-p.
    #[test]
    fn the_id_is_derived_from_the_key_in_the_manifests() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        let key = manifest_key("chrome.json");
        assert_eq!(
            key,
            manifest_key("edge.json"),
            "Chrome and Edge share the key"
        );
        let der = base64::engine::general_purpose::STANDARD
            .decode(&key)
            .expect("base64");
        let digest = Sha256::digest(&der);
        let id: String = digest[..16]
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 0x0f])
            .map(|nibble| char::from(b'a' + nibble))
            .collect();
        assert_eq!(CHROME_EXTENSION_IDS, [id.as_str()]);
    }

    #[test]
    fn a_trial_instance_does_not_align_the_real_keys() {
        assert!(aligns_at_startup(&Options::default()));
        let trial = Options {
            data_dir: Some(PathBuf::from("C:/tmp/x")),
            ..Options::default()
        };
        assert!(!aligns_at_startup(&trial));
    }

    #[test]
    fn one_shot_follows_the_flags() {
        assert_eq!(one_shot(&Options::default()), None);
        let register = Options {
            register_native_host: true,
            ..Options::default()
        };
        assert_eq!(one_shot(&register), Some(OneShot::Register));
        let remove = Options {
            unregister_native_host: true,
            ..Options::default()
        };
        assert_eq!(one_shot(&remove), Some(OneShot::Unregister));
    }
}
