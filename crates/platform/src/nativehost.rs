//! Registration of the native messaging host with the browsers (step 5.4).
//!
//! A browser starts the native host (the Aegis executable) only when it finds a JSON *manifest* that
//! names the program and the extensions allowed to start it. How it finds the manifest depends on
//! the system, and is behind the [`NativeHostRegistry`] trait:
//!
//! - Windows: a registry entry per browser points to the manifest, which is in a folder of ours
//!   (`WindowsNativeHostRegistry`);
//! - macOS: there is no registry; each browser reads the manifests of its own folder under
//!   `~/Library/Application Support`, by file name ([`FolderNativeHostRegistry`]).
//!
//! This module writes the manifests and drives the trait, so that everything here is tested
//! without touching what a real browser reads: the tests use [`FakeNativeHostRegistry`], and both
//! implementations take a root of their own for their tests and trial runs.
//!
//! Which extension may start the host: Firefox lists add-on ids (`allowed_extensions`), Chrome and
//! Edge list origins (`allowed_origins`, built from the extension ids).
//!
//! Approving a browser in the app (D24, `browsers.bin`) is a different thing and happens later,
//! when the extension pairs with the app; registering only makes the browser able to start the
//! host.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::PlatformError;

/// The browsers that read native messaging manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NativeHostBrowser {
    /// Mozilla Firefox.
    Firefox,
    /// Google Chrome.
    Chrome,
    /// Microsoft Edge (reads the same kind of manifest as Chrome).
    Edge,
}

impl NativeHostBrowser {
    /// Every browser, in the order they are registered.
    pub const ALL: [Self; 3] = [Self::Firefox, Self::Chrome, Self::Edge];

    /// The registry path, under the root, of the vendor key where the browser looks for hosts.
    pub fn registry_vendor_path(self) -> &'static str {
        match self {
            Self::Firefox => r"Mozilla",
            Self::Chrome => r"Google\Chrome",
            Self::Edge => r"Microsoft\Edge",
        }
    }

    /// The folder of the browser under `~/Library/Application Support` (macOS), as Mozilla, Google
    /// and Microsoft document it for the hosts of one user. Its names are not those of the registry.
    pub fn application_support_path(self) -> &'static str {
        match self {
            Self::Firefox => "Mozilla",
            Self::Chrome => "Google/Chrome",
            Self::Edge => "Microsoft Edge",
        }
    }

    /// Whether the manifest lists extension origins (Chrome and Edge) and not add-on ids.
    fn uses_origins(self) -> bool {
        !matches!(self, Self::Firefox)
    }

    /// The name part of the manifest file of the browser: Chrome and Edge share one.
    fn manifest_suffix(self) -> &'static str {
        if self.uses_origins() {
            "chrome"
        } else {
            "firefox"
        }
    }
}

/// Where a browser finds the manifest of a host: one entry per browser and host.
///
/// Only [`NativeHostSetup`] calls it, with the path of a manifest it has just written.
pub trait NativeHostRegistry: Send {
    /// The file where `browser` looks for the manifest of `host` by itself, on a system where the
    /// place of the file is all there is (macOS). `None`, the default, means that the manifest
    /// stays in the folder of the setup and an entry points at it (the Windows registry).
    fn manifest_place(&self, browser: NativeHostBrowser, host: &str) -> Option<PathBuf> {
        let _ = (browser, host);
        None
    }

    /// Points `browser`'s entry for `host` at `manifest`, creating it when it is not there.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system refuses.
    fn set(
        &mut self,
        browser: NativeHostBrowser,
        host: &str,
        manifest: &Path,
    ) -> Result<(), PlatformError>;

    /// The manifest `browser`'s entry for `host` points at, `None` when there is no entry.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the entry cannot be read.
    fn get(&self, browser: NativeHostBrowser, host: &str)
    -> Result<Option<PathBuf>, PlatformError>;

    /// Removes the entry. Not an error when there was none.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the system refuses.
    fn remove(&mut self, browser: NativeHostBrowser, host: &str) -> Result<(), PlatformError>;
}

/// A registry that lives in memory, for the tests.
#[derive(Debug, Default, Clone)]
pub struct FakeNativeHostRegistry {
    entries: BTreeMap<(NativeHostBrowser, String), PathBuf>,
}

impl FakeNativeHostRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many entries there are.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether there are no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl NativeHostRegistry for FakeNativeHostRegistry {
    fn set(
        &mut self,
        browser: NativeHostBrowser,
        host: &str,
        manifest: &Path,
    ) -> Result<(), PlatformError> {
        self.entries
            .insert((browser, host.to_owned()), manifest.to_path_buf());
        Ok(())
    }

    fn get(
        &self,
        browser: NativeHostBrowser,
        host: &str,
    ) -> Result<Option<PathBuf>, PlatformError> {
        Ok(self.entries.get(&(browser, host.to_owned())).cloned())
    }

    fn remove(&mut self, browser: NativeHostBrowser, host: &str) -> Result<(), PlatformError> {
        self.entries.remove(&(browser, host.to_owned()));
        Ok(())
    }
}

/// The folders where the browsers look for manifests on a system without a registry (macOS):
/// `<root>/<browser>/NativeMessagingHosts/<host>.json`, where the root is
/// `~/Library/Application Support`. The file being there is the whole registration, so there is no
/// entry to write: [`NativeHostSetup`] puts the manifest in that place and takes it away.
///
/// Only files are used, nothing of one system, so it is tested everywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderNativeHostRegistry {
    root: PathBuf,
}

impl FolderNativeHostRegistry {
    /// The folder, inside the one of each browser, of the manifests.
    const HOSTS_FOLDER: &str = "NativeMessagingHosts";

    /// The browsers' own folders of the user whose home folder is `home`.
    pub fn of_home(home: &Path) -> Self {
        Self::with_root(home.join("Library").join("Application Support"))
    }

    /// Folders under `root`, in place of `~/Library/Application Support`. For tests and trial
    /// runs; no browser reads them.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn place(&self, browser: NativeHostBrowser, host: &str) -> PathBuf {
        self.root
            .join(browser.application_support_path())
            .join(Self::HOSTS_FOLDER)
            .join(format!("{host}.json"))
    }
}

impl NativeHostRegistry for FolderNativeHostRegistry {
    fn manifest_place(&self, browser: NativeHostBrowser, host: &str) -> Option<PathBuf> {
        Some(self.place(browser, host))
    }

    /// Nothing to write: the manifest is already in its place. Any other path is refused, because
    /// no browser would find it.
    fn set(
        &mut self,
        browser: NativeHostBrowser,
        host: &str,
        manifest: &Path,
    ) -> Result<(), PlatformError> {
        let place = self.place(browser, host);
        if manifest == place {
            Ok(())
        } else {
            Err(PlatformError::failed(format!(
                "the browser reads {} and not {}",
                place.display(),
                manifest.display()
            )))
        }
    }

    fn get(
        &self,
        browser: NativeHostBrowser,
        host: &str,
    ) -> Result<Option<PathBuf>, PlatformError> {
        let place = self.place(browser, host);
        match fs::symlink_metadata(&place) {
            Ok(_) => Ok(Some(place)),
            Err(error) if is_absent(&error) => Ok(None),
            Err(error) => Err(PlatformError::failed(format!(
                "the manifest {} could not be read: {error}",
                place.display()
            ))),
        }
    }

    fn remove(&mut self, browser: NativeHostBrowser, host: &str) -> Result<(), PlatformError> {
        remove_manifest(&self.place(browser, host)).map(|_| ())
    }
}

/// Whether `error` says that the file, or a folder on its path, does not exist.
fn is_absent(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

/// Deletes a manifest; whether there was one.
fn remove_manifest(path: &Path) -> Result<bool, PlatformError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if is_absent(&error) => Ok(false),
        Err(error) => Err(PlatformError::failed(format!(
            "the manifest {} could not be removed: {error}",
            path.display()
        ))),
    }
}

/// What happened to one browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserOutcome {
    /// Manifest and registry entry were already as wanted.
    Unchanged,
    /// The manifest or the entry was written.
    Updated,
    /// The entry and the manifest were removed.
    Removed,
    /// Nothing to do for this browser: no extension id is known for it, so nothing is written.
    Skipped,
    /// It could not be done; the other browsers were still tried.
    Failed(PlatformError),
}

/// What [`NativeHostSetup::register`] or [`NativeHostSetup::unregister`] did, browser by browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHostReport {
    /// One outcome per browser, in the order of [`NativeHostBrowser::ALL`].
    pub browsers: Vec<(NativeHostBrowser, BrowserOutcome)>,
}

impl NativeHostReport {
    /// The outcome for `browser`.
    pub fn outcome(&self, browser: NativeHostBrowser) -> Option<&BrowserOutcome> {
        self.browsers
            .iter()
            .find(|(candidate, _)| *candidate == browser)
            .map(|(_, outcome)| outcome)
    }

    /// The first failure, if any browser failed.
    pub fn first_failure(&self) -> Option<&PlatformError> {
        self.browsers.iter().find_map(|(_, outcome)| match outcome {
            BrowserOutcome::Failed(error) => Some(error),
            _ => None,
        })
    }

    /// Whether anything was written or removed.
    pub fn changed(&self) -> bool {
        self.browsers.iter().any(|(_, outcome)| {
            matches!(outcome, BrowserOutcome::Updated | BrowserOutcome::Removed)
        })
    }
}

/// What to register: the host, where its program is, where its manifests go, and who may start it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHostSetup {
    /// The name the extension connects to (`com.aegis.nm`, D94/410).
    pub host_name: String,
    /// The line shown by the browser's tools.
    pub description: String,
    /// The program the browser starts: an absolute path.
    pub host_exe: PathBuf,
    /// The folder of the manifest files, on a system where an entry points at them.
    pub manifest_dir: PathBuf,
    /// Firefox add-on ids allowed to start the host (`aegis@aegis.local`, D94/411).
    pub firefox_extension_ids: Vec<String>,
    /// Chrome / Edge extension ids allowed to start the host. Empty: Chrome and Edge are skipped.
    pub chrome_extension_ids: Vec<String>,
}

impl NativeHostSetup {
    /// Where the manifest of `browser` goes with `registry`: the place the browser looks in by
    /// itself, if the system has one, otherwise a file of our own folder.
    fn place(&self, registry: &dyn NativeHostRegistry, browser: NativeHostBrowser) -> PathBuf {
        registry
            .manifest_place(browser, &self.host_name)
            .unwrap_or_else(|| self.manifest_path(browser))
    }

    /// The manifest file of `browser` in the folder of the setup.
    pub fn manifest_path(&self, browser: NativeHostBrowser) -> PathBuf {
        self.manifest_dir.join(format!(
            "{}.{}.json",
            self.host_name,
            browser.manifest_suffix()
        ))
    }

    /// The text of the manifest of `browser`, `None` when no extension id is known for it.
    pub fn manifest_json(&self, browser: NativeHostBrowser) -> Option<String> {
        let (key, items): (&str, Vec<String>) = if browser.uses_origins() {
            (
                "allowed_origins",
                self.chrome_extension_ids
                    .iter()
                    .map(|id| format!("chrome-extension://{id}/"))
                    .collect(),
            )
        } else {
            ("allowed_extensions", self.firefox_extension_ids.clone())
        };
        if items.is_empty() {
            return None;
        }
        let list = items
            .iter()
            .map(|item| format!("    {}", json_string(item)))
            .collect::<Vec<_>>()
            .join(",\n");
        Some(format!(
            "{{\n  \"name\": {},\n  \"description\": {},\n  \"path\": {},\n  \"type\": \"stdio\",\n  \"{key}\": [\n{list}\n  ]\n}}\n",
            json_string(&self.host_name),
            json_string(&self.description),
            json_string(&self.host_exe.display().to_string()),
        ))
    }

    /// Writes the manifests and points the registry at them, only where something differs, so
    /// that calling it at every start costs a few reads. A path that moved is corrected.
    ///
    /// A browser that fails does not stop the others; the failure is in the report.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the host program is not an existing file with an absolute path, or
    /// is a [temporary copy](is_temporary_copy): nothing is written then.
    pub fn register(
        &self,
        registry: &mut dyn NativeHostRegistry,
    ) -> Result<NativeHostReport, PlatformError> {
        // The manifest is UTF-8 JSON: a path that is not valid Unicode cannot be written in it.
        if self.host_exe.to_str().is_none() {
            return Err(PlatformError::unavailable(format!(
                "the path of the native messaging host {} is not valid Unicode",
                self.host_exe.display()
            )));
        }
        if !self.host_exe.is_absolute() || !self.host_exe.is_file() {
            return Err(PlatformError::unavailable(format!(
                "the native messaging host {} is not there",
                self.host_exe.display()
            )));
        }
        if is_temporary_copy(&self.host_exe) {
            return Err(PlatformError::unavailable(
                "macOS is running a temporary copy of the program: move it to Applications",
            ));
        }
        let mut browsers = Vec::new();
        for browser in NativeHostBrowser::ALL {
            let outcome = match self.register_one(registry, browser) {
                Ok(outcome) => outcome,
                Err(error) => BrowserOutcome::Failed(error),
            };
            browsers.push((browser, outcome));
        }
        Ok(NativeHostReport { browsers })
    }

    fn register_one(
        &self,
        registry: &mut dyn NativeHostRegistry,
        browser: NativeHostBrowser,
    ) -> Result<BrowserOutcome, PlatformError> {
        let Some(json) = self.manifest_json(browser) else {
            return Ok(BrowserOutcome::Skipped);
        };
        let path = self.place(registry, browser);
        let mut changed = false;
        // Chrome and Edge share a file: the second one finds it already right
        if fs::read_to_string(&path).ok().as_deref() != Some(json.as_str()) {
            write_atomically(&path, &json)?;
            changed = true;
        }
        if registry.get(browser, &self.host_name)?.as_deref() != Some(path.as_path()) {
            registry.set(browser, &self.host_name, &path)?;
            changed = true;
        }
        Ok(if changed {
            BrowserOutcome::Updated
        } else {
            BrowserOutcome::Unchanged
        })
    }

    /// Removes the registry entries and the manifest files. What is not there is not an error.
    pub fn unregister(&self, registry: &mut dyn NativeHostRegistry) -> NativeHostReport {
        let mut browsers = Vec::new();
        for browser in NativeHostBrowser::ALL {
            let outcome = match self.unregister_one(registry, browser) {
                Ok(outcome) => outcome,
                Err(error) => BrowserOutcome::Failed(error),
            };
            browsers.push((browser, outcome));
        }
        NativeHostReport { browsers }
    }

    fn unregister_one(
        &self,
        registry: &mut dyn NativeHostRegistry,
        browser: NativeHostBrowser,
    ) -> Result<BrowserOutcome, PlatformError> {
        let had_entry = registry.get(browser, &self.host_name)?.is_some();
        registry.remove(browser, &self.host_name)?;
        let had_file = remove_manifest(&self.place(registry, browser))?;
        Ok(if had_entry || had_file {
            BrowserOutcome::Removed
        } else {
            BrowserOutcome::Unchanged
        })
    }

    /// Whether each browser's entry points at the manifest this setup writes and the manifest is
    /// what this setup would write. Browsers with no extension id are not listed.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when an entry cannot be read.
    pub fn status(
        &self,
        registry: &dyn NativeHostRegistry,
    ) -> Result<Vec<(NativeHostBrowser, bool)>, PlatformError> {
        let mut result = Vec::new();
        for browser in NativeHostBrowser::ALL {
            let Some(json) = self.manifest_json(browser) else {
                continue;
            };
            let path = self.place(registry, browser);
            let file_ok = fs::read_to_string(&path).ok().as_deref() == Some(json.as_str());
            let entry_ok =
                registry.get(browser, &self.host_name)?.as_deref() == Some(path.as_path());
            result.push((browser, file_ok && entry_ok));
        }
        Ok(result)
    }
}

/// The path of a running program as the browsers should read it: the verbatim prefix some APIs
/// add (`\\?\C:\dir\x.exe`, `\\?\UNC\server\share\x.exe`) is dropped, because a browser
/// starts the program with a plain Win32 call and not every launcher copes with it. Links are
/// not resolved: the path is the one the program was started from. Anything else is returned
/// unchanged.
pub fn plain_program_path(path: &Path) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path.to_path_buf();
    };
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// Whether `exe` is a copy that macOS made to run it once (*app translocation*): what it does to a
/// program just downloaded, until the user moves it in the Finder. The copy is in a folder with a
/// random name and goes away with the program, so a browser must not be sent there.
pub fn is_temporary_copy(exe: &Path) -> bool {
    exe.components()
        .any(|part| part.as_os_str() == "AppTranslocation")
}

/// Writes `text` to a temporary file next to `path` and renames it over `path`, creating the
/// folder when needed: a browser never reads half a manifest.
fn write_atomically(path: &Path, text: &str) -> Result<(), PlatformError> {
    let failed = |what: &str, error: std::io::Error| {
        PlatformError::failed(format!("{what} {}: {error}", path.display()))
    };
    if let Some(folder) = path.parent() {
        fs::create_dir_all(folder).map_err(|e| failed("the folder of the manifest", e))?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(".tmp");
    let temporary = PathBuf::from(temporary);
    fs::write(&temporary, text).map_err(|e| failed("the manifest could not be written:", e))?;
    fs::rename(&temporary, path).map_err(|e| {
        let _ = fs::remove_file(&temporary);
        failed("the manifest could not be replaced:", e)
    })
}

/// `text` as a JSON string literal.
fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder that is deleted when dropped.
    struct Folder(PathBuf);

    impl Folder {
        fn new(tag: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("aegis-nativehost-{}-{tag}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CHROME_ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    fn setup(folder: &Folder, chrome: &[&str]) -> NativeHostSetup {
        let exe = folder.0.join("aegis.exe");
        fs::write(&exe, b"x").unwrap();
        NativeHostSetup {
            host_name: "com.aegis.nm".into(),
            description: "Aegis".into(),
            host_exe: exe,
            manifest_dir: folder.0.join("native-messaging"),
            firefox_extension_ids: vec!["aegis@aegis.local".into()],
            chrome_extension_ids: chrome.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    #[test]
    fn a_temporary_copy_made_by_macos_is_not_registered() {
        let folder = Folder::new("translocated");
        let mut setup = setup(&folder, &["abc"]);
        let place = setup.host_exe.with_file_name("AppTranslocation");
        let place = place.join("0A1B").join("d");
        fs::create_dir_all(&place).expect("a folder");
        let copy = place.join("aegis");
        fs::copy(&setup.host_exe, &copy).expect("a copy");
        setup.host_exe = copy;
        let mut registry = FakeNativeHostRegistry::new();
        assert!(setup.register(&mut registry).is_err());
        assert!(registry.is_empty());
        assert!(!setup.manifest_path(NativeHostBrowser::Firefox).exists());
    }

    #[test]
    fn the_firefox_manifest_names_the_host_the_program_and_the_add_on() {
        let folder = Folder::new("ff");
        let setup = setup(&folder, &[]);
        let json = setup.manifest_json(NativeHostBrowser::Firefox).unwrap();
        assert!(json.contains("\"name\": \"com.aegis.nm\""));
        assert!(json.contains("\"type\": \"stdio\""));
        assert!(json.contains("\"allowed_extensions\": [\n    \"aegis@aegis.local\"\n  ]"));
        let escaped = setup.host_exe.display().to_string().replace('\\', "\\\\");
        assert!(json.contains(&format!("\"path\": \"{escaped}\"")), "{json}");
    }

    #[test]
    fn the_chrome_manifest_lists_origins_and_is_missing_without_an_id() {
        let folder = Folder::new("chrome-json");
        let none = setup(&folder, &[]);
        assert_eq!(none.manifest_json(NativeHostBrowser::Chrome), None);
        assert_eq!(none.manifest_json(NativeHostBrowser::Edge), None);
        let some = setup(&folder, &[CHROME_ID]);
        let json = some.manifest_json(NativeHostBrowser::Edge).unwrap();
        assert!(json.contains(&format!("\"chrome-extension://{CHROME_ID}/\"")));
        assert!(!json.contains("allowed_extensions"));
        assert_eq!(
            some.manifest_path(NativeHostBrowser::Chrome),
            some.manifest_path(NativeHostBrowser::Edge),
            "Chrome and Edge share a manifest"
        );
        assert_ne!(
            some.manifest_path(NativeHostBrowser::Firefox),
            some.manifest_path(NativeHostBrowser::Chrome)
        );
    }

    #[test]
    fn json_strings_are_escaped() {
        assert_eq!(json_string("a\"b\\c\n\u{1}é"), "\"a\\\"b\\\\c\\n\\u0001é\"");
    }

    #[test]
    fn register_writes_manifests_and_entries_and_a_second_call_changes_nothing() {
        let folder = Folder::new("register");
        let setup = setup(&folder, &[CHROME_ID]);
        let mut registry = FakeNativeHostRegistry::new();
        let report = setup.register(&mut registry).unwrap();
        for browser in NativeHostBrowser::ALL {
            let entry = registry.get(browser, "com.aegis.nm").unwrap().unwrap();
            assert_eq!(entry, setup.manifest_path(browser));
            assert_eq!(
                fs::read_to_string(&entry).unwrap(),
                setup.manifest_json(browser).unwrap()
            );
        }
        assert!(report.changed());
        assert!(report.first_failure().is_none());
        let again = setup.register(&mut registry).unwrap();
        assert!(!again.changed(), "{again:?}");
        assert_eq!(
            again.outcome(NativeHostBrowser::Edge),
            Some(&BrowserOutcome::Unchanged)
        );
        assert!(setup.status(&registry).unwrap().iter().all(|(_, ok)| *ok));
    }

    #[test]
    fn without_a_chrome_id_only_firefox_is_registered() {
        let folder = Folder::new("ff-only");
        let setup = setup(&folder, &[]);
        let mut registry = FakeNativeHostRegistry::new();
        let report = setup.register(&mut registry).unwrap();
        assert_eq!(
            report.outcome(NativeHostBrowser::Firefox),
            Some(&BrowserOutcome::Updated)
        );
        assert_eq!(
            report.outcome(NativeHostBrowser::Chrome),
            Some(&BrowserOutcome::Skipped)
        );
        assert_eq!(
            report.outcome(NativeHostBrowser::Edge),
            Some(&BrowserOutcome::Skipped)
        );
        assert_eq!(registry.len(), 1);
        assert!(!setup.manifest_path(NativeHostBrowser::Chrome).exists());
    }

    #[test]
    fn a_moved_program_or_entry_is_corrected_at_the_next_call() {
        let folder = Folder::new("moved");
        let first = setup(&folder, &[]);
        let mut registry = FakeNativeHostRegistry::new();
        first.register(&mut registry).unwrap();

        // the program moved: the manifest names the new path
        let other = Folder::new("moved-to");
        let mut second = setup(&other, &[]);
        second.manifest_dir = first.manifest_dir.clone();
        let report = second.register(&mut registry).unwrap();
        assert_eq!(
            report.outcome(NativeHostBrowser::Firefox),
            Some(&BrowserOutcome::Updated)
        );
        let json = fs::read_to_string(second.manifest_path(NativeHostBrowser::Firefox)).unwrap();
        assert!(json.contains(&second.host_exe.display().to_string().replace('\\', "\\\\")));

        // the entry was changed by something else
        registry
            .set(
                NativeHostBrowser::Firefox,
                "com.aegis.nm",
                Path::new("C:/elsewhere.json"),
            )
            .unwrap();
        assert!(!second.status(&registry).unwrap()[0].1);
        let report = second.register(&mut registry).unwrap();
        assert_eq!(
            report.outcome(NativeHostBrowser::Firefox),
            Some(&BrowserOutcome::Updated)
        );
        assert!(second.status(&registry).unwrap()[0].1);
    }

    #[test]
    fn the_verbatim_prefix_is_dropped_from_the_program_path() {
        let plain = |s: &str| plain_program_path(Path::new(s));
        assert_eq!(
            plain(r"\\?\C:\Apps\Aegis\aegis.exe"),
            Path::new(r"C:\Apps\Aegis\aegis.exe")
        );
        assert_eq!(
            plain(r"\\?\UNC\srv\share\aegis.exe"),
            Path::new(r"\\srv\share\aegis.exe")
        );
        assert_eq!(plain(r"C:\Apps\aegis.exe"), Path::new(r"C:\Apps\aegis.exe"));
        // a device path is not a program path: left as it is
        assert_eq!(
            plain(r"\\?\Volume{1}\aegis.exe"),
            Path::new(r"\\?\Volume{1}\aegis.exe")
        );
    }

    #[test]
    fn a_path_with_spaces_and_non_ascii_letters_is_written_as_utf8() {
        let folder = Folder::new("unicode");
        let dir = folder.0.join("Programmi di Prova è ünï 日本");
        fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("il mio aegis (copia) è.exe");
        fs::write(&exe, b"x").unwrap();
        let mut setup = setup(&folder, &[]);
        setup.host_exe = exe.clone();
        let mut registry = FakeNativeHostRegistry::new();
        setup.register(&mut registry).unwrap();
        let bytes = fs::read(setup.manifest_path(NativeHostBrowser::Firefox)).unwrap();
        let json = String::from_utf8(bytes).expect("UTF-8");
        let escaped = exe.to_str().unwrap().replace('\\', "\\\\");
        assert!(json.contains(&format!("\"path\": \"{escaped}\"")), "{json}");
        assert!(json.contains("è ünï 日本"));
        // a second call changes nothing: the text read back is the text written
        let again = setup.register(&mut registry).unwrap();
        assert!(!again.changed());
    }

    #[test]
    fn a_missing_program_writes_nothing() {
        let folder = Folder::new("missing");
        let mut setup = setup(&folder, &[]);
        setup.host_exe = folder.0.join("nope.exe");
        let mut registry = FakeNativeHostRegistry::new();
        assert!(setup.register(&mut registry).is_err());
        assert!(registry.is_empty());
        assert!(!setup.manifest_dir.exists());
        // a relative path is refused too (the browsers need an absolute one)
        setup.host_exe = PathBuf::from("aegis.exe");
        assert!(setup.register(&mut registry).is_err());
    }

    #[test]
    fn without_a_registry_the_manifests_go_in_the_folders_the_browsers_read() {
        let folder = Folder::new("folders");
        let setup = setup(&folder, &[CHROME_ID]);
        let home = folder.0.join("home");
        let mut registry = FolderNativeHostRegistry::of_home(&home);
        let support = home.join("Library").join("Application Support");
        let places = [
            (
                NativeHostBrowser::Firefox,
                support.join("Mozilla/NativeMessagingHosts/com.aegis.nm.json"),
            ),
            (
                NativeHostBrowser::Chrome,
                support.join("Google/Chrome/NativeMessagingHosts/com.aegis.nm.json"),
            ),
            (
                NativeHostBrowser::Edge,
                support.join("Microsoft Edge/NativeMessagingHosts/com.aegis.nm.json"),
            ),
        ];

        assert!(setup.status(&registry).unwrap().iter().all(|(_, ok)| !ok));
        let report = setup.register(&mut registry).unwrap();
        assert!(report.first_failure().is_none(), "{report:?}");
        for (browser, place) in &places {
            assert_eq!(report.outcome(*browser), Some(&BrowserOutcome::Updated));
            assert_eq!(
                fs::read_to_string(place).unwrap(),
                setup.manifest_json(*browser).unwrap(),
                "{browser:?}"
            );
            assert_eq!(
                registry.get(*browser, "com.aegis.nm").unwrap().as_ref(),
                Some(place)
            );
        }
        assert!(setup.status(&registry).unwrap().iter().all(|(_, ok)| *ok));
        assert!(
            !setup.manifest_dir.exists(),
            "nothing is written in the folder of the setup"
        );
        assert!(!setup.register(&mut registry).unwrap().changed());

        // the manifest of another program in the same folder is not ours to touch
        let other = places[1].1.with_file_name("com.example.other.json");
        fs::write(&other, "{}").unwrap();
        let report = setup.unregister(&mut registry);
        for (browser, place) in &places {
            assert_eq!(report.outcome(*browser), Some(&BrowserOutcome::Removed));
            assert!(!place.exists());
        }
        assert_eq!(fs::read_to_string(&other).unwrap(), "{}");
        let again = setup.unregister(&mut registry);
        assert!(!again.changed() && again.first_failure().is_none());
    }

    #[test]
    fn without_a_registry_a_moved_program_or_a_changed_manifest_is_corrected() {
        let folder = Folder::new("folders-moved");
        let mut setup = setup(&folder, &[]);
        let mut registry = FolderNativeHostRegistry::with_root(folder.0.join("root"));
        setup.register(&mut registry).unwrap();
        let place = registry
            .manifest_place(NativeHostBrowser::Firefox, "com.aegis.nm")
            .unwrap();

        setup.host_exe = folder.0.join("moved.exe");
        fs::write(&setup.host_exe, b"x").unwrap();
        assert!(!setup.status(&registry).unwrap()[0].1);
        assert!(setup.register(&mut registry).unwrap().changed());
        assert!(fs::read_to_string(&place).unwrap().contains("moved.exe"));

        fs::write(&place, "half a manifest").unwrap();
        assert!(!setup.status(&registry).unwrap()[0].1);
        assert!(setup.register(&mut registry).unwrap().changed());
        assert!(setup.status(&registry).unwrap()[0].1);
    }

    #[test]
    fn without_a_registry_only_the_place_of_the_browser_is_accepted() {
        let folder = Folder::new("folders-place");
        let mut registry = FolderNativeHostRegistry::with_root(&folder.0);
        let (browser, host) = (NativeHostBrowser::Edge, "com.aegis.nm");
        let place = registry.manifest_place(browser, host).unwrap();
        registry.set(browser, host, &place).unwrap();
        assert!(
            registry
                .set(browser, host, &folder.0.join("elsewhere.json"))
                .is_err()
        );
        assert_eq!(registry.get(browser, host).unwrap(), None);
        // a folder of the browser that is in fact a file: no manifest there, and no failure
        fs::write(folder.0.join("Microsoft Edge"), b"x").unwrap();
        assert_eq!(registry.get(browser, host).unwrap(), None);
        registry.remove(browser, host).unwrap();
    }

    #[test]
    fn unregister_removes_entries_and_files_and_is_quiet_when_there_are_none() {
        let folder = Folder::new("unregister");
        let setup = setup(&folder, &[CHROME_ID]);
        let mut registry = FakeNativeHostRegistry::new();
        setup.register(&mut registry).unwrap();
        let report = setup.unregister(&mut registry);
        assert!(
            report
                .browsers
                .iter()
                .all(|(_, o)| o == &BrowserOutcome::Removed),
            "{report:?}"
        );
        assert!(registry.is_empty());
        assert!(!setup.manifest_path(NativeHostBrowser::Firefox).exists());
        assert!(!setup.manifest_path(NativeHostBrowser::Chrome).exists());
        let again = setup.unregister(&mut registry);
        assert!(!again.changed() && again.first_failure().is_none());
    }
}
