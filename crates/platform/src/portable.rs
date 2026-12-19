//! The services on a system that has no implementation yet: the same names and constructors as the
//! real ones, with nothing of any system inside. The program starts and opens its window; what
//! needs the system answers [`PlatformErrorKind::Unavailable`](crate::PlatformErrorKind), which
//! the app already tells the user, or does nothing when it has no way to say so.
//!
//! The macOS services take the place of these one at a time (phase M2 of `PLAN-MACOS.md`). The
//! module is also compiled in the tests of Windows, so that it cannot fall behind the traits.

use std::path::{Path, PathBuf};

use crate::browser::{BrowserLinkHandler, ConnectionId};
use crate::nativehost::{FolderNativeHostRegistry, NativeHostBrowser};
use crate::{
    Hotkey, HotkeyHandler, InstanceHandler, PickHandler, PickRequest, PickTexts, PickToken, Picked,
    PlatformError, SecretBytes, SessionHandler, TrayHandler, TrayView, VerificationHandler,
    VerifierAvailability, VerifyToken,
};

fn unavailable(what: &str) -> PlatformError {
    PlatformError::unavailable(format!("{what}: not available on this system yet"))
}

/// The window that had the keyboard before Aegis; never known here.
#[derive(Debug, Clone, Default)]
pub struct ForegroundMemory(());

/// [`AutoType`](crate::AutoType) that types nothing.
#[derive(Debug)]
pub struct AutoType;

impl AutoType {
    /// The typer; `target` is the memory of the window to type into, whatever the system keeps in
    /// it (on macOS the shortcut is here before the typing is).
    pub fn new<Memory>(target: Memory) -> Self {
        drop(target);
        Self
    }
}

impl crate::AutoType for AutoType {
    fn type_text(&mut self, _text: &str) -> Result<(), PlatformError> {
        Err(unavailable("typing"))
    }
}

/// [`Autostart`](crate::Autostart) that is always off.
#[derive(Debug)]
pub struct Autostart;

impl Autostart {
    /// Autostart of the running executable.
    ///
    /// # Errors
    ///
    /// None here.
    pub fn for_current_executable() -> Result<Self, PlatformError> {
        Ok(Self)
    }

    /// Autostart of `exe`.
    pub fn for_program(exe: impl Into<PathBuf>) -> Self {
        let _ = exe.into();
        Self
    }

    /// Autostart of `exe` for a trial run that keeps to `root`.
    pub fn under_root(root: &str, exe: impl Into<PathBuf>) -> Self {
        let _ = (root, exe.into());
        Self
    }
}

impl crate::Autostart for Autostart {
    fn enable(&mut self) -> Result<(), PlatformError> {
        Err(unavailable("starting at login"))
    }

    fn disable(&mut self) -> Result<(), PlatformError> {
        Ok(())
    }

    fn is_enabled(&self) -> Result<bool, PlatformError> {
        Ok(false)
    }
}

/// [`BrowserLink`](crate::browser::BrowserLink) that cannot be made.
#[derive(Debug)]
pub struct BrowserLink(());

impl BrowserLink {
    /// Listens on `channel`.
    ///
    /// # Errors
    ///
    /// Always [`PlatformError`].
    pub fn new(channel: &str, handler: BrowserLinkHandler) -> Result<Self, PlatformError> {
        let _ = (channel, handler);
        Err(unavailable("the link with the browsers"))
    }
}

impl crate::browser::BrowserLink for BrowserLink {
    fn send(&mut self, _connection: ConnectionId, _bytes: &[u8]) {}

    fn close(&mut self, _connection: ConnectionId) {}
}

/// [`Clipboard`](crate::Clipboard) that takes nothing.
#[derive(Debug, Default)]
pub struct Clipboard;

impl Clipboard {
    /// The clipboard.
    pub fn new() -> Self {
        Self
    }
}

impl crate::Clipboard for Clipboard {
    fn copy(&mut self, _text: &str, _sensitive: bool) -> Result<(), PlatformError> {
        Err(unavailable("the clipboard"))
    }

    fn clear(&mut self) {}
}

/// [`FilePicker`](crate::FilePicker) whose dialogs are always cancelled.
pub struct FilePicker {
    handler: PickHandler,
}

impl FilePicker {
    /// The picker; every answer goes to `handler`.
    pub fn new(handler: PickHandler) -> Self {
        Self { handler }
    }

    /// Sets the window the next dialogs belong to.
    pub fn set_owner_window(&self, window: Option<isize>) {
        let _ = window;
    }
}

impl crate::FilePicker for FilePicker {
    fn request(&mut self, token: PickToken, _request: PickRequest, _texts: PickTexts) {
        (self.handler)(Picked { token, path: None });
    }
}

/// [`GlobalHotkey`](crate::GlobalHotkey) that registers nothing.
#[derive(Debug)]
pub struct GlobalHotkey(());

impl GlobalHotkey {
    /// The shortcut; every press goes to `handler`.
    ///
    /// # Errors
    ///
    /// Always [`PlatformError`]: the program then runs without the shortcut and says so.
    pub fn new(handler: HotkeyHandler) -> Result<Self, PlatformError> {
        let _ = handler;
        Err(unavailable("the global shortcut"))
    }

    /// The memory of the window that was in front at the last press.
    pub fn foreground_memory(&self) -> ForegroundMemory {
        ForegroundMemory(())
    }
}

impl crate::GlobalHotkey for GlobalHotkey {
    fn register(&mut self, _hotkey: Hotkey) -> Result<(), PlatformError> {
        Err(unavailable("the global shortcut"))
    }

    fn unregister(&mut self) {}
}

/// [`KeyProtector`](crate::KeyProtector) that keeps nothing.
#[derive(Debug, Default)]
pub struct KeyProtector;

impl KeyProtector {
    /// The protector.
    pub fn new() -> Self {
        Self
    }
}

impl crate::KeyProtector for KeyProtector {
    fn protect(&mut self, _secret: &[u8]) -> Result<Vec<u8>, PlatformError> {
        Err(unavailable("the key custody"))
    }

    fn unprotect(&mut self, _blob: &[u8]) -> Result<SecretBytes, PlatformError> {
        Err(unavailable("the key custody"))
    }
}

/// [`LocalTimeZone`](crate::LocalTimeZone) that says UTC.
#[derive(Debug, Clone, Copy, Default)]
pub struct LocalTimeZone;

impl crate::LocalTimeZone for LocalTimeZone {
    fn utc_offset_seconds_at(&self, _unix_seconds: i64) -> i32 {
        0
    }
}

/// [`MemoryProtector`](crate::MemoryProtector) that refuses, and wipes what it was given as the
/// trait asks of a failure.
#[derive(Debug, Default)]
pub struct MemoryProtector;

impl MemoryProtector {
    /// The protector.
    pub fn new() -> Self {
        Self
    }

    fn refuse(buffer: &mut [u8]) -> Result<(), PlatformError> {
        buffer.fill(0);
        std::hint::black_box(buffer);
        Err(unavailable("the protection of the key in memory"))
    }
}

impl crate::MemoryProtector for MemoryProtector {
    fn protect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        Self::refuse(buffer)
    }

    fn unprotect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        Self::refuse(buffer)
    }
}

/// [`NativeHostRegistry`](crate::nativehost::NativeHostRegistry) by folders, the one of macOS.
#[derive(Debug, Clone)]
pub struct NativeHostRegistry {
    /// `None` when the user has no home folder: nothing can be registered.
    folders: Option<FolderNativeHostRegistry>,
}

impl NativeHostRegistry {
    /// The folders Firefox, Chrome and Edge read.
    pub fn real() -> Self {
        Self {
            folders: std::env::home_dir().map(|home| FolderNativeHostRegistry::of_home(&home)),
        }
    }

    /// Folders under `root`, for tests and trial runs; no browser reads them.
    pub fn with_root(root: impl Into<String>) -> Self {
        Self {
            folders: Some(FolderNativeHostRegistry::with_root(root.into())),
        }
    }

    fn no_home() -> PlatformError {
        PlatformError::unavailable("the user has no home folder")
    }
}

impl crate::nativehost::NativeHostRegistry for NativeHostRegistry {
    fn manifest_place(&self, browser: NativeHostBrowser, host: &str) -> Option<PathBuf> {
        self.folders.as_ref()?.manifest_place(browser, host)
    }

    fn set(
        &mut self,
        browser: NativeHostBrowser,
        host: &str,
        manifest: &Path,
    ) -> Result<(), PlatformError> {
        self.folders
            .as_mut()
            .ok_or_else(Self::no_home)?
            .set(browser, host, manifest)
    }

    fn get(
        &self,
        browser: NativeHostBrowser,
        host: &str,
    ) -> Result<Option<PathBuf>, PlatformError> {
        self.folders
            .as_ref()
            .ok_or_else(Self::no_home)?
            .get(browser, host)
    }

    fn remove(&mut self, browser: NativeHostBrowser, host: &str) -> Result<(), PlatformError> {
        self.folders
            .as_mut()
            .ok_or_else(Self::no_home)?
            .remove(browser, host)
    }
}

/// The notices of screen lock and sleep, which never come.
#[derive(Debug)]
pub struct SessionEvents(());

impl SessionEvents {
    /// The notices; each goes to `handler`.
    ///
    /// # Errors
    ///
    /// Always [`PlatformError`]: the app then warns that it will not lock itself in those cases.
    pub fn new(handler: SessionHandler) -> Result<Self, PlatformError> {
        let _ = handler;
        Err(unavailable("the notices of screen lock and sleep"))
    }
}

impl Drop for SessionEvents {
    /// Stops the notices, as dropping the real ones does: there is nothing to stop here.
    fn drop(&mut self) {}
}

/// [`SettingsDirectory`](crate::SettingsDirectory): `~/Library/Application Support/Aegis`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SettingsDirectory;

impl SettingsDirectory {
    fn of_home(home: &Path) -> PathBuf {
        home.join("Library")
            .join("Application Support")
            .join("Aegis")
    }
}

impl crate::SettingsDirectory for SettingsDirectory {
    fn settings_dir(&self) -> Option<PathBuf> {
        std::env::home_dir()
            .filter(|home| home.is_absolute())
            .map(|home| Self::of_home(&home))
    }
}

/// [`SystemLocale`](crate::SystemLocale) that does not say.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemLocale;

impl crate::SystemLocale for SystemLocale {
    fn language_tag(&self) -> Option<String> {
        None
    }
}

/// The icon of the program in the bar of the system; there is none.
#[derive(Debug)]
pub struct Tray(());

impl Tray {
    /// The icon; what the user does with it goes to `handler`.
    ///
    /// # Errors
    ///
    /// None here: the program needs a tray to start, so this one exists and shows nothing.
    pub fn new(handler: TrayHandler) -> Result<Self, PlatformError> {
        let _ = handler;
        Ok(Self(()))
    }
}

impl crate::Tray for Tray {
    fn set(&mut self, _view: &TrayView) {}
}

/// [`UrlOpener`](crate::UrlOpener) that opens nothing.
#[derive(Debug, Default)]
pub struct UrlOpener;

impl UrlOpener {
    /// The opener.
    pub fn new() -> Self {
        Self
    }
}

impl crate::UrlOpener for UrlOpener {
    fn open(&mut self, _url: &str) -> Result<(), PlatformError> {
        Err(unavailable("the browser"))
    }
}

/// [`UserVerifier`](crate::UserVerifier) that can verify nobody.
pub struct UserVerifier(());

impl UserVerifier {
    /// The verifier; every answer would go to `handler`.
    pub fn new(handler: VerificationHandler) -> Self {
        let _ = handler;
        Self(())
    }
}

impl crate::UserVerifier for UserVerifier {
    fn availability(&mut self) -> VerifierAvailability {
        VerifierAvailability::Unknown
    }

    fn request(
        &mut self,
        _token: VerifyToken,
        _message: &str,
        _window: Option<isize>,
    ) -> Result<(), PlatformError> {
        Err(unavailable("the verification of the user"))
    }
}

/// The answer to [`SingleInstance::claim`].
#[derive(Debug)]
pub enum InstanceClaim {
    /// Nobody else runs: keep this value for as long as the program runs.
    First(SingleInstance),
    /// Another Aegis already runs and was asked to show its window: exit now.
    Second,
}

/// The claim of the first Aegis. Nothing is checked here: every launch is the first one.
#[derive(Debug)]
pub struct SingleInstance(());

impl SingleInstance {
    /// Claims `name` for this process.
    ///
    /// # Errors
    ///
    /// None here.
    pub fn claim(name: &str, on_request: InstanceHandler) -> Result<InstanceClaim, PlatformError> {
        let _ = (name, on_request);
        Ok(InstanceClaim::First(Self(())))
    }
}

/// Whether the icon font of the GUI is there: it comes with the program, so always.
pub fn icon_font_installed() -> bool {
    true
}

/// Tells the user of an error. There is no message box here: the caller also writes to stderr.
pub fn show_error_box(title: &str, text: &str) {
    let _ = (title, text);
}

/// Tells the user of a result. As [`show_error_box`].
pub fn show_info_box(title: &str, text: &str) {
    let _ = (title, text);
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;
    use crate::nativehost::{NativeHostRegistry as _, NativeHostSetup};
    use crate::{
        AutoType as _, Autostart as _, Clipboard as _, FilePicker as _, KeyProtector as _,
        MemoryProtector as _, PlatformErrorKind, UrlOpener as _, UserVerifier as _,
    };

    fn is_unavailable<T>(result: Result<T, PlatformError>) -> bool {
        result.is_err_and(|error| error.kind == PlatformErrorKind::Unavailable)
    }

    #[test]
    fn what_needs_the_system_says_it_is_not_available() {
        assert!(is_unavailable(
            AutoType::new(ForegroundMemory::default()).type_text("x")
        ));
        assert!(is_unavailable(Clipboard::new().copy("x", true)));
        assert!(is_unavailable(UrlOpener::new().open("https://example.com")));
        assert!(is_unavailable(KeyProtector::new().protect(b"key")));
        assert!(is_unavailable(KeyProtector::new().unprotect(b"blob")));
        assert!(is_unavailable(GlobalHotkey::new(Box::new(|_| {}))));
        assert!(is_unavailable(SessionEvents::new(Box::new(|_| {}))));
        assert!(is_unavailable(BrowserLink::new("x", Box::new(|_| {}))));
        let mut verifier = UserVerifier::new(Box::new(|_| {}));
        assert!(!verifier.availability().is_available());
        assert!(is_unavailable(verifier.request(1, "m", None)));
        let mut autostart = Autostart::for_current_executable().unwrap();
        assert!(is_unavailable(autostart.enable()));
        assert!(autostart.disable().is_ok());
        assert!(!autostart.is_enabled().unwrap());
    }

    #[test]
    fn a_refused_protection_leaves_no_key_behind() {
        let mut buffer = [0xA5_u8; 32];
        assert!(is_unavailable(MemoryProtector::new().protect(&mut buffer)));
        assert_eq!(buffer, [0; 32]);
        let mut buffer = [0xA5_u8; 32];
        assert!(is_unavailable(
            MemoryProtector::new().unprotect(&mut buffer)
        ));
        assert_eq!(buffer, [0; 32]);
    }

    #[test]
    fn a_file_dialog_is_answered_as_cancelled() {
        let (sender, answers) = mpsc::channel();
        let mut picker = FilePicker::new(Box::new(move |picked| {
            sender.send(picked).expect("the test waits");
        }));
        picker.set_owner_window(Some(1));
        picker.request(7, PickRequest::OpenDatabase, PickTexts::default());
        assert_eq!(
            answers.try_recv().unwrap(),
            Picked {
                token: 7,
                path: None
            }
        );
    }

    #[test]
    fn the_settings_are_in_application_support() {
        assert_eq!(
            SettingsDirectory::of_home(Path::new("home")),
            Path::new("home/Library/Application Support/Aegis")
        );
    }

    #[test]
    fn the_browsers_are_registered_by_folder() {
        let root =
            std::env::temp_dir().join(format!("aegis-portable-registry-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let setup = NativeHostSetup {
            host_name: "com.aegis.nm".into(),
            description: "Aegis".into(),
            host_exe: std::env::current_exe().unwrap(),
            manifest_dir: root.join("not-used"),
            firefox_extension_ids: vec!["aegis@aegis.local".into()],
            chrome_extension_ids: Vec::new(),
        };
        let mut registry = NativeHostRegistry::with_root(root.to_str().unwrap());
        assert!(setup.register(&mut registry).unwrap().changed());
        assert!(
            root.join("Mozilla/NativeMessagingHosts/com.aegis.nm.json")
                .is_file()
        );
        assert!(setup.unregister(&mut registry).first_failure().is_none());

        let mut homeless = NativeHostRegistry { folders: None };
        assert!(is_unavailable(
            homeless.get(NativeHostBrowser::Firefox, "com.aegis.nm")
        ));
        assert!(is_unavailable(
            homeless.remove(NativeHostBrowser::Firefox, "com.aegis.nm")
        ));
        let _ = std::fs::remove_dir_all(&root);
    }
}
