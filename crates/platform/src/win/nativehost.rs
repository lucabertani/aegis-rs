//! Native messaging registry entries of the browsers, under the current user's key (no
//! administrator rights): the default value of
//! `HKCU\<root>\<vendor>\NativeMessagingHosts\<host>` holds the path of the manifest.
//!
//! The root is a parameter: the program uses `Software` (the browsers' own keys), the tests and
//! the trial runs a throwaway root, so that nothing but the real program writes where a real
//! browser reads.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_UNSUPPORTED_TYPE,
    WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows::core::PCWSTR;

use super::wide;
use crate::PlatformError;
use crate::nativehost::{NativeHostBrowser, NativeHostRegistry};

/// The root of the browsers' own keys, under `HKEY_CURRENT_USER`.
pub const REAL_REGISTRY_ROOT: &str = "Software";

/// [`NativeHostRegistry`] through the registry of the current user.
#[derive(Debug, Clone)]
pub struct WindowsNativeHostRegistry {
    root: String,
}

impl WindowsNativeHostRegistry {
    /// The real entries, where Firefox, Chrome and Edge look.
    pub fn real() -> Self {
        Self::with_root(REAL_REGISTRY_ROOT)
    }

    /// Entries under `root` (a path under `HKEY_CURRENT_USER`, in place of `Software`): the
    /// vendor keys (`Mozilla`, `Google\Chrome`, `Microsoft\Edge`) are created inside it. For tests
    /// and trial runs; no browser reads it.
    pub fn with_root(root: impl Into<String>) -> Self {
        Self {
            root: root.into().trim_matches('\\').to_owned(),
        }
    }

    fn key_path(&self, browser: NativeHostBrowser, host: &str) -> String {
        format!(
            r"{}\{}\NativeMessagingHosts\{host}",
            self.root,
            browser.registry_vendor_path()
        )
    }
}

/// An open registry key, closed when dropped.
struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `RegCreateKeyExW` / `RegOpenKeyExW`, belongs to this
        // value alone, and is closed exactly once, here.
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn failure(what: &str, code: WIN32_ERROR) -> PlatformError {
    PlatformError::failed(format!("{what} (Windows error {})", code.0))
}

fn open_for_read(path: &str) -> Result<Option<Key>, PlatformError> {
    let path = wide(path);
    let mut handle = HKEY::default();
    // SAFETY: `path` is NUL-terminated and outlives the call; `handle` is a valid place for the
    // result.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(path.as_ptr()),
            None,
            KEY_QUERY_VALUE,
            &mut handle,
        )
    };
    if code.0 == 0 {
        Ok(Some(Key(handle)))
    } else if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
        Ok(None)
    } else {
        Err(failure(
            "the native messaging key could not be opened",
            code,
        ))
    }
}

impl NativeHostRegistry for WindowsNativeHostRegistry {
    fn set(
        &mut self,
        browser: NativeHostBrowser,
        host: &str,
        manifest: &Path,
    ) -> Result<(), PlatformError> {
        let path = wide(&self.key_path(browser, host));
        let mut handle = HKEY::default();
        // SAFETY: `path` is NUL-terminated and outlives the call; `handle` is a valid place for
        // the result; the optional pointers are `None`.
        let code = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(path.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                None,
                &mut handle,
                None,
            )
        };
        if code.0 != 0 {
            return Err(failure(
                "the native messaging key could not be created",
                code,
            ));
        }
        let key = Key(handle);
        let data: Vec<u8> = wide(&manifest.display().to_string())
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        // SAFETY: the key is open; no name means the default value; `data` is a NUL-terminated
        // UTF-16 string as `REG_SZ` requires and outlives the call.
        let code = unsafe { RegSetValueExW(key.0, PCWSTR::null(), None, REG_SZ, Some(&data)) };
        if code.0 == 0 {
            Ok(())
        } else {
            Err(failure(
                "the native messaging entry could not be written",
                code,
            ))
        }
    }

    fn get(
        &self,
        browser: NativeHostBrowser,
        host: &str,
    ) -> Result<Option<PathBuf>, PlatformError> {
        let Some(key) = open_for_read(&self.key_path(browser, host))? else {
            return Ok(None);
        };
        let mut bytes: u32 = 0;
        // first call: how big is the value
        // SAFETY: the key is open; `bytes` is a valid place for the size; no data buffer is given.
        let code = unsafe {
            RegGetValueW(
                key.0,
                PCWSTR::null(),
                PCWSTR::null(),
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut bytes),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_UNSUPPORTED_TYPE {
            return Ok(None);
        }
        if code.0 != 0 && code != ERROR_MORE_DATA {
            return Err(failure(
                "the native messaging entry could not be read",
                code,
            ));
        }
        let mut buffer = vec![0_u16; (bytes as usize).div_ceil(2) + 1];
        let mut capacity = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
        // SAFETY: as above, and `buffer` is writable for `capacity` bytes.
        let code = unsafe {
            RegGetValueW(
                key.0,
                PCWSTR::null(),
                PCWSTR::null(),
                RRF_RT_REG_SZ,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut capacity),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_UNSUPPORTED_TYPE {
            return Ok(None);
        }
        if code.0 != 0 {
            return Err(failure(
                "the native messaging entry could not be read",
                code,
            ));
        }
        let units = (capacity as usize / 2).min(buffer.len());
        let end = buffer[..units]
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(units);
        Ok(Some(PathBuf::from(String::from_utf16_lossy(
            &buffer[..end],
        ))))
    }

    fn remove(&mut self, browser: NativeHostBrowser, host: &str) -> Result<(), PlatformError> {
        let path = wide(&self.key_path(browser, host));
        // SAFETY: `path` is NUL-terminated and outlives the call. The key is the leaf of the host
        // (it has no subkeys, which `RegDeleteKeyW` requires).
        let code = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr())) };
        if code.0 == 0 || code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            Ok(())
        } else {
            Err(failure(
                "the native messaging entry could not be removed",
                code,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use super::*;

    /// The tests share one parent key and delete it when done, so they run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// A throwaway root under `HKCU\Software\AegisTests`, deleted when dropped. Never the keys a
    /// browser reads.
    struct Scratch {
        root: String,
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
            let root = format!(
                r"Software\AegisTests\NativeHost-{}-{tag}",
                std::process::id()
            );
            Self {
                root,
                _serial: serial,
            }
        }

        fn registry(&self) -> WindowsNativeHostRegistry {
            WindowsNativeHostRegistry::with_root(self.root.clone())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let delete = |path: String| {
                let path = wide(&path);
                // SAFETY: NUL-terminated path that outlives the call; the key is a scratch one.
                let _ = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr())) };
            };
            for browser in NativeHostBrowser::ALL {
                let vendor = browser.registry_vendor_path();
                delete(format!(
                    r"{}\{vendor}\NativeMessagingHosts\com.aegis.nm",
                    self.root
                ));
                delete(format!(r"{}\{vendor}\NativeMessagingHosts", self.root));
                delete(format!(r"{}\{vendor}", self.root));
            }
            delete(format!(r"{}\Google", self.root));
            delete(format!(r"{}\Microsoft", self.root));
            delete(self.root.clone());
            delete(r"Software\AegisTests".to_owned());
        }
    }

    #[test]
    fn the_real_root_is_the_browsers_own_key_and_a_scratch_root_is_not() {
        let real = WindowsNativeHostRegistry::real();
        assert_eq!(
            real.key_path(NativeHostBrowser::Firefox, "com.aegis.nm"),
            r"Software\Mozilla\NativeMessagingHosts\com.aegis.nm"
        );
        assert_eq!(
            real.key_path(NativeHostBrowser::Chrome, "com.aegis.nm"),
            r"Software\Google\Chrome\NativeMessagingHosts\com.aegis.nm"
        );
        assert_eq!(
            real.key_path(NativeHostBrowser::Edge, "com.aegis.nm"),
            r"Software\Microsoft\Edge\NativeMessagingHosts\com.aegis.nm"
        );
        let scratch = Scratch::new("paths");
        assert!(
            scratch
                .registry()
                .key_path(NativeHostBrowser::Chrome, "x")
                .starts_with(r"Software\AegisTests\")
        );
    }

    #[test]
    fn set_get_and_remove_round_trip_for_every_browser() {
        let scratch = Scratch::new("roundtrip");
        let mut registry = scratch.registry();
        let manifest = Path::new(r"C:\Users\Test User\Aegis\com.aegis.nm.firefox.json");
        for browser in NativeHostBrowser::ALL {
            assert_eq!(registry.get(browser, "com.aegis.nm").unwrap(), None);
            registry.set(browser, "com.aegis.nm", manifest).unwrap();
            assert_eq!(
                registry.get(browser, "com.aegis.nm").unwrap().as_deref(),
                Some(manifest)
            );
            // setting again replaces the value
            registry
                .set(browser, "com.aegis.nm", Path::new(r"C:\b.json"))
                .unwrap();
            assert_eq!(
                registry.get(browser, "com.aegis.nm").unwrap().as_deref(),
                Some(Path::new(r"C:\b.json"))
            );
            registry.remove(browser, "com.aegis.nm").unwrap();
            assert_eq!(registry.get(browser, "com.aegis.nm").unwrap(), None);
            // removing what is not there is fine
            registry.remove(browser, "com.aegis.nm").unwrap();
        }
    }

    #[test]
    fn a_whole_setup_goes_through_the_real_registry_code_on_a_scratch_root() {
        use crate::nativehost::{BrowserOutcome, NativeHostSetup};

        let scratch = Scratch::new("setup");
        let folder = std::env::temp_dir().join(format!("aegis-nh-win-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let exe = folder.join("aegis-nm-host.exe");
        std::fs::write(&exe, b"x").unwrap();
        let setup = NativeHostSetup {
            host_name: "com.aegis.nm".into(),
            description: "Aegis".into(),
            host_exe: exe,
            manifest_dir: folder.join("nm"),
            firefox_extension_ids: vec!["aegis@aegis.local".into()],
            chrome_extension_ids: vec!["abcdefghijklmnopabcdefghijklmnop".into()],
        };
        let mut registry = scratch.registry();
        let report = setup.register(&mut registry).unwrap();
        assert!(report.first_failure().is_none(), "{report:?}");
        assert_eq!(
            report.outcome(NativeHostBrowser::Edge),
            Some(&BrowserOutcome::Updated)
        );
        assert!(setup.status(&registry).unwrap().iter().all(|(_, ok)| *ok));
        assert!(!setup.register(&mut registry).unwrap().changed());
        setup.unregister(&mut registry);
        assert_eq!(
            registry
                .get(NativeHostBrowser::Firefox, "com.aegis.nm")
                .unwrap(),
            None
        );
        let _ = std::fs::remove_dir_all(&folder);
    }
}
