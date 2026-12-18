//! Start with Windows: a value under the current user's `Run` key (D67/3), which needs no
//! administrator rights. The value holds the quoted full path of the executable.
//!
//! The key path and the value name are parameters of [`WindowsAutostart`], so that the tests
//! work on a throwaway key and never touch the real one.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_UNSUPPORTED_TYPE,
    WIN32_ERROR,
};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegGetValueW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows::core::PCWSTR;

use super::wide;
use crate::{Autostart, PlatformError};

/// The key, under `HKEY_CURRENT_USER`, whose values are programs started at login.
pub const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

/// The name of Aegis' value under [`RUN_KEY_PATH`].
pub const RUN_VALUE_NAME: &str = "Aegis";

/// [`Autostart`] through a registry value of the current user.
#[derive(Debug, Clone)]
pub struct WindowsAutostart {
    key_path: String,
    value_name: String,
    exe: PathBuf,
}

impl WindowsAutostart {
    /// Autostart of the running executable, through the real `Run` key.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the path of the running executable is not known.
    pub fn for_current_executable() -> Result<Self, PlatformError> {
        let exe = std::env::current_exe().map_err(|e| {
            PlatformError::failed(format!("the path of the program is not known: {e}"))
        })?;
        Ok(Self::for_program(exe))
    }

    /// Autostart of `exe`, through the real `Run` key.
    pub fn for_program(exe: impl Into<PathBuf>) -> Self {
        Self::with_location(RUN_KEY_PATH, RUN_VALUE_NAME, exe)
    }

    /// Autostart of `exe` for a trial run: the `Run` key is under `root`, which stands in for
    /// `Software`, so that the real one is never touched.
    pub fn under_root(root: &str, exe: impl Into<PathBuf>) -> Self {
        Self::with_location(trial_run_key(root), RUN_VALUE_NAME, exe)
    }

    /// Autostart of `exe` through the value `value_name` of the key `key_path` (under
    /// `HKEY_CURRENT_USER`). The real program uses [`for_current_executable`]; the tests give a
    /// throwaway key.
    ///
    /// [`for_current_executable`]: Self::for_current_executable
    pub fn with_location(
        key_path: impl Into<String>,
        value_name: impl Into<String>,
        exe: impl Into<PathBuf>,
    ) -> Self {
        Self {
            key_path: key_path.into(),
            value_name: value_name.into(),
            exe: exe.into(),
        }
    }

    /// What the value must hold: the path in double quotes, so that a path with spaces is one
    /// program.
    fn command(&self) -> String {
        quoted(&self.exe)
    }
}

/// The `Run` key of a trial run: `root` stands in for `Software`.
fn trial_run_key(root: &str) -> String {
    format!(
        r"{}{}",
        root.trim_matches('\\'),
        &RUN_KEY_PATH["Software".len()..]
    )
}

fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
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

/// Opens the key (creating it when `create`), `None` when it does not exist and is not created.
fn open(key_path: &str, create: bool) -> Result<Option<Key>, PlatformError> {
    let path = wide(key_path);
    let mut handle = HKEY::default();
    let code = if create {
        // SAFETY: `path` is NUL-terminated and outlives the call; `handle` is a valid place for
        // the result; the optional pointers are `None`.
        unsafe {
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
        }
    } else {
        // SAFETY: as above.
        unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(path.as_ptr()),
                None,
                KEY_SET_VALUE | KEY_QUERY_VALUE,
                &mut handle,
            )
        }
    };
    if code.0 == 0 {
        Ok(Some(Key(handle)))
    } else if !create && (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND) {
        Ok(None)
    } else {
        Err(failure("the startup key could not be opened", code))
    }
}

impl Autostart for WindowsAutostart {
    fn enable(&mut self) -> Result<(), PlatformError> {
        let key = open(&self.key_path, true)?.expect("a created key exists");
        let name = wide(&self.value_name);
        let data: Vec<u8> = wide(&self.command())
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        // SAFETY: the key is open; `name` is NUL-terminated; `data` is a NUL-terminated UTF-16
        // string as `REG_SZ` requires, and both outlive the call.
        let code =
            unsafe { RegSetValueExW(key.0, PCWSTR(name.as_ptr()), None, REG_SZ, Some(&data)) };
        if code.0 == 0 {
            Ok(())
        } else {
            Err(failure("the startup entry could not be written", code))
        }
    }

    fn disable(&mut self) -> Result<(), PlatformError> {
        let Some(key) = open(&self.key_path, false)? else {
            return Ok(());
        };
        let name = wide(&self.value_name);
        // SAFETY: the key is open and `name` is NUL-terminated and outlives the call.
        let code = unsafe { RegDeleteValueW(key.0, PCWSTR(name.as_ptr())) };
        if code.0 == 0 || code == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(failure("the startup entry could not be removed", code))
        }
    }

    fn is_enabled(&self) -> Result<bool, PlatformError> {
        let Some(key) = open(&self.key_path, false)? else {
            return Ok(false);
        };
        let name = wide(&self.value_name);
        let mut bytes: u32 = 0;
        // first call: how big is the value
        // SAFETY: the key is open; `name` is NUL-terminated; `bytes` is a valid place for the
        // size and no data buffer is given.
        let code = unsafe {
            RegGetValueW(
                key.0,
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                None,
                Some(&mut bytes),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_UNSUPPORTED_TYPE {
            // no value, or a value of another type: it does not start us
            return Ok(false);
        }
        if code.0 != 0 && code != ERROR_MORE_DATA {
            return Err(failure("the startup entry could not be read", code));
        }
        let mut buffer = vec![0_u16; (bytes as usize).div_ceil(2) + 1];
        let mut capacity = u32::try_from(buffer.len() * 2).unwrap_or(u32::MAX);
        // SAFETY: as above, and `buffer` is writable for `capacity` bytes.
        let code = unsafe {
            RegGetValueW(
                key.0,
                PCWSTR::null(),
                PCWSTR(name.as_ptr()),
                RRF_RT_REG_SZ,
                None,
                Some(buffer.as_mut_ptr().cast()),
                Some(&mut capacity),
            )
        };
        if code == ERROR_FILE_NOT_FOUND || code == ERROR_UNSUPPORTED_TYPE {
            return Ok(false);
        }
        if code.0 != 0 {
            return Err(failure("the startup entry could not be read", code));
        }
        let units = (capacity as usize / 2).min(buffer.len());
        let end = buffer[..units]
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(units);
        let stored = String::from_utf16_lossy(&buffer[..end]);
        // Windows paths do not distinguish case
        Ok(stored.to_lowercase() == self.command().to_lowercase())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Mutex, PoisonError};

    use windows::Win32::System::Registry::{RegDeleteKeyW, RegGetValueW};

    use super::*;

    const EXE: &str = r"C:\Program Files\Aegis Test\aegis.exe";

    /// The tests share one parent key and delete it when done, so they run one at a time.
    static SERIAL: Mutex<()> = Mutex::new(());

    /// A throwaway key under `HKCU\Software\AegisTests`, deleted (with its parent when nothing
    /// else is in it) when dropped. Never the real `Run` key.
    struct Scratch {
        key: String,
        _serial: std::sync::MutexGuard<'static, ()>,
    }

    impl Scratch {
        fn new(tag: &str) -> Self {
            let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
            let key = format!(r"Software\AegisTests\{}-{tag}", std::process::id());
            assert!(
                !key.to_lowercase().contains("currentversion"),
                "never the real key"
            );
            Self {
                key,
                _serial: serial,
            }
        }

        fn autostart(&self, value: &str, exe: &str) -> WindowsAutostart {
            WindowsAutostart::with_location(self.key.clone(), value, exe)
        }

        /// The raw value as stored, read without going through the code under test.
        fn raw(&self, value: &str) -> Option<String> {
            let key = open(&self.key, false).expect("open")?;
            let name = wide(value);
            let mut buffer = vec![0_u16; 1024];
            let mut bytes = 2048_u32;
            // SAFETY: valid key and NUL-terminated name; the buffer holds `bytes` bytes.
            let code = unsafe {
                RegGetValueW(
                    key.0,
                    PCWSTR::null(),
                    PCWSTR(name.as_ptr()),
                    RRF_RT_REG_SZ,
                    None,
                    Some(buffer.as_mut_ptr().cast()),
                    Some(&mut bytes),
                )
            };
            if code.0 != 0 {
                return None;
            }
            let end = buffer.iter().position(|&u| u == 0).unwrap();
            Some(String::from_utf16_lossy(&buffer[..end]))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let delete = |path: &str| {
                let path = wide(path);
                // SAFETY: NUL-terminated path that outlives the call; the key is a scratch one.
                let _ = unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, PCWSTR(path.as_ptr())) };
            };
            delete(&self.key);
            delete(r"Software\AegisTests");
        }
    }

    #[test]
    fn enable_writes_the_quoted_path_and_is_enabled_sees_it() {
        let scratch = Scratch::new("enable");
        let mut autostart = scratch.autostart("Aegis", EXE);
        assert!(
            !autostart.is_enabled().unwrap(),
            "nothing there yet, not even the key"
        );
        autostart.enable().unwrap();
        assert_eq!(
            scratch.raw("Aegis").as_deref(),
            Some(r#""C:\Program Files\Aegis Test\aegis.exe""#)
        );
        assert!(autostart.is_enabled().unwrap());
        // enabling twice is fine and changes nothing
        autostart.enable().unwrap();
        assert!(autostart.is_enabled().unwrap());
    }

    #[test]
    fn disable_removes_the_value_and_only_that_value() {
        let scratch = Scratch::new("disable");
        let mut autostart = scratch.autostart("Aegis", EXE);
        let mut other = scratch.autostart("Other", EXE);
        autostart.enable().unwrap();
        other.enable().unwrap();
        autostart.disable().unwrap();
        assert!(!autostart.is_enabled().unwrap());
        assert_eq!(scratch.raw("Aegis"), None);
        assert!(
            other.is_enabled().unwrap(),
            "another value of the key is untouched"
        );
    }

    #[test]
    fn disable_when_nothing_is_there_is_fine() {
        let scratch = Scratch::new("absent");
        let mut autostart = scratch.autostart("Aegis", EXE);
        // not even the key exists
        autostart.disable().unwrap();
        // the key exists, the value does not
        scratch.autostart("Other", EXE).enable().unwrap();
        autostart.disable().unwrap();
        assert!(!autostart.is_enabled().unwrap());
    }

    #[test]
    fn a_value_that_starts_another_program_is_not_enabled_for_this_one() {
        let scratch = Scratch::new("different");
        scratch
            .autostart("Aegis", r"C:\Elsewhere\aegis.exe")
            .enable()
            .unwrap();
        let autostart = scratch.autostart("Aegis", EXE);
        assert!(!autostart.is_enabled().unwrap());
        // the path alone, without the quotes, is not what enable writes either
        let unquoted = scratch.autostart("Aegis", r"C:\Elsewhere\aegis.exe");
        assert!(unquoted.is_enabled().unwrap());
    }

    #[test]
    fn the_comparison_ignores_the_case_of_the_path() {
        let scratch = Scratch::new("case");
        scratch.autostart("Aegis", EXE).enable().unwrap();
        let shouting = scratch.autostart("Aegis", &EXE.to_uppercase());
        assert!(shouting.is_enabled().unwrap());
    }

    #[test]
    fn a_long_path_survives_the_round_trip() {
        let scratch = Scratch::new("long");
        let exe = format!(r"C:\{}\aegis.exe", "very long folder name ".repeat(20));
        let mut autostart = scratch.autostart("Aegis", &exe);
        autostart.enable().unwrap();
        assert!(autostart.is_enabled().unwrap());
        assert_eq!(scratch.raw("Aegis"), Some(format!("\"{exe}\"")));
    }

    #[test]
    fn a_trial_run_has_its_own_run_key_under_the_root() {
        for (root, key) in [
            (
                r"Software\AegisTest\x",
                r"Software\AegisTest\x\Microsoft\Windows\CurrentVersion\Run",
            ),
            (r"\Root\", r"Root\Microsoft\Windows\CurrentVersion\Run"),
        ] {
            let trial = WindowsAutostart::under_root(root, EXE);
            assert_eq!(trial.key_path, key);
            assert_eq!(trial.value_name, RUN_VALUE_NAME);
        }
    }

    #[test]
    fn the_real_location_is_the_current_user_run_key() {
        // only the constants: nothing is written to the real key
        assert_eq!(
            RUN_KEY_PATH,
            r"Software\Microsoft\Windows\CurrentVersion\Run"
        );
        assert_eq!(RUN_VALUE_NAME, "Aegis");
        let real = WindowsAutostart::for_current_executable().unwrap();
        assert_eq!(real.key_path, RUN_KEY_PATH);
        assert_eq!(real.value_name, RUN_VALUE_NAME);
        assert!(real.command().starts_with('"') && real.command().ends_with('"'));
    }
}
