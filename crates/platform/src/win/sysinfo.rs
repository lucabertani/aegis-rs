//! Two small questions to the system: where the settings live and which language the user reads.
//!
//! - **Settings folder** ([`WindowsSettingsDirectory`]): `SHGetKnownFolderPath` with
//!   `FOLDERID_RoamingAppData` (the known-folder API follows folder redirection, the environment
//!   variable may be missing or changed), with `Aegis` appended. Nothing is created.
//! - **Language** ([`WindowsSystemLocale`]): `GetUserPreferredUILanguages` with
//!   `MUI_LANGUAGE_NAME`, first entry. That list is the one the user edits in Settings, Time &
//!   language, Language & region, "Windows display language": the first item is the language the
//!   system itself is shown in. `GetUserDefaultLocaleName` was not chosen: it is the *regional
//!   format* (dates, numbers), which many users set differently from the display language (an
//!   English Windows with Italian formats would be read as Italian). When the call fails the
//!   answer is `None`, not a guess from the regional format.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
use windows::core::PWSTR;

use crate::{SettingsDirectory, SystemLocale};

/// The name of the folder inside the per-user application data folder.
const APP_FOLDER: &str = "Aegis";

/// `%APPDATA%\Aegis`, asked to the known-folder API. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsSettingsDirectory;

impl SettingsDirectory for WindowsSettingsDirectory {
    fn settings_dir(&self) -> Option<PathBuf> {
        roaming_app_data().map(|base| app_folder(&base))
    }
}

/// `base` with the application's folder appended.
pub(crate) fn app_folder(base: &Path) -> PathBuf {
    base.join(APP_FOLDER)
}

fn roaming_app_data() -> Option<PathBuf> {
    // SAFETY: the folder id is a static; no token (the current user); the result is a string the
    // system allocated, which is read once and freed with `CoTaskMemFree` as documented.
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, None).ok()?;
        let units = path.as_wide();
        let result = if units.is_empty() {
            None
        } else {
            Some(PathBuf::from(OsString::from_wide(units)))
        };
        CoTaskMemFree(Some(path.0 as *const std::ffi::c_void));
        result
    }
}

/// The language of the Windows display, as a locale tag. See the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsSystemLocale;

impl SystemLocale for WindowsSystemLocale {
    fn language_tag(&self) -> Option<String> {
        let mut count = 0_u32;
        let mut length = 0_u32;
        // SAFETY: the first call only asks for the size: no buffer, both counters are valid.
        unsafe {
            GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, None, &mut length).ok()?;
        }
        if length == 0 {
            return None;
        }
        let mut buffer = vec![0_u16; length as usize];
        // SAFETY: the buffer holds `length` units, as the first call asked for, and `length` says
        // so; the counters are valid.
        unsafe {
            GetUserPreferredUILanguages(
                MUI_LANGUAGE_NAME,
                &mut count,
                Some(PWSTR(buffer.as_mut_ptr())),
                &mut length,
            )
            .ok()?;
        }
        first_of_multistring(&buffer)
    }
}

/// The first string of a double-NUL-terminated list of UTF-16 strings; `None` when it is empty.
pub(crate) fn first_of_multistring(units: &[u16]) -> Option<String> {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    if end == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&units[..end]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn the_app_folder_is_aegis_inside_the_base() {
        let folder = app_folder(Path::new(r"C:\Users\x\AppData\Roaming"));
        assert_eq!(folder, PathBuf::from(r"C:\Users\x\AppData\Roaming\Aegis"));
    }

    #[test]
    fn the_first_string_of_a_multistring_is_taken() {
        let mut list = utf16("it-IT");
        list.push(0);
        list.extend(utf16("en-US"));
        list.extend([0, 0]);
        assert_eq!(first_of_multistring(&list).as_deref(), Some("it-IT"));
        assert_eq!(first_of_multistring(&utf16("en")).as_deref(), Some("en"));
        assert_eq!(first_of_multistring(&[0, 0]), None);
        assert_eq!(first_of_multistring(&[]), None);
    }

    #[test]
    fn the_real_settings_folder_has_the_expected_shape_and_is_not_created() {
        // asks the real known-folder API; creates and reads nothing
        let dir = WindowsSettingsDirectory
            .settings_dir()
            .expect("a Windows user has a roaming folder");
        assert!(dir.is_absolute(), "{dir:?}");
        assert_eq!(dir.file_name().and_then(|n| n.to_str()), Some("Aegis"));
        if let Some(appdata) = std::env::var_os("APPDATA") {
            let parent = dir.parent().expect("a parent").to_string_lossy();
            assert!(
                parent
                    .trim_end_matches('\\')
                    .eq_ignore_ascii_case(appdata.to_string_lossy().trim_end_matches('\\')),
                "{parent} vs {appdata:?}"
            );
        }
    }

    #[test]
    fn the_real_locale_looks_like_a_language_tag() {
        // asks the real system; whatever the language, a tag is letters, digits and dashes
        let tag = WindowsSystemLocale
            .language_tag()
            .expect("Windows has a display language");
        assert!(tag.len() >= 2, "{tag}");
        assert!(
            tag.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'),
            "{tag}"
        );
        assert!(tag.chars().next().is_some_and(|c| c.is_ascii_alphabetic()));
    }
}
