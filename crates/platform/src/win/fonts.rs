//! Is the icon font of the GUI installed? ("Segoe Fluent Icons", D78/253, D81/272)
//!
//! The GUI draws its icons with that font and falls back on "Segoe MDL2 Assets" and then on
//! texts when it is missing; this module only answers the question, so that the program can warn
//! the user at start. The font is the file `SegoeIcons.ttf` in the system fonts folder (the
//! known-folder API gives that folder; the same file the GUI looks for).

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};

use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{FOLDERID_Fonts, KF_FLAG_DEFAULT, SHGetKnownFolderPath};

/// The file of the font "Segoe Fluent Icons".
const FLUENT_ICONS_FILE: &str = "SegoeIcons.ttf";

/// Whether the font "Segoe Fluent Icons" is installed in the system fonts folder. When the
/// folder cannot be found the answer is `true`: no warning is shown for a doubt.
pub fn fluent_icons_installed() -> bool {
    fonts_folder().is_none_or(|folder| fluent_icons_in(&folder))
}

/// Whether the font file is in `fonts_dir`.
pub(crate) fn fluent_icons_in(fonts_dir: &Path) -> bool {
    fonts_dir.join(FLUENT_ICONS_FILE).is_file()
}

fn fonts_folder() -> Option<PathBuf> {
    // SAFETY: the folder id is a static; no token (the current user); the result is a string the
    // system allocated, which is read once and freed with `CoTaskMemFree` as documented.
    unsafe {
        let path = SHGetKnownFolderPath(&FOLDERID_Fonts, KF_FLAG_DEFAULT, None).ok()?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_answer_follows_the_font_file() {
        let dir = std::env::temp_dir().join(format!("aegis-fonts-check-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp folder");
        assert!(!fluent_icons_in(&dir), "empty folder");
        std::fs::write(dir.join("segmdl2.ttf"), b"").expect("file");
        assert!(!fluent_icons_in(&dir), "only the older font");
        std::fs::write(dir.join(FLUENT_ICONS_FILE), b"").expect("file");
        assert!(fluent_icons_in(&dir));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_system_fonts_folder_is_found() {
        let folder = fonts_folder().expect("the fonts folder");
        assert!(folder.is_dir(), "{folder:?}");
    }
}
