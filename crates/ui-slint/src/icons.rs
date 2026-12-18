//! The icons of the GUI, as plain data: the 69 standard KeePass icons mapped to glyphs of the
//! icon font (D78/253, D78/254), and the choice of the font itself: the system's on Windows, the
//! one in the program on macOS (`fonts.rs`), with its icons at the same code points.
//!
//! The GUI's own icons (add, edit, ...) are mapped in `ui/icon.slint` (`IconSet.glyph`); this
//! table is the Rust counterpart for the numbers a database stores (`IconRef::Standard`). Both
//! are the only places that know code points, so replacing the icon set touches these two files,
//! the font of macOS and no screen.
//!
//! Every code point is in Microsoft's documented list of "Segoe Fluent Icons" glyphs (the name
//! in the comment of each row is Microsoft's name for it). Rows marked weak have no close
//! meaning in that font: the glyph is the nearest one and the gallery lets the user judge it.

use std::path::Path;

use aegis_ui_api::System;

/// How many standard icons a KeePass file can name (numbers 0 to 68).
pub const STANDARD_ICON_COUNT: usize = 69;

/// The glyph for a number outside 0..=68 (a file from a newer program): a blank page.
pub const FALLBACK_GLYPH: char = '\u{E7C3}'; // Page

/// The family name of the icon font of Windows 11.
pub const FLUENT_FONT: &str = "Segoe Fluent Icons";
/// The family name of its predecessor, installed on Windows 10.
pub const MDL2_FONT: &str = "Segoe MDL2 Assets";
/// The family name of the icon font that is in the program on macOS.
pub const EMBEDDED_FONT: &str = "Aegis Icons";

/// (KeePass name, glyph, weak match), indexed by the KeePass icon number.
const STANDARD: [(&str, char, bool); STANDARD_ICON_COUNT] = [
    ("Key", '\u{E8D7}', true),                // 0 Permissions
    ("World", '\u{E774}', false),             // 1 Globe
    ("Warning", '\u{E7BA}', false),           // 2 Warning
    ("Network server", '\u{E968}', true),     // 3 Network
    ("Marked directory", '\u{E77F}', true),   // 4 Paste
    ("User communication", '\u{E90A}', true), // 5 Comment
    ("Parts", '\u{ED35}', true),              // 6 Apps
    ("Notepad", '\u{EF60}', true),            // 7 TextEdit
    ("World socket", '\u{E704}', true),       // 8 InternetSharing
    ("Identity", '\u{E779}', false),          // 9 ContactInfo
    ("Paper ready", '\u{E8A5}', false),       // 10 Document
    ("Digicam", '\u{E722}', false),           // 11 Camera
    ("IR communication", '\u{E8AF}', true),   // 12 Remote
    ("Multi keys", '\u{E8D7}', true),         // 13 Permissions (the same key as 0)
    ("Energy", '\u{E945}', false),            // 14 LightningBolt
    ("Scanner", '\u{E8FE}', false),           // 15 Scan
    ("World star", '\u{E734}', true),         // 16 FavoriteStar
    ("CD-ROM", '\u{E7F1}', true),             // 17 SDCard
    ("Monitor", '\u{E7F4}', false),           // 18 TVMonitor
    ("Email", '\u{E715}', false),             // 19 Mail
    ("Configuration", '\u{F8B0}', true),      // 20 SettingsSolid
    ("Clipboard ready", '\u{F0E3}', false),   // 21 ClipboardList
    ("Paper new", '\u{EA1A}', false),         // 22 PageAdd
    ("Screen", '\u{EC77}', true),             // 23 TVMonitorSelected
    ("Energy careful", '\u{F736}', true),     // 24 WarningSolid
    ("Email box", '\u{E715}', true),          // 25 Mail (the same envelope as 19)
    ("Disk", '\u{E74E}', false),              // 26 Save
    ("Drive", '\u{EDA2}', false),             // 27 HardDrive
    ("Paper Q", '\u{E897}', true),            // 28 Help
    ("Terminal encrypted", '\u{F5B4}', true), // 29 ShieldLock
    ("Console", '\u{E756}', false),           // 30 CommandPrompt
    ("Printer", '\u{E749}', false),           // 31 Print
    ("Program icons", '\u{E71D}', false),     // 32 AllApps
    ("Run", '\u{E768}', false),               // 33 Play
    ("Settings", '\u{E713}', false),          // 34 Settings
    ("World computer", '\u{EC27}', true),     // 35 MyNetwork
    ("Archive", '\u{F012}', false),           // 36 ZipFolder
    ("Homebanking", '\u{E825}', false),       // 37 Bank
    ("Drive Windows", '\u{E8CE}', true),      // 38 MapDrive
    ("Clock", '\u{E917}', false),             // 39 Clock
    ("Email search", '\u{E721}', true),       // 40 Search
    ("Paper flag", '\u{E7C1}', true),         // 41 Flag
    ("Memory", '\u{EF40}', true),             // 42 ChipCardCreditCardReader
    ("Trash bin", '\u{E74D}', false),         // 43 Delete
    ("Note", '\u{E70B}', false),              // 44 QuickNote
    ("Expired", '\u{E916}', true),            // 45 Stopwatch
    ("Info", '\u{E946}', false),              // 46 Info
    ("Package", '\u{E7B8}', false),           // 47 Package
    ("Folder", '\u{E8B7}', false),            // 48 Folder
    ("Folder open", '\u{E838}', false),       // 49 FolderOpen
    ("Folder package", '\u{E8DE}', true),     // 50 MoveToFolder
    ("Lock open", '\u{E785}', false),         // 51 Unlock
    ("Paper locked", '\u{E8A6}', false),      // 52 ProtectedDocument
    ("Checked", '\u{E73E}', false),           // 53 CheckMark
    ("Pen", '\u{ED63}', false),               // 54 Pencil
    ("Thumbnail", '\u{E8FF}', true),          // 55 Preview
    ("Book", '\u{E8F1}', true),               // 56 Library
    ("List", '\u{EA37}', false),              // 57 List
    ("User key", '\u{E8D4}', true),           // 58 Contact2
    ("Tool", '\u{E90F}', false),              // 59 Repair
    ("Home", '\u{E80F}', false),              // 60 Home
    ("Star", '\u{E734}', false),              // 61 FavoriteStar
    ("Tux", '\u{E772}', true),                // 62 Devices
    ("Feather", '\u{EDFB}', true),            // 63 CalligraphyPen
    ("Apple", '\u{E8BE}', true),              // 64 Leaf
    ("Wiki", '\u{F000}', true),               // 65 KnowledgeArticle
    ("Money", '\u{E8C7}', true),              // 66 PaymentCard
    ("Certificate", '\u{EB95}', false),       // 67 Certificate
    ("Blackberry/Phone", '\u{E717}', false),  // 68 Phone
];

/// The name KeePass gives to standard icon `number`, or an empty string outside 0..=68.
pub fn standard_name(number: u8) -> &'static str {
    STANDARD
        .get(usize::from(number))
        .map_or("", |entry| entry.0)
}

/// The glyph that stands for standard icon `number`; [`FALLBACK_GLYPH`] outside 0..=68.
pub fn standard_glyph(number: u8) -> char {
    STANDARD
        .get(usize::from(number))
        .map_or(FALLBACK_GLYPH, |entry| entry.1)
}

/// Whether the glyph of `number` is only the nearest one available (no close meaning).
pub fn is_weak_match(number: u8) -> bool {
    STANDARD
        .get(usize::from(number))
        .is_some_and(|entry| entry.2)
}

/// The icon font to draw with, given the folder of the system fonts: "Segoe Fluent Icons" when
/// its file is there, else "Segoe MDL2 Assets" when that one is, else the first again (the
/// glyphs then show as empty boxes, and the window still works).
pub fn icon_font_in(fonts_dir: &Path) -> &'static str {
    if fonts_dir.join("SegoeIcons.ttf").is_file() {
        FLUENT_FONT
    } else if fonts_dir.join("segmdl2.ttf").is_file() {
        MDL2_FONT
    } else {
        FLUENT_FONT
    }
}

/// The icon font to draw with on this machine: on Windows see [`icon_font_in`], with the system
/// fonts folder taken from `WINDIR`; on macOS [`EMBEDDED_FONT`].
pub fn icon_font() -> &'static str {
    match System::CURRENT {
        System::Windows => match std::env::var_os("WINDIR") {
            Some(windir) => icon_font_in(&Path::new(&windir).join("Fonts")),
            None => FLUENT_FONT,
        },
        System::MacOs => EMBEDDED_FONT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The source of the GUI's own icon table.
    const ICON_SLINT: &str = include_str!("../ui/icon.slint");

    #[test]
    fn every_standard_number_has_a_name_and_a_real_glyph() {
        for number in 0..=68_u8 {
            assert!(!standard_name(number).is_empty(), "number {number}");
            let glyph = standard_glyph(number);
            assert!(
                ('\u{E000}'..='\u{F8FF}').contains(&glyph),
                "number {number}: {glyph:?} is not in the private use area of the font"
            );
            assert_ne!(glyph, FALLBACK_GLYPH, "number {number} uses the fallback");
        }
    }

    #[test]
    fn numbers_outside_the_standard_set_use_the_fallback() {
        for number in [69_u8, 70, 100, 255] {
            assert_eq!(standard_glyph(number), FALLBACK_GLYPH);
            assert_eq!(standard_name(number), "");
            assert!(!is_weak_match(number));
        }
    }

    #[test]
    fn the_table_has_exactly_69_entries_and_known_names() {
        assert_eq!(STANDARD.len(), 69);
        assert_eq!(standard_name(0), "Key");
        assert_eq!(standard_name(34), "Settings");
        assert_eq!(standard_name(43), "Trash bin");
        assert_eq!(standard_name(68), "Blackberry/Phone");
        let names: std::collections::HashSet<_> = STANDARD.iter().map(|e| e.0).collect();
        assert_eq!(names.len(), 69, "two icons share a name");
    }

    #[test]
    fn some_matches_are_weak_and_most_are_not() {
        let weak = (0..=68_u8).filter(|n| is_weak_match(*n)).count();
        assert!((10..=40).contains(&weak), "{weak} weak matches");
        assert!(!is_weak_match(1) && is_weak_match(62));
    }

    #[test]
    fn the_font_choice_follows_the_files() {
        let dir = std::env::temp_dir().join(format!("aegis-fonts-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp folder");
        assert_eq!(icon_font_in(&dir), FLUENT_FONT, "no font file at all");
        std::fs::write(dir.join("segmdl2.ttf"), b"").expect("file");
        assert_eq!(icon_font_in(&dir), MDL2_FONT);
        std::fs::write(dir.join("SegoeIcons.ttf"), b"").expect("file");
        assert_eq!(icon_font_in(&dir), FLUENT_FONT);
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// The names of the variants of `IconName` in `icon.slint`, except `none`.
    fn enum_variants() -> Vec<String> {
        let start = ICON_SLINT.find("export enum IconName {").expect("enum");
        let body = &ICON_SLINT[start..];
        let body = &body[body.find('{').expect("{") + 1..body.find('}').expect("}")];
        body.split(',')
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty() && v != "none")
            .collect()
    }

    #[test]
    fn every_ui_icon_is_mapped_to_a_glyph_in_icon_slint() {
        let variants = enum_variants();
        assert!(variants.len() >= 45, "{} icons", variants.len());
        for variant in &variants {
            let line = ICON_SLINT
                .lines()
                .find(|l| l.contains(&format!("name == IconName.{variant} {{")))
                .unwrap_or_else(|| panic!("icon `{variant}` has no glyph"));
            let code = line
                .split("\\u{")
                .nth(1)
                .and_then(|rest| rest.split('}').next())
                .unwrap_or_else(|| panic!("icon `{variant}` has no code point"));
            let value = u32::from_str_radix(code, 16).expect("hex");
            assert!((0xE000..=0xF8FF).contains(&value), "{variant}: {code}");
        }
    }

    #[test]
    fn the_required_ui_icons_exist() {
        let variants = enum_variants();
        for needed in [
            "add",
            "edit",
            "delete",
            "copy",
            "lock",
            "unlock",
            "search",
            "settings",
            "show",
            "hide",
            "generate",
            "key",
            "user",
            "link",
            "globe",
            "note",
            "attachment",
            "tag",
            "clock",
            "history",
            "folder",
            "folder-open",
            "chevron-right",
            "chevron-down",
            "chevron-up",
            "chevron-left",
            "close",
            "check",
            "warning",
            "error",
            "info",
            "more",
            "save",
            "open-file",
            "new-database",
            "trash",
            "restore",
            "totp",
            "passkey",
            "quick-search",
            "sort-up",
            "sort-down",
            "drag-handle",
            "external-link",
            "clear",
        ] {
            assert!(
                variants.iter().any(|v| v == needed),
                "missing icon {needed}"
            );
        }
    }
}
