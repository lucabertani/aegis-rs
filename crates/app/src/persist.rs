//! The settings file: what it holds, how it is read and written, and when the app saves it
//! (step 2.4; D60/152-153, D61/168-170).
//!
//! # Format
//!
//! Plain UTF-8 text, one `key = value` per line, written in a fixed order by this module (no
//! library). A line that is empty or starts with `#` is a comment; there are no comments after a
//! value. Spaces around the key and the value are ignored. Keys are case-insensitive when read.
//!
//! | key | value |
//! |-----|-------|
//! | `format_version` | whole number; this module writes 1 |
//! | `start_at_login`, `start_minimized`, `close_minimizes`, `minimize_to_tray`, `save_automatically`, `key_custody`, `hello_unlock` | `true` or `false` |
//! | `key_custody_warning_due` | `true` or `false`; internal state, not a setting: the key-file warning of key custody is still to be shown (D76/243); absent is `false` |
//! | `global_shortcut` | modifiers and key joined by `+`, e.g. `ctrl+shift+space` (see [`chord_to_text`]) |
//! | `auto_lock_minutes`, `clipboard_clear_seconds` | whole number within the bounds of the settings window |
//! | `theme` | `dark` or `light` |
//! | `language` | `it` or `en`; written only once the user has chosen a language |
//! | `last_database`, `last_key_file` | a path in double quotes, see [`quote`] |
//! | `groups_width` | width in pixels of the groups pane, from 140 to 1200 (D144); written only once the user has dragged its border, absent: 200; a double click on the border removes it |
//! | `window_width`, `window_height` | size of the main window in logical pixels without the frame, from 760 x 440 to 16384 (D147); written only once the user has resized or maximized the window; absent: 960 and 620 |
//! | `window_x`, `window_y` | top left corner of the main window in physical pixels of the desktop on Windows, in points on macOS, from -31000 to 31000 (D148); written with the size, once the position is known |
//! | `window_maximized` | `true` or `false` (D147); written with the two above |
//! | `column_title`, `column_username`, `column_third`, `column_group` | width in pixels of a column of the entry list, from 40 to 1200 (`column_third` is the URL column, `column_group` the third column while a search shows the group, D139/915); written only once the user has dragged a column border (D136), absent: the app fits the column to the content; "Automatic widths" removes them |
//!
//! A path is written between double quotes with `\\`, `\"`, `\n`, `\r`, `\t` and `\u{hex}` as the
//! only escapes, so spaces, `=`, `#`, non-ASCII characters and the backslashes of a Windows
//! path come back exactly. A value that does not start with a quote is read as it stands (a path
//! typed by hand).
//!
//! # Reading never fails
//!
//! A missing file gives the defaults. In a damaged one every line is judged alone: a line that
//! is not valid UTF-8, has no `=`, has an unusable key, or whose value is malformed or outside
//! its bounds (the very rules of the settings window: [`Settings::apply`]) is skipped and that
//! setting keeps its default; every other line is kept. Keys this version does not know are kept
//! as they are and written back after the known ones. Comments are not kept.
//!
//! A file that was damaged in this way (a line skipped, content that is not UTF-8, a file over
//! the size limit or one that cannot be read) is kept as `settings.conf.bad` just before the
//! first write of the run replaces it (D63/187); see [`SettingsStore::keep_damaged`](crate::SettingsStore::keep_damaged). Unknown
//! keys and a newer version are not damage.
//!
//! # Writing
//!
//! Whenever a setting changes, or the remembered database changes, the whole file is written
//! again at the next [`App::pump`](crate::App::pump), through the injected
//! [`SettingsStore`](crate::SettingsStore) (atomic). The file never holds a secret: no
//! password, no key material, no derived key; the key file is remembered by its path only.
//! `key_custody` only says whether the start already unlocked is wanted: the protected key is
//! in a file of its own (see the `custody` module). `hello_unlock` only says whether the unlock
//! with Windows Hello is wanted: the key it uses is never on disk (see the `hello` module).

use aegis_ui_api::{
    ColumnWidths, Key, KeyChord, Language, MainWindow, Modifiers, NoticeKind, SettingChange, Theme,
    WindowGeometry, WindowPosition,
};

use crate::App;
use crate::columns::UserColumns;
use crate::settings::Settings;
use crate::text::Msg;

/// The format version this code writes.
pub(crate) const FORMAT_VERSION: u32 = 1;

/// Most unknown lines kept (a damaged file cannot grow the app without bound).
const MAX_EXTRA_LINES: usize = 256;

const HEADER: &str = "\
# Aegis settings.
# One `key = value` per line; a line starting with # is a comment.
# Aegis rewrites this file when a setting changes: edit it while Aegis is closed.
";

/// What the file held, after reading.
#[derive(Debug, Clone)]
pub(crate) struct Loaded {
    /// The settings: what the file said, the default for the rest.
    pub settings: Settings,
    /// The language the user chose, when the file has one.
    pub language_chosen: Option<Language>,
    /// The database opened last.
    pub last_database: Option<String>,
    /// The key file of that database.
    pub last_key_file: Option<String>,
    /// The key-custody warning about a key file is still due (D76/243).
    pub custody_warning_due: bool,
    /// The widths of the entry list columns the user chose (D136), when there are any.
    pub columns: UserColumns,
    /// The width of the groups pane the user chose (D144), when there is one.
    pub groups_width: Option<u16>,
    /// The size of the main window the user chose (D147), when there is one.
    pub window: Option<WindowGeometry>,
    /// Lines with keys this version does not know, as found.
    pub extra: Vec<(String, String)>,
    /// The format version found (at least 1).
    pub version: u32,
    /// The file was damaged: a line was skipped (invalid, malformed or out of bounds), the
    /// content was not valid UTF-8, it was over the size limit, or it could not be read
    /// (D63/187). Unknown keys and a newer format version are not damage.
    pub damaged: bool,
}

impl Loaded {
    /// No file: `defaults`, in `system_language`.
    pub(crate) fn fresh(defaults: Settings, system_language: Language) -> Self {
        let mut settings = defaults;
        settings.values.language = system_language;
        Self {
            settings,
            language_chosen: None,
            last_database: None,
            last_key_file: None,
            custody_warning_due: false,
            columns: UserColumns::default(),
            groups_width: None,
            window: None,
            extra: Vec::new(),
            version: FORMAT_VERSION,
            damaged: false,
        }
    }

    /// A file that exists but could not be read: the defaults, and a damaged file.
    pub(crate) fn unreadable(defaults: Settings, system_language: Language) -> Self {
        Self {
            damaged: true,
            ..Self::fresh(defaults, system_language)
        }
    }
}

/// What the app keeps of the file between reading and writing it.
#[derive(Debug)]
pub(crate) struct Persist {
    /// The language the user chose; only then is it written (D60/153).
    pub language_chosen: Option<Language>,
    /// The database opened last (D61/170).
    pub last_database: Option<String>,
    /// Its key file.
    pub last_key_file: Option<String>,
    /// The key-custody setting was turned on and no key was written since: the warning about
    /// a key file is due with the first one (D74/236). Kept in the file so that a restart does
    /// not lose it (D76/243).
    pub custody_warning_due: bool,
    /// The column widths the user chose (D136); one not set is fitted to the content and not
    /// written.
    pub columns: UserColumns,
    /// The width of the groups pane the user chose (D144); written only when set.
    pub groups_width: Option<u16>,
    /// The size of the main window the user chose (D147), when there is one.
    pub window: Option<WindowGeometry>,
    extra: Vec<(String, String)>,
    version: u32,
    /// The file must be written at the next pump.
    dirty: bool,
    /// The file read at the start was damaged and has not been kept as `.bad` yet; done once,
    /// just before the first write of this run (D63/187).
    keep_damaged: bool,
}

impl Persist {
    pub(crate) fn new(loaded: &Loaded) -> Self {
        Self {
            language_chosen: loaded.language_chosen,
            last_database: loaded.last_database.clone(),
            last_key_file: loaded.last_key_file.clone(),
            custody_warning_due: loaded.custody_warning_due,
            columns: loaded.columns,
            groups_width: loaded.groups_width,
            window: loaded.window,
            extra: loaded.extra.clone(),
            version: loaded.version,
            dirty: false,
            keep_damaged: loaded.damaged,
        }
    }
}

/// The language a locale tag names: Italian for `it`, `it-IT`, `it_IT`, `Italian_Italy.1252`,
/// English for everything else (D28: only these two exist; D60/153).
pub(crate) fn language_from_tag(tag: &str) -> Language {
    let lower = tag.trim().to_ascii_lowercase();
    let primary = lower.split(['-', '_', '.', '@']).next().unwrap_or("");
    if matches!(primary, "it" | "ita" | "italian") {
        Language::Italian
    } else {
        Language::English
    }
}

// ---- reading -----------------------------------------------------------------------------

/// Reads a settings file. `defaults` are the values for whatever the file does not say validly;
/// `system_language` is the language when the file has no valid `language`.
pub(crate) fn parse(data: &[u8], defaults: Settings, system_language: Language) -> Loaded {
    let mut loaded = Loaded::fresh(defaults, system_language);
    let data = data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data);
    for raw in data.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(raw) else {
            loaded.damaged = true;
            continue;
        };
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            loaded.damaged = true;
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if !is_key(key) {
            loaded.damaged = true;
            continue;
        }
        if !read_entry(&mut loaded, key, value) {
            loaded.damaged = true;
        }
    }
    loaded
}

fn is_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Reads one `key = value`; `false` when the value is unusable (the setting keeps its default).
fn read_entry(loaded: &mut Loaded, key: &str, value: &str) -> bool {
    let settings = &mut loaded.settings;
    let mut apply = |change: Option<SettingChange>| match change {
        // a refusal (out of bounds, a shortcut with no Ctrl/Alt/Win) leaves the default
        Some(change) => settings.apply(change).is_ok(),
        None => false,
    };
    match key.to_ascii_lowercase().as_str() {
        "format_version" => {
            if let Ok(version) = value.parse::<u32>()
                && version >= 1
            {
                loaded.version = version;
                true
            } else {
                false
            }
        }
        "start_at_login" => apply(boolean(value).map(SettingChange::StartAtLogin)),
        "start_minimized" => apply(boolean(value).map(SettingChange::StartMinimized)),
        "close_minimizes" => apply(boolean(value).map(SettingChange::CloseMinimizes)),
        "minimize_to_tray" => apply(boolean(value).map(SettingChange::MinimizeToTray)),
        "save_automatically" => apply(boolean(value).map(SettingChange::SaveAutomatically)),
        "key_custody" => apply(boolean(value).map(SettingChange::KeyCustody)),
        "hello_unlock" => apply(boolean(value).map(SettingChange::HelloUnlock)),
        "key_custody_warning_due" => {
            if let Some(due) = boolean(value) {
                loaded.custody_warning_due = due;
                true
            } else {
                false
            }
        }
        "global_shortcut" => apply(chord_from_text(value).map(SettingChange::GlobalShortcut)),
        "auto_lock_minutes" => apply(number(value).map(SettingChange::AutoLockMinutes)),
        "clipboard_clear_seconds" => apply(number(value).map(SettingChange::ClipboardClearSeconds)),
        "theme" => apply(theme(value).map(SettingChange::Theme)),
        "language" => {
            if let Some(language) = language(value) {
                loaded.language_chosen = Some(language);
                loaded.settings.values.language = language;
                true
            } else {
                false
            }
        }
        "column_title" | "column_username" | "column_third" | "column_group" => {
            let Some(width) = number(value)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|w| (ColumnWidths::MIN..=ColumnWidths::MAX).contains(w))
            else {
                return false;
            };
            let columns = &mut loaded.columns;
            match key.to_ascii_lowercase().as_str() {
                "column_title" => columns.title = Some(width),
                "column_username" => columns.username = Some(width),
                "column_group" => columns.group = Some(width),
                _ => columns.url = Some(width),
            }
            true
        }
        "groups_width" => {
            let Some(width) = number(value)
                .and_then(|n| u16::try_from(n).ok())
                .filter(|w| {
                    (MainWindow::GROUPS_WIDTH_MIN..=MainWindow::GROUPS_WIDTH_MAX).contains(w)
                })
            else {
                return false;
            };
            loaded.groups_width = Some(width);
            true
        }
        "window_width" => {
            let Some(width) = window_side(value, WindowGeometry::WIDTH_MIN) else {
                return false;
            };
            loaded.window.get_or_insert_default().width = width;
            true
        }
        "window_height" => {
            let Some(height) = window_side(value, WindowGeometry::HEIGHT_MIN) else {
                return false;
            };
            loaded.window.get_or_insert_default().height = height;
            true
        }
        "window_x" | "window_y" => {
            let Some(at) = value
                .parse::<i32>()
                .ok()
                .filter(|at| (-WindowPosition::MAX..=WindowPosition::MAX).contains(at))
            else {
                return false;
            };
            let position = loaded
                .window
                .get_or_insert_default()
                .position
                .get_or_insert(WindowPosition { x: 0, y: 0 });
            if key.eq_ignore_ascii_case("window_x") {
                position.x = at;
            } else {
                position.y = at;
            }
            true
        }
        "window_maximized" => {
            let Some(maximized) = boolean(value) else {
                return false;
            };
            loaded.window.get_or_insert_default().maximized = maximized;
            true
        }
        "last_database" => {
            loaded.last_database = unquote(value);
            loaded.last_database.is_some()
        }
        "last_key_file" => {
            loaded.last_key_file = unquote(value);
            loaded.last_key_file.is_some()
        }
        _ => {
            loaded.extra.retain(|(known, _)| known != key);
            if loaded.extra.len() < MAX_EXTRA_LINES {
                loaded.extra.push((key.to_owned(), value.to_owned()));
                true
            } else {
                // dropped for the cap: the rewrite loses it (question 200)
                false
            }
        }
    }
}

fn boolean(value: &str) -> Option<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn number(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn theme(value: &str) -> Option<Theme> {
    match value.to_ascii_lowercase().as_str() {
        "dark" => Some(Theme::Dark),
        "light" => Some(Theme::Light),
        _ => None,
    }
}

fn language(value: &str) -> Option<Language> {
    match value.to_ascii_lowercase().as_str() {
        "it" => Some(Language::Italian),
        "en" => Some(Language::English),
        _ => None,
    }
}

// ---- writing -----------------------------------------------------------------------------

/// The text of the settings file for `settings` and what `state` remembers.
pub(crate) fn render(settings: &Settings, state: &Persist) -> String {
    use std::fmt::Write as _;
    let values = &settings.values;
    let mut out = String::from(HEADER);
    let mut line = |key: &str, value: &str| {
        // writing to a String cannot fail
        let _ = writeln!(out, "{key} = {value}");
    };
    line(
        "format_version",
        &state.version.max(FORMAT_VERSION).to_string(),
    );
    line("start_at_login", bool_text(values.start_at_login));
    line("start_minimized", bool_text(values.start_minimized));
    line("close_minimizes", bool_text(values.close_minimizes));
    line("minimize_to_tray", bool_text(values.minimize_to_tray));
    line("global_shortcut", &chord_to_text(&values.global_shortcut));
    line("auto_lock_minutes", &values.auto_lock_minutes.to_string());
    line(
        "clipboard_clear_seconds",
        &values.clipboard_clear_seconds.to_string(),
    );
    line(
        "theme",
        match values.theme {
            Theme::Dark => "dark",
            Theme::Light => "light",
        },
    );
    line("save_automatically", bool_text(values.save_automatically));
    line("key_custody", bool_text(values.key_custody));
    line(
        "key_custody_warning_due",
        bool_text(state.custody_warning_due),
    );
    line("hello_unlock", bool_text(values.hello_unlock));
    if let Some(chosen) = state.language_chosen {
        line(
            "language",
            match chosen {
                Language::Italian => "it",
                Language::English => "en",
            },
        );
    }
    let columns = state.columns;
    for (key, width) in [
        ("column_title", columns.title),
        ("column_username", columns.username),
        ("column_third", columns.url),
        ("column_group", columns.group),
    ] {
        if let Some(width) = width {
            line(key, &width.to_string());
        }
    }
    if let Some(width) = state.groups_width {
        line("groups_width", &width.to_string());
    }
    if let Some(window) = state.window {
        line("window_width", &window.width.to_string());
        line("window_height", &window.height.to_string());
        if let Some(position) = window.position {
            line("window_x", &position.x.to_string());
            line("window_y", &position.y.to_string());
        }
        line("window_maximized", bool_text(window.maximized));
    }
    if let Some(path) = &state.last_database {
        line("last_database", &quote(path));
    }
    if let Some(path) = &state.last_key_file {
        line("last_key_file", &quote(path));
    }
    if !state.extra.is_empty() {
        out.push_str("# Keys this version of Aegis does not know, kept as they were.\n");
        for (key, value) in &state.extra {
            let _ = writeln!(out, "{key} = {value}");
        }
    }
    out
}

/// A width or height of the main window, from `min` to the largest accepted (D147).
fn window_side(value: &str, min: u16) -> Option<u16> {
    number(value)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|side| (min..=WindowGeometry::SIDE_MAX).contains(side))
}

fn bool_text(on: bool) -> &'static str {
    if on { "true" } else { "false" }
}

/// `text` between double quotes, with the escapes the module documentation lists.
pub(crate) fn quote(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The text a value stands for: the content of a quoted value, or a value without quotes as it
/// is. `None` for an empty text or a malformed quoted value.
pub(crate) fn unquote(value: &str) -> Option<String> {
    let Some(rest) = value.strip_prefix('"') else {
        return (!value.is_empty()).then(|| value.to_owned());
    };
    let inner = rest.strip_suffix('"')?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return None,
            '\\' => match chars.next()? {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    if chars.next()? != '{' {
                        return None;
                    }
                    let mut digits = String::new();
                    loop {
                        match chars.next()? {
                            '}' => break,
                            d if d.is_ascii_hexdigit() && digits.len() < 8 => digits.push(d),
                            _ => return None,
                        }
                    }
                    out.push(char::from_u32(u32::from_str_radix(&digits, 16).ok()?)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
    (!out.is_empty()).then_some(out)
}

/// A key chord as written in the file: `ctrl`, `alt`, `shift`, `win` in that order, then the
/// key, joined by `+`. Keys are `space`, `enter`, `escape`, `tab`, `backspace`, `delete`, `up`,
/// `down`, `left`, `right`, `home`, `end`, `pageup`, `pagedown`, `f<n>`, a lowercase ASCII
/// letter or digit as itself, and any other character as `char:<hex code point>`.
pub(crate) fn chord_to_text(chord: &KeyChord) -> String {
    let mut parts: Vec<String> = Vec::new();
    let modifiers = chord.modifiers;
    for (on, name) in [
        (modifiers.ctrl, "ctrl"),
        (modifiers.alt, "alt"),
        (modifiers.shift, "shift"),
        (modifiers.logo, "win"),
    ] {
        if on {
            parts.push(name.to_owned());
        }
    }
    parts.push(match chord.key {
        Key::Char(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => c.to_string(),
        Key::Char(c) => format!("char:{:x}", u32::from(c)),
        Key::Enter => "enter".to_owned(),
        Key::Escape => "escape".to_owned(),
        Key::Space => "space".to_owned(),
        Key::Tab => "tab".to_owned(),
        Key::Backspace => "backspace".to_owned(),
        Key::Delete => "delete".to_owned(),
        Key::Up => "up".to_owned(),
        Key::Down => "down".to_owned(),
        Key::Left => "left".to_owned(),
        Key::Right => "right".to_owned(),
        Key::Home => "home".to_owned(),
        Key::End => "end".to_owned(),
        Key::PageUp => "pageup".to_owned(),
        Key::PageDown => "pagedown".to_owned(),
        Key::F(n) => format!("f{n}"),
    });
    parts.join("+")
}

/// The chord a text stands for; `None` when it is not exactly modifiers and one key.
pub(crate) fn chord_from_text(text: &str) -> Option<KeyChord> {
    let mut modifiers = Modifiers::default();
    let mut key = None;
    for token in text.split('+') {
        let token = token.trim().to_ascii_lowercase();
        let slot = match token.as_str() {
            "ctrl" => &mut modifiers.ctrl,
            "alt" => &mut modifiers.alt,
            "shift" => &mut modifiers.shift,
            "win" => &mut modifiers.logo,
            _ => {
                if key.is_some() {
                    return None;
                }
                key = Some(key_from_text(&token)?);
                continue;
            }
        };
        if *slot {
            return None;
        }
        *slot = true;
    }
    Some(KeyChord {
        modifiers,
        key: key?,
    })
}

fn key_from_text(token: &str) -> Option<Key> {
    let named = match token {
        "space" => Some(Key::Space),
        "enter" => Some(Key::Enter),
        "escape" => Some(Key::Escape),
        "tab" => Some(Key::Tab),
        "backspace" => Some(Key::Backspace),
        "delete" => Some(Key::Delete),
        "up" => Some(Key::Up),
        "down" => Some(Key::Down),
        "left" => Some(Key::Left),
        "right" => Some(Key::Right),
        "home" => Some(Key::Home),
        "end" => Some(Key::End),
        "pageup" => Some(Key::PageUp),
        "pagedown" => Some(Key::PageDown),
        _ => None,
    };
    if named.is_some() {
        return named;
    }
    if let Some(hex) = token.strip_prefix("char:") {
        return char::from_u32(u32::from_str_radix(hex, 16).ok()?).map(Key::Char);
    }
    if let Some(digits) = token.strip_prefix('f')
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return digits.parse().ok().map(Key::F);
    }
    let mut chars = token.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_lowercase() || c.is_ascii_digit() => Some(Key::Char(c)),
        _ => None,
    }
}

// ---- in the app ----------------------------------------------------------------------------

impl App {
    /// A setting was applied: the file must be written again; a language the user picked is
    /// from now on written and wins over the system language.
    pub(crate) fn setting_changed_for_file(&mut self, change: SettingChange) {
        if let SettingChange::Language(language) = change {
            self.persist.language_chosen = Some(language);
        }
        self.persist.dirty = true;
    }

    /// Replaces the column widths the user chose for the entry list: they are kept and written
    /// (D136). Returns whether they changed.
    pub(crate) fn set_user_columns(&mut self, columns: UserColumns) -> bool {
        if self.persist.columns == columns {
            return false;
        }
        self.persist.columns = columns;
        self.persist.dirty = true;
        true
    }

    /// Replaces the groups pane width the user chose (D144), `None` for the default: it is kept
    /// and written. Returns whether it changed.
    pub(crate) fn set_user_groups_width(&mut self, width: Option<u16>) -> bool {
        if self.persist.groups_width == width {
            return false;
        }
        self.persist.groups_width = width;
        self.persist.dirty = true;
        true
    }

    /// Replaces the size and position of the main window the user chose (D147, D148), brought within the limits: it
    /// is kept and written. Returns whether it changed.
    pub(crate) fn set_user_window(&mut self, window: WindowGeometry) -> bool {
        let window = Some(window.clamped());
        if self.persist.window == window {
            return false;
        }
        self.persist.window = window;
        self.persist.dirty = true;
        true
    }

    /// Sets the "key-custody warning due" state; the file is written again when it changes.
    pub(crate) fn set_custody_warning_due(&mut self, due: bool) {
        if self.persist.custody_warning_due != due {
            self.persist.custody_warning_due = due;
            self.persist.dirty = true;
        }
    }

    /// A database was unlocked (or created): it becomes the one proposed at the next start,
    /// with its key file or none (D61/170). Nothing is remembered before a success.
    pub(crate) fn remember_database(&mut self, path: &str, key_file: Option<&str>) {
        let database = Some(path.to_owned()).filter(|p| !p.is_empty());
        let key_file = key_file.map(str::to_owned).filter(|p| !p.is_empty());
        if self.persist.last_database != database || self.persist.last_key_file != key_file {
            self.persist.last_database = database;
            self.persist.last_key_file = key_file;
            self.persist.dirty = true;
        }
    }

    /// Writes the settings file when something changed since the last write. One attempt per
    /// change: a failure is reported with a notice, the settings keep applying in memory and
    /// the next change tries again. Never panics, never loops.
    pub(crate) fn save_settings_if_dirty(&mut self) {
        if !self.persist.dirty {
            return;
        }
        self.persist.dirty = false;
        if std::mem::take(&mut self.persist.keep_damaged) {
            // the original is kept before the first write of this run replaces it. A failure
            // here changes nothing else: the current settings matter more, and no notice is
            // shown (question 200)
            let _ = self.services.settings.keep_damaged();
        }
        let text = render(&self.settings, &self.persist);
        if let Err(error) = self.services.settings.save(text.as_bytes()) {
            self.notify(
                NoticeKind::Warning,
                Msg::SettingsNotSaved(error.to_string()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn defaults() -> Settings {
        Settings::default()
    }

    fn state_of(loaded: &Loaded) -> Persist {
        Persist::new(loaded)
    }

    #[test]
    fn locale_tags_map_to_the_two_languages() {
        for tag in [
            "it",
            "it-IT",
            "IT_it",
            "it_CH.UTF-8",
            "Italian_Italy.1252",
            " it-IT ",
        ] {
            assert_eq!(language_from_tag(tag), Language::Italian, "{tag:?}");
        }
        for tag in [
            "en-US",
            "en",
            "de-DE",
            "fr",
            "",
            "zh-Hans-CN",
            "itx",
            "it x",
        ] {
            assert_eq!(language_from_tag(tag), Language::English, "{tag:?}");
        }
    }

    #[test]
    fn quoting_round_trips_what_a_path_can_hold() {
        let samples = [
            r"D:\workspace\my db\Passwords.kdbx",
            r"\\server\share\a=b #c.kdbx",
            "with \"quotes\" and = and # and ; and ' and \\ at the end\\",
            "caffè 日本語 \u{1F512}.kdbx",
            " leading and trailing ",
            "tab\there\nnewline\rreturn",
            "\u{0}\u{7}\u{1b}control",
            "\\u{41} looks like an escape",
        ];
        for sample in samples {
            let quoted = quote(sample);
            assert!(
                !quoted.contains('\n') && !quoted.contains('\r'),
                "one line: {quoted:?}"
            );
            assert_eq!(unquote(&quoted).as_deref(), Some(sample), "{quoted}");
        }
    }

    #[test]
    fn malformed_quoted_values_are_refused_and_bare_values_taken_as_they_are() {
        for bad in [
            "\"unterminated",
            "\"bad \\q escape\"",
            "\"inner \" quote\"",
            "\"\\u{zz}\"",
            "\"\\u{110000}\"",
            "\"\\u41\"",
            "\"\"",
            "",
        ] {
            assert_eq!(unquote(bad), None, "{bad:?}");
        }
        assert_eq!(
            unquote(r"D:\typed\by hand.kdbx").as_deref(),
            Some(r"D:\typed\by hand.kdbx")
        );
    }

    #[test]
    fn chords_round_trip_exactly() {
        let mut chords = vec![
            crate::settings::default_shortcut(),
            KeyChord {
                modifiers: Modifiers {
                    ctrl: true,
                    alt: true,
                    shift: true,
                    logo: true,
                },
                key: Key::Char('p'),
            },
        ];
        for key in [
            Key::Char('a'),
            Key::Char('9'),
            Key::Char('A'),
            Key::Char('+'),
            Key::Char('='),
            Key::Char('#'),
            Key::Char(' '),
            Key::Char('è'),
            Key::Char('\u{1F512}'),
            Key::Enter,
            Key::Escape,
            Key::Space,
            Key::Tab,
            Key::Backspace,
            Key::Delete,
            Key::Up,
            Key::Down,
            Key::Left,
            Key::Right,
            Key::Home,
            Key::End,
            Key::PageUp,
            Key::PageDown,
            Key::F(1),
            Key::F(24),
            Key::F(0),
            Key::F(255),
        ] {
            for (ctrl, alt, shift, logo) in [
                (true, false, false, false),
                (false, true, true, false),
                (false, false, false, true),
            ] {
                chords.push(KeyChord {
                    modifiers: Modifiers {
                        ctrl,
                        alt,
                        shift,
                        logo,
                    },
                    key,
                });
            }
        }
        for chord in chords {
            let text = chord_to_text(&chord);
            assert!(
                !text.contains(['=', '#', '\n']) && text.is_ascii(),
                "{text}"
            );
            assert_eq!(chord_from_text(&text), Some(chord), "{text}");
        }
        // written by hand: case and spaces do not matter
        assert_eq!(
            chord_from_text(" Ctrl + Shift + SPACE "),
            Some(crate::settings::default_shortcut())
        );
    }

    #[test]
    fn malformed_chords_are_refused() {
        for bad in [
            "",
            "ctrl",
            "ctrl+",
            "+space",
            "ctrl+ctrl+a",
            "ctrl+a+b",
            "ctrl+nokey",
            "ctrl+f1x",
            "ctrl+char:zz",
            "ctrl+char:110000",
            "ctrl+ab",
        ] {
            assert_eq!(chord_from_text(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn a_written_file_reads_back_the_same() {
        let mut settings = defaults();
        settings.values.start_at_login = true;
        settings.values.close_minimizes = true;
        settings.values.auto_lock_minutes = 999;
        settings.values.clipboard_clear_seconds = 5;
        settings.values.theme = Theme::Light;
        settings.values.save_automatically = true;
        settings.values.key_custody = true;
        settings.values.hello_unlock = false;
        settings.values.language = Language::Italian;
        settings.values.global_shortcut = chord_from_text("alt+win+char:2b").unwrap();
        let mut loaded = Loaded::fresh(defaults(), Language::English);
        loaded.language_chosen = Some(Language::Italian);
        loaded.last_database = Some(r"D:\my dir\a=b #1.kdbx".to_owned());
        loaded.last_key_file = Some("é.key".to_owned());
        loaded.custody_warning_due = true;
        loaded.extra = vec![("future_key".to_owned(), "\"anything\"".to_owned())];
        let text = render(&settings, &state_of(&loaded));
        let back = parse(text.as_bytes(), defaults(), Language::English);
        assert_eq!(back.settings, settings);
        assert_eq!(back.language_chosen, Some(Language::Italian));
        assert_eq!(back.last_database, loaded.last_database);
        assert_eq!(back.last_key_file, loaded.last_key_file);
        assert!(back.custody_warning_due);
        assert_eq!(back.extra, loaded.extra);
        assert_eq!(back.version, FORMAT_VERSION);
        // and writing it again changes nothing
        assert_eq!(render(&back.settings, &state_of(&back)), text);
    }

    #[test]
    fn the_custody_warning_flag_defaults_to_false_and_is_read_and_written() {
        // an old file without the key
        let old = parse(
            b"key_custody = true
",
            defaults(),
            Language::English,
        );
        assert!(!old.custody_warning_due && !old.damaged);
        let text = render(&old.settings, &state_of(&old));
        assert!(
            text.contains(
                "key_custody_warning_due = false
"
            ),
            "{text}"
        );
        let on = parse(
            b"Key_Custody_Warning_Due = TRUE
",
            defaults(),
            Language::English,
        );
        assert!(on.custody_warning_due && !on.damaged);
        let text = render(&on.settings, &state_of(&on));
        assert!(
            text.contains(
                "key_custody_warning_due = true
"
            ),
            "{text}"
        );
        // not a setting: the settings do not change; a bad value is damage and reads as false
        assert_eq!(on.settings, defaults());
        let bad = parse(
            b"key_custody_warning_due = 1
",
            defaults(),
            Language::English,
        );
        assert!(!bad.custody_warning_due && bad.damaged);
        assert!(bad.extra.is_empty());
    }

    #[test]
    fn the_language_is_written_only_when_chosen() {
        let loaded = Loaded::fresh(defaults(), Language::Italian);
        let text = render(&loaded.settings, &state_of(&loaded));
        assert!(!text.contains("language"), "{text}");
        let back = parse(text.as_bytes(), defaults(), Language::Italian);
        assert_eq!(back.settings.values.language, Language::Italian);
        assert_eq!(back.language_chosen, None);
        // a different system language is followed as long as nothing was chosen
        let other = parse(text.as_bytes(), defaults(), Language::English);
        assert_eq!(other.settings.values.language, Language::English);
    }

    #[test]
    fn the_file_is_ordered_and_documented() {
        let loaded = Loaded::fresh(defaults(), Language::English);
        let text = render(&loaded.settings, &state_of(&loaded));
        let keys: Vec<&str> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split(" = ").next().unwrap())
            .collect();
        assert_eq!(
            keys,
            [
                "format_version",
                "start_at_login",
                "start_minimized",
                "close_minimizes",
                "minimize_to_tray",
                "global_shortcut",
                "auto_lock_minutes",
                "clipboard_clear_seconds",
                "theme",
                "save_automatically",
                "key_custody",
                "key_custody_warning_due",
                "hello_unlock"
            ]
        );
        assert!(text.starts_with("# Aegis settings."));
        assert!(!text.contains('\r'));
    }

    #[test]
    fn damaged_files_keep_what_is_valid_and_default_the_rest() {
        let file = "\u{feff}# comment\r\n\
            START_AT_LOGIN = TRUE\r\n\
            start_minimized = maybe\n\
            close_minimizes true\n\
            auto_lock_minutes = 1000\n\
            clipboard_clear_seconds = 4\n\
            minimize_to_tray = 1\n\
            global_shortcut = shift+a\n\
            theme = light\n\
            theme = purple\n\
            = no key\n\
            bad key = 3\n\
            save_automatically = true\n\
            last_database = \"unterminated\n\
            last_key_file = \"ok.key\"\n\
            weird_future = {a: 1}\n";
        let mut bytes = file.as_bytes().to_vec();
        bytes.extend_from_slice(b"\nauto_lock_minutes = \xff\xfe\n");
        let loaded = parse(&bytes, defaults(), Language::English);
        let v = loaded.settings.values;
        assert!(v.start_at_login, "keys are case-insensitive");
        assert!(!v.start_minimized && !v.close_minimizes && !v.minimize_to_tray);
        assert_eq!(v.auto_lock_minutes, 15, "out of range: the default");
        assert_eq!(v.clipboard_clear_seconds, 15, "out of range: the default");
        assert_eq!(
            v.global_shortcut,
            crate::settings::default_shortcut(),
            "no Ctrl/Alt/Win"
        );
        assert_eq!(
            v.theme,
            Theme::Light,
            "a later bad value does not undo a good one"
        );
        assert!(v.save_automatically);
        assert_eq!(loaded.last_database, None);
        assert_eq!(loaded.last_key_file.as_deref(), Some("ok.key"));
        assert_eq!(
            loaded.extra,
            vec![("weird_future".to_owned(), "{a: 1}".to_owned())]
        );
    }

    #[test]
    fn damage_is_a_skipped_line_not_unknown_keys_or_a_newer_version() {
        let damaged: [&[u8]; 9] = [
            b"no equals",
            b"= v",
            b"bad key = 1",
            b"start_minimized = maybe",
            b"auto_lock_minutes = 0",
            b"global_shortcut = a",
            b"last_database = \"x",
            b"language = fr",
            b"theme = ok\n\xff\xfe",
        ];
        for file in damaged {
            assert!(
                parse(file, defaults(), Language::English).damaged,
                "{file:?}"
            );
        }
        let clean: [&[u8]; 4] = [
            b"",
            b"# c\r\n\r\n",
            b"\xef\xbb\xbfformat_version = 9\nnew_key = {a}\nTHEME = light\n",
            b"auto_lock_minutes = 999\nclipboard_clear_seconds = 5\n",
        ];
        for file in clean {
            assert!(
                !parse(file, defaults(), Language::English).damaged,
                "{file:?}"
            );
        }
        assert!(Loaded::unreadable(defaults(), Language::English).damaged);
        assert!(!Loaded::fresh(defaults(), Language::English).damaged);
    }

    #[test]
    fn garbage_gives_the_defaults() {
        for garbage in [
            &b""[..],
            b"\0\0\0\0",
            b"\xff\xfe\xfd",
            b"no equals here",
            b"=====",
            b"#\n#\n",
        ] {
            let loaded = parse(garbage, defaults(), Language::English);
            assert_eq!(loaded.settings, defaults());
            assert!(loaded.last_database.is_none() && loaded.extra.is_empty());
        }
    }

    #[test]
    fn the_limits_are_the_inclusive_ones_of_the_settings_window() {
        let loaded = parse(
            b"auto_lock_minutes = 999\nclipboard_clear_seconds = 5\n",
            defaults(),
            Language::English,
        );
        assert_eq!(loaded.settings.values.auto_lock_minutes, 999);
        assert_eq!(loaded.settings.values.clipboard_clear_seconds, 5);
        let loaded = parse(
            b"auto_lock_minutes = 0\nclipboard_clear_seconds = 1000\nauto_lock_minutes = -3\nauto_lock_minutes = 99999999999999\n",
            defaults(),
            Language::English,
        );
        assert_eq!(loaded.settings, defaults());
    }

    #[test]
    fn unknown_keys_are_kept_once_each_and_a_newer_version_is_kept() {
        let loaded = parse(
            b"format_version = 7\nnew_thing = 1\nother = x\nnew_thing = 2\nformat_version = 0\nformat_version = zero\n",
            defaults(),
            Language::English,
        );
        assert_eq!(
            loaded.version, 7,
            "an unusable version does not replace a usable one"
        );
        assert_eq!(
            loaded.extra,
            vec![
                ("other".to_owned(), "x".to_owned()),
                ("new_thing".to_owned(), "2".to_owned())
            ]
        );
        let text = render(&loaded.settings, &state_of(&loaded));
        assert!(text.contains("format_version = 7\n"));
        assert!(text.contains("other = x\nnew_thing = 2\n"));
    }

    #[test]
    fn a_huge_number_of_unknown_lines_is_capped() {
        let mut file = String::new();
        for n in 0..(MAX_EXTRA_LINES + 50) {
            file.push_str(&format!("key{n} = v\n"));
        }
        let loaded = parse(file.as_bytes(), defaults(), Language::English);
        assert_eq!(loaded.extra.len(), MAX_EXTRA_LINES);
    }
}
