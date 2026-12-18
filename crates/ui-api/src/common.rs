//! Small plain-data types shared by several screens.

use std::sync::Arc;

use crate::{CustomIconId, Language, System};

/// Colour theme (D2: dark is mandatory, light is offered).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Theme {
    /// Dark theme.
    Dark,
    /// Light theme.
    Light,
}

/// How the interface looks: theme and language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Appearance {
    /// Colour theme.
    pub theme: Theme,
    /// Interface language (the [`Catalog`](crate::Catalog) in the state is in this language).
    pub language: Language,
}

/// The icon of an entry or group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconRef {
    /// One of the standard icons, by number (0 to 68 in a KeePass file). The GUI draws its own
    /// image for each number (V7: no artwork copied from other programs).
    Standard(u8),
    /// A custom icon of the database; its image is in the [`IconTable`].
    Custom(CustomIconId),
}

/// A custom icon image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomIcon {
    /// The icon.
    pub id: CustomIconId,
    /// PNG image, as stored in the database (at most 256 KB when added by Aegis, D55).
    pub png: Arc<[u8]>,
}

/// Every custom icon of the open database. Shared, sent again only when the icons change.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IconTable {
    /// The icons, in the database's order.
    pub icons: Arc<[CustomIcon]>,
}

impl IconTable {
    /// The image of `id`, if the table has it.
    pub fn get(&self, id: CustomIconId) -> Option<&CustomIcon> {
        self.icons.iter().find(|icon| icon.id == id)
    }
}

/// A value of an entry that can be copied or typed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Credential {
    /// The user name.
    Username,
    /// The password.
    Password,
    /// The current TOTP code.
    Totp,
    /// The URL.
    Url,
    /// One of the other URLs of the entry (the identifier is the one of the
    /// [`UrlRow`](crate::UrlRow) of the detail pane).
    OtherUrl(crate::UrlId),
    /// A custom field.
    Field(crate::FieldId),
}

/// How a credential reaches its destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Delivery {
    /// Copied to the clipboard (cleared after the configured time, D17).
    Copy,
    /// Typed into the window that had the focus before the popup (auto-type, step 3.3).
    Type,
}

/// Modifier keys of a [`KeyChord`]. Physical keys, not meanings: on macOS the app chooses
/// `logo` (Command) where Windows uses `ctrl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Modifiers {
    /// Control.
    pub ctrl: bool,
    /// Alt (Option on macOS).
    pub alt: bool,
    /// Shift.
    pub shift: bool,
    /// Windows key (Command on macOS).
    pub logo: bool,
}

impl Modifiers {
    /// The main modifier of the shortcuts of `system`, alone: Control on Windows, Command on
    /// macOS.
    pub const fn main(system: System) -> Self {
        let mac = matches!(system, System::MacOs);
        Self {
            ctrl: !mac,
            alt: false,
            shift: false,
            logo: mac,
        }
    }
}

/// A key, independent of the GUI framework's key codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    /// A key that produces a character; letters are given lowercase.
    Char(char),
    /// Enter / Return.
    Enter,
    /// Escape.
    Escape,
    /// Space bar.
    Space,
    /// Tab.
    Tab,
    /// Backspace.
    Backspace,
    /// Delete.
    Delete,
    /// Arrow up.
    Up,
    /// Arrow down.
    Down,
    /// Arrow left.
    Left,
    /// Arrow right.
    Right,
    /// Home.
    Home,
    /// End.
    End,
    /// Page up.
    PageUp,
    /// Page down.
    PageDown,
    /// Function key F1 to F24.
    F(u8),
}

/// A key with its modifiers, e.g. `Ctrl+Shift+Space`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyChord {
    /// Modifier keys held.
    pub modifiers: Modifiers,
    /// The key pressed.
    pub key: Key,
}

/// A local date and time as the user sees it (the app converts to and from UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CivilDateTime {
    /// Year (1 to 9999 in a KeePass file).
    pub year: i32,
    /// Month, 1 to 12.
    pub month: u8,
    /// Day of the month, 1 to 31.
    pub day: u8,
    /// Hour, 0 to 23.
    pub hour: u8,
    /// Minute, 0 to 59.
    pub minute: u8,
}

impl CivilDateTime {
    /// True when the fields name a real calendar instant (proleptic Gregorian calendar, years
    /// 1 to 9999). A date picker can use this to disable impossible days; the app checks again.
    pub fn is_valid(&self) -> bool {
        (1..=9999).contains(&self.year)
            && (1..=12).contains(&self.month)
            && self.day >= 1
            && self.day <= days_in_month(self.year, self.month)
            && self.hour < 24
            && self.minute < 60
    }
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        _ => 0,
    }
}

/// Inclusive limits of a numeric input, supplied by the app with the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bounds {
    /// Smallest accepted value.
    pub min: u64,
    /// Largest accepted value.
    pub max: u64,
}

impl Bounds {
    /// True when `value` is within the limits.
    pub fn contains(&self, value: u64) -> bool {
        (self.min..=self.max).contains(&value)
    }

    /// `value` brought within the limits (for a spin box that must not leave them).
    pub fn clamp(&self, value: u64) -> u64 {
        value.max(self.min).min(self.max)
    }
}

/// Kind of a [`Notice`], for its colour and icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeKind {
    /// Neutral information.
    Info,
    /// Something worked (saved, copied).
    Success,
    /// Something needs attention.
    Warning,
    /// Something failed.
    Error,
}

/// A short message in the status area of the main window or the popup, e.g. "Password copied,
/// cleared in 15 s". The app replaces it, or removes it by itself a few seconds after showing
/// it (D60/158, by sending the notice as `None`); the GUI does not time it out, it only shows
/// what the state holds. One warning does not expire: the one an automatic lock raises when it
/// lost something (D61/176). It stays until the user's first action after a window showed it
/// (the app then sends `None`), or until another notice replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Kind of message.
    pub kind: NoticeKind,
    /// Translated text, ready to show (any countdown already written in it).
    pub text: String,
}

/// Strength level of a password, for a meter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StrengthLevel {
    /// Very weak.
    VeryWeak,
    /// Weak.
    Weak,
    /// Fair.
    Fair,
    /// Strong.
    Strong,
    /// Very strong.
    VeryStrong,
}

/// Estimated strength of a password (computed by the app; the password itself never needed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Strength {
    /// Level for the meter.
    pub level: StrengthLevel,
    /// Estimated entropy in bits, rounded.
    pub entropy_bits: u16,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(year: i32, month: u8, day: u8) -> CivilDateTime {
        CivilDateTime {
            year,
            month,
            day,
            hour: 12,
            minute: 30,
        }
    }

    #[test]
    fn calendar_validation() {
        assert!(at(2024, 2, 29).is_valid());
        assert!(!at(2023, 2, 29).is_valid());
        assert!(!at(1900, 2, 29).is_valid());
        assert!(at(2000, 2, 29).is_valid());
        assert!(!at(2026, 4, 31).is_valid());
        assert!(at(2026, 12, 31).is_valid());
        assert!(!at(2026, 13, 1).is_valid());
        assert!(!at(2026, 0, 1).is_valid());
        assert!(!at(2026, 1, 0).is_valid());
        assert!(!at(0, 1, 1).is_valid());
        assert!(!at(10_000, 1, 1).is_valid());
        let mut late = at(9999, 12, 31);
        late.hour = 23;
        late.minute = 59;
        assert!(late.is_valid());
        late.minute = 60;
        assert!(!late.is_valid());
        late.minute = 0;
        late.hour = 24;
        assert!(!late.is_valid());
    }

    #[test]
    fn the_main_modifier_is_control_on_windows_and_command_on_macos() {
        assert_eq!(
            Modifiers::main(System::Windows),
            Modifiers {
                ctrl: true,
                ..Modifiers::default()
            }
        );
        assert_eq!(
            Modifiers::main(System::MacOs),
            Modifiers {
                logo: true,
                ..Modifiers::default()
            }
        );
    }

    #[test]
    fn bounds_contain_and_clamp() {
        let bounds = Bounds { min: 1, max: 999 };
        assert!(bounds.contains(1));
        assert!(bounds.contains(999));
        assert!(!bounds.contains(0));
        assert!(!bounds.contains(1000));
        assert_eq!(bounds.clamp(0), 1);
        assert_eq!(bounds.clamp(15), 15);
        assert_eq!(bounds.clamp(5000), 999);
    }

    #[test]
    fn icon_table_lookup() {
        let id = CustomIconId::from_bytes([3; 16]);
        let table = IconTable {
            icons: Arc::from(vec![CustomIcon {
                id,
                png: Arc::from(&b"\x89PNG"[..]),
            }]),
        };
        assert_eq!(table.get(id).map(|icon| icon.png.len()), Some(4));
        assert!(table.get(CustomIconId::from_bytes([4; 16])).is_none());
    }
}
