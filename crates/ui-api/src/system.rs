//! The operating system the interface is made for.

/// The operating system whose names, key symbols and conventions the interface uses.
///
/// Everything that differs between the systems (a text, a shortcut, an icon font) is decided by a
/// function that takes a `System`, so that the tests cover both on either one; only the executable
/// and the GUI's entry points ask for [`System::CURRENT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum System {
    /// Windows.
    Windows,
    /// macOS.
    MacOs,
}

impl System {
    /// Both systems, for the tests that go through them.
    pub const ALL: [Self; 2] = [Self::Windows, Self::MacOs];

    /// The system this build is for. A build for any other system speaks as Windows does.
    pub const CURRENT: Self = if cfg!(target_os = "macos") {
        Self::MacOs
    } else {
        Self::Windows
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_system_is_the_one_of_the_build() {
        let expected = if cfg!(target_os = "macos") {
            System::MacOs
        } else {
            System::Windows
        };
        assert_eq!(System::CURRENT, expected);
        assert!(System::ALL.contains(&System::CURRENT));
    }
}
