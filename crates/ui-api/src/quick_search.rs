//! Quick-search popup (D14–D16, step 4.7).

use crate::{Credential, Delivery, EntryId, KeyChord, RowView};

/// The popup opened by the global shortcut.
///
/// Its key bindings are data: the GUI matches a key press against [`bindings`](Self::bindings)
/// and sends the bound command; a key with no binding does nothing. `Enter` is never bound
/// (D15). The bindings are also what the popup shows at all times as its shortcut hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickSearch {
    /// The text in the search box (see [`MainWindow::search_query`](crate::MainWindow)).
    pub query: String,
    /// Results: the first [`suggested`](Self::suggested) rows match the window that was
    /// active before the popup (D16), the others match the query.
    pub rows: RowView,
    /// How many of the first rows are suggestions for the active window.
    pub suggested: u32,
    /// The selected result, the one commands apply to.
    pub selected: Option<EntryId>,
    /// Title of the window credentials will be typed into, for display.
    pub target_window: Option<String>,
    /// Key bindings, in the order the hints are shown.
    pub bindings: Vec<QuickBinding>,
    /// The database is locked: the popup shows that instead of results.
    pub locked: bool,
}

/// What a popup shortcut does: send one credential of the selected entry one way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuickCommand {
    /// Which value.
    pub credential: Credential,
    /// Typed or copied.
    pub delivery: Delivery,
}

/// A key binding of the popup, with its hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuickBinding {
    /// The keys, e.g. `Ctrl+1`.
    pub chord: KeyChord,
    /// The command.
    pub command: QuickCommand,
    /// The keys as shown, e.g. "Ctrl+1" (formatted by the app for the platform).
    pub keys_text: String,
    /// What the command does, translated, e.g. "Type user name".
    pub label: String,
}

impl QuickSearch {
    /// The command bound to `chord`, if any.
    pub fn command_for(&self, chord: &KeyChord) -> Option<QuickCommand> {
        self.bindings
            .iter()
            .find(|binding| binding.chord == *chord)
            .map(|binding| binding.command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Key, Modifiers, Revision};

    fn chord(ctrl: bool, shift: bool, key: Key) -> KeyChord {
        KeyChord {
            modifiers: Modifiers {
                ctrl,
                shift,
                ..Modifiers::default()
            },
            key,
        }
    }

    #[test]
    fn bound_keys_give_their_command_and_enter_gives_none() {
        let type_user = QuickCommand {
            credential: Credential::Username,
            delivery: Delivery::Type,
        };
        let copy_user = QuickCommand {
            credential: Credential::Username,
            delivery: Delivery::Copy,
        };
        let popup = QuickSearch {
            query: String::new(),
            rows: RowView::empty(Revision::new(0)),
            suggested: 0,
            selected: None,
            target_window: None,
            bindings: vec![
                QuickBinding {
                    chord: chord(true, false, Key::Char('1')),
                    command: type_user,
                    keys_text: "Ctrl+1".into(),
                    label: "Type user name".into(),
                },
                QuickBinding {
                    chord: chord(true, true, Key::Char('1')),
                    command: copy_user,
                    keys_text: "Ctrl+Shift+1".into(),
                    label: "Copy user name".into(),
                },
            ],
            locked: false,
        };
        assert_eq!(
            popup.command_for(&chord(true, false, Key::Char('1'))),
            Some(type_user)
        );
        assert_eq!(
            popup.command_for(&chord(true, true, Key::Char('1'))),
            Some(copy_user)
        );
        assert_eq!(popup.command_for(&chord(false, false, Key::Enter)), None);
        assert_eq!(
            popup.command_for(&chord(false, false, Key::Char('1'))),
            None
        );
    }
}
