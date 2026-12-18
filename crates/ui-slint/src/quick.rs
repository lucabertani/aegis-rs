//! What the quick-search popup does with a key, and which updates touch it, as plain Rust (step
//! 4.7).
//!
//! The popup is a window of its own (`shell/popup.rs` draws it). The keys are read from the native
//! window event, by physical key, so that `Ctrl+1` is the same key on every keyboard layout (on a
//! French layout the digit row needs Shift; with Shift held the character of the key is a symbol
//! on most others). The bindings themselves are data of the contract
//! ([`QuickSearch::bindings`]): this file only asks which command a chord has. The table shows
//! those of Windows; on macOS the app binds `Command+1` and `Option+Command+1`.
//!
//! | key                         | what                                                    |
//! |-----------------------------|---------------------------------------------------------|
//! | `Ctrl+1`, `Ctrl+Shift+1`    | type / copy the user name of the selected result        |
//! | `Ctrl+2`, `Ctrl+Shift+2`    | type / copy its password                                |
//! | `Ctrl+3`, `Ctrl+Shift+3`    | type / copy its one-time code                           |
//! | `Up`, `Down`, `PageUp`, `PageDown` | select a result (`Home` and `End` move in the box) |
//! | `Esc`                       | close the popup                                         |
//! | `Enter`                     | nothing (D15)                                           |
//!
//! A key the popup has no use for is left to the search box, which takes the text.

use aegis_ui_api::{
    EntryId, Key, KeyChord, Modifiers, QuickSearch, QuickSearchAction, StateUpdate, Surface,
    Transient, UiUpdate,
};

/// How many results a page key moves over.
const PAGE: usize = 8;

/// A key the popup reads. Digits are the physical keys of the digit row or the numeric pad.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PopupKey {
    Digit(char),
    Up,
    Down,
    PageUp,
    PageDown,
    Escape,
    Enter,
}

/// A key with the modifiers held while it was pressed: physical keys, as winit gives them on every
/// system (Slint's own key events swap two on macOS, `keys.rs`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyInput {
    pub key: PopupKey,
    pub ctrl: bool,
    pub shift: bool,
    pub alt: bool,
    /// The Windows key (Command).
    pub logo: bool,
}

/// What the popup does with a key.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeyResult {
    /// Not the popup's: the search box takes it.
    Pass,
    /// The popup took it and nothing happens (`Enter`, a shortcut with no result selected).
    Nothing,
    /// The popup took it and tells the app.
    Send(QuickSearchAction),
}

fn send(action: QuickSearchAction) -> KeyResult {
    KeyResult::Send(action)
}

/// What `input` does in the popup `state`.
pub(crate) fn on_key(state: &QuickSearch, input: KeyInput) -> KeyResult {
    let KeyInput {
        key,
        ctrl,
        shift,
        alt,
        logo,
    } = input;
    match key {
        // D15: Enter does nothing, with or without modifiers
        PopupKey::Enter => KeyResult::Nothing,
        PopupKey::Escape => send(QuickSearchAction::Close),
        // the keys really held, all of them: a chord the app did not bind (a digit alone, AltGr with
        // a digit) is the search box's
        PopupKey::Digit(digit) => {
            let chord = KeyChord {
                modifiers: Modifiers {
                    ctrl,
                    alt,
                    shift,
                    logo,
                },
                key: Key::Char(digit),
            };
            let Some(command) = state.command_for(&chord) else {
                return KeyResult::Pass;
            };
            // a command needs a result to apply to; with none the key does nothing and the popup
            // stays (a stray key must not close it)
            if state.locked || state.selected.is_none() {
                return KeyResult::Nothing;
            }
            send(QuickSearchAction::Run(command))
        }
        PopupKey::Up | PopupKey::Down | PopupKey::PageUp | PopupKey::PageDown
            if !ctrl && !alt && !logo =>
        {
            match moved_to(state, key) {
                Some(id) => send(QuickSearchAction::Select(id)),
                None => KeyResult::Nothing,
            }
        }
        _ => KeyResult::Pass,
    }
}

/// The result a movement key selects, or `None` when nothing changes.
fn moved_to(state: &QuickSearch, key: PopupKey) -> Option<EntryId> {
    let len = state.rows.len();
    if len == 0 || state.locked {
        return None;
    }
    let last = len - 1;
    let at = selected_position(state);
    let target = match (key, at) {
        (PopupKey::Down | PopupKey::PageDown, None) => 0,
        (PopupKey::Up | PopupKey::PageUp, None) => last,
        (PopupKey::Down, Some(at)) => (at + 1).min(last),
        (PopupKey::Up, Some(at)) => at.saturating_sub(1),
        (PopupKey::PageDown, Some(at)) => (at + PAGE).min(last),
        (PopupKey::PageUp, Some(at)) => at.saturating_sub(PAGE),
        _ => return None,
    };
    if Some(target) == at {
        return None;
    }
    state.rows.row(target).map(|row| row.id)
}

/// The position of the selected result among the rows shown.
pub(crate) fn selected_position(state: &QuickSearch) -> Option<usize> {
    if state.locked {
        return None;
    }
    state.selected.and_then(|id| state.rows.position_of(id))
}

/// What an update does to the popup.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PopupChange {
    /// The popup was opened or replaced, or something it draws changed (language, theme, custom
    /// icons, the labels): everything is drawn again.
    pub full: bool,
    /// New results over the same popup (a keystroke): only the list and the selection.
    pub results: bool,
    /// Bring the popup to the front and give it the keyboard.
    pub raise: bool,
}

impl PopupChange {
    /// What `update` changes in the popup.
    pub(crate) fn of(update: &UiUpdate) -> Self {
        let mut change = Self::default();
        match update {
            UiUpdate::Snapshot(_) | UiUpdate::Release => change.full = true,
            UiUpdate::State(state) => change.fold(state),
            UiUpdate::Batch(states) => {
                for state in states {
                    change.fold(state);
                }
            }
            UiUpdate::Transient(Transient::Raise(Surface::QuickSearch)) => change.raise = true,
            UiUpdate::Transient(_) => {}
        }
        change
    }

    fn fold(&mut self, update: &StateUpdate) {
        match update {
            StateUpdate::QuickSearchResults { .. } => self.results = true,
            StateUpdate::QuickSearch(_)
            | StateUpdate::Catalog(_)
            | StateUpdate::Appearance(_)
            | StateUpdate::Lifecycle(_)
            | StateUpdate::Icons(_) => self.full = true,
            // a new main window state may come with a new table: the popup shares the rows
            StateUpdate::Main(_) => self.full = true,
            _ => {}
        }
    }

    /// True when the popup window needs looking at.
    pub(crate) fn any(self) -> bool {
        self.full || self.results || self.raise
    }
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::{
        Credential, Delivery, EntryRow, QuickBinding, QuickCommand, Revision, RowOrder, RowTable,
        RowText, RowView,
    };

    use super::*;

    fn eid(number: u32) -> EntryId {
        EntryId::from_bytes([u8::try_from(number).expect("small"); 16])
    }

    fn row(number: u32) -> EntryRow {
        EntryRow {
            id: eid(number),
            text: RowText::new(&format!("Entry {number}"), "", ""),
            group_path: "".into(),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: None,
            has_totp: false,
            has_attachments: false,
            expired: false,
            in_recycle_bin: false,
        }
    }

    fn chord(shift: bool, digit: char) -> KeyChord {
        KeyChord {
            modifiers: Modifiers {
                ctrl: true,
                shift,
                ..Modifiers::default()
            },
            key: Key::Char(digit),
        }
    }

    fn popup(rows: u32, selected: Option<u32>) -> QuickSearch {
        let table = RowTable {
            revision: Revision::new(1),
            rows: (0..rows).map(row).collect::<Vec<_>>().into(),
        };
        let order = RowOrder {
            table: Revision::new(1),
            indices: (0..rows).collect::<Vec<_>>().into(),
        };
        let mut bindings = Vec::new();
        for (digit, credential) in [
            ('1', Credential::Username),
            ('2', Credential::Password),
            ('3', Credential::Totp),
        ] {
            for (shift, delivery) in [(false, Delivery::Type), (true, Delivery::Copy)] {
                bindings.push(QuickBinding {
                    chord: chord(shift, digit),
                    command: QuickCommand {
                        credential,
                        delivery,
                    },
                    keys_text: String::new(),
                    label: String::new(),
                });
            }
        }
        QuickSearch {
            query: String::new(),
            rows: RowView { table, order },
            suggested: 0,
            selected: selected.map(eid),
            target_window: None,
            bindings,
            locked: false,
        }
    }

    fn input(key: PopupKey) -> KeyInput {
        KeyInput {
            key,
            ctrl: false,
            shift: false,
            alt: false,
            logo: false,
        }
    }

    fn with_ctrl(digit: char, shift: bool) -> KeyInput {
        KeyInput {
            ctrl: true,
            shift,
            ..input(PopupKey::Digit(digit))
        }
    }

    fn selects(result: &KeyResult) -> Option<EntryId> {
        match result {
            KeyResult::Send(QuickSearchAction::Select(id)) => Some(*id),
            _ => None,
        }
    }

    #[test]
    fn every_binding_runs_its_command_on_the_selected_result() {
        let state = popup(3, Some(1));
        for (digit, credential) in [
            ('1', Credential::Username),
            ('2', Credential::Password),
            ('3', Credential::Totp),
        ] {
            for (shift, delivery) in [(false, Delivery::Type), (true, Delivery::Copy)] {
                assert_eq!(
                    on_key(&state, with_ctrl(digit, shift)),
                    KeyResult::Send(QuickSearchAction::Run(QuickCommand {
                        credential,
                        delivery
                    }))
                );
            }
        }
    }

    #[test]
    fn command_and_option_command_run_the_bindings_of_macos() {
        let mut state = popup(3, Some(1));
        for binding in &mut state.bindings {
            binding.chord.modifiers = Modifiers {
                logo: true,
                alt: binding.command.delivery == Delivery::Copy,
                ..Modifiers::default()
            };
        }
        let held = |digit: char, alt: bool| KeyInput {
            logo: true,
            alt,
            ..input(PopupKey::Digit(digit))
        };
        for (digit, credential) in [
            ('1', Credential::Username),
            ('2', Credential::Password),
            ('3', Credential::Totp),
        ] {
            for (alt, delivery) in [(false, Delivery::Type), (true, Delivery::Copy)] {
                assert_eq!(
                    on_key(&state, held(digit, alt)),
                    KeyResult::Send(QuickSearchAction::Run(QuickCommand {
                        credential,
                        delivery
                    }))
                );
            }
        }
        // the chords of Windows, a digit alone and one key more are not bound there
        for other in [
            with_ctrl('1', false),
            with_ctrl('1', true),
            input(PopupKey::Digit('1')),
            KeyInput {
                shift: true,
                ..held('1', false)
            },
            KeyInput {
                ctrl: true,
                ..held('1', false)
            },
            held('4', false),
        ] {
            assert_eq!(on_key(&state, other), KeyResult::Pass, "{other:?}");
        }
        // with no result selected they do nothing and the popup stays
        state.selected = None;
        assert_eq!(on_key(&state, held('1', false)), KeyResult::Nothing);
    }

    #[test]
    fn a_shortcut_with_no_result_selected_does_nothing_and_keeps_the_popup() {
        let state = popup(0, None);
        assert_eq!(on_key(&state, with_ctrl('1', false)), KeyResult::Nothing);
        assert_eq!(on_key(&state, with_ctrl('3', true)), KeyResult::Nothing);
        let mut locked = popup(3, Some(0));
        locked.locked = true;
        assert_eq!(on_key(&locked, with_ctrl('2', false)), KeyResult::Nothing);
    }

    #[test]
    fn a_digit_without_ctrl_or_with_alt_is_typed_into_the_box() {
        let state = popup(3, Some(0));
        assert_eq!(on_key(&state, input(PopupKey::Digit('1'))), KeyResult::Pass);
        let alt = KeyInput {
            alt: true,
            ..with_ctrl('1', false)
        };
        assert_eq!(on_key(&state, alt), KeyResult::Pass);
        let logo = KeyInput {
            logo: true,
            ..with_ctrl('1', false)
        };
        assert_eq!(on_key(&state, logo), KeyResult::Pass);
        // a digit the popup binds nothing to
        assert_eq!(on_key(&state, with_ctrl('4', false)), KeyResult::Pass);
    }

    #[test]
    fn enter_does_nothing_with_any_modifier() {
        let state = popup(3, Some(0));
        assert_eq!(on_key(&state, input(PopupKey::Enter)), KeyResult::Nothing);
        for (ctrl, shift, alt) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let keys = KeyInput {
                ctrl,
                shift,
                alt,
                ..input(PopupKey::Enter)
            };
            assert_eq!(on_key(&state, keys), KeyResult::Nothing);
        }
    }

    #[test]
    fn escape_closes() {
        assert_eq!(
            on_key(&popup(0, None), input(PopupKey::Escape)),
            KeyResult::Send(QuickSearchAction::Close)
        );
    }

    #[test]
    fn the_arrows_move_the_selection_and_stop_at_the_ends() {
        let state = popup(3, Some(1));
        assert_eq!(
            selects(&on_key(&state, input(PopupKey::Down))),
            Some(eid(2))
        );
        assert_eq!(selects(&on_key(&state, input(PopupKey::Up))), Some(eid(0)));
        let first = popup(3, Some(0));
        assert_eq!(on_key(&first, input(PopupKey::Up)), KeyResult::Nothing);
        let last = popup(3, Some(2));
        assert_eq!(on_key(&last, input(PopupKey::Down)), KeyResult::Nothing);
    }

    #[test]
    fn with_nothing_selected_down_goes_to_the_first_and_up_to_the_last() {
        let state = popup(30, None);
        assert_eq!(
            selects(&on_key(&state, input(PopupKey::Down))),
            Some(eid(0))
        );
        assert_eq!(selects(&on_key(&state, input(PopupKey::Up))), Some(eid(29)));
    }

    #[test]
    fn a_page_moves_eight_results() {
        let state = popup(30, Some(2));
        assert_eq!(
            selects(&on_key(&state, input(PopupKey::PageDown))),
            Some(eid(10))
        );
        assert_eq!(
            selects(&on_key(&state, input(PopupKey::PageUp))),
            Some(eid(0))
        );
    }

    #[test]
    fn movement_with_no_results_does_nothing() {
        let state = popup(0, None);
        assert_eq!(on_key(&state, input(PopupKey::Down)), KeyResult::Nothing);
    }

    #[test]
    fn the_position_of_the_selection_follows_the_rows() {
        assert_eq!(selected_position(&popup(5, Some(3))), Some(3));
        assert_eq!(selected_position(&popup(5, None)), None);
        // selected but not shown
        assert_eq!(selected_position(&popup(5, Some(9))), None);
        let mut locked = popup(5, Some(3));
        locked.locked = true;
        assert_eq!(selected_position(&locked), None);
    }

    #[test]
    fn updates_say_what_they_touch() {
        let results = UiUpdate::State(StateUpdate::QuickSearchResults {
            query: String::new(),
            order: RowOrder::empty(Revision::new(1)),
            suggested: 0,
            selected: None,
        });
        assert_eq!(
            PopupChange::of(&results),
            PopupChange {
                results: true,
                ..PopupChange::default()
            }
        );
        let close = UiUpdate::State(StateUpdate::QuickSearch(None));
        assert!(PopupChange::of(&close).full);
        assert!(PopupChange::of(&UiUpdate::Release).full);
        let raise = UiUpdate::Transient(Transient::Raise(Surface::QuickSearch));
        assert!(PopupChange::of(&raise).raise);
        let raise_main = UiUpdate::Transient(Transient::Raise(Surface::Main));
        assert!(!PopupChange::of(&raise_main).any());
        let focus = UiUpdate::State(StateUpdate::Focus(aegis_ui_api::Pane::Search));
        assert!(!PopupChange::of(&focus).any());
        let batch = UiUpdate::Batch(vec![
            StateUpdate::Focus(aegis_ui_api::Pane::Search),
            StateUpdate::Appearance(aegis_ui_api::Appearance {
                theme: aegis_ui_api::Theme::Light,
                language: aegis_ui_api::Language::English,
            }),
        ]);
        assert!(PopupChange::of(&batch).full);
    }
}
