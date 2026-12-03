//! Which updates touch the passkey confirmation window (D126, step 7.8), as plain Rust.
//!
//! The window is drawn by `shell/passkey_window.rs`. It exists only while the app's state has a
//! prompt: it is built when the state opens one and dropped when the state closes it or the GUI is
//! released, so it leaves no memory behind (V2). The keys (Enter, Escape, the arrows, Tab) are
//! handled by the window's markup: there is no text box, so no key has to be told apart from text.

use aegis_ui_api::{StateUpdate, Surface, Transient, UiUpdate};

/// What an update does to the passkey window.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PromptChange {
    /// The prompt was opened, replaced or closed, or something the window draws changed
    /// (language, theme): it is drawn again.
    pub full: bool,
    /// Bring the window to the front and give it the keyboard.
    pub raise: bool,
}

impl PromptChange {
    /// What `update` changes in the passkey window.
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
            UiUpdate::Transient(Transient::Raise(Surface::PasskeyPrompt)) => change.raise = true,
            UiUpdate::Transient(_) => {}
        }
        change
    }

    fn fold(&mut self, update: &StateUpdate) {
        if matches!(
            update,
            StateUpdate::PasskeyPrompt(_) | StateUpdate::Catalog(_) | StateUpdate::Appearance(_)
        ) {
            self.full = true;
        }
    }

    /// True when the window needs looking at.
    pub(crate) fn any(self) -> bool {
        self.full || self.raise
    }
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::{Appearance, Language, Pane, Theme};

    use super::*;

    #[test]
    fn updates_say_what_they_touch() {
        let close = UiUpdate::State(StateUpdate::PasskeyPrompt(None));
        assert_eq!(
            PromptChange::of(&close),
            PromptChange {
                full: true,
                raise: false
            }
        );
        assert!(PromptChange::of(&UiUpdate::Release).full);
        let raise = UiUpdate::Transient(Transient::Raise(Surface::PasskeyPrompt));
        assert_eq!(
            PromptChange::of(&raise),
            PromptChange {
                full: false,
                raise: true
            }
        );
        let other = UiUpdate::Transient(Transient::Raise(Surface::QuickSearch));
        assert!(!PromptChange::of(&other).any());
        let focus = UiUpdate::State(StateUpdate::Focus(Pane::Search));
        assert!(!PromptChange::of(&focus).any());
        let batch = UiUpdate::Batch(vec![
            StateUpdate::Focus(Pane::Search),
            StateUpdate::Appearance(Appearance {
                theme: Theme::Light,
                language: Language::English,
            }),
        ]);
        assert!(PromptChange::of(&batch).full);
    }
}
