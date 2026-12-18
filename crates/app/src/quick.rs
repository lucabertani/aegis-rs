//! The quick-search popup: its state, its results and what its keys do (D14–D16, D52).
//!
//! The digits 1, 2 and 3 are the user name, the password and the one-time code. With the main
//! modifier of the system they type (`Ctrl+1`, `Command+1` on macOS), with one more key they copy
//! (`Ctrl+Shift+1`, `Option+Command+1`).
//!
//! The global shortcut and the lookup of the active window are Phase 3: the app is told with
//! [`Event::GlobalShortcut`](crate::Event) and the window title as plain text. The popup shares
//! the main list's row table; every keystroke sends only a new order.

use std::sync::Arc;

use aegis_core::search::SearchOptions;
use aegis_core::vault as core;
use aegis_ui_api::{
    Credential, Delivery, EntryId, Key, KeyChord, Modifiers, QuickBinding, QuickCommand,
    QuickSearch, QuickSearchAction, Revision, RowOrder, RowView, StateUpdate, Surface, System,
    TextKey, Transient,
};

use crate::App;
use crate::convert::{core_entry_id, entry_id};
use crate::db::Db;
use crate::text::Texts;

/// The popup's state.
#[derive(Debug, Clone)]
pub(crate) struct Popup {
    pub query: String,
    pub selected: Option<core::EntryId>,
    /// Title of the window that was active when the popup opened.
    pub target_window: Option<String>,
    pub suggested: u32,
    pub indices: Arc<[u32]>,
    pub locked: bool,
}

impl Popup {
    pub(crate) fn new(target_window: Option<String>, locked: bool) -> Self {
        Self {
            query: String::new(),
            selected: None,
            target_window,
            suggested: 0,
            indices: Arc::from(Vec::new()),
            locked,
        }
    }

    /// The database was locked: no results.
    pub(crate) fn close_results(&mut self) {
        self.locked = true;
        self.suggested = 0;
        self.selected = None;
        self.indices = Arc::from(Vec::new());
    }

    /// Recomputes the results for the query and the target window.
    pub(crate) fn compute(&mut self, db: &Db) {
        self.locked = false;
        let options = SearchOptions {
            include_recycle_bin: false,
            limit: None,
        };
        let hits = db.index.search(&self.query, &options);
        let window = self
            .target_window
            .as_deref()
            .map(str::to_lowercase)
            .unwrap_or_default();
        let mut suggested = Vec::new();
        let mut rest = Vec::new();
        for hit in &hits {
            let Some(&position) = db.positions.get(&hit.id) else {
                continue;
            };
            if !window.is_empty() && suggests(db, hit.id, &window) {
                suggested.push((hit.id, position));
            } else {
                rest.push((hit.id, position));
            }
        }
        self.suggested = u32::try_from(suggested.len()).unwrap_or(u32::MAX);
        let ordered: Vec<(core::EntryId, u32)> = suggested.into_iter().chain(rest).collect();
        let keep = self
            .selected
            .filter(|id| ordered.iter().any(|(candidate, _)| candidate == id));
        self.selected = keep.or_else(|| ordered.first().map(|(id, _)| *id));
        self.indices = ordered.iter().map(|(_, position)| *position).collect();
    }
}

/// An entry is suggested for a window when its title (at least two characters) appears in the
/// window's title, ignoring case (question 150: the real matching is decided with the popup).
fn suggests(db: &Db, id: core::EntryId, window: &str) -> bool {
    let Some(entry) = db.vault().entry(id) else {
        return false;
    };
    let title = entry.title().trim().to_lowercase();
    title.chars().count() >= 2 && window.contains(&title)
}

/// The keys of one command of the popup on `system`. Copying takes one more key than typing: Shift
/// on Windows, Option on macOS, where Shift and Command with a digit are the system's own
/// shortcuts for pictures of the screen.
fn chord(system: System, delivery: Delivery, digit: char) -> KeyChord {
    let mut modifiers = Modifiers::main(system);
    if delivery == Delivery::Copy {
        match system {
            System::Windows => modifiers.shift = true,
            System::MacOs => modifiers.alt = true,
        }
    }
    KeyChord {
        modifiers,
        key: Key::Char(digit),
    }
}

/// The key bindings of the popup, with their hints, in the language and for the system of
/// `texts`. Enter is bound to nothing (D15).
fn bindings(texts: &Texts) -> Vec<QuickBinding> {
    let commands = [
        (
            '1',
            Credential::Username,
            TextKey::QuickTypeUsername,
            TextKey::QuickCopyUsername,
        ),
        (
            '2',
            Credential::Password,
            TextKey::QuickTypePassword,
            TextKey::QuickCopyPassword,
        ),
        (
            '3',
            Credential::Totp,
            TextKey::QuickTypeTotp,
            TextKey::QuickCopyTotp,
        ),
    ];
    let mut bindings = Vec::new();
    for (digit, credential, type_label, copy_label) in commands {
        for (delivery, label) in [(Delivery::Type, type_label), (Delivery::Copy, copy_label)] {
            let keys = chord(texts.system(), delivery, digit);
            bindings.push(QuickBinding {
                chord: keys,
                command: QuickCommand {
                    credential,
                    delivery,
                },
                keys_text: texts.chord(&keys),
                label: texts.label(label).into_owned(),
            });
        }
    }
    bindings
}

impl App {
    /// The popup as the GUI draws it.
    pub(crate) fn popup_view(&self, popup: &Popup) -> QuickSearch {
        let rows = match &self.db {
            Some(db) if !popup.locked => RowView {
                table: db.table.clone(),
                order: RowOrder {
                    table: Revision::new(db.revision),
                    indices: Arc::clone(&popup.indices),
                },
            },
            _ => RowView::empty(Revision::new(0)),
        };
        QuickSearch {
            query: popup.query.clone(),
            rows,
            suggested: popup.suggested,
            selected: popup.selected.filter(|_| !popup.locked).map(entry_id),
            target_window: popup.target_window.clone(),
            bindings: bindings(&self.texts),
            locked: popup.locked,
        }
    }

    /// Recomputes the popup's results after the database changed or was unlocked.
    pub(crate) fn refresh_popup(&mut self) {
        let Some(mut popup) = self.popup.take() else {
            return;
        };
        if let Some(db) = self.db.as_ref() {
            popup.compute(db);
        } else {
            popup.close_results();
        }
        self.popup = Some(popup);
        if self.gui_built {
            let view = self.popup.as_ref().map(|p| Box::new(self.popup_view(p)));
            self.push_global(StateUpdate::QuickSearch(view));
        }
    }

    pub(crate) fn toggle_popup(&mut self, title: Option<String>) {
        if self.quit {
            return;
        }
        if self.popup.is_some() {
            self.close_popup();
        } else {
            self.open_popup(title);
        }
    }

    fn open_popup(&mut self, title: Option<String>) {
        // the results need the database in memory (step 4.8: synchronous, question 432)
        self.unpark();
        let mut popup = Popup::new(title, self.db.is_none());
        if let Some(db) = self.db.as_ref() {
            popup.compute(db);
        }
        self.popup = Some(popup);
        if self.gui_built {
            let view = self.popup.as_ref().map(|p| Box::new(self.popup_view(p)));
            self.push_global(StateUpdate::QuickSearch(view));
        } else {
            self.present();
        }
        self.transient(Transient::Raise(Surface::QuickSearch));
    }

    pub(crate) fn close_popup(&mut self) {
        if self.popup.take().is_none() {
            return;
        }
        self.push_global(StateUpdate::QuickSearch(None));
        // the popup may have been all that was on screen: release the GUI again (V2)
        self.release_gui_if_unneeded();
    }

    pub(crate) fn on_quick_action(&mut self, action: QuickSearchAction) {
        if self.popup.is_none() {
            return;
        }
        match action {
            QuickSearchAction::Query(query) => {
                if let (Some(popup), Some(db)) = (self.popup.as_mut(), self.db.as_ref()) {
                    popup.query = query;
                    popup.compute(db);
                }
                self.push_quick_results();
            }
            QuickSearchAction::Select(id) => {
                let id = core_entry_id(id);
                if let (Some(popup), Some(db)) = (self.popup.as_mut(), self.db.as_ref()) {
                    let shown = db
                        .positions
                        .get(&id)
                        .is_some_and(|position| popup.indices.contains(position));
                    if shown {
                        popup.selected = Some(id);
                    }
                }
                self.push_quick_results();
            }
            QuickSearchAction::Run(command) => {
                let selected: Option<EntryId> = self
                    .popup
                    .as_ref()
                    .and_then(|popup| popup.selected)
                    .map(entry_id);
                if let Some(selected) = selected {
                    self.deliver(selected, command.credential, command.delivery);
                }
                // typing already closed it; copying leaves it for here
                self.close_popup();
            }
            QuickSearchAction::Close => self.close_popup(),
        }
    }

    fn push_quick_results(&mut self) {
        let Some(popup) = self.popup.as_ref() else {
            return;
        };
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let update = StateUpdate::QuickSearchResults {
            query: popup.query.clone(),
            order: RowOrder {
                table: Revision::new(db.revision),
                indices: Arc::clone(&popup.indices),
            },
            suggested: popup.suggested,
            selected: popup.selected.map(entry_id),
        };
        self.push(Surface::QuickSearch, update);
    }
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::Language;

    use super::*;

    #[test]
    fn the_keys_of_the_popup_on_each_system() {
        let ctrl = Modifiers {
            ctrl: true,
            ..Modifiers::default()
        };
        let ctrl_shift = Modifiers {
            shift: true,
            ..ctrl
        };
        let command = Modifiers {
            logo: true,
            ..Modifiers::default()
        };
        let option_command = Modifiers {
            alt: true,
            ..command
        };
        let credentials = [
            ('1', Credential::Username),
            ('2', Credential::Password),
            ('3', Credential::Totp),
        ];
        for (system, types, copies, shown) in [
            (
                System::Windows,
                ctrl,
                ctrl_shift,
                [
                    "Ctrl+1",
                    "Ctrl+Shift+1",
                    "Ctrl+2",
                    "Ctrl+Shift+2",
                    "Ctrl+3",
                    "Ctrl+Shift+3",
                ],
            ),
            (
                System::MacOs,
                command,
                option_command,
                [
                    "\u{2318}1",
                    "\u{2325}\u{2318}1",
                    "\u{2318}2",
                    "\u{2325}\u{2318}2",
                    "\u{2318}3",
                    "\u{2325}\u{2318}3",
                ],
            ),
        ] {
            for language in [Language::English, Language::Italian] {
                let got = bindings(&Texts::with_system(language, system));
                let keys: Vec<&str> = got.iter().map(|b| b.keys_text.as_str()).collect();
                assert_eq!(keys, shown, "{system:?} {language:?}");
                let expected: Vec<(KeyChord, QuickCommand)> = credentials
                    .iter()
                    .flat_map(|&(digit, credential)| {
                        [(types, Delivery::Type), (copies, Delivery::Copy)].map(
                            |(modifiers, delivery)| {
                                (
                                    KeyChord {
                                        modifiers,
                                        key: Key::Char(digit),
                                    },
                                    QuickCommand {
                                        credential,
                                        delivery,
                                    },
                                )
                            },
                        )
                    })
                    .collect();
                let bound: Vec<(KeyChord, QuickCommand)> =
                    got.iter().map(|b| (b.chord, b.command)).collect();
                assert_eq!(bound, expected, "{system:?} {language:?}");
                assert!(got.iter().all(|b| !b.label.is_empty()));
            }
        }
    }
}
