//! The quick-search popup: its state, its results and what its keys do (D14–D16, D52).
//!
//! The global shortcut and the lookup of the active window are Phase 3: the app is told with
//! [`Event::GlobalShortcut`](crate::Event) and the window title as plain text. The popup shares
//! the main list's row table; every keystroke sends only a new order.

use std::sync::Arc;

use aegis_core::search::SearchOptions;
use aegis_core::vault as core;
use aegis_ui_api::{
    Credential, Delivery, EntryId, Key, KeyChord, Modifiers, QuickBinding, QuickCommand,
    QuickSearch, QuickSearchAction, Revision, RowOrder, RowView, StateUpdate, Surface, TextKey,
    Transient,
};

use crate::App;
use crate::convert::{core_entry_id, entry_id};
use crate::db::Db;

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
        let texts = &self.texts;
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
        // Enter is bound to nothing (D15)
        let mut bindings = Vec::new();
        for (digit, credential, type_label, copy_label) in commands {
            for (shift, delivery, label) in [
                (false, Delivery::Type, type_label),
                (true, Delivery::Copy, copy_label),
            ] {
                let keys = chord(shift, digit);
                bindings.push(QuickBinding {
                    chord: keys,
                    command: QuickCommand {
                        credential,
                        delivery,
                    },
                    keys_text: texts.chord(&keys),
                    label: texts.label(label).to_owned(),
                });
            }
        }
        QuickSearch {
            query: popup.query.clone(),
            rows,
            suggested: popup.suggested,
            selected: popup.selected.filter(|_| !popup.locked).map(entry_id),
            target_window: popup.target_window.clone(),
            bindings,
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
        if !self.shown {
            // the popup was all that was on screen: release the GUI again (V2)
            self.release_gui();
        }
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
