//! The quick-search popup with made-up data: the real GUI (`aegis_ui_slint::Gui`) driven by a small
//! fake app that stands in for `aegis-app` (step 4.7). It opens no file, writes nothing and types
//! nothing: a shortcut of the popup only prints what the app would have done.
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example quick_demo
//! cargo run --release -p aegis-ui-slint --example quick_demo -- --entries 5000 --target "GitHub - Sign in"
//! cargo run --release -p aegis-ui-slint --example quick_demo -- --measure 10
//! ```
//!
//! Options: `--entries <n>` (default 200), `--light`, `--italian` (the texts), `--query <text>`
//! (the box starts with it), `--target <title>` (the window the values would be typed into; the
//! entries whose title is in it come first, as suggestions), `--locked` (a locked database),
//! `--stay` (a close request, Esc or the loss of the focus, is only reported: the demo goes on),
//! `--no-target`, `--raise` (also asks for the keyboard, as the app does when the shortcut is
//! pressed: this moves the focus to the popup), `--print-handle` (prints the native window handle
//! after a second, to photograph the window), `--measure <n>` (opens and closes the popup `n`
//! times as the app does from the tray, prints the time from the update that opens it to the
//! window being built and to its first frame, then ends).
//!
//! The texts of this file are English demo texts (some Italian): this is an example, not the
//! library.

use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, Catalog, Credential, Delivery, EntryId, EntryRow,
    IconRef, Key, KeyChord, Language, Lifecycle, Modifiers, QuickBinding, QuickCommand,
    QuickSearch, QuickSearchAction, Revision, RowOrder, RowTable, RowText, RowView, Snapshot,
    StateUpdate, Surface, TextKey, Theme, Transient, UiUpdate, UpdateSink,
};
use aegis_ui_slint::{Gui, PopupStage};

const SITES: [&str; 12] = [
    "GitHub", "Gmail", "Amazon", "Netflix", "Spotify", "Dropbox", "Slack", "Notion", "PayPal",
    "Steam", "Reddit", "LinkedIn",
];
const GROUPS: [&str; 4] = ["Email", "Work", "Shopping", "Social"];

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::QuickPlaceholder => ("Search entries", "Cerca tra le voci"),
        TextKey::QuickSuggested => ("Suggested", "Suggerita"),
        TextKey::QuickNoResults => ("No entries match", "Nessuna voce corrisponde"),
        TextKey::QuickLocked => ("The database is locked", "Il database è bloccato"),
        TextKey::QuickTypeUsername => ("Type user name", "Digita nome utente"),
        TextKey::QuickCopyUsername => ("Copy user name", "Copia nome utente"),
        TextKey::QuickTypePassword => ("Type password", "Digita password"),
        TextKey::QuickCopyPassword => ("Copy password", "Copia password"),
        TextKey::QuickTypeTotp => ("Type one-time code", "Digita codice"),
        TextKey::QuickCopyTotp => ("Copy one-time code", "Copia codice"),
        _ => ("", ""),
    };
    (if italian { it } else { en }).to_owned()
}

fn eid(index: usize) -> EntryId {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
    EntryId::from_bytes(bytes)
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

struct Demo {
    table: RowTable,
    query: String,
    selected: Option<usize>,
    /// The positions in the table, in the order shown, and how many are suggestions.
    shown: Vec<u32>,
    suggested: u32,
    target: Option<String>,
    locked: bool,
    italian: bool,
    dark: bool,
}

impl Demo {
    fn new(count: usize, italian: bool, dark: bool, target: Option<String>, locked: bool) -> Self {
        let rows: Vec<EntryRow> = (0..count)
            .map(|i| EntryRow {
                id: eid(i),
                text: RowText::new(
                    &if i < SITES.len() {
                        SITES[i].to_owned()
                    } else {
                        format!("{} {}", SITES[i % SITES.len()], i / SITES.len() + 1)
                    },
                    &format!("user{i}@example.com"),
                    &format!(
                        "https://{}.example.com",
                        SITES[i % SITES.len()].to_lowercase()
                    ),
                ),
                group: aegis_ui_api::GroupId::from_bytes([0; 16]),
                group_path: GROUPS[i % GROUPS.len()].into(),
                icon: Some(IconRef::Standard(u8::try_from(i % 60).unwrap_or(0))),
                expired: i % 37 == 5,
                has_totp: i % 3 == 0,
                has_attachments: false,
                in_recycle_bin: false,
            })
            .collect();
        let mut demo = Self {
            table: RowTable {
                revision: Revision::new(1),
                rows: rows.into(),
            },
            query: String::new(),
            selected: None,
            shown: Vec::new(),
            suggested: 0,
            target,
            locked,
            italian,
            dark,
        };
        demo.compute();
        demo
    }

    /// The results of the query: suggestions for the target window first.
    fn compute(&mut self) {
        let needle = self.query.to_lowercase();
        let window = self
            .target
            .as_deref()
            .map(str::to_lowercase)
            .unwrap_or_default();
        let mut suggested = Vec::new();
        let mut rest = Vec::new();
        for (position, row) in self.table.rows.iter().enumerate() {
            let title = row.title().to_lowercase();
            if !needle.is_empty()
                && !title.contains(&needle)
                && !row.username().to_lowercase().contains(&needle)
            {
                continue;
            }
            let position = u32::try_from(position).unwrap_or(u32::MAX);
            if !window.is_empty() && window.contains(&title) {
                suggested.push(position);
            } else {
                rest.push(position);
            }
        }
        self.suggested = u32::try_from(suggested.len()).unwrap_or(u32::MAX);
        suggested.extend(rest);
        self.shown = suggested;
        self.selected = self
            .selected
            .filter(|s| self.shown.contains(&u32::try_from(*s).unwrap_or(u32::MAX)))
            .or_else(|| self.shown.first().map(|p| *p as usize));
    }

    fn order(&self) -> RowOrder {
        RowOrder {
            table: Revision::new(1),
            indices: self.shown.clone().into(),
        }
    }

    fn catalog(&self) -> Arc<Catalog> {
        let italian = self.italian;
        let language = if italian {
            Language::Italian
        } else {
            Language::English
        };
        Arc::new(Catalog::build(language, |key| text_of(key, italian)))
    }

    fn popup(&self) -> QuickSearch {
        let rows = if self.locked {
            RowView::empty(Revision::new(0))
        } else {
            RowView {
                table: self.table.clone(),
                order: self.order(),
            }
        };
        let mut bindings = Vec::new();
        for (digit, credential, type_label, copy_label) in [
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
        ] {
            for (shift, delivery, label) in [
                (false, Delivery::Type, type_label),
                (true, Delivery::Copy, copy_label),
            ] {
                bindings.push(QuickBinding {
                    chord: chord(shift, digit),
                    command: QuickCommand {
                        credential,
                        delivery,
                    },
                    keys_text: if shift {
                        format!("Ctrl+Shift+{digit}")
                    } else {
                        format!("Ctrl+{digit}")
                    },
                    label: text_of(label, self.italian),
                });
            }
        }
        QuickSearch {
            query: self.query.clone(),
            rows,
            suggested: if self.locked { 0 } else { self.suggested },
            selected: self.selected.filter(|_| !self.locked).map(eid),
            target_window: self.target.clone(),
            bindings,
            locked: self.locked,
        }
    }

    /// What the app sends when the shortcut opens the popup from the tray: a snapshot that holds
    /// only the popup.
    fn snapshot(&self) -> Snapshot {
        let mut snapshot = Snapshot::new(
            self.catalog(),
            Appearance {
                theme: if self.dark { Theme::Dark } else { Theme::Light },
                language: if self.italian {
                    Language::Italian
                } else {
                    Language::English
                },
            },
            Lifecycle::Unlocked,
        );
        snapshot.quick_search = Some(Box::new(self.popup()));
        snapshot
    }
}

struct FakeApp {
    state: Mutex<Demo>,
    gui: Arc<dyn UpdateSink>,
    raise: bool,
    /// Keep running when the popup asks to be closed (to photograph it).
    stay: bool,
    measure: Option<usize>,
    /// The probe tells the measuring thread when the first frame is drawn.
    frames: Mutex<Option<Receiver<(PopupStage, Instant)>>>,
}

impl FakeApp {
    fn lock(&self) -> MutexGuard<'_, Demo> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn open(&self) {
        let snapshot = self.lock().snapshot();
        self.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
        if self.raise {
            self.gui
                .send(UiUpdate::Transient(Transient::Raise(Surface::QuickSearch)));
        }
    }

    fn results(&self, demo: &Demo) {
        self.gui
            .send(UiUpdate::State(StateUpdate::QuickSearchResults {
                query: demo.query.clone(),
                order: demo.order(),
                suggested: demo.suggested,
                selected: demo.selected.map(eid),
            }));
    }

    /// Opens and closes the popup `n` times, as the app does from the tray.
    fn measure(self: &Arc<Self>, n: usize) {
        let this = Arc::clone(self);
        std::thread::spawn(move || {
            let frames = this
                .frames
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            let Some(frames) = frames else {
                return;
            };
            // the event loop is running and has shown nothing: the first open is the cold one
            std::thread::sleep(Duration::from_millis(500));
            for round in 0..n {
                let start = Instant::now();
                this.open();
                let mut built = None;
                let mut drawn = None;
                while drawn.is_none() {
                    match frames.recv_timeout(Duration::from_secs(5)) {
                        Ok((PopupStage::Built, at)) => built = Some(at.duration_since(start)),
                        Ok((PopupStage::FirstFrame, at)) => drawn = Some(at.duration_since(start)),
                        Err(_) => break,
                    }
                }
                println!(
                    "open {}: window built after {:.1} ms, first frame after {:.1} ms{}",
                    round + 1,
                    built.map_or(f64::NAN, |d| d.as_secs_f64() * 1000.0),
                    drawn.map_or(f64::NAN, |d| d.as_secs_f64() * 1000.0),
                    if round == 0 {
                        " (cold: the first window of the process)"
                    } else {
                        ""
                    }
                );
                std::thread::sleep(Duration::from_millis(400));
                this.gui.send(UiUpdate::Release);
                std::thread::sleep(Duration::from_millis(300));
            }
            std::process::exit(0);
        });
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        match action {
            Action::App(AppAction::Ready) => {
                // a measurement opens the popup from its own thread, after the loop runs
                if self.measure.is_none() {
                    self.open();
                }
            }
            Action::QuickSearch(QuickSearchAction::Query(text)) => {
                let mut demo = self.lock();
                demo.query = text;
                demo.compute();
                self.results(&demo);
            }
            Action::QuickSearch(QuickSearchAction::Select(id)) => {
                let mut demo = self.lock();
                if let Some(position) = (0..demo.table.rows.len()).find(|i| eid(*i) == id) {
                    demo.selected = Some(position);
                }
                self.results(&demo);
            }
            Action::QuickSearch(QuickSearchAction::Run(command)) => {
                let demo = self.lock();
                let title = demo
                    .selected
                    .map_or("(none)", |i| demo.table.rows[i].title());
                eprintln!(
                    "the app would {:?} the {:?} of \"{title}\"",
                    command.delivery, command.credential
                );
                std::process::exit(0);
            }
            Action::QuickSearch(QuickSearchAction::Close) => {
                eprintln!("the popup is closed");
                if !self.stay {
                    std::process::exit(0);
                }
            }
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value_of = |name: &str| {
        args.windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].clone())
    };
    let has = |name: &str| args.iter().any(|a| a == name);
    let count = value_of("--entries")
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(200);
    let target = if has("--no-target") {
        None
    } else {
        Some(
            value_of("--target").unwrap_or_else(|| "GitHub - Sign in - Mozilla Firefox".to_owned()),
        )
    };
    let mut demo = Demo::new(
        count,
        has("--italian"),
        !has("--light"),
        target,
        has("--locked"),
    );
    if let Some(query) = value_of("--query") {
        demo.query = query;
        demo.compute();
    }
    let measure = value_of("--measure").and_then(|n| n.parse::<usize>().ok());

    let gui = Gui::new()?;
    let (tx, rx): (Sender<(PopupStage, Instant)>, _) = mpsc::channel();
    if measure.is_some() {
        let tx = Mutex::new(tx);
        gui.set_popup_probe(move |stage, at| {
            let _ = tx
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .send((stage, at));
        });
    }
    if has("--print-handle") {
        // the popup is not the main window: the handle is read from the title by the caller;
        // this only says when the window is up
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(1));
            eprintln!("the popup should be up (title \"Aegis\")");
        });
    }
    let app = Arc::new(FakeApp {
        state: Mutex::new(demo),
        gui: gui.update_sink(),
        raise: has("--raise"),
        stay: has("--stay"),
        measure,
        frames: Mutex::new(Some(rx)),
    });
    if let Some(n) = measure {
        app.measure(n);
    }
    gui.run(app)?;
    Ok(())
}
