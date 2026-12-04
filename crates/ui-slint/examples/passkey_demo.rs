//! The passkey confirmation window with made-up data (steps 7.8 and 6.20): the real GUI
//! (`aegis_ui_slint::Gui`) driven by a small fake app, so that the window can be tried by hand and
//! photographed without a browser. It opens no file and writes nothing: "Save", "Use" and
//! "Cancel" only print what the app would have done.
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example passkey_demo
//! cargo run --release -p aegis-ui-slint --example passkey_demo -- --use --italian --light
//! ```
//!
//! Options: `--use` (the use of a passkey with three accounts to choose from, instead of the
//! creation with the list of groups), `--light`, `--italian`.
//!
//! The texts of this file are English and Italian demo texts: this is an example, not the library.

use std::sync::{Arc, Mutex, PoisonError};

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, Catalog, Language, Lifecycle, PasskeyAction,
    PasskeyOperation, PasskeyPrompt, Snapshot, StateUpdate, TextKey, Theme, UiUpdate, UpdateSink,
};
use aegis_ui_slint::Gui;

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::PasskeyPromptHint => {
            ("Enter confirms, Esc cancels", "Invio conferma, Esc annulla")
        }
        TextKey::PasskeyPromptGroup => ("Group", "Gruppo"),
        _ => return key.id().to_owned(),
    };
    if italian { it } else { en }.to_owned()
}

fn prompt(use_one: bool, italian: bool) -> PasskeyPrompt {
    let say = |en: &str, it: &str| if italian { it } else { en }.to_owned();
    if use_one {
        return PasskeyPrompt {
            operation: PasskeyOperation::Use,
            message: say(
                "Choose the passkey to use on webauthn.io",
                "Scegli la passkey da usare su webauthn.io",
            ),
            site: "webauthn.io".to_owned(),
            accounts: vec![
                "alice@example.com".to_owned(),
                "bob@example.com".to_owned(),
                "carol".to_owned(),
            ],
            selected: 0,
            groups: Vec::new(),
            group: 0,
            confirm: say("Use", "Usa"),
        };
    }
    PasskeyPrompt {
        operation: PasskeyOperation::Create,
        message: say(
            "Save a new passkey for webauthn.io as alice@example.com?",
            "Salvare una nuova passkey per webauthn.io come utente alice@example.com?",
        ),
        site: "webauthn.io".to_owned(),
        accounts: Vec::new(),
        selected: 0,
        groups: vec![
            "Family".to_owned(),
            "Email".to_owned(),
            "Email/Work".to_owned(),
            "Shopping".to_owned(),
            "Web".to_owned(),
            "Web/Passkeys".to_owned(),
            "Web/Forums".to_owned(),
            "Banking".to_owned(),
        ],
        group: 5,
        confirm: say("Save", "Salva"),
    }
}

struct FakeApp {
    gui: Arc<dyn UpdateSink>,
    prompt: Mutex<PasskeyPrompt>,
    italian: bool,
    light: bool,
}

impl FakeApp {
    fn push(&self, prompt: &PasskeyPrompt) {
        self.gui
            .send(UiUpdate::State(StateUpdate::PasskeyPrompt(Some(Box::new(
                prompt.clone(),
            )))));
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        let mut prompt = self.prompt.lock().unwrap_or_else(PoisonError::into_inner);
        match action {
            Action::App(AppAction::Ready) => {
                let language = if self.italian {
                    Language::Italian
                } else {
                    Language::English
                };
                let italian = self.italian;
                let mut snapshot = Snapshot::new(
                    Arc::new(Catalog::build(language, |key| text_of(key, italian))),
                    Appearance {
                        theme: if self.light {
                            Theme::Light
                        } else {
                            Theme::Dark
                        },
                        language,
                    },
                    Lifecycle::Unlocked,
                );
                snapshot.passkey_prompt = Some(Box::new(prompt.clone()));
                self.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
            }
            Action::Passkey(PasskeyAction::Select(position)) => {
                if position < prompt.accounts.len() {
                    prompt.selected = position;
                    self.push(&prompt);
                }
            }
            Action::Passkey(PasskeyAction::SelectGroup(position)) => {
                if position < prompt.groups.len() {
                    prompt.group = position;
                    self.push(&prompt);
                }
            }
            Action::Passkey(PasskeyAction::Confirm) => {
                match prompt.operation {
                    PasskeyOperation::Create => println!(
                        "the app would save the passkey in {}",
                        prompt.groups.get(prompt.group).map_or("?", String::as_str)
                    ),
                    PasskeyOperation::Use => println!(
                        "the app would sign with {}",
                        prompt
                            .accounts
                            .get(prompt.selected)
                            .map_or("?", String::as_str)
                    ),
                }
                std::process::exit(0);
            }
            Action::Passkey(PasskeyAction::Cancel)
            | Action::App(AppAction::Quit | AppAction::CloseRequested(_)) => {
                println!("cancelled");
                std::process::exit(0);
            }
            _ => {}
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |name: &str| args.iter().any(|a| a == name);
    let italian = has("--italian");
    let gui = Gui::new()?;
    let app = Arc::new(FakeApp {
        gui: gui.update_sink(),
        prompt: Mutex::new(prompt(has("--use"), italian)),
        italian,
        light: has("--light"),
    });
    gui.run(app)?;
    Ok(())
}
