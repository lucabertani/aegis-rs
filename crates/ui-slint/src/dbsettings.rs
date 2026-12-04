//! What the database settings window shows and sends, as plain Rust (step 4.10).
//!
//! Nothing here touches Slint. The settings of the state ([`DatabaseSettings`]) are turned into
//! the values the markup draws ([`DbView`]), and what the user does in the markup ([`Event`]) is
//! turned into the [`Action`]s of the contract, so that every rule of the window is tested
//! without a window. The GUI decides nothing: the draft is the app's, every change goes to it, and
//! what comes back is what is drawn.
//!
//! # Keys
//!
//! | where              | key                | what                                                  |
//! |--------------------|--------------------|-------------------------------------------------------|
//! | the window         | `Ctrl+S`           | apply the settings                                    |
//! |                    | `Esc`              | close the window, when nothing was changed            |
//! |                    | `Ctrl+L`           | lock the database (the app asks about the draft)      |
//! |                    | `Tab`, `Shift+Tab` | next / previous control (Slint)                       |
//! | the password boxes | `Enter`            | change the password                                   |
//! | the key file box   | `Enter`            | use the key file                                      |
//!
//! Escape does nothing while the window holds changes: the contract has no "ask before discarding"
//! for this window (it has for the entry editor), so closing is the Cancel button's job, which is
//! reached with Tab and never by accident.
//!
//! # The master key
//!
//! The password and the key file are changed by their own buttons: each sends one action and the
//! app keeps the change in its draft until "Apply". The state only says what the master key is
//! made of *after* the draft ([`DatabaseSettings::has_password`], `has_key_file`), so the window
//! also remembers, for the hint under the buttons, which change it sent that the app accepted
//! ([`Staging`]).

use aegis_ui_api::{
    Action, CryptoLimits, DatabaseSettings, DatabaseSettingsAction, KeyFileChoice, SecretText,
};

use crate::nav::{Key, KeyInput};
use crate::unlock::{self, CryptoView, LimitsView};

/// The largest number of history versions the window offers (what the file can hold).
pub(crate) const ITEMS_MAX: i32 = i32::MAX;
/// The largest history size the window offers, in MiB: the file holds the size in bytes in a
/// 32-bit number, so 2047 MiB is the most.
pub(crate) const SIZE_MAX_MIB: i32 = 2047;

/// A plain text box of the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TextBox {
    Name,
    Description,
    DefaultUsername,
}

impl TextBox {
    /// The box a number of the markup stands for.
    pub(crate) fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Name),
            1 => Some(Self::Description),
            2 => Some(Self::DefaultUsername),
            _ => None,
        }
    }
}

/// What the markup draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DbView {
    pub name: String,
    pub description: String,
    pub default_username: String,
    /// The groups for the entries saved from the browser, and the position of the default one.
    pub browser_groups: Vec<String>,
    pub browser_group: i32,
    pub recycle_bin: bool,
    /// `None`: unlimited.
    pub history_items: Option<i32>,
    /// In MiB; `None`: unlimited.
    pub history_size_mib: Option<i32>,
    pub crypto: CryptoView,
    pub limits: LimitsView,
    pub has_password: bool,
    pub has_key_file: bool,
    /// The master key and the encryption settings cannot change in this session (D94/330).
    pub credentials_locked: bool,
    pub format: String,
    pub dirty: bool,
    pub busy: bool,
    /// Empty when there is no error.
    pub error: String,
}

/// The window for the markup.
pub(crate) fn view(settings: &DatabaseSettings) -> DbView {
    DbView {
        name: settings.name.clone(),
        description: settings.description.clone(),
        default_username: settings.default_username.clone(),
        browser_groups: settings.browser_groups.clone(),
        browser_group: i32::try_from(settings.browser_group).unwrap_or(0),
        recycle_bin: settings.recycle_bin_enabled,
        history_items: settings
            .history_max_items
            .map(|items| i32::try_from(items).unwrap_or(ITEMS_MAX)),
        history_size_mib: settings
            .history_max_size_mib
            .map(|mib| i32::try_from(mib.min(SIZE_MAX_MIB as u64)).unwrap_or(SIZE_MAX_MIB)),
        crypto: unlock::crypto_view(&settings.crypto),
        limits: unlock::limits_view(&settings.crypto_limits),
        has_password: settings.has_password,
        has_key_file: settings.has_key_file,
        credentials_locked: settings.credentials_locked,
        format: settings.format.clone(),
        dirty: settings.dirty,
        busy: settings.busy,
        error: settings.error.clone().unwrap_or_default(),
    }
}

/// What the user did in the window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event<'a> {
    Edited(TextBox, &'a str),
    /// A position in the list of groups for the browser.
    BrowserGroup(i32),
    RecycleBin(bool),
    HistoryItems {
        unlimited: bool,
        value: i32,
    },
    HistorySize {
        unlimited: bool,
        value: i32,
    },
    Crypto(CryptoView),
    ChangePassword {
        password: &'a str,
        confirmation: &'a str,
    },
    RemovePassword,
    BrowseKeyFile,
    UseKeyFile(&'a str),
    GenerateKeyFile(&'a str),
    RemoveKeyFile,
    Apply,
    Cancel,
}

fn db_action(action: DatabaseSettingsAction) -> Action {
    Action::DatabaseSettings(action)
}

fn secret(typed: &str) -> SecretText {
    SecretText::copy_of(typed)
}

/// A number of the markup as a limit: a negative one is 0.
fn limit(value: i32) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

/// The actions an event asks for. `limits` are the encryption limits of the state (every number
/// the markup sends is brought within them).
pub(crate) fn actions(limits: &CryptoLimits, event: Event<'_>) -> Vec<Action> {
    let one = |action| vec![db_action(action)];
    match event {
        Event::Edited(TextBox::Name, text) => one(DatabaseSettingsAction::SetName(text.to_owned())),
        Event::Edited(TextBox::Description, text) => {
            one(DatabaseSettingsAction::SetDescription(text.to_owned()))
        }
        Event::Edited(TextBox::DefaultUsername, text) => {
            one(DatabaseSettingsAction::SetDefaultUsername(text.to_owned()))
        }
        Event::BrowserGroup(position) => match usize::try_from(position) {
            Ok(position) => one(DatabaseSettingsAction::SetBrowserGroup(position)),
            Err(_) => Vec::new(),
        },
        Event::RecycleBin(on) => one(DatabaseSettingsAction::SetRecycleBinEnabled(on)),
        Event::HistoryItems { unlimited, value } => {
            one(DatabaseSettingsAction::SetHistoryMaxItems(
                (!unlimited).then(|| u32::try_from(value.max(0)).unwrap_or(0)),
            ))
        }
        Event::HistorySize { unlimited, value } => one(
            DatabaseSettingsAction::SetHistoryMaxSizeMib((!unlimited).then(|| limit(value))),
        ),
        Event::Crypto(crypto) => one(DatabaseSettingsAction::SetCrypto(unlock::crypto_form(
            &crypto, limits,
        ))),
        Event::ChangePassword {
            password,
            confirmation,
        } => {
            if password.is_empty() {
                return Vec::new();
            }
            one(DatabaseSettingsAction::ChangePassword {
                password: secret(password),
                confirmation: secret(confirmation),
            })
        }
        Event::RemovePassword => one(DatabaseSettingsAction::RemovePassword),
        Event::BrowseKeyFile => one(DatabaseSettingsAction::BrowseKeyFile),
        Event::UseKeyFile(path) => match path.trim() {
            "" => Vec::new(),
            path => one(DatabaseSettingsAction::ChangeKeyFile(
                KeyFileChoice::Existing(path.to_owned()),
            )),
        },
        Event::GenerateKeyFile(path) => match path.trim() {
            "" => Vec::new(),
            path => one(DatabaseSettingsAction::ChangeKeyFile(
                KeyFileChoice::Generate(path.to_owned()),
            )),
        },
        Event::RemoveKeyFile => one(DatabaseSettingsAction::RemoveKeyFile),
        Event::Apply => one(DatabaseSettingsAction::Apply),
        Event::Cancel => one(DatabaseSettingsAction::Cancel),
    }
}

/// What a key means in the window (the keys no box takes reach this). `dirty`: the window holds
/// changes not applied.
pub(crate) fn on_key(input: KeyInput, dirty: bool) -> Vec<Action> {
    let KeyInput {
        key,
        ctrl,
        shift,
        alt,
    } = input;
    if alt || shift {
        return Vec::new();
    }
    match (key, ctrl) {
        (Key::Char('s'), true) => vec![db_action(DatabaseSettingsAction::Apply)],
        (Key::Char('l'), true) => vec![Action::App(aegis_ui_api::AppAction::Lock)],
        // changes are never thrown away by a key (see the module documentation)
        (Key::Escape, false) if !dirty => vec![db_action(DatabaseSettingsAction::Cancel)],
        _ => Vec::new(),
    }
}

/// The text a plain box must take from the app, if any: nothing when it already shows it, and
/// nothing while the user types in it (unless the window was just opened).
pub(crate) fn text_to_write(shown: &str, app: &str, typing: bool, fresh: bool) -> Option<String> {
    crate::editor::text_to_write(shown, app, typing, fresh)
}

/// Which changes of the master key the app holds in its draft, as far as this window can tell.
///
/// The state has no flag for it (it says what the key is made of after the draft, not whether the
/// draft changes it), so a change is counted as held when the app answered the action that asked
/// for it without an error. A guess that is only a hint: the hint can be missing (the key file
/// chosen with the picker, which the window never sees) but is never the cause of a change.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Staging {
    /// The app holds a new password.
    pub password: bool,
    /// The app holds a new key file.
    pub key_file: bool,
    waiting_password: bool,
    waiting_key_file: bool,
}

impl Staging {
    /// The user did something: a change of the master key is now waiting for the app's answer.
    pub(crate) fn sent(&mut self, event: &Event<'_>) {
        match event {
            Event::ChangePassword { password, .. } if !password.is_empty() => {
                self.waiting_password = true;
            }
            Event::RemovePassword => {
                self.password = false;
                self.waiting_password = false;
            }
            Event::UseKeyFile(path) | Event::GenerateKeyFile(path) if !path.trim().is_empty() => {
                self.waiting_key_file = true;
            }
            Event::RemoveKeyFile => {
                self.key_file = false;
                self.waiting_key_file = false;
            }
            _ => {}
        }
    }

    /// The app sent the window again.
    pub(crate) fn answered(&mut self, view: &DbView) {
        if !view.dirty {
            // applied, discarded, or changed back: nothing is held
            *self = Self::default();
            return;
        }
        if view.error.is_empty() {
            self.password |= self.waiting_password;
            self.key_file |= self.waiting_key_file;
        }
        // (an error is the answer to what was waiting, or to something else: what the app held
        // before stays held, and the hint is not worth more care than this)
        self.waiting_password = false;
        self.waiting_key_file = false;
    }
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::{Bounds, CipherChoice, CryptoForm, KdfChoice};

    use super::*;

    fn limits() -> CryptoLimits {
        CryptoLimits {
            aes_rounds: Bounds {
                min: 1,
                max: 1_000_000_000,
            },
            argon2_iterations: Bounds { min: 1, max: 1000 },
            argon2_memory_mib: Bounds { min: 1, max: 4096 },
            argon2_parallelism: Bounds { min: 1, max: 128 },
        }
    }

    fn crypto() -> CryptoForm {
        CryptoForm {
            cipher: CipherChoice::ChaCha20,
            kdf: KdfChoice::Argon2id,
            aes_rounds: 100_000,
            argon2_iterations: 7,
            argon2_memory_mib: 128,
            argon2_parallelism: 2,
            compression: false,
        }
    }

    fn settings() -> DatabaseSettings {
        DatabaseSettings {
            name: "Family".to_owned(),
            description: "Shared passwords".to_owned(),
            default_username: "luca".to_owned(),
            browser_groups: vec!["Family".to_owned(), "Mail/Work".to_owned()],
            browser_group: 1,
            recycle_bin_enabled: true,
            history_max_items: Some(10),
            history_max_size_mib: Some(6),
            crypto: crypto(),
            crypto_limits: limits(),
            has_password: true,
            has_key_file: false,
            credentials_locked: false,
            format: "KDBX 4.1".to_owned(),
            dirty: false,
            busy: false,
            error: None,
        }
    }

    fn one(actions: Vec<Action>) -> DatabaseSettingsAction {
        let mut actions = actions;
        assert_eq!(actions.len(), 1, "{actions:?}");
        match actions.remove(0) {
            Action::DatabaseSettings(action) => action,
            other => panic!("not a database settings action: {other:?}"),
        }
    }

    #[test]
    fn the_view_carries_credentials_locked() {
        assert!(!view(&settings()).credentials_locked);
        let locked = DatabaseSettings {
            credentials_locked: true,
            ..settings()
        };
        assert!(view(&locked).credentials_locked);
    }

    #[test]
    fn the_view_carries_every_value_of_the_state() {
        let view = view(&settings());
        assert_eq!(view.name, "Family");
        assert_eq!(view.description, "Shared passwords");
        assert_eq!(view.default_username, "luca");
        assert_eq!(view.browser_groups, ["Family", "Mail/Work"]);
        assert_eq!(view.browser_group, 1);
        assert!(view.recycle_bin);
        assert_eq!(view.history_items, Some(10));
        assert_eq!(view.history_size_mib, Some(6));
        assert_eq!(view.crypto, unlock::crypto_view(&crypto()));
        assert_eq!(view.limits, unlock::limits_view(&limits()));
        assert!(view.has_password && !view.has_key_file);
        assert_eq!(view.format, "KDBX 4.1");
        assert!(!view.dirty && !view.busy);
        assert_eq!(view.error, "");
    }

    #[test]
    fn unlimited_history_is_none_and_big_numbers_are_brought_to_what_the_file_holds() {
        let mut state = settings();
        state.history_max_items = None;
        state.history_max_size_mib = None;
        let plain = view(&state);
        assert_eq!((plain.history_items, plain.history_size_mib), (None, None));

        state.history_max_items = Some(u32::MAX);
        state.history_max_size_mib = Some(u64::MAX);
        let big = view(&state);
        assert_eq!(big.history_items, Some(i32::MAX));
        assert_eq!(big.history_size_mib, Some(SIZE_MAX_MIB));

        state.error = Some("No.".to_owned());
        assert_eq!(view(&state).error, "No.");
    }

    #[test]
    fn text_boxes_send_their_text_as_typed() {
        let limits = limits();
        assert!(matches!(
            one(actions(&limits, Event::Edited(TextBox::Name, " Home "))),
            DatabaseSettingsAction::SetName(text) if text == " Home "
        ));
        assert!(matches!(
            one(actions(&limits, Event::Edited(TextBox::Description, "a\nb"))),
            DatabaseSettingsAction::SetDescription(text) if text == "a\nb"
        ));
        assert!(matches!(
            one(actions(&limits, Event::Edited(TextBox::DefaultUsername, ""))),
            DatabaseSettingsAction::SetDefaultUsername(text) if text.is_empty()
        ));
        assert!(matches!(
            one(actions(&limits, Event::RecycleBin(false))),
            DatabaseSettingsAction::SetRecycleBinEnabled(false)
        ));
    }

    #[test]
    fn the_group_for_the_browser_is_sent_by_position() {
        let limits = limits();
        assert!(matches!(
            one(actions(&limits, Event::BrowserGroup(1))),
            DatabaseSettingsAction::SetBrowserGroup(1)
        ));
        assert!(actions(&limits, Event::BrowserGroup(-1)).is_empty());
    }

    #[test]
    fn history_limits_are_none_when_unlimited_and_never_negative() {
        let limits = limits();
        assert!(matches!(
            one(actions(
                &limits,
                Event::HistoryItems {
                    unlimited: false,
                    value: 25
                }
            )),
            DatabaseSettingsAction::SetHistoryMaxItems(Some(25))
        ));
        assert!(matches!(
            one(actions(
                &limits,
                Event::HistoryItems {
                    unlimited: true,
                    value: 25
                }
            )),
            DatabaseSettingsAction::SetHistoryMaxItems(None)
        ));
        assert!(matches!(
            one(actions(
                &limits,
                Event::HistoryItems {
                    unlimited: false,
                    value: -3
                }
            )),
            DatabaseSettingsAction::SetHistoryMaxItems(Some(0))
        ));
        assert!(matches!(
            one(actions(
                &limits,
                Event::HistorySize {
                    unlimited: false,
                    value: 8
                }
            )),
            DatabaseSettingsAction::SetHistoryMaxSizeMib(Some(8))
        ));
        assert!(matches!(
            one(actions(
                &limits,
                Event::HistorySize {
                    unlimited: true,
                    value: 8
                }
            )),
            DatabaseSettingsAction::SetHistoryMaxSizeMib(None)
        ));
    }

    #[test]
    fn encryption_edits_are_brought_within_the_limits() {
        let limits = limits();
        let mut wanted = unlock::crypto_view(&crypto());
        wanted.memory_mib = 99_999;
        wanted.iterations = -4;
        let DatabaseSettingsAction::SetCrypto(form) = one(actions(&limits, Event::Crypto(wanted)))
        else {
            panic!("not an encryption action");
        };
        assert_eq!(form.argon2_memory_mib, 4096);
        assert_eq!(form.argon2_iterations, 1);
        assert_eq!(form.cipher, CipherChoice::ChaCha20);
        assert_eq!(form.kdf, KdfChoice::Argon2id);
    }

    #[test]
    fn a_new_password_travels_once_with_its_confirmation() {
        let limits = limits();
        let DatabaseSettingsAction::ChangePassword {
            password,
            confirmation,
        } = one(actions(
            &limits,
            Event::ChangePassword {
                password: "new one",
                confirmation: "new on",
            },
        ))
        else {
            panic!("not a password change");
        };
        assert_eq!(password.as_str(), "new one");
        // the app compares them, not the window
        assert_eq!(confirmation.as_str(), "new on");
        // an empty password is not sent: removing it is its own button
        assert!(
            actions(
                &limits,
                Event::ChangePassword {
                    password: "",
                    confirmation: ""
                }
            )
            .is_empty()
        );
        assert!(matches!(
            one(actions(&limits, Event::RemovePassword)),
            DatabaseSettingsAction::RemovePassword
        ));
    }

    #[test]
    fn key_file_buttons_send_the_typed_path() {
        let limits = limits();
        assert!(matches!(
            one(actions(&limits, Event::UseKeyFile("  C:\\keys\\a.keyx "))),
            DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::Existing(path)) if path == "C:\\keys\\a.keyx"
        ));
        assert!(matches!(
            one(actions(&limits, Event::GenerateKeyFile("C:\\keys\\new.keyx"))),
            DatabaseSettingsAction::ChangeKeyFile(KeyFileChoice::Generate(path)) if path == "C:\\keys\\new.keyx"
        ));
        assert!(actions(&limits, Event::UseKeyFile("   ")).is_empty());
        assert!(actions(&limits, Event::GenerateKeyFile("")).is_empty());
        assert!(matches!(
            one(actions(&limits, Event::BrowseKeyFile)),
            DatabaseSettingsAction::BrowseKeyFile
        ));
        assert!(matches!(
            one(actions(&limits, Event::RemoveKeyFile)),
            DatabaseSettingsAction::RemoveKeyFile
        ));
    }

    #[test]
    fn apply_and_cancel_are_the_contracts() {
        let limits = limits();
        assert!(matches!(
            one(actions(&limits, Event::Apply)),
            DatabaseSettingsAction::Apply
        ));
        assert!(matches!(
            one(actions(&limits, Event::Cancel)),
            DatabaseSettingsAction::Cancel
        ));
    }

    #[test]
    fn keys() {
        let ctrl = |c| KeyInput::ctrl(c);
        assert!(matches!(
            one(on_key(ctrl('s'), true)),
            DatabaseSettingsAction::Apply
        ));
        assert!(matches!(
            on_key(ctrl('l'), false).as_slice(),
            [Action::App(aegis_ui_api::AppAction::Lock)]
        ));
        // Escape closes only a window with nothing changed
        assert!(matches!(
            one(on_key(KeyInput::plain(Key::Escape), false)),
            DatabaseSettingsAction::Cancel
        ));
        assert!(on_key(KeyInput::plain(Key::Escape), true).is_empty());
        // nothing else is a key of the window
        assert!(on_key(KeyInput::plain(Key::Enter), false).is_empty());
        assert!(on_key(ctrl('p'), false).is_empty());
        let mut with_shift = ctrl('s');
        with_shift.shift = true;
        assert!(on_key(with_shift, false).is_empty());
        let mut with_alt = KeyInput::plain(Key::Escape);
        with_alt.alt = true;
        assert!(on_key(with_alt, false).is_empty());
    }

    #[test]
    fn a_box_is_not_overwritten_while_the_user_types() {
        assert_eq!(text_to_write("Fam", "Family", true, false), None);
        assert_eq!(
            text_to_write("Fam", "Family", false, false),
            Some("Family".to_owned())
        );
        // a window just opened takes the app's text even in a box that says it has the keyboard
        assert_eq!(
            text_to_write("", "Family", true, true),
            Some("Family".to_owned())
        );
        assert_eq!(text_to_write("Family", "Family", false, false), None);
    }

    fn answer(dirty: bool, error: &str) -> DbView {
        let mut state = settings();
        state.dirty = dirty;
        state.error = (!error.is_empty()).then(|| error.to_owned());
        view(&state)
    }

    #[test]
    fn a_password_change_the_app_accepted_is_counted_as_held() {
        let mut staging = Staging::default();
        staging.sent(&Event::ChangePassword {
            password: "x",
            confirmation: "x",
        });
        assert!(!staging.password, "not before the app answers");
        staging.answered(&answer(true, ""));
        assert!(staging.password && !staging.key_file);
        // an unrelated answer keeps it
        staging.answered(&answer(true, ""));
        assert!(staging.password);
    }

    #[test]
    fn a_change_the_app_refused_is_not_held() {
        let mut staging = Staging::default();
        staging.sent(&Event::ChangePassword {
            password: "x",
            confirmation: "y",
        });
        staging.answered(&answer(false, "The two passwords are different."));
        assert_eq!(staging, Staging::default());
        staging.sent(&Event::UseKeyFile("C:\\k.keyx"));
        staging.answered(&answer(true, "The key file cannot be read."));
        assert!(!staging.key_file);
    }

    #[test]
    fn an_empty_or_a_removing_event_changes_nothing_held() {
        let mut staging = Staging::default();
        staging.sent(&Event::ChangePassword {
            password: "",
            confirmation: "",
        });
        staging.sent(&Event::UseKeyFile("  "));
        staging.answered(&answer(true, ""));
        assert_eq!(staging, Staging::default());

        staging.sent(&Event::GenerateKeyFile("C:\\n.keyx"));
        staging.answered(&answer(true, ""));
        assert!(staging.key_file);
        staging.sent(&Event::RemoveKeyFile);
        assert!(!staging.key_file);
    }

    #[test]
    fn nothing_is_held_once_the_window_is_clean() {
        let mut staging = Staging::default();
        staging.sent(&Event::UseKeyFile("C:\\k.keyx"));
        staging.answered(&answer(true, ""));
        staging.sent(&Event::ChangePassword {
            password: "x",
            confirmation: "x",
        });
        staging.answered(&answer(true, ""));
        assert!(staging.password && staging.key_file);
        // applied or discarded: the app sends the clean window (or none) and the hints go
        staging.answered(&answer(false, ""));
        assert_eq!(staging, Staging::default());
    }
}
