//! What the unlock screen and the "new database" form show and send, as plain Rust.
//!
//! Nothing here touches Slint. The state of `ui-api` ([`UnlockScreen`]) is turned into the small
//! structures the markup draws ([`UnlockView`], [`CreateView`], [`CryptoView`]), and what the user
//! does in the markup ([`Event`]) is turned into the [`Action`] of the contract, so that every
//! rule of the two screens is tested without a window. The GUI decides nothing: it shows what the
//! app says and forwards what the user did.
//!
//! # Keys
//!
//! | where                     | key               | what                                          |
//! |---------------------------|-------------------|-----------------------------------------------|
//! | unlock screen             | `Enter` in a box  | unlock (the same as the button)               |
//! |                           | `Tab`, `Shift+Tab` | next / previous control, in the order drawn |
//! | "new database"            | `Enter` in a box  | create                                        |
//! |                           | `Esc`             | back to the unlock screen                     |
//! | a list of choices         | `Up`, `Down`      | change the value (the list is opened with `Enter` or `Space`) |
//! | the advanced settings     | `Enter`, `Space`, `Right`, `Left` | open, open, open, close |
//!
//! The keyboard goes to the password box when the screen appears, and back to it when a request
//! that kept the screen busy ends (a wrong password, for instance).

use aegis_ui_api::{
    Action, CipherChoice, CryptoForm, CryptoLimits, KdfChoice, KeyFileChoice, SecretText, Snapshot,
    UnlockAction, UnlockScreen,
};

/// What the window shows: the main window, the unlock screen, or the "new database" form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Face {
    Main,
    Unlock,
    Create,
}

/// The face a state asks for; `None` when it asks for none (nothing to draw).
pub(crate) fn face_of(state: &Snapshot) -> Option<Face> {
    if state.main.is_some() {
        return Some(Face::Main);
    }
    let unlock = state.unlock.as_deref()?;
    Some(if unlock.create.is_some() {
        Face::Create
    } else {
        Face::Unlock
    })
}

/// A text box of the unlock screen, as the markup numbers them (`field-focus`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Field {
    DatabasePath,
    KeyFile,
    CreatePath,
    CreateKeyFile,
}

impl Field {
    pub(crate) fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::DatabasePath),
            1 => Some(Self::KeyFile),
            2 => Some(Self::CreatePath),
            3 => Some(Self::CreateKeyFile),
            _ => None,
        }
    }
}

/// A whole number for the markup, which has no unsigned 64-bit type. Every number of the
/// encryption settings is far below the limit (the largest is 10^9).
fn to_i32(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

/// A number back from the markup, brought within `bounds`.
fn from_i32(value: i32, bounds: aegis_ui_api::Bounds) -> u64 {
    bounds.clamp(u64::try_from(value).unwrap_or(0))
}

/// The unlock screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnlockView {
    pub path: String,
    /// Empty when there is no key file.
    pub key_file: String,
    pub hello: bool,
    pub busy: bool,
    /// Empty when there is no error.
    pub error: String,
}

/// The unlock screen of a state.
pub(crate) fn unlock_view(screen: &UnlockScreen) -> UnlockView {
    UnlockView {
        path: screen.database_path.clone(),
        key_file: screen.key_file_path.clone().unwrap_or_default(),
        hello: screen.system_unlock_available,
        busy: screen.busy,
        error: screen.error.clone().unwrap_or_default(),
    }
}

/// The values of a [`CryptoForm`] as the markup holds them. The cipher and the key derivation are
/// positions in the lists of the combo boxes, which are in the order of [`CIPHERS`] and [`KDFS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CryptoView {
    pub cipher: i32,
    pub kdf: i32,
    pub aes_rounds: i32,
    pub iterations: i32,
    pub memory_mib: i32,
    pub parallelism: i32,
    pub compression: bool,
}

/// The ciphers in the order of the combo box.
pub(crate) const CIPHERS: [CipherChoice; 3] = [
    CipherChoice::Aes256,
    CipherChoice::Twofish,
    CipherChoice::ChaCha20,
];

/// The key derivation functions in the order of the combo box.
pub(crate) const KDFS: [KdfChoice; 3] =
    [KdfChoice::AesKdf, KdfChoice::Argon2d, KdfChoice::Argon2id];

fn cipher_position(cipher: CipherChoice) -> i32 {
    // exhaustive on purpose: a new cipher in the contract does not compile until it is listed
    match cipher {
        CipherChoice::Aes256 => 0,
        CipherChoice::Twofish => 1,
        CipherChoice::ChaCha20 => 2,
    }
}

fn kdf_position(kdf: KdfChoice) -> i32 {
    match kdf {
        KdfChoice::AesKdf => 0,
        KdfChoice::Argon2d => 1,
        KdfChoice::Argon2id => 2,
    }
}

/// The form for the markup.
pub(crate) fn crypto_view(form: &CryptoForm) -> CryptoView {
    CryptoView {
        cipher: cipher_position(form.cipher),
        kdf: kdf_position(form.kdf),
        aes_rounds: to_i32(form.aes_rounds),
        iterations: to_i32(form.argon2_iterations),
        memory_mib: to_i32(form.argon2_memory_mib),
        parallelism: to_i32(form.argon2_parallelism),
        compression: form.compression,
    }
}

/// The form back from the markup. A position out of the lists keeps the first entry; every number
/// is brought within `limits`, whatever the markup sent.
pub(crate) fn crypto_form(view: &CryptoView, limits: &CryptoLimits) -> CryptoForm {
    let at = |position: i32| usize::try_from(position).ok();
    CryptoForm {
        cipher: at(view.cipher)
            .and_then(|i| CIPHERS.get(i))
            .copied()
            .unwrap_or(CIPHERS[0]),
        kdf: at(view.kdf)
            .and_then(|i| KDFS.get(i))
            .copied()
            .unwrap_or(KDFS[0]),
        aes_rounds: from_i32(view.aes_rounds, limits.aes_rounds),
        argon2_iterations: from_i32(view.iterations, limits.argon2_iterations),
        argon2_memory_mib: from_i32(view.memory_mib, limits.argon2_memory_mib),
        argon2_parallelism: from_i32(view.parallelism, limits.argon2_parallelism),
        compression: view.compression,
    }
}

/// The limits of the numbers, for the markup: (smallest, largest) of each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LimitsView {
    pub aes_rounds: (i32, i32),
    pub iterations: (i32, i32),
    pub memory_mib: (i32, i32),
    pub parallelism: (i32, i32),
}

/// The limits for the markup.
pub(crate) fn limits_view(limits: &CryptoLimits) -> LimitsView {
    let range = |b: aegis_ui_api::Bounds| (to_i32(b.min), to_i32(b.max));
    LimitsView {
        aes_rounds: range(limits.aes_rounds),
        iterations: range(limits.argon2_iterations),
        memory_mib: range(limits.argon2_memory_mib),
        parallelism: range(limits.argon2_parallelism),
    }
}

/// The "new database" form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CreateView {
    pub path: String,
    /// 0 no key file, 1 an existing one, 2 a new one.
    pub key_kind: i32,
    /// The path of the key file; `None` with no key file (the box keeps what it has).
    pub key_path: Option<String>,
    pub crypto: CryptoView,
    pub limits: LimitsView,
    pub busy: bool,
    pub error: String,
}

/// The "new database" form of a state, if it is open.
pub(crate) fn create_view(screen: &UnlockScreen) -> Option<CreateView> {
    let form = screen.create.as_deref()?;
    let (key_kind, key_path) = match &form.key_file {
        KeyFileChoice::None => (0, None),
        KeyFileChoice::Existing(path) => (1, Some(path.clone())),
        KeyFileChoice::Generate(path) => (2, Some(path.clone())),
    };
    Some(CreateView {
        path: form.path.clone(),
        key_kind,
        key_path,
        crypto: crypto_view(&form.crypto),
        limits: limits_view(&form.crypto_limits),
        busy: form.busy,
        error: form.error.clone().unwrap_or_default(),
    })
}

/// A password typed in a box, as the contract carries it: `None` for an empty box. The copy is
/// exact and wiped when the action is dropped; the text in the box is the framework's and is
/// emptied when the app says so (`ClearSecretInputs`).
fn secret(typed: &str) -> Option<SecretText> {
    (!typed.is_empty()).then(|| SecretText::copy_of(typed))
}

/// The key file a position of the combo box and the text of its box stand for.
pub(crate) fn key_choice(kind: i32, path: &str) -> KeyFileChoice {
    match kind {
        1 => KeyFileChoice::Existing(path.to_owned()),
        2 => KeyFileChoice::Generate(path.to_owned()),
        _ => KeyFileChoice::None,
    }
}

/// What the user did on the unlock screen or the form. The texts are borrowed from the window: a
/// password is copied once, straight into the action, and no other copy is made.
#[derive(Debug)]
pub(crate) enum Event<'a> {
    PathEdited(&'a str),
    KeyFileEdited(&'a str),
    BrowseDatabase,
    BrowseKeyFile,
    ClearKeyFile,
    Submit(&'a str),
    UnlockWithSystem,
    StartCreate,
    CreatePathEdited(&'a str),
    CreateBrowsePath,
    /// The key file combo box changed: its position and the text of the key file box.
    CreateKeyKind(i32, &'a str),
    /// The key file box was edited: the position of the combo box and the text.
    CreateKeyPathEdited(i32, &'a str),
    CreateBrowseKeyFile,
    CreateSubmit(&'a str, &'a str),
    CreateCancel,
}

/// The action of the contract for what the user did.
pub(crate) fn action(event: Event<'_>) -> Action {
    Action::Unlock(match event {
        Event::PathEdited(path) => UnlockAction::SetDatabasePath(path.to_owned()),
        Event::KeyFileEdited(path) => UnlockAction::SetKeyFilePath(path.to_owned()),
        Event::BrowseDatabase => UnlockAction::BrowseDatabase,
        Event::BrowseKeyFile => UnlockAction::BrowseKeyFile,
        Event::ClearKeyFile => UnlockAction::ClearKeyFile,
        Event::Submit(password) => UnlockAction::Submit {
            password: secret(password),
        },
        Event::UnlockWithSystem => UnlockAction::UnlockWithSystem,
        Event::StartCreate => UnlockAction::StartCreate,
        Event::CreatePathEdited(path) => UnlockAction::CreateSetPath(path.to_owned()),
        Event::CreateBrowsePath => UnlockAction::CreateBrowsePath,
        Event::CreateKeyKind(kind, path) | Event::CreateKeyPathEdited(kind, path) => {
            UnlockAction::CreateSetKeyFile(key_choice(kind, path))
        }
        Event::CreateBrowseKeyFile => UnlockAction::CreateBrowseKeyFile,
        Event::CreateSubmit(password, confirmation) => UnlockAction::CreateSubmit {
            password: secret(password),
            confirmation: secret(confirmation),
        },
        Event::CreateCancel => UnlockAction::CancelCreate,
    })
}

/// The action for a change of the encryption settings.
pub(crate) fn crypto_action(view: &CryptoView, limits: &CryptoLimits) -> Action {
    Action::Unlock(UnlockAction::CreateSetCrypto(crypto_form(view, limits)))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{Appearance, Bounds, Catalog, CreateForm, Language, Lifecycle, Theme};

    use super::*;

    fn limits() -> CryptoLimits {
        CryptoLimits {
            aes_rounds: Bounds {
                min: 1,
                max: 1_000_000_000,
            },
            argon2_iterations: Bounds {
                min: 1,
                max: 1_000_000_000,
            },
            argon2_memory_mib: Bounds { min: 1, max: 4096 },
            argon2_parallelism: Bounds { min: 1, max: 128 },
        }
    }

    fn form() -> CryptoForm {
        CryptoForm {
            cipher: CipherChoice::Aes256,
            kdf: KdfChoice::Argon2d,
            aes_rounds: 100_000,
            argon2_iterations: 10,
            argon2_memory_mib: 64,
            argon2_parallelism: 4,
            compression: true,
        }
    }

    fn screen() -> UnlockScreen {
        UnlockScreen {
            database_path: "C:\\db.kdbx".to_owned(),
            key_file_path: None,
            system_unlock_available: false,
            busy: false,
            error: None,
            create: None,
        }
    }

    fn create_form() -> CreateForm {
        CreateForm {
            path: String::new(),
            key_file: KeyFileChoice::None,
            crypto: form(),
            crypto_limits: limits(),
            busy: false,
            error: None,
        }
    }

    fn snapshot(unlock: Option<UnlockScreen>) -> Snapshot {
        let catalog = Catalog::build(Language::English, |key| key.id().to_owned());
        let mut snapshot = Snapshot::new(
            Arc::new(catalog),
            Appearance {
                theme: Theme::Dark,
                language: Language::English,
            },
            Lifecycle::Locked,
        );
        snapshot.unlock = unlock.map(Box::new);
        snapshot
    }

    #[test]
    fn the_face_follows_the_state() {
        assert_eq!(face_of(&snapshot(None)), None);
        assert_eq!(face_of(&snapshot(Some(screen()))), Some(Face::Unlock));
        let mut creating = screen();
        creating.create = Some(Box::new(create_form()));
        assert_eq!(face_of(&snapshot(Some(creating))), Some(Face::Create));
    }

    #[test]
    fn the_unlock_view_shows_what_the_app_says() {
        let mut state = screen();
        state.key_file_path = Some("k.keyx".to_owned());
        state.system_unlock_available = true;
        state.busy = true;
        state.error = Some("Wrong password".to_owned());
        let view = unlock_view(&state);
        assert_eq!(view.path, "C:\\db.kdbx");
        assert_eq!(view.key_file, "k.keyx");
        assert!(view.hello && view.busy);
        assert_eq!(view.error, "Wrong password");
        let plain = unlock_view(&screen());
        assert_eq!(plain.key_file, "");
        assert_eq!(plain.error, "");
        assert!(!plain.hello && !plain.busy);
    }

    #[test]
    fn the_create_view_exists_only_while_the_form_is_open() {
        assert_eq!(create_view(&screen()), None);
        let mut state = screen();
        state.create = Some(Box::new(create_form()));
        let view = create_view(&state).expect("form");
        assert_eq!(view.key_kind, 0);
        assert_eq!(view.key_path, None);
        assert_eq!(view.limits.memory_mib, (1, 4096));
    }

    #[test]
    fn the_key_file_choice_is_a_position_and_a_path() {
        let mut state = screen();
        let mut open = create_form();
        open.key_file = KeyFileChoice::Existing("a.keyx".to_owned());
        state.create = Some(Box::new(open));
        let view = create_view(&state).expect("form");
        assert_eq!(
            (view.key_kind, view.key_path.as_deref()),
            (1, Some("a.keyx"))
        );
        let mut generate = create_form();
        generate.key_file = KeyFileChoice::Generate("n.keyx".to_owned());
        state.create = Some(Box::new(generate));
        let view = create_view(&state).expect("form");
        assert_eq!(
            (view.key_kind, view.key_path.as_deref()),
            (2, Some("n.keyx"))
        );
        assert_eq!(key_choice(0, "x"), KeyFileChoice::None);
        assert_eq!(key_choice(1, "x"), KeyFileChoice::Existing("x".to_owned()));
        assert_eq!(key_choice(2, "x"), KeyFileChoice::Generate("x".to_owned()));
        // a position the combo box does not have means no key file
        assert_eq!(key_choice(7, "x"), KeyFileChoice::None);
    }

    #[test]
    fn the_encryption_form_goes_to_the_markup_and_back() {
        for cipher in CIPHERS {
            for kdf in KDFS {
                let original = CryptoForm {
                    cipher,
                    kdf,
                    ..form()
                };
                let view = crypto_view(&original);
                assert_eq!(
                    CIPHERS[usize::try_from(view.cipher).expect("index")],
                    cipher
                );
                assert_eq!(KDFS[usize::try_from(view.kdf).expect("index")], kdf);
                assert_eq!(crypto_form(&view, &limits()), original);
            }
        }
    }

    #[test]
    fn the_defaults_of_the_app_are_shown_as_they_are() {
        let view = crypto_view(&form());
        assert_eq!(
            (view.iterations, view.memory_mib, view.parallelism),
            (10, 64, 4)
        );
        assert!(view.compression);
    }

    #[test]
    fn numbers_from_the_markup_stay_within_the_limits() {
        let mut view = crypto_view(&form());
        view.iterations = 0;
        view.memory_mib = 1_000_000;
        view.parallelism = -5;
        view.aes_rounds = i32::MAX;
        let back = crypto_form(&view, &limits());
        assert_eq!(back.argon2_iterations, 1);
        assert_eq!(back.argon2_memory_mib, 4096);
        assert_eq!(back.argon2_parallelism, 1);
        assert_eq!(back.aes_rounds, 1_000_000_000);
    }

    #[test]
    fn a_position_out_of_the_lists_keeps_the_first_entry() {
        let mut view = crypto_view(&form());
        view.cipher = 9;
        view.kdf = -1;
        let back = crypto_form(&view, &limits());
        assert_eq!(back.cipher, CipherChoice::Aes256);
        assert_eq!(back.kdf, KdfChoice::AesKdf);
    }

    #[test]
    fn limits_larger_than_the_markup_holds_are_cut() {
        assert_eq!(to_i32(u64::MAX), i32::MAX);
        assert_eq!(to_i32(1_000_000_000), 1_000_000_000);
    }

    #[test]
    fn a_change_of_the_settings_is_one_action() {
        let mut view = crypto_view(&form());
        view.kdf = 2;
        let Action::Unlock(UnlockAction::CreateSetCrypto(sent)) = crypto_action(&view, &limits())
        else {
            panic!("not a change of the settings");
        };
        assert_eq!(sent.kdf, KdfChoice::Argon2id);
        assert_eq!(sent.argon2_memory_mib, 64);
    }

    #[test]
    fn a_password_travels_once_in_the_action_and_an_empty_box_is_none() {
        let Action::Unlock(UnlockAction::Submit { password }) = action(Event::Submit("hunter2"))
        else {
            panic!("not a submit");
        };
        assert_eq!(password.expect("typed").as_str(), "hunter2");
        let Action::Unlock(UnlockAction::Submit { password }) = action(Event::Submit("")) else {
            panic!("not a submit");
        };
        assert!(password.is_none());
    }

    #[test]
    fn the_action_never_shows_the_password() {
        let shown = format!("{:?}", action(Event::Submit("hunter2")));
        assert!(!shown.contains("hunter2"));
        let shown = format!("{:?}", action(Event::CreateSubmit("hunter2", "hunter3")));
        assert!(!shown.contains("hunter"));
    }

    #[test]
    fn creating_sends_both_boxes() {
        let Action::Unlock(UnlockAction::CreateSubmit {
            password,
            confirmation,
        }) = action(Event::CreateSubmit("one", ""))
        else {
            panic!("not a create");
        };
        assert_eq!(password.expect("typed").as_str(), "one");
        assert!(confirmation.is_none());
    }

    #[test]
    fn every_button_is_its_own_action() {
        let is = |event: Event, want: &str| {
            let shown = format!("{:?}", action(event));
            assert!(shown.contains(want), "{shown} does not say {want}");
        };
        is(Event::BrowseDatabase, "BrowseDatabase");
        is(Event::BrowseKeyFile, "BrowseKeyFile");
        is(Event::ClearKeyFile, "ClearKeyFile");
        is(Event::UnlockWithSystem, "UnlockWithSystem");
        is(Event::StartCreate, "StartCreate");
        is(Event::CreateBrowsePath, "CreateBrowsePath");
        is(Event::CreateBrowseKeyFile, "CreateBrowseKeyFile");
        is(Event::CreateCancel, "CancelCreate");
        is(Event::PathEdited("p"), "SetDatabasePath(\"p\")");
        is(Event::KeyFileEdited("k"), "SetKeyFilePath(\"k\")");
        is(Event::CreatePathEdited("n"), "CreateSetPath(\"n\")");
    }

    #[test]
    fn the_key_file_of_a_new_database_keeps_the_typed_path() {
        let shown = format!("{:?}", action(Event::CreateKeyKind(1, "a.keyx")));
        assert!(shown.contains("Existing(\"a.keyx\")"));
        let shown = format!("{:?}", action(Event::CreateKeyPathEdited(2, "b.keyx")));
        assert!(shown.contains("Generate(\"b.keyx\")"));
        let shown = format!("{:?}", action(Event::CreateKeyKind(0, "a.keyx")));
        assert!(shown.contains("None"));
    }

    #[test]
    fn the_text_boxes_have_numbers() {
        assert_eq!(Field::from_code(0), Some(Field::DatabasePath));
        assert_eq!(Field::from_code(1), Some(Field::KeyFile));
        assert_eq!(Field::from_code(2), Some(Field::CreatePath));
        assert_eq!(Field::from_code(3), Some(Field::CreateKeyFile));
        assert_eq!(Field::from_code(4), None);
    }
}
