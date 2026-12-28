//! Every visible text of the app, already translated.
//!
//! This module is the only place with user-visible strings. Two kinds:
//!
//! - **Fixed labels** are the [`TextKey`]s of the contract; [`Texts::catalog`] builds the
//!   [`Catalog`] for the current language (`en.rs`, `it.rs`: one `match` per language, complete
//!   by construction because `TextKey` is matched exhaustively).
//! - **Dynamic texts** (errors, dialogs, notices) are the variants of [`Msg`], which hold only
//!   the plain facts a sentence needs (a title, a count), never a secret. The app keeps a `Msg`
//!   in its state and renders it when it builds an update, so a change of language re-renders
//!   everything. Step 2.5 reviews and completes the wording; adding a message means adding a
//!   variant and its two sentences.
//!
//! A text that names something of the operating system (its name, its way to unlock, the tray, its
//! keys) has one wording per [`System`]: in `en.rs` and `it.rs` the macOS one is an arm of its own
//! (`if mac`) just before the Windows one.

mod browser;
mod en;
mod it;

use std::borrow::Cow;

use aegis_platform::{PickRequest, PickTexts};
use aegis_ui_api::{Catalog, CivilDateTime, Key, KeyChord, Language, Modifiers, System, TextKey};

/// What a credential is, for the messages about copying and typing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum What {
    /// User name.
    Username,
    /// Password.
    Password,
    /// TOTP code.
    Totp,
    /// URL.
    Url,
    /// A custom field.
    Field,
}

/// Why a save is being asked for with unsaved changes: what the user was doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leaving {
    /// Locking the database.
    Lock,
    /// Closing the window (which quits).
    Close,
    /// Quitting.
    Quit,
}

/// Why the program could not start (D80/267). The executable shows it in a message box, before
/// any window of the program exists, with [`Texts::startup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupProblem {
    /// The command line was refused; the detail says why (technical, in English).
    BadArguments(String),
    /// The system has no folder for the settings and none was given.
    NoSettingsFolder,
    /// The window system could not start; the detail is the system's own (technical).
    Gui(String),
    /// A service of the system (tray, autostart, single instance…) could not start; the detail
    /// is the system's own (technical).
    Service(String),
}

/// The encryption setting a message is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoProblem {
    /// AES-KDF rounds.
    AesRounds,
    /// Argon2 iterations.
    Iterations,
    /// Argon2 memory.
    Memory,
    /// Argon2 lanes.
    Parallelism,
    /// Anything else (version, inner stream).
    Other,
}

/// A message of the browser link (step 5.2); its texts are in `browser.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserMsg {
    /// Title of the dialog that asks to approve a browser (D24).
    AssociateTitle,
    /// The question: which browser, under which name, and the code to compare with the one the
    /// extension shows.
    AssociateText {
        /// The browser, as it introduced itself.
        browser: String,
        /// The name the extension gave.
        name: String,
        /// The confirmation code, `1234 5678`.
        code: String,
    },
    /// The button that approves.
    AssociateButton,
    /// The approval could not be written to disk: it holds for this run only.
    PairingNotSaved,
    /// Title of the confirmation dialog when removing an approved browser.
    RemoveBrowserTitle,
    /// Confirmation question when removing an approved browser.
    RemoveBrowserText {
        /// Display name of the browser being removed.
        name: String,
    },
    /// The button that confirms removing an approved browser.
    RemoveBrowserButton,
    /// The removal could not be written to disk.
    RemovalNotSaved,
    /// The passkey window asks to save a new passkey (site, user name; the user name may be
    /// empty), D126.
    PasskeyCreateQuestion {
        /// The site (relying party identifier).
        site: String,
        /// The account's user name.
        user: String,
    },
    /// The passkey window asks to use the only passkey of a site.
    PasskeyUseQuestion {
        /// The site (relying party identifier).
        site: String,
        /// The account's user name.
        user: String,
    },
    /// The passkey window asks which of several passkeys of a site to use.
    PasskeyChooseQuestion {
        /// The site (relying party identifier).
        site: String,
    },
    /// The button that saves the new passkey.
    PasskeySaveButton,
    /// The button that uses the passkey.
    PasskeyUseButton,
    /// An account with no user name, in the list of the passkey window.
    PasskeyNoUser,
}

/// A dynamic, translatable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Msg {
    // ---- unlock, create, database settings ----------------------------------------------
    /// No database path was given.
    ChooseDatabase,
    /// No path for the new database.
    ChooseNewDatabasePath,
    /// Neither a password nor a key file.
    NeedCredentials,
    /// Wrong password or key file.
    WrongCredentials,
    /// Not a KeePass file.
    NotKeePass,
    /// A KeePass version that is not opened (the format as the core names it).
    UnsupportedVersion(String),
    /// The file holds something that could not be kept intact.
    UnsupportedContent,
    /// The database file is damaged.
    CorruptDatabase,
    /// The key file is damaged.
    CorruptKeyFile,
    /// The key file could not be read (system reason).
    KeyFileUnreadable(String),
    /// The key file does not exist (moved or deleted).
    KeyFileMissing,
    /// Access to the key file was denied (no rights, or the file is in use by another program).
    KeyFileAccessDenied,
    /// The key file could not be written (system reason).
    KeyFileWriteFailed(String),
    /// The database file could not be read (system reason).
    DatabaseUnreadable(String),
    /// The database file does not exist.
    DatabaseMissing,
    /// The two passwords differ.
    PasswordsDiffer,
    /// A file already exists where a database is to be created.
    AlreadyExists,
    /// An encryption setting is out of range.
    InvalidCrypto(CryptoProblem),
    /// A text holds a character a KeePass file cannot hold (which text).
    InvalidCharacters(String),
    /// Unlocking with the operating system is not available.
    SystemUnlockUnavailable,
    /// The recycle bin or root group name is not acceptable (internal; translated name empty).
    BadGroupName,
    /// A history limit is out of range.
    HistoryLimitOutOfRange,
    /// The master key would be left with neither password nor key file.
    KeepOneCredential,
    /// An unexpected internal problem (technical detail).
    Internal(String),

    // ---- settings window --------------------------------------------------------------
    /// Auto-lock minutes out of range.
    AutoLockRange,
    /// Clipboard seconds out of range.
    ClipboardRange,
    /// A global shortcut needs a modifier.
    ShortcutNeedsModifier,
    /// The settings file could not be written (system reason); the settings stay in force until
    /// the program is closed.
    SettingsNotSaved(String),

    // ---- notices ----------------------------------------------------------------------
    /// Saved.
    Saved,
    /// Nothing to save.
    NothingToSave,
    /// Saved after an earlier failure is not distinguished; the file was reloaded.
    Reloaded,
    /// The file was changed by another program and was read again by itself (D7).
    ReloadedExternal,
    /// The file changed on disk but could not be read again; the open database is untouched.
    ReloadFailed(Box<Msg>),
    /// The file on disk is the one that was read.
    FileUnchanged,
    /// A value was copied; it will be cleared after this many seconds.
    Copied(What, u32),
    /// A value was typed.
    Typed(What),
    /// The clipboard was cleared.
    ClipboardCleared,
    /// Copying or typing failed (technical detail).
    DeliverFailed(String),
    /// The entry has no usable TOTP.
    NoTotp,
    /// The entry moved to the recycle bin.
    MovedToBin,
    /// There is nothing to copy or type (empty value).
    NothingToDeliver,
    /// The entry's address is not an http or https one and is not opened.
    UrlSchemeRefused,
    /// The database settings were applied.
    SettingsApplied,
    /// The entry or group was deleted for good.
    DeletedForGood,
    /// An entry or group was restored.
    Restored,
    /// The recycle bin was emptied (entries, groups).
    BinEmptied(usize, usize),
    /// The database was created.
    DatabaseCreated,
    /// Locked, and the changes that were not saved are lost (automatic lock, save failed).
    LockedUnsaved,
    /// A change was refused by the core (technical detail).
    Refused(String),
    /// The group cannot be moved or deleted because it is the root.
    RootGroupFixed,
    /// A group cannot be moved into itself.
    MoveIntoItself,
    /// The item is not in the recycle bin.
    NotInRecycleBin,
    /// The entry or group no longer exists.
    Gone,
    /// The database file is being read again.
    Reloading,

    // ---- editor field errors ----------------------------------------------------------
    /// A custom field needs a name.
    FieldNameEmpty,
    /// A field with this name exists.
    FieldNameDuplicate,
    /// The name is one of the standard fields.
    FieldNameStandard,
    /// The name belongs to the TOTP, which has its own section.
    FieldNameTotp,
    /// A tag is empty.
    TagEmpty,
    /// A tag has a separator in it.
    TagSeparator,
    /// The expiry is not a real date.
    ExpiryInvalid,
    /// The icon is not a PNG image.
    IconNotPng,
    /// The icon is over 256 KB.
    IconTooLarge,
    /// An attachment needs a name.
    AttachmentNameEmpty,
    /// An attachment name has a path separator or a control character.
    AttachmentNameInvalid,
    /// An attachment with this name exists.
    AttachmentNameDuplicate,
    /// The attachment is too large for the file format.
    AttachmentTooLarge,
    /// A file could not be read (system reason).
    FileReadFailed(String),
    /// A file could not be written (system reason).
    FileWriteFailed(String),
    /// The TOTP secret or URI is not valid.
    TotpInvalid(String),
    /// The TOTP has no secret yet.
    TotpNoSecret,
    /// The generator has no character class.
    GeneratorNoClass,
    /// The generator length is zero.
    GeneratorZeroLength,
    /// The generator length is below the number of classes.
    GeneratorTooShort,
    /// The random source failed.
    GeneratorRandomFailed,
    /// The entry being edited no longer exists.
    EntryGone,
    /// The editor has changes and the entry was changed meanwhile.
    DraftOutdated,

    // ---- dialogs ----------------------------------------------------------------------
    /// Title of the permanent-deletion question.
    DeleteForeverTitle,
    /// Permanent deletion of an entry (its title).
    DeleteEntryForeverText(String),
    /// Permanent deletion of a group (its name, entries inside).
    DeleteGroupForeverText(String, usize),
    /// Title of the empty-bin question.
    EmptyBinTitle,
    /// Empty the bin (entries, groups).
    EmptyBinText(usize, usize),
    /// Title of the delete-version question.
    DeleteVersionTitle,
    /// Delete a version (its date).
    DeleteVersionText(String),
    /// Title of the restore-version question.
    RestoreVersionTitle,
    /// Restore a version (its date); the editor has changes that will be lost.
    RestoreVersionText(String, bool),
    /// Title of the clear-history question.
    ClearHistoryTitle,
    /// Clear the history (versions).
    ClearHistoryText(usize),
    /// Title of the delete-icon question.
    DeleteIconTitle,
    /// Delete a custom icon (items using it).
    DeleteIconText(usize),
    /// Title of the discard-draft question.
    DiscardDraftTitle,
    /// The editor has unsaved changes.
    DiscardDraftText,
    /// Title of the unsaved-changes question.
    UnsavedTitle,
    /// The database has unsaved changes while the user is leaving.
    UnsavedText(Leaving),
    /// Title of the changed-on-disk question.
    FileChangedTitle,
    /// The file changed on disk and there are local changes.
    FileChangedText(DiskChange),
    /// Title of the read-only message.
    ReadOnlyTitle,
    /// The database file is read-only.
    ReadOnlyText,
    /// Title of the file-in-use message.
    FileLockedTitle,
    /// The database file is held by another program.
    FileLockedText(u32),
    /// Title of the save-failed message.
    SaveFailedTitle,
    /// The save failed (technical detail follows in the dialog).
    SaveFailedText,
    /// Title of the database-not-saved-yet message.
    OpenFailedTitle,

    // ---- dialog buttons ---------------------------------------------------------------
    /// Keep working.
    ButtonKeepEditing,
    /// Discard the changes.
    ButtonDiscard,
    /// Save and then lock, close or quit.
    ButtonSaveAnd(Leaving),
    /// Discard and then lock, close or quit.
    ButtonDiscardAnd(Leaving),
    /// Overwrite the file on disk with my changes.
    ButtonOverwrite,
    /// Read the file from disk again, losing my changes.
    ButtonReloadDiscard,
    /// Try again.
    ButtonRetry,
    /// Delete permanently.
    ButtonDeleteForever,
    /// Empty.
    ButtonEmpty,
    /// Restore the version.
    ButtonRestoreVersion,

    // ---- tray ---------------------------------------------------------------------------
    /// Tray menu: open the main window.
    TrayOpen,
    /// Tray menu: lock the database.
    TrayLock,
    /// Tray menu: quit.
    TrayQuit,
    /// Tray tooltip while no database is known.
    TrayTooltipNoDatabase,
    /// Tray tooltip while the database is locked.
    TrayTooltipLocked,
    /// Tray tooltip while the database is unlocked.
    TrayTooltipUnlocked,

    // ---- misc -------------------------------------------------------------------------
    /// "Start with Windows" ("Open at login" on macOS) could not be changed (system reason); the
    /// setting was not changed.
    AutostartFailed(String),
    /// The global shortcut is already taken by another program; the setting was not changed.
    ShortcutInUse,
    /// The global shortcut could not be registered (system reason); the setting was not changed.
    ShortcutFailed(String),
    /// Auto-type: there is no window to type into (none remembered, gone, or not in the foreground).
    TypeNoTarget,
    /// Auto-type cancelled: a modifier key was still held.
    TypeKeysHeld,
    /// Auto-type: the system does not let Aegis type into the target window (on Windows, it runs as
    /// administrator; on macOS, the user has not allowed it, and this says where by hand).
    TypeTargetElevated,
    /// Auto-type: title and text of the dialog shown when the user has not allowed Aegis to type
    /// into other programs (macOS), and its button, which opens the system's settings there.
    TypePermissionTitle,
    TypePermissionText,
    ButtonOpenSystemSettings,
    /// Key custody: refused change of the master key or encryption settings of a database
    /// opened from the kept key (D75/240).
    CustodyNeedsMasterPassword,
    /// Key custody turned on for a database that needs a key file (D74/236).
    CustodyKeyFileWarning,
    /// A database opened from the kept key was changed by another program and the key does not
    /// open it any more.
    CustodyReloadNeedsPassword,
    /// The kept key could not be deleted when the setting was turned off (system reason).
    CustodyNotDeleted(String),
    /// The message of the Windows Hello prompt (D76/248). macOS shows it inside a sentence of its
    /// own ("Aegis is trying to ..."), so there it is a verb phrase in lowercase, with no period.
    HelloPrompt,
    /// Windows Hello (Touch ID on macOS) did not confirm (an error, the device busy, too many
    /// attempts); the kept key stays and the user can try again or type the master password.
    HelloFailed,
    /// Windows Hello (Touch ID on macOS) cannot be used any more on this computer (not set up, no
    /// device, a policy); the master password is needed.
    HelloUnavailable,
    /// Title of the dialog that asks for an existing database (D79/258).
    PickOpenDatabaseTitle,
    /// Title of the dialog that asks where to create a database.
    PickNewDatabaseTitle,
    /// Title of the dialog that asks for an existing key file.
    PickKeyFileTitle,
    /// Title of the dialog that asks where to write a new key file.
    PickNewKeyFileTitle,
    /// Title of the dialog that asks for a file to attach.
    PickAttachmentTitle,
    /// Title of the dialog that asks where to save an attachment.
    PickSaveAttachmentTitle,
    /// Title of the dialog that asks for a PNG icon.
    PickIconTitle,
    /// Name of the file type "KeePass database" in a file dialog.
    FilterDatabase,
    /// Name of the file type "key file" in a file dialog.
    FilterKeyFile,
    /// Name of the file type "PNG image" in a file dialog.
    FilterPng,
    /// Name of the file type "all files" in a file dialog.
    FilterAllFiles,
    /// The system does not deliver the lock-screen and sleep notices: the program will not lock
    /// itself in those cases (D79/260). A warning; the inactivity lock still works.
    SessionEventsUnavailable,
    /// The icon font ("Segoe Fluent Icons" on Windows) is missing: some icons may be too (D81/272).
    /// A warning shown at start.
    IconFontMissing,
    /// macOS is running a temporary copy of the program (M3.3 of `PLAN-MACOS.md`): the browsers
    /// cannot be told where it is. A warning shown at start, on macOS only.
    TemporaryCopy,
    /// The extension for Safari, in the settings: Safari was asked and has not answered yet.
    SafariChecking,
    /// It is on.
    SafariOn,
    /// It is off, and how to turn it on.
    SafariOff,
    /// Safari does not know it yet.
    SafariUnknown,
    /// Safari's settings did not open: where to go by hand.
    SafariSettingsNotOpened,
    /// Title of the remove-passkey question.
    PasskeyRemoveTitle,
    /// Remove the passkey of an entry (site, user name; the user name may be empty).
    PasskeyRemoveText(String, String),
    /// The button that removes the passkey.
    ButtonRemovePasskey,
    /// The passkey was removed.
    PasskeyRemoved,
    /// Title of the move-to-bin question (D123).
    DeleteToBinTitle,
    /// Move an entry to the recycle bin (its title).
    DeleteEntryToBinText(String),
    /// Move a group to the recycle bin (its name, entries inside).
    DeleteGroupToBinText(String, usize),
    /// Title of the remove-field question.
    RemoveFieldTitle,
    /// Remove a custom field (its name).
    RemoveFieldText(String),
    /// Title of the remove-other-URL question.
    RemoveOtherUrlTitle,
    /// Remove one of the other URLs (the URL).
    RemoveOtherUrlText(String),
    /// Title of the remove-attachment question.
    RemoveAttachmentTitle,
    /// Remove an attachment (its name).
    RemoveAttachmentText(String),
    /// Title of the remove-tag question.
    RemoveTagTitle,
    /// Remove a tag (the tag).
    RemoveTagText(String),
    /// Title of the remove-one-time-password question.
    RemoveTotpTitle,
    /// Remove the one-time password of the entry.
    RemoveTotpText,
    /// Title of the remove-master-password question.
    RemoveMasterPasswordTitle,
    /// Remove the master password of the database.
    RemoveMasterPasswordText,
    /// Title of the remove-key-file question.
    RemoveMasterKeyFileTitle,
    /// Remove the key file of the database.
    RemoveMasterKeyFileText,
    /// The database parked in the tray could not be opened again (step 4.8; not expected): it
    /// was locked.
    TrayReopenFailed,
    /// Title of the message box that tells the program could not start (D80/267).
    StartupTitle,
    /// The text of that message box.
    Startup(StartupProblem),
    /// Details of the About screen.
    AboutTagline,
    /// A version row shown as "<date>" when its time is unknown.
    UnknownTime,
    /// A message of the browser link (step 5.2).
    Browser(BrowserMsg),
    /// Title of the "move to" group picker.
    MoveEntryTitle,
    /// Choose the group an entry goes to (its title).
    MoveEntryText(String),
    /// The entry has no other group to go to.
    NoGroupToMoveTo,
}

/// How the file on disk differs from the one that was read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskChange {
    /// Different content.
    Changed,
    /// Gone.
    Missing,
    /// Could not be examined.
    Unreadable,
}

/// The macOS symbol of the Control key.
const MAC_CONTROL: char = '\u{2303}';
/// The macOS symbol of the Option key.
const MAC_OPTION: char = '\u{2325}';
/// The macOS symbol of the Shift key.
const MAC_SHIFT: char = '\u{21E7}';
/// The macOS symbol of the Command key.
const MAC_COMMAND: char = '\u{2318}';

/// The keys that a label of the entry menu names, or `None` when the label is plain text.
///
/// The shortcuts of the window are the main modifier of the system and a letter. `Enter` and
/// `Delete` are plain text on Windows, where the menu has a shorter name for Delete than
/// [`Texts::chord`].
fn menu_chord(system: System, label: TextKey) -> Option<KeyChord> {
    let mac = system == System::MacOs;
    let (modifiers, key) = match label {
        TextKey::MainKeyCopyUsername => (Modifiers::main(system), Key::Char('b')),
        TextKey::MainKeyCopyPassword => (Modifiers::main(system), Key::Char('p')),
        TextKey::MainKeyCopyTotp => (Modifiers::main(system), Key::Char('t')),
        TextKey::MainKeyOpenUrl => (Modifiers::main(system), Key::Char('u')),
        TextKey::MainKeyEnter if mac => (Modifiers::default(), Key::Enter),
        TextKey::MainKeyDelete if mac => (Modifiers::main(system), Key::Backspace),
        _ => return None,
    };
    Some(KeyChord { modifiers, key })
}

/// The texts of one language, worded for one operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Texts {
    language: Language,
    system: System,
}

impl Texts {
    /// Texts in `language`, worded for the operating system of this build.
    pub fn new(language: Language) -> Self {
        Self::with_system(language, System::CURRENT)
    }

    /// Texts in `language`, worded for `system`.
    pub fn with_system(language: Language, system: System) -> Self {
        Self { language, system }
    }

    /// The language.
    pub fn language(&self) -> Language {
        self.language
    }

    /// The operating system the texts are worded for.
    pub fn system(&self) -> System {
        self.system
    }

    /// The catalogue of fixed labels.
    pub fn catalog(&self) -> Catalog {
        Catalog::build(self.language, |key| self.label(key).into_owned())
    }

    /// The text of one fixed label. A label that names a shortcut is written by
    /// [`chord`](Self::chord).
    pub fn label(&self, key: TextKey) -> Cow<'static, str> {
        if let Some(chord) = menu_chord(self.system, key) {
            return Cow::Owned(self.chord(&chord));
        }
        Cow::Borrowed(match self.language {
            Language::English => en::label(self.system, key),
            Language::Italian => it::label(self.system, key),
        })
    }

    /// Renders a dynamic message.
    pub fn msg(&self, msg: &Msg) -> String {
        match self.language {
            Language::English => en::msg(self.system, msg),
            Language::Italian => it::msg(self.system, msg),
        }
    }

    /// The title and the text of the message box for a program that could not start (D80/267),
    /// in this language.
    pub fn startup(&self, problem: &StartupProblem) -> (String, String) {
        (
            self.msg(&Msg::StartupTitle),
            self.msg(&Msg::Startup(problem.clone())),
        )
    }

    /// The texts in the language the system is set to, for what is shown before the settings are
    /// read: Italian when the locale tag names Italian, English otherwise and when the system
    /// does not say (D28, D60/153). Worded for the operating system of this build, as with
    /// [`new`](Self::new).
    pub fn for_system(locale_tag: Option<&str>) -> Self {
        Self::new(locale_tag.map_or(Language::English, crate::persist::language_from_tag))
    }

    /// The title and the file-type names of the file dialog for `request`, in this language
    /// (D79/258). The platform crate has no visible text of its own.
    pub fn pick_texts(&self, request: &PickRequest) -> PickTexts {
        let title = match request {
            PickRequest::OpenDatabase => Msg::PickOpenDatabaseTitle,
            PickRequest::SaveNewDatabase => Msg::PickNewDatabaseTitle,
            PickRequest::OpenKeyFile => Msg::PickKeyFileTitle,
            PickRequest::SaveNewKeyFile => Msg::PickNewKeyFileTitle,
            PickRequest::OpenAttachment => Msg::PickAttachmentTitle,
            PickRequest::SaveAttachment { .. } => Msg::PickSaveAttachmentTitle,
            PickRequest::OpenIcon => Msg::PickIconTitle,
        };
        PickTexts {
            title: self.msg(&title),
            database_filter: self.msg(&Msg::FilterDatabase),
            key_file_filter: self.msg(&Msg::FilterKeyFile),
            png_filter: self.msg(&Msg::FilterPng),
            all_files_filter: self.msg(&Msg::FilterAllFiles),
        }
    }

    /// Name of the root group of a new database, in this language (D45).
    pub fn root_group_name(&self) -> &'static str {
        match self.language {
            Language::English => "Root",
            Language::Italian => "Radice",
        }
    }

    /// Name of the recycle bin group, in this language (D49).
    pub fn recycle_bin_name(&self) -> &'static str {
        match self.language {
            Language::English => "Recycle Bin",
            Language::Italian => "Cestino",
        }
    }

    /// A date and time as the user reads them.
    pub fn date_time(&self, civil: CivilDateTime) -> String {
        match self.language {
            Language::English => format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                civil.year, civil.month, civil.day, civil.hour, civil.minute
            ),
            Language::Italian => format!(
                "{:02}/{:02}/{:04} {:02}:{:02}",
                civil.day, civil.month, civil.year, civil.hour, civil.minute
            ),
        }
    }

    /// A size in bytes as the user reads it ("12 KB", "1,5 MB").
    pub fn size(&self, bytes: u64) -> String {
        const KB: u64 = 1024;
        const MB: u64 = 1024 * 1024;
        const GB: u64 = 1024 * 1024 * 1024;
        let (value, unit) = if bytes < KB {
            return format!("{bytes} B");
        } else if bytes < MB {
            (bytes * 10 / KB, "KB")
        } else if bytes < GB {
            (bytes * 10 / MB, "MB")
        } else {
            (bytes * 10 / GB, "GB")
        };
        let whole = value / 10;
        let tenth = value % 10;
        let separator = match self.language {
            Language::English => '.',
            Language::Italian => ',',
        };
        if tenth == 0 || whole >= 100 {
            format!("{whole} {unit}")
        } else {
            format!("{whole}{separator}{tenth} {unit}")
        }
    }

    /// A key chord as shown in the interface: "Ctrl+Shift+Space" on Windows; on macOS the symbols
    /// of the modifiers in Apple's order (Control, Option, Shift, Command), then the key, with
    /// nothing in between.
    pub fn chord(&self, chord: &KeyChord) -> String {
        let modifiers = chord.modifiers;
        if self.system == System::MacOs {
            let mut text: String = [
                (modifiers.ctrl, MAC_CONTROL),
                (modifiers.alt, MAC_OPTION),
                (modifiers.shift, MAC_SHIFT),
                (modifiers.logo, MAC_COMMAND),
            ]
            .into_iter()
            .filter_map(|(held, symbol)| held.then_some(symbol))
            .collect();
            text.push_str(&self.key_name(chord.key));
            return text;
        }
        let mut parts: Vec<String> = Vec::new();
        if modifiers.ctrl {
            parts.push("Ctrl".to_owned());
        }
        if modifiers.alt {
            parts.push("Alt".to_owned());
        }
        if modifiers.shift {
            parts.push("Shift".to_owned());
        }
        if modifiers.logo {
            parts.push("Win".to_owned());
        }
        parts.push(self.key_name(chord.key));
        parts.join("+")
    }

    fn key_name(&self, key: Key) -> String {
        let italian = self.language == Language::Italian;
        let mac = self.system == System::MacOs;
        match key {
            Key::Char(c) => c.to_uppercase().collect(),
            Key::Backspace if mac => "\u{232B}".to_owned(),
            Key::Delete if mac => "\u{2326}".to_owned(),
            Key::Up if mac => "\u{2191}".to_owned(),
            Key::Down if mac => "\u{2193}".to_owned(),
            Key::Left if mac => "\u{2190}".to_owned(),
            Key::Right if mac => "\u{2192}".to_owned(),
            Key::Enter if italian => "Invio".to_owned(),
            Key::Enter => "Enter".to_owned(),
            Key::Escape if italian => "Esc".to_owned(),
            Key::Escape => "Esc".to_owned(),
            Key::Space if italian => "Spazio".to_owned(),
            Key::Space => "Space".to_owned(),
            Key::Tab => "Tab".to_owned(),
            Key::Backspace => "Backspace".to_owned(),
            Key::Delete if italian => "Canc".to_owned(),
            Key::Delete => "Delete".to_owned(),
            Key::Up if italian => "Su".to_owned(),
            Key::Up => "Up".to_owned(),
            Key::Down if italian => "Giù".to_owned(),
            Key::Down => "Down".to_owned(),
            Key::Left if italian => "Sinistra".to_owned(),
            Key::Left => "Left".to_owned(),
            Key::Right if italian => "Destra".to_owned(),
            Key::Right => "Right".to_owned(),
            Key::Home if italian => "Inizio".to_owned(),
            Key::Home => "Home".to_owned(),
            Key::End if italian => "Fine".to_owned(),
            Key::End => "End".to_owned(),
            Key::PageUp if italian => "Pag Su".to_owned(),
            Key::PageUp => "PageUp".to_owned(),
            Key::PageDown if italian => "Pag Giù".to_owned(),
            Key::PageDown => "PageDown".to_owned(),
            Key::F(n) => format!("F{n}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The English and the Italian texts of `system`.
    fn both(system: System) -> [Texts; 2] {
        [Language::English, Language::Italian].map(|language| Texts::with_system(language, system))
    }

    #[test]
    fn catalogs_are_complete_and_differ() {
        let en = Texts::new(Language::English).catalog();
        let it = Texts::new(Language::Italian).catalog();
        let mut same = 0;
        for key in TextKey::ALL {
            assert!(!en.get(*key).is_empty(), "{key:?}");
            assert!(!it.get(*key).is_empty(), "{key:?}");
            if en.get(*key) == it.get(*key) {
                same += 1;
            }
        }
        // some labels are the same in both languages (the app name, "OK", "Delete"…), not most
        assert!(same < TextKey::ALL.len() / 2, "{same} identical labels");
    }

    #[test]
    fn dates_sizes_and_shortcuts() {
        let [en, it] = both(System::Windows);
        let when = CivilDateTime {
            year: 2026,
            month: 11,
            day: 13,
            hour: 9,
            minute: 5,
        };
        assert_eq!(en.date_time(when), "2026-11-13 09:05");
        assert_eq!(it.date_time(when), "13/11/2026 09:05");
        assert_eq!(en.size(12), "12 B");
        assert_eq!(en.size(12 * 1024), "12 KB");
        assert_eq!(en.size(1536 * 1024), "1.5 MB");
        assert_eq!(it.size(1536 * 1024), "1,5 MB");
        let chord = KeyChord {
            modifiers: Modifiers {
                ctrl: true,
                shift: true,
                ..Modifiers::default()
            },
            key: Key::Space,
        };
        assert_eq!(en.chord(&chord), "Ctrl+Shift+Space");
        assert_eq!(it.chord(&chord), "Ctrl+Shift+Spazio");
    }

    #[test]
    fn navigation_keys_are_translated_in_italian() {
        let [en, it] = both(System::Windows);
        let keys = [
            (Key::Up, "Up", "Su"),
            (Key::Down, "Down", "Giù"),
            (Key::Left, "Left", "Sinistra"),
            (Key::Right, "Right", "Destra"),
            (Key::Home, "Home", "Inizio"),
            (Key::End, "End", "Fine"),
            (Key::PageUp, "PageUp", "Pag Su"),
            (Key::PageDown, "PageDown", "Pag Giù"),
        ];
        for (key, english, italian) in keys {
            let chord = KeyChord {
                modifiers: Modifiers::default(),
                key,
            };
            assert_eq!(en.chord(&chord), english);
            assert_eq!(it.chord(&chord), italian);
        }
        let chord = KeyChord {
            modifiers: Modifiers {
                ctrl: true,
                ..Modifiers::default()
            },
            key: Key::PageDown,
        };
        assert_eq!(en.chord(&chord), "Ctrl+PageDown");
        assert_eq!(it.chord(&chord), "Ctrl+Pag Giù");
    }

    #[test]
    fn chords_on_macos_are_symbols_in_apples_order_with_nothing_in_between() {
        let [en, it] = both(System::MacOs);
        let chord = |ctrl: bool, alt: bool, shift: bool, logo: bool, key: Key| KeyChord {
            modifiers: Modifiers {
                ctrl,
                alt,
                shift,
                logo,
            },
            key,
        };
        let bare = |key: Key| chord(false, false, false, false, key);
        let cases = [
            (
                chord(true, false, true, false, Key::Space),
                "\u{2303}\u{21E7}Space",
                "\u{2303}\u{21E7}Spazio",
            ),
            (
                chord(true, true, true, true, Key::Char('k')),
                "\u{2303}\u{2325}\u{21E7}\u{2318}K",
                "\u{2303}\u{2325}\u{21E7}\u{2318}K",
            ),
            (
                chord(false, false, false, true, Key::Char('1')),
                "\u{2318}1",
                "\u{2318}1",
            ),
            (
                chord(false, true, false, true, Key::F(5)),
                "\u{2325}\u{2318}F5",
                "\u{2325}\u{2318}F5",
            ),
            (bare(Key::Enter), "Enter", "Invio"),
            (bare(Key::Escape), "Esc", "Esc"),
            (bare(Key::Tab), "Tab", "Tab"),
            (bare(Key::Home), "Home", "Inizio"),
            (bare(Key::End), "End", "Fine"),
            (bare(Key::PageUp), "PageUp", "Pag Su"),
            (bare(Key::PageDown), "PageDown", "Pag Gi\u{f9}"),
            (bare(Key::Up), "\u{2191}", "\u{2191}"),
            (bare(Key::Down), "\u{2193}", "\u{2193}"),
            (bare(Key::Left), "\u{2190}", "\u{2190}"),
            (bare(Key::Right), "\u{2192}", "\u{2192}"),
            (bare(Key::Backspace), "\u{232B}", "\u{232B}"),
            (bare(Key::Delete), "\u{2326}", "\u{2326}"),
        ];
        for (keys, english, italian) in cases {
            assert_eq!(en.chord(&keys), english, "{keys:?}");
            assert_eq!(it.chord(&keys), italian, "{keys:?}");
        }
    }

    #[test]
    fn the_entry_menu_names_the_keys_of_each_system() {
        let labels = [
            TextKey::MainKeyCopyUsername,
            TextKey::MainKeyCopyPassword,
            TextKey::MainKeyCopyTotp,
            TextKey::MainKeyOpenUrl,
            TextKey::MainKeyEnter,
            TextKey::MainKeyDelete,
        ];
        let cases = [
            (
                System::Windows,
                ["Ctrl+B", "Ctrl+P", "Ctrl+T", "Ctrl+U", "Enter", "Del"],
                ["Ctrl+B", "Ctrl+P", "Ctrl+T", "Ctrl+U", "Invio", "Canc"],
            ),
            (
                System::MacOs,
                [
                    "\u{2318}B",
                    "\u{2318}P",
                    "\u{2318}T",
                    "\u{2318}U",
                    "Enter",
                    "\u{2318}\u{232B}",
                ],
                [
                    "\u{2318}B",
                    "\u{2318}P",
                    "\u{2318}T",
                    "\u{2318}U",
                    "Invio",
                    "\u{2318}\u{232B}",
                ],
            ),
        ];
        for (system, english, italian) in cases {
            for (texts, expected) in both(system).iter().zip([english, italian]) {
                let catalog = texts.catalog();
                assert_eq!(
                    labels.map(|key| catalog.get(key)),
                    expected,
                    "{system:?} {:?}",
                    texts.language()
                );
            }
        }
    }

    #[test]
    fn new_texts_speak_of_the_system_of_the_build() {
        for language in [Language::English, Language::Italian] {
            let texts = Texts::new(language);
            assert_eq!(texts.system(), System::CURRENT);
            assert_eq!(texts, Texts::with_system(language, System::CURRENT));
        }
        assert_eq!(Texts::for_system(Some("it-IT")).system(), System::CURRENT);
    }

    /// Every text of `texts`, with the name it is found under: the labels, then the messages.
    fn every_text(texts: &Texts) -> Vec<(String, String)> {
        let catalog = texts.catalog();
        let labels = TextKey::ALL
            .iter()
            .map(|key| (format!("{key:?}"), catalog.get(*key).to_owned()));
        // `samples` has every variant (`every_message_has_a_sample`)
        let messages = samples()
            .into_iter()
            .map(|msg| (format!("{msg:?}"), texts.msg(&msg)));
        labels.chain(messages).collect()
    }

    #[test]
    fn no_text_of_macos_names_something_of_windows() {
        for texts in both(System::MacOs) {
            for (name, text) in every_text(&texts) {
                assert!(!text.trim().is_empty(), "{name} in {:?}", texts.language());
                for phrase in [
                    "Windows",
                    "Ctrl",
                    "Win ",
                    "Hello",
                    "tray",
                    "area di notifica",
                ] {
                    assert!(
                        !text.contains(phrase),
                        "{name} in {:?} says {phrase:?}: {text}",
                        texts.language()
                    );
                }
                // whole words, as they are also a part of others ("Altri")
                for word in text.split(|c: char| !c.is_alphanumeric()) {
                    assert!(
                        !["Alt", "Shift", "Win", "PC", "Segoe"].contains(&word),
                        "{name} in {:?} says {word:?}: {text}",
                        texts.language()
                    );
                }
            }
        }
    }

    #[test]
    fn a_text_worded_for_macos_is_so_in_both_languages() {
        let [windows_en, windows_it] = both(System::Windows).map(|texts| every_text(&texts));
        let [mac_en, mac_it] = both(System::MacOs).map(|texts| every_text(&texts));
        let mut worded = 0;
        for i in 0..windows_en.len() {
            let english = windows_en[i] != mac_en[i];
            let italian = windows_it[i] != mac_it[i];
            assert_eq!(english, italian, "{}", windows_en[i].0);
            worded += usize::from(english);
        }
        assert!(worded > 0);
    }

    #[test]
    fn macos_texts_are_exact_in_both_languages() {
        let [en, it] = both(System::MacOs);
        let labels = [
            (
                TextKey::UnlockWithSystem,
                "Unlock with Touch ID",
                "Sblocca con Touch ID",
            ),
            (
                TextKey::SettingsStartAtLogin,
                "Open at login",
                "Apri al login",
            ),
            (
                TextKey::SettingsMinimizeToTray,
                "Minimize to the menu bar",
                "Riduci nella barra dei menu",
            ),
            (
                TextKey::SettingsHelloUnlock,
                "Unlock with Touch ID",
                "Sblocca con Touch ID",
            ),
            (
                TextKey::SettingsHelloUnlockHint,
                "After a lock, Touch ID, Apple Watch or your Mac password confirms the unlock.",
                "Dopo un blocco, Touch ID, Apple Watch o la password del Mac confermano lo sblocco.",
            ),
        ];
        for (key, english, italian) in labels {
            assert_eq!(en.label(key), english);
            assert_eq!(it.label(key), italian);
        }
        let messages = [
            (
                Msg::HelloPrompt,
                "unlock your database",
                "sbloccare il database",
            ),
            (
                Msg::TemporaryCopy,
                "macOS is running a temporary copy of Aegis, which the browsers cannot find. Quit Aegis, move it to the Applications folder and open it from there.",
                "macOS sta eseguendo una copia temporanea di Aegis, che i browser non possono trovare. Esci da Aegis, spostalo nella cartella Applicazioni e aprilo da l\u{ec}.",
            ),
            (
                Msg::TypeTargetElevated,
                "macOS does not let Aegis type into this window. Allow it in System Settings > Privacy & Security > System & App Protection Override, then try again.",
                "macOS non consente ad Aegis di digitare in questa finestra. Consentilo in Impostazioni di Sistema > Privacy e sicurezza > Ignora protezioni di sistema e app, poi riprova.",
            ),
            (
                Msg::ShortcutNeedsModifier,
                "The shortcut must include \u{2318}, \u{2303} or \u{2325}.",
                "La scorciatoia deve includere \u{2318}, \u{2303} o \u{2325}.",
            ),
            (
                Msg::TypeKeysHeld,
                "Typing cancelled: release the \u{2318}, \u{2303}, \u{2325} and \u{21E7} keys and try again.",
                "Digitazione annullata: rilascia i tasti \u{2318}, \u{2303}, \u{2325} e \u{21E7} e riprova.",
            ),
            (
                Msg::AutostartFailed("detail".to_owned()),
                "The \"Open at login\" setting could not be changed: detail",
                "L'impostazione \u{ab}Apri al login\u{bb} non \u{e8} stata modificata. Se l'hai disattivata in Impostazioni di Sistema > Generali > Elementi login ed estensioni, riattivala l\u{ec}.",
            ),
        ];
        for (msg, english, italian) in messages {
            assert_eq!(en.msg(&msg), english);
            assert_eq!(it.msg(&msg), italian);
        }
    }

    #[test]
    fn leaving_buttons_use_the_euphonic_ed_in_italian() {
        let en = Texts::new(Language::English);
        let it = Texts::new(Language::Italian);
        let cases = [
            (Leaving::Lock, "Salva e blocca", "Scarta e blocca"),
            (Leaving::Close, "Salva e chiudi", "Scarta e chiudi"),
            (Leaving::Quit, "Salva ed esci", "Scarta ed esci"),
        ];
        for (leaving, save, discard) in cases {
            assert_eq!(it.msg(&Msg::ButtonSaveAnd(leaving)), save);
            assert_eq!(it.msg(&Msg::ButtonDiscardAnd(leaving)), discard);
        }
        assert_eq!(en.msg(&Msg::ButtonSaveAnd(Leaving::Quit)), "Save and quit");
    }

    #[test]
    fn italian_key_file_and_refused_messages_drop_the_detail() {
        let en = Texts::new(Language::English);
        let it = Texts::new(Language::Italian);
        let detail = "os error 5 SECRET-DETAIL";
        assert_eq!(
            it.msg(&Msg::KeyFileUnreadable(detail.to_owned())),
            "Non è stato possibile leggere il file chiave."
        );
        assert_eq!(
            it.msg(&Msg::Refused(detail.to_owned())),
            "La modifica è stata rifiutata."
        );
        assert!(
            en.msg(&Msg::KeyFileUnreadable(detail.to_owned()))
                .contains(detail)
        );
        assert!(en.msg(&Msg::Refused(detail.to_owned())).contains(detail));
    }

    #[test]
    fn dedicated_key_file_messages_have_exact_texts_in_both_languages() {
        let en = Texts::new(Language::English);
        let it = Texts::new(Language::Italian);
        assert_eq!(
            it.msg(&Msg::KeyFileMissing),
            "Il file chiave non è stato trovato."
        );
        assert_eq!(en.msg(&Msg::KeyFileMissing), "The key file was not found.");
        assert_eq!(
            it.msg(&Msg::KeyFileAccessDenied),
            "Accesso al file chiave negato: mancano i permessi o il file è in uso da un altro programma."
        );
        assert_eq!(
            en.msg(&Msg::KeyFileAccessDenied),
            "Access to the key file was denied: permissions are missing or the file is in use by another program."
        );
    }

    #[test]
    fn file_dialog_and_session_warning_texts_are_exact_in_both_languages() {
        let [en, it] = both(System::Windows);
        let all = [
            (Msg::PickOpenDatabaseTitle, "Open database", "Apri database"),
            (
                Msg::PickNewDatabaseTitle,
                "Create database",
                "Crea database",
            ),
            (
                Msg::PickKeyFileTitle,
                "Choose the key file",
                "Scegli il file chiave",
            ),
            (
                Msg::PickNewKeyFileTitle,
                "Save the new key file",
                "Salva il nuovo file chiave",
            ),
            (
                Msg::PickAttachmentTitle,
                "Add attachment",
                "Aggiungi allegato",
            ),
            (
                Msg::PickSaveAttachmentTitle,
                "Save attachment",
                "Salva allegato",
            ),
            (Msg::PickIconTitle, "Choose an icon", "Scegli un'icona"),
            (
                Msg::FilterDatabase,
                "KeePass databases (*.kdbx)",
                "Database KeePass (*.kdbx)",
            ),
            (
                Msg::FilterKeyFile,
                "Key files (*.keyx, *.key)",
                "File chiave (*.keyx, *.key)",
            ),
            (Msg::FilterPng, "PNG images (*.png)", "Immagini PNG (*.png)"),
            (Msg::FilterAllFiles, "All files (*.*)", "Tutti i file (*.*)"),
            (
                Msg::Browser(BrowserMsg::PasskeyCreateQuestion {
                    site: "example.org".to_owned(),
                    user: "casey".to_owned(),
                }),
                "Save a new passkey for example.org as casey?",
                "Salvare una nuova passkey per example.org come casey?",
            ),
            (
                Msg::Browser(BrowserMsg::PasskeyUseQuestion {
                    site: "example.org".to_owned(),
                    user: "casey".to_owned(),
                }),
                "Use the passkey casey on example.org?",
                "Usare la passkey casey su example.org?",
            ),
            (
                Msg::Browser(BrowserMsg::PasskeyChooseQuestion {
                    site: "example.org".to_owned(),
                }),
                "Choose the passkey to use on example.org",
                "Scegli la passkey da usare su example.org",
            ),
            (Msg::Browser(BrowserMsg::PasskeySaveButton), "Save", "Salva"),
            (Msg::Browser(BrowserMsg::PasskeyUseButton), "Use", "Usa"),
            (
                Msg::Browser(BrowserMsg::PasskeyNoUser),
                "(no user name)",
                "(senza nome utente)",
            ),
            (
                Msg::SessionEventsUnavailable,
                "Aegis does not receive screen-lock and sleep notices from Windows: it will not lock itself in those cases. Locking on inactivity still works.",
                "Aegis non riceve da Windows gli avvisi di blocco schermo e sospensione: non si bloccherà da solo in quei casi. Il blocco per inattività funziona comunque.",
            ),
            (
                Msg::IconFontMissing,
                "The icon font \"Segoe Fluent Icons\" is not installed on this computer: some icons may be missing or shown as text. Everything still works.",
                "Il carattere delle icone \"Segoe Fluent Icons\" non è installato su questo computer: alcune icone possono mancare o comparire come testo. Tutto funziona comunque.",
            ),
        ];
        for (msg, english, italian) in all {
            assert_eq!(en.msg(&msg), english);
            assert_eq!(it.msg(&msg), italian);
        }
    }

    #[test]
    fn every_pick_request_gets_a_title_and_all_the_names_in_the_current_language() {
        let requests = [
            PickRequest::OpenDatabase,
            PickRequest::SaveNewDatabase,
            PickRequest::OpenKeyFile,
            PickRequest::SaveNewKeyFile,
            PickRequest::OpenAttachment,
            PickRequest::SaveAttachment {
                suggested_name: "a.txt".to_owned(),
            },
            PickRequest::OpenIcon,
        ];
        let mut titles_it = Vec::new();
        for language in [Language::English, Language::Italian] {
            let texts = Texts::new(language);
            let mut titles = Vec::new();
            for request in &requests {
                let given = texts.pick_texts(request);
                assert!(!given.title.is_empty(), "{request:?}");
                assert!(!given.database_filter.is_empty());
                assert!(!given.key_file_filter.is_empty());
                assert!(!given.png_filter.is_empty());
                assert!(!given.all_files_filter.is_empty());
                titles.push(given.title);
            }
            let mut unique = titles.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(
                unique.len(),
                requests.len(),
                "one title per dialog: {titles:?}"
            );
            if language == Language::Italian {
                titles_it = titles;
            }
        }
        assert_eq!(titles_it[0], "Apri database");
        let en = Texts::new(Language::English).pick_texts(&PickRequest::OpenIcon);
        assert_eq!(en.title, "Choose an icon");
        assert_eq!(en.all_files_filter, "All files (*.*)");
    }

    #[test]
    fn tray_texts_are_exact_in_both_languages() {
        let en = Texts::new(Language::English);
        let it = Texts::new(Language::Italian);
        let all = [
            (Msg::TrayOpen, "Open Aegis", "Apri Aegis"),
            (Msg::TrayLock, "Lock", "Blocca"),
            (Msg::TrayQuit, "Quit", "Esci"),
            (
                Msg::TrayTooltipNoDatabase,
                "Aegis \u{2014} no database",
                "Aegis \u{2014} nessun database",
            ),
            (
                Msg::TrayTooltipLocked,
                "Aegis \u{2014} locked",
                "Aegis \u{2014} bloccato",
            ),
            (
                Msg::TrayTooltipUnlocked,
                "Aegis \u{2014} unlocked",
                "Aegis \u{2014} sbloccato",
            ),
        ];
        for (msg, english, italian) in all {
            assert_eq!(en.msg(&msg), english);
            assert_eq!(it.msg(&msg), italian);
        }
        let detail = "os error 5 SECRET-DETAIL";
        assert!(
            en.msg(&Msg::AutostartFailed(detail.to_owned()))
                .contains(detail)
        );
        assert!(
            !it.msg(&Msg::AutostartFailed(detail.to_owned()))
                .contains(detail)
        );
        assert!(
            en.msg(&Msg::ShortcutFailed(detail.to_owned()))
                .contains(detail)
        );
        assert!(
            !it.msg(&Msg::ShortcutFailed(detail.to_owned()))
                .contains(detail)
        );
    }

    #[test]
    fn key_custody_texts_are_exact_in_both_languages() {
        let [en, it] = both(System::Windows);
        let all = [
            (
                Msg::CustodyNeedsMasterPassword,
                "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password.",
                "Per cambiare la master password, il file chiave o le impostazioni di cifratura, blocca il database e sbloccalo con la master password.",
            ),
            (
                Msg::CustodyKeyFileWarning,
                "Start already unlocked is on. This database uses a key file: at start it will open without the key file too, for anyone using your Windows account.",
                "Avvio già sbloccato attivo. Questo database usa un file chiave: all'avvio si aprirà anche senza il file chiave, per chiunque usi il tuo account Windows.",
            ),
            (
                Msg::CustodyReloadNeedsPassword,
                "The database was changed by another program. Enter the master password to open it again.",
                "Il database è stato modificato da un altro programma. Inserisci la master password per riaprirlo.",
            ),
        ];
        for (msg, english, italian) in all {
            assert_eq!(en.msg(&msg), english);
            assert_eq!(it.msg(&msg), italian);
        }
        let detail = "os error 5 SECRET-DETAIL";
        assert_eq!(
            en.msg(&Msg::CustodyNotDeleted(detail.to_owned())),
            format!("The key kept for the start already unlocked could not be deleted: {detail}")
        );
        assert_eq!(
            it.msg(&Msg::CustodyNotDeleted(detail.to_owned())),
            "Non è stato possibile eliminare la chiave conservata per l'avvio già sbloccato."
        );
        assert_eq!(
            en.label(TextKey::SettingsKeyCustody),
            "Start already unlocked"
        );
        assert_eq!(it.label(TextKey::SettingsKeyCustody), "Avvia già sbloccato");
    }

    #[test]
    fn windows_hello_texts_are_exact_in_both_languages() {
        let [en, it] = both(System::Windows);
        let all = [
            (
                Msg::HelloPrompt,
                "Unlock the Aegis database",
                "Sblocca il database di Aegis",
            ),
            (
                Msg::HelloFailed,
                "Windows Hello did not confirm. Try again or enter the master password.",
                "Windows Hello non ha dato la conferma. Riprova o inserisci la master password.",
            ),
            (
                Msg::HelloUnavailable,
                "Windows Hello is not available. Enter the master password.",
                "Windows Hello non è disponibile. Inserisci la master password.",
            ),
        ];
        for (msg, english, italian) in all {
            assert_eq!(en.msg(&msg), english);
            assert_eq!(it.msg(&msg), italian);
        }
        assert_eq!(
            en.label(TextKey::SettingsHelloUnlock),
            "Unlock with Windows Hello"
        );
        assert_eq!(
            it.label(TextKey::SettingsHelloUnlock),
            "Sblocca con Windows Hello"
        );
    }

    /// Number of variants of [`Msg`]; [`position`] numbers them from 0.
    const VARIANTS: usize = 184;

    /// The number of each variant. No wildcard: a new variant does not compile until it is
    /// numbered here, and [`every_message_has_a_sample`] then checks that it has a sample.
    fn position(msg: &Msg) -> usize {
        use Msg::*;
        match msg {
            ChooseDatabase => 0,
            ChooseNewDatabasePath => 1,
            NeedCredentials => 2,
            WrongCredentials => 3,
            NotKeePass => 4,
            UnsupportedVersion(_) => 5,
            UnsupportedContent => 6,
            CorruptDatabase => 7,
            CorruptKeyFile => 8,
            KeyFileUnreadable(_) => 9,
            KeyFileWriteFailed(_) => 10,
            DatabaseUnreadable(_) => 11,
            DatabaseMissing => 12,
            PasswordsDiffer => 13,
            AlreadyExists => 14,
            InvalidCrypto(_) => 15,
            InvalidCharacters(_) => 16,
            SystemUnlockUnavailable => 17,
            BadGroupName => 18,
            HistoryLimitOutOfRange => 19,
            KeepOneCredential => 20,
            Internal(_) => 21,
            AutoLockRange => 22,
            ClipboardRange => 23,
            ShortcutNeedsModifier => 24,
            SettingsNotSaved(_) => 25,
            Saved => 26,
            NothingToSave => 27,
            Reloaded => 28,
            ReloadedExternal => 29,
            ReloadFailed(_) => 30,
            FileUnchanged => 31,
            Copied(..) => 32,
            Typed(_) => 33,
            ClipboardCleared => 34,
            DeliverFailed(_) => 35,
            NoTotp => 36,
            MovedToBin => 37,
            NothingToDeliver => 38,
            UrlSchemeRefused => 39,
            SettingsApplied => 40,
            DeletedForGood => 41,
            Restored => 42,
            BinEmptied(..) => 43,
            DatabaseCreated => 44,
            LockedUnsaved => 45,
            Refused(_) => 46,
            RootGroupFixed => 47,
            MoveIntoItself => 48,
            NotInRecycleBin => 49,
            Gone => 50,
            Reloading => 51,
            FieldNameEmpty => 52,
            FieldNameDuplicate => 53,
            FieldNameStandard => 54,
            FieldNameTotp => 55,
            TagEmpty => 56,
            TagSeparator => 57,
            ExpiryInvalid => 58,
            IconNotPng => 59,
            IconTooLarge => 60,
            AttachmentNameEmpty => 61,
            AttachmentNameInvalid => 62,
            AttachmentNameDuplicate => 63,
            AttachmentTooLarge => 64,
            FileReadFailed(_) => 65,
            FileWriteFailed(_) => 66,
            TotpInvalid(_) => 67,
            TotpNoSecret => 68,
            GeneratorNoClass => 69,
            GeneratorZeroLength => 70,
            GeneratorTooShort => 71,
            GeneratorRandomFailed => 72,
            EntryGone => 73,
            DraftOutdated => 74,
            DeleteForeverTitle => 75,
            DeleteEntryForeverText(_) => 76,
            DeleteGroupForeverText(..) => 77,
            EmptyBinTitle => 78,
            EmptyBinText(..) => 79,
            DeleteVersionTitle => 80,
            DeleteVersionText(_) => 81,
            RestoreVersionTitle => 82,
            RestoreVersionText(..) => 83,
            ClearHistoryTitle => 84,
            ClearHistoryText(_) => 85,
            DeleteIconTitle => 86,
            DeleteIconText(_) => 87,
            DiscardDraftTitle => 88,
            DiscardDraftText => 89,
            UnsavedTitle => 90,
            UnsavedText(_) => 91,
            FileChangedTitle => 92,
            FileChangedText(_) => 93,
            ReadOnlyTitle => 94,
            ReadOnlyText => 95,
            FileLockedTitle => 96,
            FileLockedText(_) => 97,
            SaveFailedTitle => 98,
            SaveFailedText => 99,
            OpenFailedTitle => 100,
            ButtonKeepEditing => 101,
            ButtonDiscard => 102,
            ButtonSaveAnd(_) => 103,
            ButtonDiscardAnd(_) => 104,
            ButtonOverwrite => 105,
            ButtonReloadDiscard => 106,
            ButtonRetry => 107,
            ButtonDeleteForever => 108,
            ButtonEmpty => 109,
            ButtonRestoreVersion => 110,
            AboutTagline => 111,
            UnknownTime => 112,
            KeyFileMissing => 113,
            KeyFileAccessDenied => 114,
            TrayOpen => 115,
            TrayLock => 116,
            TrayQuit => 117,
            TrayTooltipNoDatabase => 118,
            TrayTooltipLocked => 119,
            TrayTooltipUnlocked => 120,
            AutostartFailed(_) => 121,
            ShortcutInUse => 122,
            ShortcutFailed(_) => 123,
            TypeNoTarget => 124,
            TypeKeysHeld => 125,
            TypeTargetElevated => 126,
            CustodyNeedsMasterPassword => 127,
            CustodyKeyFileWarning => 128,
            CustodyReloadNeedsPassword => 129,
            CustodyNotDeleted(_) => 130,
            HelloPrompt => 131,
            HelloFailed => 132,
            HelloUnavailable => 133,
            PickOpenDatabaseTitle => 134,
            PickNewDatabaseTitle => 135,
            PickKeyFileTitle => 136,
            PickNewKeyFileTitle => 137,
            PickAttachmentTitle => 138,
            PickSaveAttachmentTitle => 139,
            PickIconTitle => 140,
            FilterDatabase => 141,
            FilterKeyFile => 142,
            FilterPng => 143,
            FilterAllFiles => 144,
            SessionEventsUnavailable => 145,
            StartupTitle => 146,
            Startup(_) => 147,
            IconFontMissing => 148,
            Browser(_) => 149,
            PasskeyRemoveTitle => 150,
            PasskeyRemoveText(..) => 151,
            ButtonRemovePasskey => 152,
            PasskeyRemoved => 153,
            TrayReopenFailed => 154,
            DeleteToBinTitle => 155,
            DeleteEntryToBinText(_) => 156,
            DeleteGroupToBinText(..) => 157,
            RemoveFieldTitle => 158,
            RemoveFieldText(_) => 159,
            RemoveAttachmentTitle => 160,
            RemoveAttachmentText(_) => 161,
            RemoveTagTitle => 162,
            RemoveTagText(_) => 163,
            RemoveTotpTitle => 164,
            RemoveTotpText => 165,
            RemoveMasterPasswordTitle => 166,
            RemoveMasterPasswordText => 167,
            RemoveMasterKeyFileTitle => 168,
            RemoveMasterKeyFileText => 169,
            RemoveOtherUrlTitle => 170,
            RemoveOtherUrlText(_) => 171,
            MoveEntryTitle => 172,
            MoveEntryText(_) => 173,
            NoGroupToMoveTo => 174,
            TemporaryCopy => 175,
            TypePermissionTitle => 176,
            TypePermissionText => 177,
            ButtonOpenSystemSettings => 178,
            SafariChecking => 179,
            SafariOn => 180,
            SafariOff => 181,
            SafariUnknown => 182,
            SafariSettingsNotOpened => 183,
        }
    }

    fn startup_problems() -> Vec<StartupProblem> {
        vec![
            StartupProblem::BadArguments("sample".to_owned()),
            StartupProblem::NoSettingsFolder,
            StartupProblem::Gui("sample".to_owned()),
            StartupProblem::Service("sample".to_owned()),
        ]
    }

    /// One message of every variant, and of every case of the enums they carry.
    fn samples() -> Vec<Msg> {
        let text = || "sample".to_owned();
        let mut all = vec![
            Msg::ChooseDatabase,
            Msg::ChooseNewDatabasePath,
            Msg::NeedCredentials,
            Msg::WrongCredentials,
            Msg::NotKeePass,
            Msg::UnsupportedVersion(text()),
            Msg::UnsupportedContent,
            Msg::CorruptDatabase,
            Msg::CorruptKeyFile,
            Msg::KeyFileUnreadable(text()),
            Msg::KeyFileMissing,
            Msg::KeyFileAccessDenied,
            Msg::KeyFileWriteFailed(text()),
            Msg::DatabaseUnreadable(text()),
            Msg::DatabaseMissing,
            Msg::PasswordsDiffer,
            Msg::AlreadyExists,
            Msg::SystemUnlockUnavailable,
            Msg::BadGroupName,
            Msg::HistoryLimitOutOfRange,
            Msg::KeepOneCredential,
            Msg::Internal(text()),
            Msg::InvalidCharacters("recycle bin name".to_owned()),
            Msg::AutoLockRange,
            Msg::ClipboardRange,
            Msg::ShortcutNeedsModifier,
            Msg::SettingsNotSaved(text()),
            Msg::Saved,
            Msg::NothingToSave,
            Msg::Reloaded,
            Msg::ReloadedExternal,
            Msg::ReloadFailed(Box::new(Msg::CorruptDatabase)),
            Msg::FileUnchanged,
            Msg::ClipboardCleared,
            Msg::DeliverFailed(text()),
            Msg::NoTotp,
            Msg::MovedToBin,
            Msg::NothingToDeliver,
            Msg::UrlSchemeRefused,
            Msg::SettingsApplied,
            Msg::DeletedForGood,
            Msg::Restored,
            Msg::BinEmptied(1, 2),
            Msg::DatabaseCreated,
            Msg::LockedUnsaved,
            Msg::Refused(text()),
            Msg::RootGroupFixed,
            Msg::MoveIntoItself,
            Msg::NotInRecycleBin,
            Msg::Gone,
            Msg::Reloading,
            Msg::FieldNameEmpty,
            Msg::FieldNameDuplicate,
            Msg::FieldNameStandard,
            Msg::FieldNameTotp,
            Msg::TagEmpty,
            Msg::TagSeparator,
            Msg::ExpiryInvalid,
            Msg::IconNotPng,
            Msg::IconTooLarge,
            Msg::AttachmentNameEmpty,
            Msg::AttachmentNameInvalid,
            Msg::AttachmentNameDuplicate,
            Msg::AttachmentTooLarge,
            Msg::FileReadFailed(text()),
            Msg::FileWriteFailed(text()),
            Msg::TotpInvalid(text()),
            Msg::TotpNoSecret,
            Msg::GeneratorNoClass,
            Msg::GeneratorZeroLength,
            Msg::GeneratorTooShort,
            Msg::GeneratorRandomFailed,
            Msg::EntryGone,
            Msg::DraftOutdated,
            Msg::DeleteForeverTitle,
            Msg::DeleteEntryForeverText(text()),
            Msg::DeleteGroupForeverText(text(), 3),
            Msg::EmptyBinTitle,
            Msg::EmptyBinText(1, 1),
            Msg::DeleteVersionTitle,
            Msg::DeleteVersionText(text()),
            Msg::RestoreVersionTitle,
            Msg::RestoreVersionText(text(), true),
            Msg::ClearHistoryTitle,
            Msg::ClearHistoryText(1),
            Msg::DeleteIconTitle,
            Msg::DeleteIconText(1),
            Msg::DiscardDraftTitle,
            Msg::DiscardDraftText,
            Msg::UnsavedTitle,
            Msg::FileChangedTitle,
            Msg::ReadOnlyTitle,
            Msg::ReadOnlyText,
            Msg::FileLockedTitle,
            Msg::FileLockedText(2),
            Msg::SaveFailedTitle,
            Msg::SaveFailedText,
            Msg::OpenFailedTitle,
            Msg::ButtonKeepEditing,
            Msg::ButtonDiscard,
            Msg::ButtonOverwrite,
            Msg::ButtonReloadDiscard,
            Msg::ButtonRetry,
            Msg::ButtonDeleteForever,
            Msg::ButtonEmpty,
            Msg::ButtonRestoreVersion,
            Msg::AboutTagline,
            Msg::UnknownTime,
            Msg::TrayOpen,
            Msg::TrayLock,
            Msg::TrayQuit,
            Msg::TrayTooltipNoDatabase,
            Msg::TrayTooltipLocked,
            Msg::TrayTooltipUnlocked,
            Msg::AutostartFailed(text()),
            Msg::ShortcutInUse,
            Msg::ShortcutFailed(text()),
            Msg::TypeNoTarget,
            Msg::TypeKeysHeld,
            Msg::TypeTargetElevated,
            Msg::TypePermissionTitle,
            Msg::TypePermissionText,
            Msg::ButtonOpenSystemSettings,
            Msg::CustodyNeedsMasterPassword,
            Msg::CustodyKeyFileWarning,
            Msg::CustodyReloadNeedsPassword,
            Msg::CustodyNotDeleted(text()),
            Msg::HelloPrompt,
            Msg::HelloFailed,
            Msg::HelloUnavailable,
            Msg::PickOpenDatabaseTitle,
            Msg::PickNewDatabaseTitle,
            Msg::PickKeyFileTitle,
            Msg::PickNewKeyFileTitle,
            Msg::PickAttachmentTitle,
            Msg::PickSaveAttachmentTitle,
            Msg::PickIconTitle,
            Msg::FilterDatabase,
            Msg::FilterKeyFile,
            Msg::FilterPng,
            Msg::FilterAllFiles,
            Msg::SessionEventsUnavailable,
            Msg::IconFontMissing,
            Msg::TemporaryCopy,
            Msg::SafariChecking,
            Msg::SafariOn,
            Msg::SafariOff,
            Msg::SafariUnknown,
            Msg::SafariSettingsNotOpened,
            Msg::PasskeyRemoveTitle,
            Msg::PasskeyRemoveText(text(), text()),
            Msg::ButtonRemovePasskey,
            Msg::PasskeyRemoved,
            Msg::DeleteToBinTitle,
            Msg::DeleteEntryToBinText(text()),
            Msg::MoveEntryTitle,
            Msg::MoveEntryText(text()),
            Msg::NoGroupToMoveTo,
            Msg::DeleteGroupToBinText(text(), 3),
            Msg::RemoveFieldTitle,
            Msg::RemoveFieldText(text()),
            Msg::RemoveOtherUrlTitle,
            Msg::RemoveOtherUrlText(text()),
            Msg::RemoveAttachmentTitle,
            Msg::RemoveAttachmentText(text()),
            Msg::RemoveTagTitle,
            Msg::RemoveTagText(text()),
            Msg::RemoveTotpTitle,
            Msg::RemoveTotpText,
            Msg::RemoveMasterPasswordTitle,
            Msg::RemoveMasterPasswordText,
            Msg::RemoveMasterKeyFileTitle,
            Msg::RemoveMasterKeyFileText,
            Msg::TrayReopenFailed,
            Msg::StartupTitle,
        ];
        for problem in startup_problems() {
            all.push(Msg::Startup(problem));
        }
        for browser in [
            BrowserMsg::AssociateTitle,
            BrowserMsg::AssociateText {
                browser: text(),
                name: text(),
                code: text(),
            },
            BrowserMsg::AssociateButton,
            BrowserMsg::PairingNotSaved,
            BrowserMsg::RemoveBrowserTitle,
            BrowserMsg::RemoveBrowserText { name: text() },
            BrowserMsg::RemoveBrowserButton,
            BrowserMsg::RemovalNotSaved,
            BrowserMsg::PasskeyCreateQuestion {
                site: text(),
                user: text(),
            },
            BrowserMsg::PasskeyUseQuestion {
                site: text(),
                user: text(),
            },
            BrowserMsg::PasskeyChooseQuestion { site: text() },
            BrowserMsg::PasskeySaveButton,
            BrowserMsg::PasskeyUseButton,
            BrowserMsg::PasskeyNoUser,
        ] {
            all.push(Msg::Browser(browser));
        }
        for what in [
            What::Username,
            What::Password,
            What::Totp,
            What::Url,
            What::Field,
        ] {
            all.push(Msg::Copied(what, 15));
            all.push(Msg::Typed(what));
        }
        for leaving in [Leaving::Lock, Leaving::Close, Leaving::Quit] {
            all.push(Msg::UnsavedText(leaving));
            all.push(Msg::ButtonSaveAnd(leaving));
            all.push(Msg::ButtonDiscardAnd(leaving));
        }
        for problem in [
            CryptoProblem::AesRounds,
            CryptoProblem::Iterations,
            CryptoProblem::Memory,
            CryptoProblem::Parallelism,
            CryptoProblem::Other,
        ] {
            all.push(Msg::InvalidCrypto(problem));
        }
        for change in [
            DiskChange::Changed,
            DiskChange::Missing,
            DiskChange::Unreadable,
        ] {
            all.push(Msg::FileChangedText(change));
        }
        all
    }

    #[test]
    fn a_startup_problem_has_a_title_and_a_text_in_each_language_with_its_detail() {
        for (language, title) in [
            (Language::English, "Aegis could not start"),
            (Language::Italian, "Aegis non è partito"),
        ] {
            let texts = Texts::new(language);
            for problem in startup_problems() {
                let (got_title, text) = texts.startup(&problem);
                assert_eq!(got_title, title);
                assert!(!text.trim().is_empty(), "{problem:?} in {language:?}");
                // the technical detail is passed on, so that the report of a bug can say it
                if let StartupProblem::BadArguments(d)
                | StartupProblem::Gui(d)
                | StartupProblem::Service(d) = &problem
                {
                    assert!(text.contains(d.as_str()), "{text}");
                }
            }
        }
    }

    #[test]
    fn before_the_settings_are_read_the_language_is_the_systems() {
        for (tag, language) in [
            (Some("it-IT"), Language::Italian),
            (Some("it"), Language::Italian),
            (Some("en-US"), Language::English),
            (Some("de-DE"), Language::English),
            (None, Language::English),
        ] {
            assert_eq!(Texts::for_system(tag).language(), language, "{tag:?}");
        }
    }

    #[test]
    fn every_message_has_a_sample() {
        let mut seen = [false; VARIANTS];
        for msg in samples() {
            seen[position(&msg)] = true;
        }
        let missing: Vec<usize> = (0..VARIANTS).filter(|&i| !seen[i]).collect();
        assert!(missing.is_empty(), "variants without a sample: {missing:?}");
    }

    #[test]
    fn every_message_renders_non_empty_in_both_languages() {
        for language in [Language::English, Language::Italian] {
            let texts = Texts::new(language);
            for msg in samples() {
                let rendered = texts.msg(&msg);
                assert!(!rendered.trim().is_empty(), "{msg:?} in {language:?}");
            }
            assert!(!texts.root_group_name().is_empty(), "{language:?}");
            assert!(!texts.recycle_bin_name().is_empty(), "{language:?}");
        }
    }

    #[test]
    fn core_field_names_are_translated_in_italian() {
        // the names `EditError::InvalidText` carries (crates/core, vault/edit.rs and friends)
        let fields = [
            "Title",
            "UserName",
            "Password",
            "URL",
            "Notes",
            "TOTP",
            "tag",
            "attachment name",
            "custom field value",
            "database description",
            "database name",
            "default user name",
            "field name",
            "group name",
            "icon name",
            "recycle bin name",
            "root group name",
        ];
        let it = Texts::new(Language::Italian);
        for field in fields {
            let text = it.msg(&Msg::InvalidCharacters(field.to_owned()));
            assert!(
                !text.contains(&format!("«{field}»")),
                "{field} is not translated: {text}"
            );
        }
    }
}
