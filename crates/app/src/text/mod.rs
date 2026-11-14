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

mod en;
mod it;

use aegis_ui_api::{Catalog, CivilDateTime, Key, KeyChord, Language, TextKey};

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

    // ---- misc -------------------------------------------------------------------------
    /// Details of the About screen.
    AboutTagline,
    /// A version row shown as "<date>" when its time is unknown.
    UnknownTime,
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

/// The texts of one language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Texts {
    language: Language,
}

impl Texts {
    /// Texts in `language`.
    pub fn new(language: Language) -> Self {
        Self { language }
    }

    /// The language.
    pub fn language(&self) -> Language {
        self.language
    }

    /// The catalogue of fixed labels.
    pub fn catalog(&self) -> Catalog {
        Catalog::build(self.language, |key| self.label(key).to_owned())
    }

    /// The text of one fixed label.
    pub fn label(&self, key: TextKey) -> &'static str {
        match self.language {
            Language::English => en::label(key),
            Language::Italian => it::label(key),
        }
    }

    /// Renders a dynamic message.
    pub fn msg(&self, msg: &Msg) -> String {
        match self.language {
            Language::English => en::msg(msg),
            Language::Italian => it::msg(msg),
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

    /// A key chord as shown in the interface ("Ctrl+Shift+Space").
    pub fn chord(&self, chord: &KeyChord) -> String {
        let mut parts: Vec<String> = Vec::new();
        let modifiers = chord.modifiers;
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
        match key {
            Key::Char(c) => c.to_uppercase().collect(),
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
            Key::Up => "Up".to_owned(),
            Key::Down => "Down".to_owned(),
            Key::Left => "Left".to_owned(),
            Key::Right => "Right".to_owned(),
            Key::Home => "Home".to_owned(),
            Key::End => "End".to_owned(),
            Key::PageUp => "PageUp".to_owned(),
            Key::PageDown => "PageDown".to_owned(),
            Key::F(n) => format!("F{n}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::Modifiers;

    use super::*;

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
        let en = Texts::new(Language::English);
        let it = Texts::new(Language::Italian);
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
}
