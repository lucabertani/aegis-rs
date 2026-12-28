//! English texts.

use aegis_ui_api::{System, TextKey};

use super::{CryptoProblem, DiskChange, Leaving, Msg, StartupProblem, What};

pub(super) fn label(system: System, key: TextKey) -> &'static str {
    use TextKey::*;
    let mac = system == System::MacOs;
    match key {
        // Common
        Ok => "OK",
        Cancel => "Cancel",
        Close => "Close",
        Save => "Save",
        Delete => "Delete",
        Restore => "Restore",
        Copy => "Copy",
        Type => "Type",
        Reveal => "Show",
        Conceal => "Hide",
        Browse => "Browse…",
        Add => "Add",
        Remove => "Remove",
        Rename => "Rename",
        Edit => "Edit",
        Apply => "Apply",
        Yes => "Yes",
        No => "No",
        Back => "Back",
        // Application
        AppName => "Aegis",
        AppLock => "Lock",
        AppSaveDatabase => "Save database",
        AppSettings => "Settings",
        AppDatabaseSettings => "Database settings",
        AppAbout => "About",
        AppQuit => "Quit",
        // Unlock screen
        UnlockTitle => "Unlock database",
        UnlockDatabaseFile => "Database file",
        UnlockPassword => "Password",
        UnlockKeyFile => "Key file",
        UnlockNoKeyFile => "No key file",
        UnlockSubmit => "Unlock",
        UnlockWithSystem if mac => "Unlock with Touch ID",
        UnlockWithSystem => "Unlock with Windows",
        UnlockOpenOther => "Open another database",
        UnlockCreateNew => "New database",
        UnlockBusy => "Unlocking…",
        // New database
        CreateTitle => "New database",
        CreateLocation => "Location",
        CreatePassword => "Password",
        CreateConfirmPassword => "Repeat password",
        CreateKeyFileNone => "No key file",
        CreateKeyFileExisting => "Use an existing key file",
        CreateKeyFileGenerate => "Create a new key file",
        CreateSubmit => "Create",
        CreateBusy => "Creating…",
        // Encryption settings
        CryptoTitle => "Encryption",
        CryptoCipher => "Cipher",
        CryptoCipherAes256 => "AES-256",
        CryptoCipherTwofish => "Twofish",
        CryptoCipherChaCha20 => "ChaCha20",
        CryptoKdf => "Key derivation",
        CryptoKdfAes => "AES-KDF",
        CryptoKdfArgon2d => "Argon2d",
        CryptoKdfArgon2id => "Argon2id",
        CryptoAesRounds => "Rounds",
        CryptoIterations => "Iterations",
        CryptoMemoryMib => "Memory (MiB)",
        CryptoParallelism => "Parallelism",
        CryptoCompression => "Compress the database",
        CryptoAdvanced => "Advanced settings",
        // Main window
        MainGroups => "Groups",
        MainAutomaticWidths => "Automatic widths",
        MainEntries => "Entries",
        MainDetails => "Details",
        MainSearchPlaceholder => "Search",
        MainClearSearch => "Clear the search",
        MainNoSelection => "Select an entry",
        MainNoEntries => "No entries",
        MainNewEntry => "New entry",
        MainEditEntry => "Edit entry",
        MainDeleteEntry => "Delete entry",
        MainMoveEntry => "Move entry",
        MainMoveEntryTo => "Move to…",
        MainNewGroup => "New group",
        MainRenameGroup => "Rename group",
        MainDeleteGroup => "Delete group",
        MainEmptyRecycleBin => "Empty recycle bin",
        MainOpenUrl => "Open URL",
        MainCopyUrl => "Copy URL",
        MainKeyEnter => "Enter",
        MainKeyDelete => "Del",
        // written by `Texts::label` from the keys themselves
        MainKeyCopyUsername | MainKeyCopyPassword | MainKeyCopyTotp | MainKeyOpenUrl => "",
        MainUnsaved => "Unsaved changes",
        MainReadOnly => "Read-only file",
        MainExpired => "Expired",
        // Entry fields
        FieldTitle => "Title",
        FieldUsername => "User name",
        FieldPassword => "Password",
        FieldUrl => "URL",
        FieldNotes => "Notes",
        FieldTags => "Tags",
        FieldExpiry => "Expires",
        FieldNeverExpires => "Never expires",
        FieldIcon => "Icon",
        FieldCustomFields => "Custom fields",
        FieldOtherUrls => "Other URLs",
        FieldAttachments => "Attachments",
        FieldHistory => "History",
        FieldTotp => "One-time password",
        FieldCreated => "Created",
        FieldModified => "Modified",
        FieldPasskeys => "Passkeys",
        FieldProtected => "Protected",
        // Entry editor
        EditorTitleNew => "New entry",
        EditorTitleEdit => "Edit entry",
        EditorAddField => "Add field",
        EditorAddUrl => "Add URL",
        EditorFieldName => "Name",
        EditorFieldValue => "Value",
        EditorAddAttachment => "Add attachment",
        EditorSaveAttachment => "Save to file…",
        EditorReplaceAttachment => "Replace…",
        EditorStandardIcons => "Standard icons",
        EditorCustomIcons => "Custom icons",
        EditorAddCustomIcon => "Add icon…",
        EditorHistoryView => "View",
        EditorHistoryRestore => "Restore this version",
        EditorHistoryDelete => "Delete this version",
        EditorHistoryClear => "Delete all versions",
        EditorViewingVersion => "Viewing an older version",
        // TOTP
        TotpSetUp => "Set up",
        TotpUriOrSecret => "otpauth:// address or secret",
        TotpSecret => "Secret",
        TotpAlgorithm => "Algorithm",
        TotpDigits => "Digits",
        TotpPeriod => "Period (seconds)",
        TotpSteam => "Steam Guard",
        TotpRemove => "Remove",
        TotpInvalid => "Invalid one-time password",
        TotpSecondsLeft => "seconds left",
        TotpShowCode => "Show code",
        // Password generator
        GenTitle => "Password generator",
        GenLength => "Length",
        GenLowercase => "Lowercase letters",
        GenUppercase => "Uppercase letters",
        GenDigits => "Digits",
        GenSymbols => "Symbols",
        GenExcludeAmbiguous => "Exclude look-alike characters",
        GenEachClass => "At least one of each type",
        GenRegenerate => "Generate another",
        GenUse => "Use this password",
        GenStrength => "Strength",
        StrengthVeryWeak => "Very weak",
        StrengthWeak => "Weak",
        StrengthFair => "Fair",
        StrengthStrong => "Strong",
        StrengthVeryStrong => "Very strong",
        // Quick-search popup
        QuickPlaceholder => "Search entries",
        QuickSuggested => "For this window",
        QuickResults => "Results",
        QuickNoResults => "No results",
        QuickLocked => "The database is locked",
        QuickTypeUsername => "Type user name",
        QuickCopyUsername => "Copy user name",
        QuickTypePassword => "Type password",
        QuickCopyPassword => "Copy password",
        QuickTypeTotp => "Type one-time code",
        QuickCopyTotp => "Copy one-time code",
        // Settings window
        SettingsTitle => "Settings",
        SettingsStartAtLogin if mac => "Open at login",
        SettingsStartAtLogin => "Start with Windows",
        SettingsStartMinimized => "Start minimized",
        SettingsCloseMinimizes => "Close button minimizes",
        SettingsMinimizeToTray if mac => "Minimize to the menu bar",
        SettingsMinimizeToTray => "Minimize to the tray",
        SettingsGlobalShortcut => "Global shortcut",
        SettingsRecordShortcut => "Record shortcut",
        SettingsAutoLockMinutes => "Lock after (minutes)",
        SettingsClipboardClearSeconds => "Clear clipboard after (seconds)",
        SettingsLanguage => "Language",
        SettingsTheme => "Theme",
        SettingsSaveAutomatically => "Save after every change",
        SettingsKeyCustody => "Start already unlocked",
        SettingsHelloUnlock if mac => "Unlock with Touch ID",
        SettingsHelloUnlock => "Unlock with Windows Hello",
        SettingsSectionStartup => "Startup and window",
        SettingsSectionSecurity => "Locking and security",
        SettingsSectionDatabase => "Database",
        SettingsSectionAppearance => "Appearance",
        SettingsSectionBrowsers => "Authorized browsers",
        SettingsBrowsersEmpty => "No authorized browsers.",
        SettingsBrowserColName => "Browser",
        SettingsBrowserColVersion => "Version",
        SettingsBrowserColAdded => "Date added",
        SettingsBrowserRemove => "Remove",
        SettingsSafariExtension => "Extension for Safari",
        SettingsSafariOpen => "Open Safari settings",
        SettingsRecording => "Press the new shortcut…",
        SettingsShortcutKeyHint if mac => {
            "Use a letter, a digit or a named key such as Space, an arrow or F1, with ⌘, ⌃ or ⌥."
        }
        SettingsShortcutKeyHint => {
            "Use a letter, a digit or a named key such as Space, an arrow or F1, with Ctrl, Alt or the Windows key."
        }
        SettingsKeyCustodyHint if mac => {
            "Keeps the key of the database Aegis opens at start, protected by your Mac's keychain, so that Aegis starts unlocked. Anyone using your Mac session can then open the database."
        }
        SettingsKeyCustodyHint => {
            "Keeps the key of the database Aegis opens at start, protected by your Windows account, so that Aegis starts unlocked. Anyone using your Windows session can then open the database."
        }
        SettingsHelloUnlockHint if mac => {
            "After a lock, Touch ID, Apple Watch or your Mac password confirms the unlock."
        }
        SettingsHelloUnlockHint => {
            "After a lock, Windows Hello confirms the unlock. It works only if this PC has Windows Hello set up."
        }
        ThemeDark => "Dark",
        ThemeLight => "Light",
        LanguageItalian => "Italiano",
        LanguageEnglish => "English",
        // About screen
        AboutTitle => "About Aegis",
        AboutVersion => "Version",
        AboutFramework => "Interface",
        AboutSlintNotice => {
            "The interface is built with Slint, used under the Slint Royalty-Free License."
        }
        // Database settings
        DbTitle => "Database settings",
        DbName => "Name",
        DbDescription => "Description",
        DbDefaultUsername => "Default user name",
        DbBrowserGroup => "Group for entries saved from the browser",
        DbRecycleBinEnabled => "Use the recycle bin",
        DbHistoryMaxItems => "Versions kept per entry",
        DbHistoryMaxSizeMib => "History size per entry (MiB)",
        DbUnlimited => "Unlimited",
        DbCredentials => "Master key",
        DbChangePassword => "Change password",
        DbRemovePassword => "Remove password",
        DbChangeKeyFile => "Change key file",
        DbRemoveKeyFile => "Remove key file",
        DbEncryption => "Encryption",
        DbFormat => "Format",
        DbPasswordSet => "A password is set",
        DbPasswordNone => "No password",
        DbKeyFileSet => "A key file is set",
        DbPasswordPending => "The new password is used after \"Apply\"",
        DbKeyFilePending => "The new key file is used after \"Apply\"",
        DbCredentialsLocked => {
            "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password."
        }
        // Passkeys
        PasskeyListTitle => "Passkeys",
        PasskeyRelyingParty => "Site",
        PasskeyUser => "User",
        PasskeyDelete => "Remove passkey",
        PasskeyNone => "No passkeys",
        PasskeyUnreadable => "Incomplete passkey",
        PasskeyPromptHint => "Enter confirms, Esc cancels",
        PasskeyPromptGroup => "Group",
    }
}

fn what(w: What) -> &'static str {
    match w {
        What::Username => "User name",
        What::Password => "Password",
        What::Totp => "One-time code",
        What::Url => "URL",
        What::Field => "Value",
    }
}

fn leaving_verb(l: Leaving) -> &'static str {
    match l {
        Leaving::Lock => "lock",
        Leaving::Close => "close",
        Leaving::Quit => "quit",
    }
}

/// The name of a text field as the core names it (`EditError::InvalidText`), in English.
fn field_name(field: &str) -> &str {
    match field {
        "Title" => "title",
        "UserName" => "user name",
        "TOTP" => "one-time password",
        other => other,
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

pub(super) fn msg(system: System, msg: &Msg) -> String {
    use Msg::*;
    let mac = system == System::MacOs;
    match msg {
        ChooseDatabase => "Choose the database file.".into(),
        ChooseNewDatabasePath => "Choose where to create the database.".into(),
        NeedCredentials => "Enter a password or choose a key file.".into(),
        WrongCredentials => "The password or key file is wrong.".into(),
        NotKeePass => "This file is not a KeePass database.".into(),
        UnsupportedVersion(format) => {
            format!("The database format ({format}) is not supported. Only KDBX 4 is opened.")
        }
        UnsupportedContent => {
            "The database contains data this version cannot keep intact, so it was not opened."
                .into()
        }
        CorruptDatabase => "The database file is damaged or incomplete.".into(),
        CorruptKeyFile => "The key file is damaged.".into(),
        KeyFileUnreadable(why) => format!("The key file could not be read: {why}"),
        KeyFileMissing => "The key file was not found.".into(),
        KeyFileAccessDenied => {
            "Access to the key file was denied: permissions are missing or the file is in use by another program."
                .into()
        }
        KeyFileWriteFailed(why) => format!("The key file could not be written: {why}"),
        DatabaseUnreadable(why) => format!("The database file could not be read: {why}"),
        DatabaseMissing => "The database file does not exist.".into(),
        PasswordsDiffer => "The two passwords are different.".into(),
        AlreadyExists => "A file already exists at this location.".into(),
        InvalidCrypto(problem) => match problem {
            CryptoProblem::AesRounds => "The number of rounds is out of range.".into(),
            CryptoProblem::Iterations => "The number of iterations is out of range.".into(),
            CryptoProblem::Memory => "The memory size is out of range.".into(),
            CryptoProblem::Parallelism => "The parallelism is out of range.".into(),
            CryptoProblem::Other => "The encryption settings are not valid.".into(),
        },
        InvalidCharacters(field) => {
            format!(
                "The {} contains a character that a KeePass file cannot hold.",
                field_name(field)
            )
        }
        SystemUnlockUnavailable if mac => {
            "Unlocking with Touch ID, Apple Watch or your Mac password is not available.".into()
        }
        SystemUnlockUnavailable => "Unlocking with Windows is not available.".into(),
        BadGroupName => "The name is not valid.".into(),
        HistoryLimitOutOfRange => "The history limit is out of range.".into(),
        KeepOneCredential => "The master key needs a password or a key file.".into(),
        Internal(why) => format!("Unexpected problem: {why}"),

        AutoLockRange => "Enter a number of minutes from 1 to 999.".into(),
        ClipboardRange => "Enter a number of seconds from 5 to 999.".into(),
        ShortcutNeedsModifier if mac => "The shortcut must include ⌘, ⌃ or ⌥.".into(),
        ShortcutNeedsModifier => "The shortcut must include Ctrl, Alt or the Windows key.".into(),
        SettingsNotSaved(why) => format!(
            "The settings could not be saved: {why}. They stay in force until Aegis is closed."
        ),

        Saved => "Database saved.".into(),
        NothingToSave => "There are no changes to save.".into(),
        Reloaded => "The database was read again from the file.".into(),
        ReloadedExternal => {
            "The file was changed by another program: the database was reloaded.".into()
        }
        ReloadFailed(why) => format!(
            "The file was changed by another program but could not be reloaded; the open database is unchanged. {}",
            self::msg(system, why)
        ),
        FileUnchanged => "The file on disk has not changed.".into(),
        Copied(w, seconds) => format!("{} copied, cleared in {seconds} s.", what(*w)),
        Typed(w) => format!("{} typed.", what(*w)),
        ClipboardCleared => "Clipboard cleared.".into(),
        DeliverFailed(why) => format!("It could not be sent: {why}"),
        NoTotp => "This entry has no usable one-time password.".into(),
        MovedToBin => "Moved to the recycle bin.".into(),
        NothingToDeliver => "There is nothing to copy or type.".into(),
        UrlSchemeRefused => "Only http and https addresses are opened.".into(),
        SettingsApplied => "Settings applied.".into(),
        DeletedForGood => "Deleted.".into(),
        Restored => "Restored.".into(),
        BinEmptied(entries, groups) => format!(
            "Recycle bin emptied ({}, {}).",
            plural(*entries, "entry", "entries"),
            plural(*groups, "group", "groups")
        ),
        DatabaseCreated => "Database created.".into(),
        LockedUnsaved => {
            "Locked. Changes that could not be saved were lost.".into()
        }
        Refused(why) => format!("The change was refused: {why}"),
        RootGroupFixed => "The root group cannot be moved or deleted.".into(),
        MoveIntoItself => "A group cannot be moved into itself.".into(),
        NotInRecycleBin => "The item is not in the recycle bin.".into(),
        Gone => "The item no longer exists.".into(),
        Reloading => "Reading the database again…".into(),

        FieldNameEmpty => "The field needs a name.".into(),
        FieldNameDuplicate => "A field with this name already exists.".into(),
        FieldNameStandard => "This is the name of a standard field.".into(),
        FieldNameTotp => "This name belongs to the one-time password, which has its own section."
            .into(),
        TagEmpty => "A tag cannot be empty.".into(),
        TagSeparator => "A tag cannot contain a comma, a semicolon or a tab.".into(),
        ExpiryInvalid => "This date does not exist.".into(),
        IconNotPng => "The icon must be a PNG image.".into(),
        IconTooLarge => "The icon is larger than 256 KB.".into(),
        AttachmentNameEmpty => "The attachment needs a name.".into(),
        AttachmentNameInvalid => "The name cannot contain / or \\ or control characters.".into(),
        AttachmentNameDuplicate => "An attachment with this name already exists.".into(),
        AttachmentTooLarge => "The file is too large to be attached.".into(),
        FileReadFailed(why) => format!("The file could not be read: {why}"),
        FileWriteFailed(why) => format!("The file could not be written: {why}"),
        TotpInvalid(why) => format!("This is not a valid one-time password setup: {why}"),
        TotpNoSecret => "Set the secret first.".into(),
        GeneratorNoClass => "Choose at least one kind of character.".into(),
        GeneratorZeroLength => "The length must be at least 1.".into(),
        GeneratorTooShort => "The length is smaller than the number of kinds of character.".into(),
        GeneratorRandomFailed => "The system could not provide random numbers.".into(),
        EntryGone => "The entry no longer exists.".into(),
        DraftOutdated => "The entry was changed meanwhile.".into(),

        DeleteForeverTitle => "Delete permanently".into(),
        DeleteEntryForeverText(title) => {
            format!("“{title}” will be deleted permanently. This cannot be undone.")
        }
        DeleteGroupForeverText(name, entries) => format!(
            "The group “{name}” and everything in it ({}) will be deleted permanently. This cannot be undone.",
            plural(*entries, "entry", "entries")
        ),
        EmptyBinTitle => "Empty the recycle bin".into(),
        EmptyBinText(entries, groups) => format!(
            "{} and {} will be deleted permanently. This cannot be undone.",
            plural(*entries, "entry", "entries"),
            plural(*groups, "group", "groups")
        ),
        DeleteVersionTitle => "Delete this version".into(),
        DeleteVersionText(date) => {
            format!("The version of {date} will be deleted from the history.")
        }
        RestoreVersionTitle => "Restore this version".into(),
        RestoreVersionText(date, dirty) => {
            let mut text = format!(
                "The entry will go back to the version of {date}. The current state stays in the history."
            );
            if *dirty {
                text.push_str(" The changes in the editor will be lost.");
            }
            text
        }
        ClearHistoryTitle => "Delete all versions".into(),
        ClearHistoryText(count) => format!(
            "{} will be deleted from the history.",
            plural(*count, "version", "versions")
        ),
        DeleteIconTitle => "Delete this icon".into(),
        DeleteIconText(uses) => format!(
            "The icon will be removed from the database and {} will go back to the standard icon.",
            plural(*uses, "item", "items")
        ),
        DiscardDraftTitle => "Discard changes".into(),
        DiscardDraftText => "The entry has changes that are not saved. Discard them?".into(),
        UnsavedTitle => "Unsaved changes".into(),
        UnsavedText(l) => format!(
            "The database has changes that are not saved. Save them before you {}?",
            leaving_verb(*l)
        ),
        FileChangedTitle => "The file was changed".into(),
        FileChangedText(change) => {
            let what = match change {
                DiskChange::Changed => "The database file was changed by another program.",
                DiskChange::Missing => "The database file was deleted or moved.",
                DiskChange::Unreadable => "The database file cannot be checked right now.",
            };
            format!("{what} You also have changes that are not saved. What should happen?")
        }
        ReadOnlyTitle => "The file is read-only".into(),
        ReadOnlyText => {
            "The database file is read-only, so it cannot be saved. Make it writable or save a copy elsewhere."
                .into()
        }
        FileLockedTitle => "The file is in use".into(),
        FileLockedText(tries) => format!(
            "Another program is using the database file (tried {tries} times). Close it and try again."
        ),
        SaveFailedTitle => "The database was not saved".into(),
        SaveFailedText => "The database could not be saved. Your changes are still in memory.".into(),
        OpenFailedTitle => "The database could not be opened".into(),

        ButtonKeepEditing => "Keep editing".into(),
        ButtonDiscard => "Discard".into(),
        ButtonSaveAnd(l) => format!("Save and {}", leaving_verb(*l)),
        ButtonDiscardAnd(l) => format!("Discard and {}", leaving_verb(*l)),
        ButtonOverwrite => "Overwrite the file".into(),
        ButtonReloadDiscard => "Reload and lose my changes".into(),
        ButtonRetry => "Try again".into(),
        ButtonDeleteForever => "Delete".into(),
        ButtonEmpty => "Empty".into(),
        ButtonRestoreVersion => "Restore".into(),

        AboutTagline => "A personal password manager for KeePass databases.".into(),
        UnknownTime => "unknown time".into(),
        TrayOpen => "Open Aegis".into(),
        TrayLock => "Lock".into(),
        TrayQuit => "Quit".into(),
        TrayTooltipNoDatabase => "Aegis — no database".into(),
        TrayTooltipLocked => "Aegis — locked".into(),
        TrayTooltipUnlocked => "Aegis — unlocked".into(),
        AutostartFailed(why) if mac => {
            format!("The \"Open at login\" setting could not be changed: {why}")
        }
        AutostartFailed(why) => {
            format!("The \"Start with Windows\" setting could not be changed: {why}")
        }
        ShortcutInUse if mac => {
            "The global shortcut is already in use by macOS or by another program.".into()
        }
        ShortcutInUse => "The global shortcut is already in use by another program.".into(),
        ShortcutFailed(why) => format!("The global shortcut could not be registered: {why}"),
        TypeNoTarget => {
            "There is no window to type into: the target window is no longer in the foreground."
                .into()
        }
        TypeKeysHeld if mac => {
            "Typing cancelled: release the ⌘, ⌃, ⌥ and ⇧ keys and try again.".into()
        }
        TypeKeysHeld => {
            "Typing cancelled: release the Ctrl, Shift, Alt and Win keys and try again.".into()
        }
        TypePermissionTitle => "Aegis needs your permission to type".into(),
        TypePermissionText => "macOS lets Aegis type into other programs only if you allow it. Open System Settings, press + under the list and choose Aegis: you can limit it to the apps you want. Then type again.".into(),
        ButtonOpenSystemSettings => "Open System Settings".into(),
        TypeTargetElevated if mac => {
            "macOS does not let Aegis type into this window. Allow it in System Settings > Privacy & Security > System & App Protection Override, then try again.".into()
        }
        TypeTargetElevated => "Cannot type into a window that was started as administrator.".into(),
        CustodyNeedsMasterPassword => {
            "To change the master password, the key file or the encryption settings, lock the database and unlock it with the master password."
                .into()
        }
        CustodyKeyFileWarning if mac => {
            "Start already unlocked is on. This database uses a key file: at start it will open without the key file too, for anyone using your Mac account."
                .into()
        }
        CustodyKeyFileWarning => {
            "Start already unlocked is on. This database uses a key file: at start it will open without the key file too, for anyone using your Windows account."
                .into()
        }
        CustodyReloadNeedsPassword => {
            "The database was changed by another program. Enter the master password to open it again."
                .into()
        }
        CustodyNotDeleted(why) => {
            format!("The key kept for the start already unlocked could not be deleted: {why}")
        }
        HelloPrompt if mac => "unlock your database".into(),
        HelloPrompt => "Unlock the Aegis database".into(),
        HelloFailed if mac => {
            "Touch ID, Apple Watch or your Mac password did not confirm. Try again or enter the master password."
                .into()
        }
        HelloFailed => "Windows Hello did not confirm. Try again or enter the master password.".into(),
        HelloUnavailable if mac => {
            "Touch ID, Apple Watch or your Mac password is not available. Enter the master password."
                .into()
        }
        HelloUnavailable => "Windows Hello is not available. Enter the master password.".into(),
        PickOpenDatabaseTitle => "Open database".into(),
        PickNewDatabaseTitle => "Create database".into(),
        PickKeyFileTitle => "Choose the key file".into(),
        PickNewKeyFileTitle => "Save the new key file".into(),
        PickAttachmentTitle => "Add attachment".into(),
        PickSaveAttachmentTitle => "Save attachment".into(),
        PickIconTitle => "Choose an icon".into(),
        FilterDatabase => "KeePass databases (*.kdbx)".into(),
        FilterKeyFile => "Key files (*.keyx, *.key)".into(),
        FilterPng => "PNG images (*.png)".into(),
        FilterAllFiles => "All files (*.*)".into(),
        IconFontMissing if mac => {
            "The icon font of Aegis could not be loaded: some icons may be missing or shown as text. Everything still works."
                .into()
        }
        IconFontMissing => "The icon font \"Segoe Fluent Icons\" is not installed on this computer: some icons may be missing or shown as text. Everything still works.".into(),
        TemporaryCopy => "macOS is running a temporary copy of Aegis, which the browsers cannot find. Quit Aegis, move it to the Applications folder and open it from there.".into(),
        SafariChecking => "Asking Safari…".into(),
        SafariOn => "On. Safari also wants you to allow the websites, one by one or all together: you do it in its settings, or by clicking the Aegis icon in Safari.".into(),
        SafariOff => "Off. Tick Aegis in the list of extensions of Safari's settings, then come back here.".into(),
        SafariUnknown => "Safari does not know it yet. Make sure Aegis is in Applications, then come back here.".into(),
        SafariSettingsNotOpened => "Safari's settings did not open. In Safari choose Safari > Settings > Extensions.".into(),
        PasskeyRemoveTitle => "Remove the passkey".into(),
        PasskeyRemoveText(site, user) => {
            let who = if user.is_empty() {
                site.clone()
            } else {
                format!("{site} ({user})")
            };
            format!(
                "The passkey for {who} will be removed from this entry. The entry itself stays. You will no longer be able to sign in with it, unless you create the passkey again on the site."
            )
        }
        ButtonRemovePasskey => "Remove".into(),
        PasskeyRemoved => "Passkey removed.".into(),
        MoveEntryTitle => "Move entry".into(),
        MoveEntryText(title) => format!("Choose the group “{title}” will be moved to."),
        NoGroupToMoveTo => "There is no other group to move the entry to.".into(),
        DeleteToBinTitle => "Move to the recycle bin".into(),
        DeleteEntryToBinText(title) => {
            format!("“{title}” will be moved to the recycle bin. You can restore it from there.")
        }
        DeleteGroupToBinText(name, entries) => format!(
            "The group “{name}” and everything in it ({}) will be moved to the recycle bin. You can restore it from there.",
            plural(*entries, "entry", "entries")
        ),
        RemoveFieldTitle => "Remove the field".into(),
        RemoveFieldText(name) => {
            format!("The field “{name}” and its value will be removed from this entry.")
        }
        RemoveOtherUrlTitle => "Remove the URL".into(),
        RemoveOtherUrlText(url) => format!("The URL “{url}” will be removed from this entry."),
        RemoveAttachmentTitle => "Remove the attachment".into(),
        RemoveAttachmentText(name) => {
            format!("The attachment “{name}” will be removed from this entry.")
        }
        RemoveTagTitle => "Remove the tag".into(),
        RemoveTagText(tag) => format!("The tag “{tag}” will be removed from this entry."),
        RemoveTotpTitle => "Remove the one-time password".into(),
        RemoveTotpText => {
            "The one-time password of this entry will be removed. Its codes will no longer be generated.".into()
        }
        RemoveMasterPasswordTitle => "Remove the password".into(),
        RemoveMasterPasswordText => {
            "The master password will be removed from the database, which will then open with the key file alone. The change applies when you press Apply.".into()
        }
        RemoveMasterKeyFileTitle => "Remove the key file".into(),
        RemoveMasterKeyFileText => {
            "The key file will be removed from the database, which will then open with the password alone. The change applies when you press Apply.".into()
        }
        TrayReopenFailed if mac => {
            "The database could not be opened again on returning from the menu bar, so it was locked. Enter the master password.".into()
        }
        TrayReopenFailed => {
            "The database could not be opened again after the tray and was locked. Enter the master password.".into()
        }
        StartupTitle => "Aegis could not start".into(),
        Startup(problem) => match problem {
            StartupProblem::BadArguments(why) => {
                format!("The command line is not valid: {why}.\n\nUsage: aegis [--data-dir <folder>]")
            }
            StartupProblem::NoSettingsFolder if mac => {
                "macOS does not say where the settings of the program are kept. Use --data-dir <folder> to choose a folder."
                    .into()
            }
            StartupProblem::NoSettingsFolder => {
                "Windows does not say where the settings of the program are kept. Use --data-dir <folder> to choose a folder."
                    .into()
            }
            StartupProblem::Gui(why) => format!("The window system could not start: {why}"),
            StartupProblem::Service(why) if mac => {
                format!("A macOS service the program needs could not start: {why}")
            }
            StartupProblem::Service(why) => {
                format!("A Windows service the program needs could not start: {why}")
            }
        },
        Browser(msg) => super::browser::en(msg),
        SessionEventsUnavailable if mac => {
            "Aegis does not receive screen-lock and sleep notices from macOS: it will not lock itself in those cases. Locking on inactivity still works."
                .into()
        }
        SessionEventsUnavailable => "Aegis does not receive screen-lock and sleep notices from Windows: it will not lock itself in those cases. Locking on inactivity still works.".into(),
    }
}
