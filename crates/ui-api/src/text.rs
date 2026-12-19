//! Visible text: fixed labels by key, resolved through a catalogue the app supplies.
//!
//! Two kinds of text reach a GUI:
//!
//! - **Fixed labels** (button captions, field names, menu items, placeholders): the GUI names
//!   them with a [`TextKey`] and reads the text from the [`Catalog`] in the state. The app builds
//!   the catalogue for the current language (step 2.5) and sends a new one when the language
//!   changes.
//! - **Dynamic text** (error messages, dialog texts, formatted dates and sizes, notices): the app
//!   sends it already translated and formatted, as plain `String`s inside the state.
//!
//! So a `ui-*` crate holds no visible string of its own: every label is a key, everything else
//! arrives as text. The one exception is text the GUI framework itself requires (Slint's
//! "About Slint" panel, D34), which is the framework's, not Aegis's.

use std::fmt;

/// The interface language (D28).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    /// Italian.
    Italian,
    /// English.
    English,
}

macro_rules! text_keys {
    ($($name:ident = $id:literal,)*) => {
        /// A fixed label of the interface. The text comes from the [`Catalog`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum TextKey {
            $(
                #[doc = concat!("Label `", $id, "`.")]
                $name,
            )*
        }

        impl TextKey {
            /// Every key, in declaration order (`ALL[k.index()] == k`).
            pub const ALL: &'static [TextKey] = &[$(TextKey::$name,)*];

            /// Stable identifier of the key, for the app's catalogue files.
            pub const fn id(self) -> &'static str {
                match self {
                    $(TextKey::$name => $id,)*
                }
            }
        }
    };
}

text_keys! {
    // Common
    Ok = "common.ok",
    Cancel = "common.cancel",
    Close = "common.close",
    Save = "common.save",
    Delete = "common.delete",
    Restore = "common.restore",
    Copy = "common.copy",
    Type = "common.type",
    Reveal = "common.reveal",
    Conceal = "common.conceal",
    Browse = "common.browse",
    Add = "common.add",
    Remove = "common.remove",
    Rename = "common.rename",
    Edit = "common.edit",
    Apply = "common.apply",
    Yes = "common.yes",
    No = "common.no",
    Back = "common.back",
    // Application
    AppName = "app.name",
    AppLock = "app.lock",
    AppSaveDatabase = "app.save_database",
    AppSettings = "app.settings",
    AppDatabaseSettings = "app.database_settings",
    AppAbout = "app.about",
    AppQuit = "app.quit",
    // Unlock screen
    UnlockTitle = "unlock.title",
    UnlockDatabaseFile = "unlock.database_file",
    UnlockPassword = "unlock.password",
    UnlockKeyFile = "unlock.key_file",
    UnlockNoKeyFile = "unlock.no_key_file",
    UnlockSubmit = "unlock.submit",
    UnlockWithSystem = "unlock.with_system",
    UnlockOpenOther = "unlock.open_other",
    UnlockCreateNew = "unlock.create_new",
    UnlockBusy = "unlock.busy",
    // New database
    CreateTitle = "create.title",
    CreateLocation = "create.location",
    CreatePassword = "create.password",
    CreateConfirmPassword = "create.confirm_password",
    CreateKeyFileNone = "create.key_file_none",
    CreateKeyFileExisting = "create.key_file_existing",
    CreateKeyFileGenerate = "create.key_file_generate",
    CreateSubmit = "create.submit",
    CreateBusy = "create.busy",
    // Encryption settings
    CryptoTitle = "crypto.title",
    CryptoCipher = "crypto.cipher",
    CryptoCipherAes256 = "crypto.cipher_aes256",
    CryptoCipherTwofish = "crypto.cipher_twofish",
    CryptoCipherChaCha20 = "crypto.cipher_chacha20",
    CryptoKdf = "crypto.kdf",
    CryptoKdfAes = "crypto.kdf_aes",
    CryptoKdfArgon2d = "crypto.kdf_argon2d",
    CryptoKdfArgon2id = "crypto.kdf_argon2id",
    CryptoAesRounds = "crypto.aes_rounds",
    CryptoIterations = "crypto.iterations",
    CryptoMemoryMib = "crypto.memory_mib",
    CryptoParallelism = "crypto.parallelism",
    CryptoCompression = "crypto.compression",
    CryptoAdvanced = "crypto.advanced",
    // Main window
    MainGroups = "main.groups",
    MainAutomaticWidths = "main.automatic_widths",
    MainEntries = "main.entries",
    MainDetails = "main.details",
    MainSearchPlaceholder = "main.search_placeholder",
    MainClearSearch = "main.clear_search",
    MainNoSelection = "main.no_selection",
    MainNoEntries = "main.no_entries",
    MainNewEntry = "main.new_entry",
    MainEditEntry = "main.edit_entry",
    MainDeleteEntry = "main.delete_entry",
    MainMoveEntry = "main.move_entry",
    MainMoveEntryTo = "main.move_entry_to",
    MainNewGroup = "main.new_group",
    MainRenameGroup = "main.rename_group",
    MainDeleteGroup = "main.delete_group",
    MainEmptyRecycleBin = "main.empty_recycle_bin",
    MainOpenUrl = "main.open_url",
    MainCopyUrl = "main.copy_url",
    MainKeyEnter = "main.key_enter",
    MainKeyDelete = "main.key_delete",
    MainKeyCopyUsername = "main.key_copy_username",
    MainKeyCopyPassword = "main.key_copy_password",
    MainKeyCopyTotp = "main.key_copy_totp",
    MainKeyOpenUrl = "main.key_open_url",
    MainUnsaved = "main.unsaved",
    MainReadOnly = "main.read_only",
    MainExpired = "main.expired",
    // Entry fields
    FieldTitle = "field.title",
    FieldUsername = "field.username",
    FieldPassword = "field.password",
    FieldUrl = "field.url",
    FieldNotes = "field.notes",
    FieldTags = "field.tags",
    FieldExpiry = "field.expiry",
    FieldNeverExpires = "field.never_expires",
    FieldIcon = "field.icon",
    FieldCustomFields = "field.custom_fields",
    FieldOtherUrls = "field.other_urls",
    FieldAttachments = "field.attachments",
    FieldHistory = "field.history",
    FieldTotp = "field.totp",
    FieldCreated = "field.created",
    FieldModified = "field.modified",
    FieldPasskeys = "field.passkeys",
    FieldProtected = "field.protected",
    // Entry editor
    EditorTitleNew = "editor.title_new",
    EditorTitleEdit = "editor.title_edit",
    EditorAddField = "editor.add_field",
    EditorAddUrl = "editor.add_url",
    EditorFieldName = "editor.field_name",
    EditorFieldValue = "editor.field_value",
    EditorAddAttachment = "editor.add_attachment",
    EditorSaveAttachment = "editor.save_attachment",
    EditorReplaceAttachment = "editor.replace_attachment",
    EditorStandardIcons = "editor.standard_icons",
    EditorCustomIcons = "editor.custom_icons",
    EditorAddCustomIcon = "editor.add_custom_icon",
    EditorHistoryView = "editor.history_view",
    EditorHistoryRestore = "editor.history_restore",
    EditorHistoryDelete = "editor.history_delete",
    EditorHistoryClear = "editor.history_clear",
    EditorViewingVersion = "editor.viewing_version",
    // TOTP
    TotpSetUp = "totp.set_up",
    TotpUriOrSecret = "totp.uri_or_secret",
    TotpSecret = "totp.secret",
    TotpAlgorithm = "totp.algorithm",
    TotpDigits = "totp.digits",
    TotpPeriod = "totp.period",
    TotpSteam = "totp.steam",
    TotpRemove = "totp.remove",
    TotpInvalid = "totp.invalid",
    TotpSecondsLeft = "totp.seconds_left",
    TotpShowCode = "totp.show_code",
    // Password generator
    GenTitle = "gen.title",
    GenLength = "gen.length",
    GenLowercase = "gen.lowercase",
    GenUppercase = "gen.uppercase",
    GenDigits = "gen.digits",
    GenSymbols = "gen.symbols",
    GenExcludeAmbiguous = "gen.exclude_ambiguous",
    GenEachClass = "gen.each_class",
    GenRegenerate = "gen.regenerate",
    GenUse = "gen.use",
    GenStrength = "gen.strength",
    StrengthVeryWeak = "strength.very_weak",
    StrengthWeak = "strength.weak",
    StrengthFair = "strength.fair",
    StrengthStrong = "strength.strong",
    StrengthVeryStrong = "strength.very_strong",
    // Quick-search popup
    QuickPlaceholder = "quick.placeholder",
    QuickSuggested = "quick.suggested",
    QuickResults = "quick.results",
    QuickNoResults = "quick.no_results",
    QuickLocked = "quick.locked",
    QuickTypeUsername = "quick.type_username",
    QuickCopyUsername = "quick.copy_username",
    QuickTypePassword = "quick.type_password",
    QuickCopyPassword = "quick.copy_password",
    QuickTypeTotp = "quick.type_totp",
    QuickCopyTotp = "quick.copy_totp",
    // Settings window
    SettingsTitle = "settings.title",
    SettingsStartAtLogin = "settings.start_at_login",
    SettingsStartMinimized = "settings.start_minimized",
    SettingsCloseMinimizes = "settings.close_minimizes",
    SettingsMinimizeToTray = "settings.minimize_to_tray",
    SettingsGlobalShortcut = "settings.global_shortcut",
    SettingsRecordShortcut = "settings.record_shortcut",
    SettingsAutoLockMinutes = "settings.auto_lock_minutes",
    SettingsClipboardClearSeconds = "settings.clipboard_clear_seconds",
    SettingsLanguage = "settings.language",
    SettingsTheme = "settings.theme",
    SettingsSaveAutomatically = "settings.save_automatically",
    SettingsKeyCustody = "settings.key_custody",
    SettingsHelloUnlock = "settings.hello_unlock",
    SettingsSectionStartup = "settings.section_startup",
    SettingsSectionSecurity = "settings.section_security",
    SettingsSectionDatabase = "settings.section_database",
    SettingsSectionAppearance = "settings.section_appearance",
    SettingsSectionBrowsers = "settings.section_browsers",
    SettingsBrowsersEmpty = "settings.browsers_empty",
    SettingsBrowserColName = "settings.browser_col_name",
    SettingsBrowserColVersion = "settings.browser_col_version",
    SettingsBrowserColAdded = "settings.browser_col_added",
    SettingsBrowserRemove = "settings.browser_remove",
    SettingsSafariExtension = "settings.safari_extension",
    SettingsSafariOpen = "settings.safari_open",
    SettingsRecording = "settings.recording",
    SettingsShortcutKeyHint = "settings.shortcut_key_hint",
    SettingsKeyCustodyHint = "settings.key_custody_hint",
    SettingsHelloUnlockHint = "settings.hello_unlock_hint",
    ThemeDark = "theme.dark",
    ThemeLight = "theme.light",
    LanguageItalian = "language.italian",
    LanguageEnglish = "language.english",
    // About screen
    AboutTitle = "about.title",
    AboutVersion = "about.version",
    AboutFramework = "about.framework",
    AboutSlintNotice = "about.slint_notice",
    // Database settings
    DbTitle = "db.title",
    DbName = "db.name",
    DbDescription = "db.description",
    DbDefaultUsername = "db.default_username",
    DbBrowserGroup = "db.browser_group",
    DbRecycleBinEnabled = "db.recycle_bin_enabled",
    DbHistoryMaxItems = "db.history_max_items",
    DbHistoryMaxSizeMib = "db.history_max_size_mib",
    DbUnlimited = "db.unlimited",
    DbCredentials = "db.credentials",
    DbChangePassword = "db.change_password",
    DbRemovePassword = "db.remove_password",
    DbChangeKeyFile = "db.change_key_file",
    DbRemoveKeyFile = "db.remove_key_file",
    DbEncryption = "db.encryption",
    DbFormat = "db.format",
    DbPasswordSet = "db.password_set",
    DbPasswordNone = "db.password_none",
    DbKeyFileSet = "db.key_file_set",
    DbPasswordPending = "db.password_pending",
    DbKeyFilePending = "db.key_file_pending",
    DbCredentialsLocked = "db.credentials_locked",
    // Passkeys (Phase 7)
    PasskeyListTitle = "passkey.list_title",
    PasskeyRelyingParty = "passkey.relying_party",
    PasskeyUser = "passkey.user",
    PasskeyDelete = "passkey.delete",
    PasskeyNone = "passkey.none",
    PasskeyUnreadable = "passkey.unreadable",
    PasskeyPromptHint = "passkey.prompt_hint",
    PasskeyPromptGroup = "passkey.prompt_group",
}

impl TextKey {
    /// Position of the key in [`TextKey::ALL`] and in the catalogue.
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// The text of every [`TextKey`] in one language, built by the app.
///
/// Complete by construction: [`Catalog::build`] asks for every key, so a GUI never meets a
/// missing label.
#[derive(Clone, PartialEq, Eq)]
pub struct Catalog {
    language: Language,
    texts: Box<[Box<str>]>,
}

impl Catalog {
    /// Builds the catalogue by asking `text` for every key, in the order of [`TextKey::ALL`].
    pub fn build(language: Language, mut text: impl FnMut(TextKey) -> String) -> Self {
        let texts = TextKey::ALL
            .iter()
            .map(|&key| text(key).into_boxed_str())
            .collect();
        Self { language, texts }
    }

    /// The language of the texts.
    pub fn language(&self) -> Language {
        self.language
    }

    /// The text of `key`.
    pub fn get(&self, key: TextKey) -> &str {
        &self.texts[key.index()]
    }
}

impl fmt::Debug for Catalog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Catalog")
            .field("language", &self.language)
            .field("keys", &self.texts.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn all_lists_every_key_at_its_index() {
        for (position, key) in TextKey::ALL.iter().enumerate() {
            assert_eq!(key.index(), position, "{key:?}");
        }
    }

    #[test]
    fn ids_are_unique_and_well_formed() {
        let mut seen = HashSet::new();
        for key in TextKey::ALL {
            let id = key.id();
            assert!(seen.insert(id), "duplicate id {id}");
            assert!(id.contains('.'), "{id}");
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_'),
                "{id}"
            );
        }
    }

    #[test]
    fn catalog_returns_the_text_of_each_key() {
        let catalog = Catalog::build(Language::English, |key| format!("<{}>", key.id()));
        assert_eq!(catalog.language(), Language::English);
        for key in TextKey::ALL {
            assert_eq!(catalog.get(*key), format!("<{}>", key.id()));
        }
    }
}
