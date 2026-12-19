//! Actions a GUI sends to the app.
//!
//! Actions say what the user did, never what should happen next: the app decides. A GUI sends
//! an action and draws whatever state comes back; it does not change its own state in
//! anticipation (except for the text being typed into a box, which it already shows).

use crate::{
    AttachmentId, ChoiceId, CivilDateTime, Column, ColumnWidths, Credential, CryptoForm,
    CustomIconId, Delivery, DialogId, EntryId, FieldId, GeneratorOptions, GroupId, IconRef,
    KeyChord, KeyFileChoice, Language, Pane, PasskeyId, QuickCommand, RevealTarget, SecretText,
    Surface, Theme, TotpOwner, TotpParams, UrlId, VersionId, WindowGeometry,
};

/// Everything a GUI can ask of the app.
#[derive(Debug)]
pub enum Action {
    /// Application-wide requests.
    App(AppAction),
    /// Unlock screen.
    Unlock(UnlockAction),
    /// Main window.
    Main(MainAction),
    /// Entry editor.
    Editor(EditorAction),
    /// Quick-search popup.
    QuickSearch(QuickSearchAction),
    /// The passkey confirmation window.
    Passkey(PasskeyAction),
    /// Application settings.
    Settings(SettingsAction),
    /// Database settings.
    DatabaseSettings(DatabaseSettingsAction),
    /// The user answered a dialog.
    Dialog {
        /// The dialog.
        dialog: DialogId,
        /// The choice made.
        choice: ChoiceId,
    },
    /// Show a secret value; it arrives as [`Transient::Reveal`](crate::Transient::Reveal).
    Reveal(RevealTarget),
    /// Mask a revealed value again.
    Conceal(RevealTarget),
    /// Copy or type a value of an entry (detail pane, list context menu).
    Deliver {
        /// The entry.
        entry: EntryId,
        /// Which value.
        credential: Credential,
        /// Copy or type.
        delivery: Delivery,
    },
    /// The GUI shows (`Some`) or stops showing (`None`) a TOTP code: the app sends
    /// [`Transient::TotpCode`](crate::Transient::TotpCode) every second while it is shown.
    WatchTotp(Option<TotpOwner>),
}

/// Application-wide requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    /// The GUI is built and drawing the snapshot it received.
    Ready,
    /// The user did something (key, click, scroll). Used for the inactivity lock (D11); a GUI
    /// sends it at most about once a second.
    Activity,
    /// The main window came back to the foreground (it was activated again after another program
    /// had the focus). The app then checks whether the database file changed on disk (D79/262).
    /// Not a command (D80/269): it does not remove a notice that stays.
    WindowActivated,
    /// The user moved, resized, maximized or restored the main window (D147, D148). Sent when it
    /// has settled, not at every pixel. Not a command, like [`WindowActivated`](Self::WindowActivated).
    WindowPlaced(WindowGeometry),
    /// Lock the database.
    Lock,
    /// Save the database.
    Save,
    /// Open the application settings.
    OpenSettings,
    /// Open the database settings.
    OpenDatabaseSettings,
    /// Open the About screen.
    OpenAbout,
    /// The user pressed the close button of a surface (or Escape where that closes it).
    CloseRequested(Surface),
    /// The user minimized the main window.
    MinimizeRequested,
    /// The user asked to quit (menu).
    Quit,
}

/// Unlock screen and "new database" form.
#[derive(Debug)]
pub enum UnlockAction {
    /// The database path was edited.
    SetDatabasePath(String),
    /// Choose the database with a file picker (the app opens it, step 3.x).
    BrowseDatabase,
    /// The key file path was edited.
    SetKeyFilePath(String),
    /// Choose the key file with a file picker.
    BrowseKeyFile,
    /// Use no key file.
    ClearKeyFile,
    /// Unlock with what was entered.
    Submit {
        /// The typed master password; `None` when the box is empty and not wanted (key file
        /// only).
        password: Option<SecretText>,
    },
    /// Unlock with the operating system (Windows Hello, D11).
    UnlockWithSystem,
    /// Show the "new database" form.
    StartCreate,
    /// Back from the form to the unlock form.
    CancelCreate,
    /// The path of the new database was edited.
    CreateSetPath(String),
    /// Choose the path of the new database with a save picker.
    CreateBrowsePath,
    /// Key file of the new database.
    CreateSetKeyFile(KeyFileChoice),
    /// Choose the key file of the new database with a picker.
    CreateBrowseKeyFile,
    /// Encryption settings of the new database.
    CreateSetCrypto(CryptoForm),
    /// Create the database.
    CreateSubmit {
        /// The password typed.
        password: Option<SecretText>,
        /// The password typed again (the app compares).
        confirmation: Option<SecretText>,
    },
}

/// Main window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MainAction {
    /// The search text changed (sent on every keystroke).
    Search(String),
    /// Clear the search.
    ClearSearch,
    /// Select a group.
    SelectGroup(GroupId),
    /// Expand or collapse a group.
    SetGroupExpanded {
        /// The group.
        group: GroupId,
        /// Expanded.
        expanded: bool,
    },
    /// Select an entry (`None`: clear the selection).
    SelectEntry(Option<EntryId>),
    /// Keyboard focus moved to a pane.
    Focus(Pane),
    /// Show a history version in the detail pane (`None`: back to the current entry).
    ShowVersion(Option<VersionId>),
    /// Open the editor for a new entry in a group.
    NewEntry {
        /// The group.
        group: GroupId,
    },
    /// Open the editor for an entry.
    EditEntry(EntryId),
    /// Delete an entry (to the recycle bin, or for good inside it; the app always asks first,
    /// D123).
    DeleteEntry(EntryId),
    /// Restore an entry from the recycle bin.
    RestoreEntry(EntryId),
    /// Ask where to move an entry: the app opens a [`DialogKind::GroupPicker`] dialog whose
    /// choices are the groups it can go to (never the recycle bin, what is inside it, or the
    /// entry's own group), then moves the entry as [`MainAction::MoveEntry`] does.
    ChooseEntryGroup(EntryId),
    /// Move an entry to another group.
    MoveEntry {
        /// The entry.
        entry: EntryId,
        /// The new group.
        group: GroupId,
    },
    /// Create a group.
    NewGroup {
        /// The parent group.
        parent: GroupId,
        /// The name typed.
        name: String,
    },
    /// Rename a group.
    RenameGroup {
        /// The group.
        group: GroupId,
        /// The new name.
        name: String,
    },
    /// Move a group under another one.
    MoveGroup {
        /// The group.
        group: GroupId,
        /// The new parent.
        parent: GroupId,
    },
    /// Change the icon of a group.
    SetGroupIcon {
        /// The group.
        group: GroupId,
        /// The icon (`None`: default).
        icon: Option<IconRef>,
    },
    /// Delete a group.
    DeleteGroup(GroupId),
    /// Restore a group from the recycle bin.
    RestoreGroup(GroupId),
    /// Empty the recycle bin (the app asks first).
    EmptyRecycleBin,
    /// Open the entry's URL in the default browser.
    OpenUrl(EntryId),
    /// Open one of the entry's other URLs in the default browser (the identifier is the one of
    /// the [`UrlRow`](crate::UrlRow) of the detail pane).
    OpenOtherUrl(EntryId, UrlId),
    /// Save an attachment of the entry in the detail pane to a file (the app opens a save
    /// picker and writes it; the content never crosses to the GUI).
    SaveAttachment(AttachmentId),
    /// Remove the passkey shown in the detail pane (the app asks first). The identifier is the
    /// one of the [`PasskeyRow`](crate::PasskeyRow) of the entry shown.
    DeletePasskey(PasskeyId),
    /// The user dragged a border of the list header: these are the widths now. The app keeps
    /// them (and saves them) from then on instead of fitting the columns to the content.
    SetColumnWidths(ColumnWidths),
    /// The user double-clicked a border of the list header: fit this column to its content.
    FitColumn(Column),
    /// The width in pixels the list has for its three text columns together. Sent at start and
    /// whenever the window changes size. Columns that are fitted to the content (not the user's)
    /// never get wider than this together (D139/913).
    SetColumnSpace(u16),
    /// Go back to automatic widths: the widths the user chose are forgotten, also in the
    /// settings file (D139/916).
    AutomaticColumns,
    /// The user dragged the border of the groups pane (D144): this is the width in pixels now;
    /// the app keeps it within the limits and saves it. `None` (a double click on the border)
    /// goes back to the default width and forgets the saved one.
    SetGroupsWidth(Option<u16>),
}

/// Entry editor. Every change goes to the app's draft.
#[derive(Debug)]
pub enum EditorAction {
    /// Title edited.
    SetTitle(String),
    /// User name edited.
    SetUsername(String),
    /// URL edited.
    SetUrl(String),
    /// Add an empty other URL at the end of the list.
    AddOtherUrl,
    /// The text of an other URL edited.
    SetOtherUrl {
        /// The URL.
        url: UrlId,
        /// The text.
        value: String,
    },
    /// Remove an other URL (the app asks first, D123).
    RemoveOtherUrl(UrlId),
    /// Notes edited.
    SetNotes(String),
    /// Password typed (the whole new value).
    SetPassword(SecretText),
    /// Tags replaced. A list that drops a tag is a removal: the app asks first and applies the
    /// list only when the answer is yes (D123).
    SetTags(Vec<String>),
    /// Expiry set (`None`: never expires).
    SetExpiry(Option<CivilDateTime>),
    /// Icon chosen (`None`: default).
    SetIcon(Option<IconRef>),
    /// Add a custom icon from a PNG file (the app opens a picker).
    AddCustomIcon,
    /// Delete a custom icon from the database (the app asks first).
    DeleteCustomIcon(CustomIconId),
    /// Add a custom field.
    AddField {
        /// Its name.
        name: String,
        /// Protected.
        protected: bool,
    },
    /// Rename a custom field.
    RenameField {
        /// The field.
        field: FieldId,
        /// The new name.
        name: String,
    },
    /// Value of an unprotected custom field edited.
    SetFieldValue {
        /// The field.
        field: FieldId,
        /// The value.
        value: String,
    },
    /// Value of a protected custom field typed (the whole new value).
    SetFieldSecret {
        /// The field.
        field: FieldId,
        /// The value.
        value: SecretText,
    },
    /// Protect or unprotect a custom field.
    SetFieldProtected {
        /// The field.
        field: FieldId,
        /// Protected.
        protected: bool,
    },
    /// Remove a custom field (the app asks first, D123).
    RemoveField(FieldId),
    /// Add an attachment (the app opens a picker).
    AddAttachment,
    /// Save an attachment to a file (the app opens a save picker).
    SaveAttachment(AttachmentId),
    /// Replace the content of an attachment (the app opens a picker).
    ReplaceAttachment(AttachmentId),
    /// Rename an attachment.
    RenameAttachment {
        /// The attachment.
        attachment: AttachmentId,
        /// The new name.
        name: String,
    },
    /// Remove an attachment (the app asks first, D123).
    RemoveAttachment(AttachmentId),
    /// Set the TOTP from an `otpauth://` URI or a base32 secret.
    SetTotpFromText(SecretText),
    /// Set the TOTP from a secret and explicit settings.
    SetTotp {
        /// The base32 secret.
        secret: SecretText,
        /// The settings.
        params: TotpParams,
    },
    /// Change the settings of the TOTP, keeping its secret.
    SetTotpParams(TotpParams),
    /// Remove the TOTP (the app asks first, D123).
    RemoveTotp,
    /// Show a history version (read only) in the editor.
    ViewVersion(VersionId),
    /// Restore a history version as the current entry.
    RestoreVersion(VersionId),
    /// Delete a history version.
    DeleteVersion(VersionId),
    /// Delete every history version.
    ClearHistory,
    /// Delete a passkey (Phase 7).
    DeletePasskey(PasskeyId),
    /// Password generator.
    Generator(GeneratorAction),
    /// Save the draft.
    Save,
    /// Discard the draft (the app asks first if it has changes).
    Cancel,
}

/// Password generator in the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeneratorAction {
    /// Open the generator.
    Open,
    /// Close it without using the password.
    Close,
    /// Options changed (a new password is generated).
    SetOptions(GeneratorOptions),
    /// Generate another password.
    Regenerate,
    /// Use the proposed password as the draft's password (it stays in the app).
    Use,
}

/// The passkey confirmation window (D126).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyAction {
    /// Select the account at this position of the list.
    Select(usize),
    /// For a creation: select the group at this position of
    /// [`PasskeyPrompt::groups`](crate::PasskeyPrompt::groups) (step 6.20, D137).
    SelectGroup(usize),
    /// Confirm: create the passkey (in the selected group), or sign with the selected one.
    Confirm,
    /// Cancel (Escape, the close button, the cancel button).
    Cancel,
}

/// Quick-search popup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuickSearchAction {
    /// The search text changed (sent on every keystroke).
    Query(String),
    /// Select a result.
    Select(EntryId),
    /// Run a bound command on the selected result.
    Run(QuickCommand),
    /// Close the popup (Escape, focus lost).
    Close,
}

/// Application settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsAction {
    /// A setting was changed.
    Set(SettingChange),
    /// Start recording a new global shortcut.
    BeginShortcutCapture,
    /// Stop recording without changing the shortcut.
    CancelShortcutCapture,
    /// Remove an approved browser by its pairing identifier (the app asks for confirmation first).
    RemoveBrowser(String),
    /// Open Safari's settings, where the user turns its extension on.
    OpenSafariSettings,
}

/// One application setting changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingChange {
    /// Start at login.
    StartAtLogin(bool),
    /// Start minimized.
    StartMinimized(bool),
    /// Close button minimizes.
    CloseMinimizes(bool),
    /// Minimize to the tray.
    MinimizeToTray(bool),
    /// Global shortcut (recorded by the GUI).
    GlobalShortcut(KeyChord),
    /// Auto-lock minutes.
    AutoLockMinutes(u32),
    /// Clipboard clearing seconds.
    ClipboardClearSeconds(u32),
    /// Language.
    Language(Language),
    /// Theme.
    Theme(Theme),
    /// Save the database after every change (D60/152).
    SaveAutomatically(bool),
    /// Start already unlocked: keep the key of the database Aegis opens at start, protected by
    /// the Windows account (key custody, D10, D38, D74, D75/242).
    KeyCustody(bool),
    /// Unlock with Windows Hello after a lock (D11, D76/246-247); off forgets the key kept for
    /// it at once.
    HelloUnlock(bool),
}

/// Database settings window.
#[derive(Debug)]
pub enum DatabaseSettingsAction {
    /// Name edited.
    SetName(String),
    /// Description edited.
    SetDescription(String),
    /// Default user name edited.
    SetDefaultUsername(String),
    /// The default group for the entries saved from the browser: its position in
    /// [`DatabaseSettings::browser_groups`](crate::DatabaseSettings::browser_groups).
    SetBrowserGroup(usize),
    /// Recycle bin on or off.
    SetRecycleBinEnabled(bool),
    /// History item limit (`None`: unlimited).
    SetHistoryMaxItems(Option<u32>),
    /// History size limit in MiB (`None`: unlimited).
    SetHistoryMaxSizeMib(Option<u64>),
    /// Encryption settings edited.
    SetCrypto(CryptoForm),
    /// Change the master password.
    ChangePassword {
        /// The new password.
        password: SecretText,
        /// Typed again (the app compares).
        confirmation: SecretText,
    },
    /// Remove the password from the master key (a key file must remain; the app asks first, D123).
    RemovePassword,
    /// Change the key file.
    ChangeKeyFile(KeyFileChoice),
    /// Choose a key file with a picker.
    BrowseKeyFile,
    /// Remove the key file from the master key (a password must remain; the app asks first, D123).
    RemoveKeyFile,
    /// Apply the changes to the open database. The app saves the file right away only when the
    /// master key or the encryption settings changed (D46); the other changes (name,
    /// description, default user name, recycle bin, history limits) only mark the database as
    /// having unsaved changes, to be saved by the usual save (D60/154).
    Apply,
    /// Discard the changes.
    Cancel,
}
