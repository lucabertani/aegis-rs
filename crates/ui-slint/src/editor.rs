//! What the entry editor shows and sends, as plain Rust.
//!
//! Nothing here touches Slint. The editor of the state ([`EntryEditor`]) is turned into the
//! structures the markup draws ([`EditorView`]), and what the user does in the markup
//! ([`Event`]) is turned into the [`Action`]s of the contract, so that every rule of the editor
//! is tested without a window. The GUI decides nothing: the draft is the app's, every change goes
//! to it, and what comes back is what is drawn.
//!
//! # Keys
//!
//! | where             | key                     | what                                              |
//! |-------------------|-------------------------|---------------------------------------------------|
//! | the editor        | `Ctrl+S`                | save the entry                                    |
//! |                   | `Esc`                   | cancel (the app asks first if there are changes)  |
//! |                   | `Ctrl+L`                | lock the database (the app asks about the draft)  |
//! |                   | `Tab`, `Shift+Tab`      | next / previous control (Slint)                   |
//! | title, user name, URL | `Enter`             | save the entry                                    |
//! | tag box           | `Enter`                 | add the tag                                       |
//! | other URL         | `Enter`                 | save the entry                                    |
//! | its "+" / trash   | `Enter`, `Space`        | add one (the keyboard goes to it) / remove it (asks) |
//! | new field's name  | `Enter`                 | add the field                                     |
//! | field name        | `Enter`                 | rename the field                                  |
//! | the icon picker   | arrows, `Home`, `End`   | move over the icons                               |
//! |                   | `Enter`, `Space`        | choose the icon                                   |
//! |                   | `Delete`                | delete the custom icon under the cursor           |
//! |                   | `Esc`                   | close the picker                                  |
//! | the generator     | `Esc`                   | close it (the password box gets the keyboard)     |
//! | attachment name   | `Enter`                 | rename the attachment                             |
//! | a history version | `Enter` on its buttons  | show, restore or delete it (the app asks first)   |
//!
//! Attachments, history and the password generator are drawn here (4.4b). A history version is
//! shown by the app in the detail pane of the main window (its `ViewVersion` does that), which the
//! editor covers: the window draws that pane over the editor while a version is shown. The
//! one-time password (4.5) has its own section: setting it up from an address or a secret, its
//! settings, its secret (masked until shown), its code with a countdown (only after the user asks)
//! and its removal. What this leaves out: passkeys (Phase 7).

use std::time::{SystemTime, UNIX_EPOCH};

use aegis_ui_api::{
    Action, AttachmentId, Catalog, CivilDateTime, CustomIconId, EditorAction, EditorPart,
    EditorTarget, EntryEditor, FieldId, GeneratorAction, GeneratorOptions, IconRef, IconTable,
    RevealTarget, SecretText, Strength, StrengthLevel, TextKey, TotpAlgorithm, TotpOwner,
    TotpParams, TotpStatus, UrlId,
};

use crate::icons;
use crate::nav::{Key, KeyInput};
use crate::views::{self, Revealed, TotpDisplay};

/// How many icons a row of the picker holds.
pub(crate) const PICKER_COLUMNS: usize = 12;

/// How many suggestions the tag box offers at most.
const MAX_SUGGESTIONS: usize = 6;

/// The password or a protected field of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SecretView {
    /// The draft holds a value (shown as a mask until the user reveals it or types over it).
    pub has_value: bool,
    /// The value was changed in this editing session. A secret box that holds text while the app
    /// says it was not changed is out of date (a version was restored), see [`stale_secret`].
    pub changed: bool,
    /// The secret the app revealed on request; `None` while it is masked.
    pub revealed: Option<String>,
}

/// The strength meter of the password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StrengthView {
    /// 0 (very weak) to 4 (very strong).
    pub level: i32,
    pub label: String,
}

/// The icon of the entry in the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IconView {
    pub glyph: char,
    /// The custom image, drawn in place of the glyph when it is available.
    pub custom: Option<CustomIconId>,
    /// The position of the icon in the picker (standard icons first, then the custom ones); -1
    /// when the entry has the default icon.
    pub current: i32,
}

/// A custom field of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowView {
    pub id: FieldId,
    pub name: String,
    /// The value of an unprotected field; for a protected one, the text the app revealed (empty
    /// while it is masked: the box keeps what the user typed, see [`merge_rows`]).
    pub value: String,
    pub protected: bool,
    pub has_value: bool,
    pub changed: bool,
    pub revealed: bool,
    pub error: String,
}

/// One of the other URLs of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UrlView {
    pub id: UrlId,
    pub url: String,
}

/// An attachment of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AttachmentView {
    pub id: AttachmentId,
    pub name: String,
    /// The size, formatted by the app.
    pub size: String,
    pub error: String,
}

/// A history version of the entry, in the order of the state (the oldest first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VersionView {
    pub modified: String,
    pub title: String,
    pub error: String,
}

/// The password generator, as the markup draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratorView {
    pub options: GeneratorOptions,
    /// The accepted lengths.
    pub length_min: i32,
    pub length_max: i32,
    pub strength: Option<StrengthView>,
    /// A password is proposed (shown as a mask until it is revealed).
    pub has_preview: bool,
    /// The password the app revealed on request; `None` while it is masked.
    pub preview: Option<String>,
    /// Why nothing can be proposed with these options; empty when it can.
    pub error: String,
}

/// The messages of the app, by the part of the editor they belong to.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Errors {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub tags: String,
    pub expiry: String,
    pub icon: String,
    /// The one-time password section.
    pub totp: String,
    /// What belongs to no box that is drawn (the editor as a whole, and the parts of later steps).
    pub general: String,
}

/// The one-time password section of the editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TotpSection {
    /// 0: none, 1: configured, 2: a field exists that cannot be used (as the markup numbers them).
    pub state: i32,
    /// 0 SHA-1, 1 SHA-256, 2 SHA-512.
    pub algorithm: i32,
    pub digits: i32,
    pub period: i32,
    pub steam: bool,
    pub digits_min: i32,
    pub digits_max: i32,
    pub period_min: i32,
    pub period_max: i32,
    /// The secret: masked until the app reveals it on request.
    pub secret: SecretView,
    /// The code and its countdown, while the app sends them (the user asked to see them).
    pub code: Option<TotpDisplay>,
}

/// The number the markup uses for an algorithm.
pub(crate) fn algorithm_code(algorithm: TotpAlgorithm) -> i32 {
    match algorithm {
        TotpAlgorithm::Sha1 => 0,
        TotpAlgorithm::Sha256 => 1,
        TotpAlgorithm::Sha512 => 2,
    }
}

fn algorithm_of_code(code: i32) -> Option<TotpAlgorithm> {
    match code {
        0 => Some(TotpAlgorithm::Sha1),
        1 => Some(TotpAlgorithm::Sha256),
        2 => Some(TotpAlgorithm::Sha512),
        _ => None,
    }
}

fn to_i32(value: u64) -> i32 {
    i32::try_from(value).unwrap_or(i32::MAX)
}

fn totp_section(editor: &EntryEditor, revealed: &impl Revealed, catalog: &Catalog) -> TotpSection {
    let totp = &editor.totp;
    let params = totp.params.filter(|_| totp.status != TotpStatus::None);
    let configured = matches!(totp.status, TotpStatus::Configured { .. });
    let secret = if configured {
        revealed.revealed(RevealTarget::EditorTotpSecret)
    } else {
        None
    };
    TotpSection {
        state: match totp.status {
            TotpStatus::None => 0,
            TotpStatus::Configured { .. } => 1,
            TotpStatus::Invalid => 2,
        },
        algorithm: params.map_or(0, |p| algorithm_code(p.algorithm)),
        digits: params.map_or(6, |p| i32::from(p.digits)),
        period: params.map_or(30, |p| i32::try_from(p.period).unwrap_or(30)),
        steam: params.is_some_and(|p| p.steam),
        digits_min: to_i32(totp.digits.min),
        digits_max: to_i32(totp.digits.max),
        period_min: to_i32(totp.period.min),
        period_max: to_i32(totp.period.max),
        secret: SecretView {
            has_value: totp.secret.has_value,
            changed: totp.secret.changed,
            revealed: secret.map(str::to_owned),
        },
        code: if configured {
            revealed
                .totp(TotpOwner::Editor)
                .map(|shown| views::totp_display(shown, catalog))
        } else {
            None
        },
    }
}

/// The editor of a state, as the markup draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EditorView {
    pub is_new: bool,
    /// The group of the entry; the name of the database when the group has no path.
    pub place: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub other_urls: Vec<UrlView>,
    pub notes: String,
    pub password: SecretView,
    pub strength: Option<StrengthView>,
    pub tags: Vec<String>,
    /// Year, month, day, hour, minute; `None`: the entry does not expire.
    pub expiry: Option<[i32; 5]>,
    pub icon: IconView,
    pub fields: Vec<RowView>,
    pub attachments: Vec<AttachmentView>,
    pub history: Vec<VersionView>,
    pub totp: TotpSection,
    pub generator: Option<GeneratorView>,
    pub errors: Errors,
}

fn join(message: &mut String, text: &str) {
    if !message.is_empty() {
        message.push(' ');
    }
    message.push_str(text);
}

/// The editor to draw. `database` is the name of the database, shown when the group has no path;
/// `revealed` holds the secrets the app sent on request.
pub(crate) fn editor_view(
    editor: &EntryEditor,
    database: &str,
    table: &IconTable,
    revealed: &impl Revealed,
    catalog: &Catalog,
) -> EditorView {
    let mut errors = Errors::default();
    let mut attachments: Vec<AttachmentView> = editor
        .attachments
        .iter()
        .map(|attachment| AttachmentView {
            id: attachment.id,
            name: attachment.name.clone(),
            size: attachment.size_text.clone(),
            error: String::new(),
        })
        .collect();
    let mut history: Vec<VersionView> = editor
        .history
        .iter()
        .map(|version| VersionView {
            modified: version.modified.clone(),
            title: version.title.clone(),
            error: String::new(),
        })
        .collect();
    let mut fields: Vec<RowView> = editor
        .fields
        .iter()
        .map(|field| {
            let shown = if field.protected {
                revealed.revealed(RevealTarget::EditorField(field.id))
            } else {
                None
            };
            RowView {
                id: field.id,
                name: field.name.clone(),
                value: if field.protected {
                    shown.unwrap_or_default().to_owned()
                } else {
                    field.value.clone().unwrap_or_default()
                },
                protected: field.protected,
                has_value: if field.protected {
                    field.secret.has_value
                } else {
                    false
                },
                changed: field.protected && field.secret.changed,
                revealed: shown.is_some(),
                error: String::new(),
            }
        })
        .collect();
    for error in &editor.errors {
        let slot = match error.part {
            EditorPart::Title => &mut errors.title,
            EditorPart::Username => &mut errors.username,
            EditorPart::Password => &mut errors.password,
            EditorPart::Url => &mut errors.url,
            EditorPart::Notes => &mut errors.notes,
            EditorPart::Tags => &mut errors.tags,
            EditorPart::Expiry => &mut errors.expiry,
            EditorPart::Icon => &mut errors.icon,
            EditorPart::Field(id) => match fields.iter_mut().find(|row| row.id == id) {
                Some(row) => &mut row.error,
                None => &mut errors.general,
            },
            EditorPart::Attachment(id) => match attachments.iter_mut().find(|row| row.id == id) {
                Some(row) => &mut row.error,
                None => &mut errors.general,
            },
            EditorPart::Version(id) => {
                match editor.history.iter().position(|version| version.id == id) {
                    Some(at) => &mut history[at].error,
                    None => &mut errors.general,
                }
            }
            EditorPart::Totp => &mut errors.totp,
            // about the editor as a whole
            EditorPart::General => &mut errors.general,
        };
        join(slot, &error.message);
    }
    let password_shown = revealed.revealed(RevealTarget::EditorPassword);
    let place = if editor.group_path.is_empty() {
        database.to_owned()
    } else {
        editor.group_path.clone()
    };
    EditorView {
        is_new: matches!(editor.target, EditorTarget::New { .. }),
        place,
        title: editor.title.clone(),
        username: editor.username.clone(),
        url: editor.url.clone(),
        other_urls: editor
            .other_urls
            .iter()
            .map(|row| UrlView {
                id: row.id,
                url: row.url.clone(),
            })
            .collect(),
        notes: editor.notes.clone(),
        password: SecretView {
            has_value: editor.password.has_value,
            changed: editor.password.changed,
            revealed: password_shown.map(str::to_owned),
        },
        strength: editor
            .password_strength
            .map(|strength| strength_view(strength, catalog)),
        tags: editor.tags.clone(),
        expiry: editor.expiry.map(expiry_parts),
        icon: icon_view(editor.icon, table),
        fields,
        attachments,
        history,
        totp: totp_section(editor, revealed, catalog),
        generator: editor.generator.as_ref().map(|panel| GeneratorView {
            options: panel.options,
            length_min: i32::try_from(panel.length.min).unwrap_or(i32::MAX),
            length_max: i32::try_from(panel.length.max).unwrap_or(i32::MAX),
            strength: panel
                .strength
                .map(|strength| strength_view(strength, catalog)),
            has_preview: panel.has_preview,
            preview: revealed
                .revealed(RevealTarget::GeneratorPreview)
                .map(str::to_owned),
            error: panel.error.clone().unwrap_or_default(),
        }),
        errors,
    }
}

fn strength_view(strength: Strength, catalog: &Catalog) -> StrengthView {
    StrengthView {
        level: strength_code(strength.level),
        label: catalog.get(strength_key(strength.level)).to_owned(),
    }
}

fn strength_code(level: StrengthLevel) -> i32 {
    match level {
        StrengthLevel::VeryWeak => 0,
        StrengthLevel::Weak => 1,
        StrengthLevel::Fair => 2,
        StrengthLevel::Strong => 3,
        StrengthLevel::VeryStrong => 4,
    }
}

fn strength_key(level: StrengthLevel) -> TextKey {
    match level {
        StrengthLevel::VeryWeak => TextKey::StrengthVeryWeak,
        StrengthLevel::Weak => TextKey::StrengthWeak,
        StrengthLevel::Fair => TextKey::StrengthFair,
        StrengthLevel::Strong => TextKey::StrengthStrong,
        StrengthLevel::VeryStrong => TextKey::StrengthVeryStrong,
    }
}

/// The icon of the editor and its place in the picker.
fn icon_view(icon: Option<IconRef>, table: &IconTable) -> IconView {
    let current = match icon {
        Some(IconRef::Standard(number)) if usize::from(number) < icons::STANDARD_ICON_COUNT => {
            i32::from(number)
        }
        Some(IconRef::Custom(id)) => table
            .icons
            .iter()
            .position(|custom| custom.id == id)
            .and_then(|at| i32::try_from(icons::STANDARD_ICON_COUNT + at).ok())
            .unwrap_or(-1),
        Some(IconRef::Standard(_)) | None => -1,
    };
    IconView {
        glyph: views::entry_glyph(icon),
        custom: views::custom_of(icon),
        current,
    }
}

// ---- the dates ---------------------------------------------------------------------------------

/// The date and time of an expiry as the five numbers the boxes hold.
pub(crate) fn expiry_parts(at: CivilDateTime) -> [i32; 5] {
    [
        at.year,
        i32::from(at.month),
        i32::from(at.day),
        i32::from(at.hour),
        i32::from(at.minute),
    ]
}

fn days_in_month(year: i32, month: i32) -> i32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

/// The five numbers of the boxes as a date and time the app accepts: each one is brought within
/// its limits, and the day within the month (31 February becomes 28 or 29 February).
pub(crate) fn expiry_from_parts(parts: [i32; 5]) -> CivilDateTime {
    let year = parts[0].clamp(1, 9999);
    let month = parts[1].clamp(1, 12);
    let day = parts[2].clamp(1, days_in_month(year, month));
    let narrow = |value: i32, max: i32| u8::try_from(value.clamp(0, max)).unwrap_or(0);
    CivilDateTime {
        year,
        month: narrow(month, 12),
        day: narrow(day, 31),
        hour: narrow(parts[3], 23),
        minute: narrow(parts[4], 59),
    }
}

/// The date and time of a Unix time (UTC) as year, month, day, hour, minute.
fn civil_from_unix(seconds: u64) -> [i32; 5] {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let rest = seconds % 86_400;
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    [
        i32::try_from(year).unwrap_or(1970),
        i32::try_from(month).unwrap_or(1),
        i32::try_from(day).unwrap_or(1),
        i32::try_from(rest / 3600).unwrap_or(0),
        i32::try_from(rest % 3600 / 60).unwrap_or(0),
    ]
}

/// The date the boxes start with when the user turns "expires" on: this moment, a year on. The
/// contract carries no clock and no time zone, so this is the UTC time of the computer.
pub(crate) fn default_expiry() -> [i32; 5] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    default_expiry_at(now)
}

fn default_expiry_at(unix_seconds: u64) -> [i32; 5] {
    let mut parts = civil_from_unix(unix_seconds);
    parts[0] = (parts[0] + 1).min(9999);
    let day = parts[2].min(days_in_month(parts[0], parts[1]));
    parts[2] = day;
    parts
}

// ---- tags --------------------------------------------------------------------------------------

/// The tags of the database that start like what is typed and are not on the entry yet.
pub(crate) fn tag_suggestions(editor: &EntryEditor, typed: &str) -> Vec<String> {
    let typed = typed.trim().to_lowercase();
    if typed.is_empty() {
        return Vec::new();
    }
    editor
        .known_tags
        .iter()
        .filter(|tag| tag.to_lowercase().starts_with(&typed) && !editor.tags.contains(tag))
        .take(MAX_SUGGESTIONS)
        .cloned()
        .collect()
}

// ---- what the user does ------------------------------------------------------------------------

/// What the user did in the editor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Event<'a> {
    Title(&'a str),
    Username(&'a str),
    Url(&'a str),
    /// The "+" of the other URLs: a new empty one at the end.
    AddOtherUrl,
    /// The text of the other URL at this position edited.
    OtherUrl(usize, &'a str),
    /// The trash button of the other URL at this position.
    RemoveOtherUrl(usize),
    Notes(&'a str),
    /// The whole new password typed.
    Password(&'a str),
    TogglePassword,
    /// A tag typed in the tag box and accepted.
    AddTag(&'a str),
    /// The tag at this position was removed.
    RemoveTag(usize),
    /// A suggestion was chosen.
    AddSuggestedTag(&'a str),
    /// "Expires" or one of the five numbers changed.
    Expiry {
        enabled: bool,
        parts: [i32; 5],
    },
    /// An icon of the picker was chosen (standard icons first, then the custom ones).
    PickIcon(usize),
    AddCustomIcon,
    /// The custom icon at this position of the picker's custom part.
    DeleteCustomIcon(usize),
    AddField {
        name: &'a str,
        protected: bool,
    },
    RenameField(usize, &'a str),
    FieldValue(usize, &'a str),
    /// The whole new value of a protected field typed.
    FieldSecret(usize, &'a str),
    FieldProtected(usize, bool),
    ToggleField(usize),
    RemoveField(usize),
    AddAttachment,
    /// The attachment at this position (they are by position, like the rows of the fields).
    SaveAttachment(usize),
    ReplaceAttachment(usize),
    RenameAttachment(usize, &'a str),
    RemoveAttachment(usize),
    /// The history version at this position, oldest first as in the state.
    ViewVersion(usize),
    RestoreVersion(usize),
    DeleteVersion(usize),
    ClearHistory,
    /// The address or secret typed in the one-time password box and accepted.
    TotpSetUp(&'a str),
    /// Show or mask the secret of the one-time password.
    TotpToggleSecret,
    /// Show the one-time code with its countdown, or stop showing it (D58/141).
    TotpToggleCode,
    /// The algorithm chosen (the markup's number, see [`algorithm_code`]).
    TotpAlgorithm(i32),
    TotpDigits(i32),
    TotpPeriod(i32),
    TotpSteam(bool),
    TotpRemove,
    /// The button next to the password: opens the generator, or closes it.
    GeneratorToggle,
    GeneratorClose,
    /// The length box of the generator.
    GeneratorLength(i32),
    GeneratorOption(GeneratorOption, bool),
    GeneratorRegenerate,
    /// Use the proposed password as the password of the entry.
    GeneratorUse,
    /// Show or hide the proposed password.
    GeneratorTogglePreview,
    Save,
    Cancel,
}

/// A box of the generator that is checked or not, as the markup numbers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GeneratorOption {
    Lowercase,
    Uppercase,
    Digits,
    Symbols,
    ExcludeAmbiguous,
    RequireEachClass,
}

impl GeneratorOption {
    pub(crate) fn from_code(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Lowercase),
            1 => Some(Self::Uppercase),
            2 => Some(Self::Digits),
            3 => Some(Self::Symbols),
            4 => Some(Self::ExcludeAmbiguous),
            5 => Some(Self::RequireEachClass),
            _ => None,
        }
    }

    fn set(self, options: &mut GeneratorOptions, on: bool) {
        match self {
            Self::Lowercase => options.lowercase = on,
            Self::Uppercase => options.uppercase = on,
            Self::Digits => options.digits = on,
            Self::Symbols => options.symbols = on,
            Self::ExcludeAmbiguous => options.exclude_ambiguous = on,
            Self::RequireEachClass => options.require_each_class = on,
        }
    }
}

fn editor_action(action: EditorAction) -> Action {
    Action::Editor(action)
}

fn reveal_or_conceal(revealed: &impl Revealed, target: RevealTarget) -> Action {
    if revealed.revealed(target).is_some() {
        Action::Conceal(target)
    } else {
        Action::Reveal(target)
    }
}

/// The actions for what the user did. Several or none: a tag that is empty or already there asks
/// nothing, and a position that is not in the state (a row removed meanwhile) asks nothing.
pub(crate) fn actions(
    editor: &EntryEditor,
    table: &IconTable,
    revealed: &impl Revealed,
    event: Event<'_>,
) -> Vec<Action> {
    let field = |at: usize| editor.fields.get(at);
    let attachment = |at: usize| editor.attachments.get(at);
    let version = |at: usize| editor.history.get(at);
    let one = |action: EditorAction| vec![editor_action(action)];
    match event {
        Event::Title(text) => one(EditorAction::SetTitle(text.to_owned())),
        Event::Username(text) => one(EditorAction::SetUsername(text.to_owned())),
        Event::Url(text) => one(EditorAction::SetUrl(text.to_owned())),
        Event::AddOtherUrl => one(EditorAction::AddOtherUrl),
        Event::OtherUrl(at, text) => match editor.other_urls.get(at) {
            Some(row) if row.url != text => one(EditorAction::SetOtherUrl {
                url: row.id,
                value: text.to_owned(),
            }),
            _ => Vec::new(),
        },
        Event::RemoveOtherUrl(at) => match editor.other_urls.get(at) {
            Some(row) => one(EditorAction::RemoveOtherUrl(row.id)),
            None => Vec::new(),
        },
        Event::Notes(text) => one(EditorAction::SetNotes(text.to_owned())),
        Event::Password(text) => one(EditorAction::SetPassword(SecretText::copy_of(text))),
        Event::TogglePassword => {
            vec![reveal_or_conceal(revealed, RevealTarget::EditorPassword)]
        }
        Event::AddTag(text) | Event::AddSuggestedTag(text) => {
            let tag = text.trim();
            if tag.is_empty() || editor.tags.iter().any(|known| known == tag) {
                return Vec::new();
            }
            let mut tags = editor.tags.clone();
            tags.push(tag.to_owned());
            one(EditorAction::SetTags(tags))
        }
        Event::RemoveTag(at) => {
            if at >= editor.tags.len() {
                return Vec::new();
            }
            let mut tags = editor.tags.clone();
            tags.remove(at);
            one(EditorAction::SetTags(tags))
        }
        Event::Expiry { enabled, parts } => {
            if enabled {
                one(EditorAction::SetExpiry(Some(expiry_from_parts(parts))))
            } else {
                one(EditorAction::SetExpiry(None))
            }
        }
        Event::PickIcon(at) => match icon_at(table, at) {
            Some(icon) => one(EditorAction::SetIcon(Some(icon))),
            None => Vec::new(),
        },
        Event::AddCustomIcon => one(EditorAction::AddCustomIcon),
        Event::DeleteCustomIcon(at) => match table.icons.get(at) {
            Some(icon) => one(EditorAction::DeleteCustomIcon(icon.id)),
            None => Vec::new(),
        },
        Event::AddField { name, protected } => {
            let name = name.trim();
            if name.is_empty() {
                return Vec::new();
            }
            one(EditorAction::AddField {
                name: name.to_owned(),
                protected,
            })
        }
        Event::RenameField(at, name) => match field(at) {
            // a name left as it was asks nothing (the box also reports when it loses the focus)
            Some(field) if field.name != name && !name.trim().is_empty() => {
                one(EditorAction::RenameField {
                    field: field.id,
                    name: name.trim().to_owned(),
                })
            }
            _ => Vec::new(),
        },
        Event::FieldValue(at, value) => match field(at) {
            Some(field) if !field.protected => one(EditorAction::SetFieldValue {
                field: field.id,
                value: value.to_owned(),
            }),
            _ => Vec::new(),
        },
        Event::FieldSecret(at, value) => match field(at) {
            Some(field) if field.protected => one(EditorAction::SetFieldSecret {
                field: field.id,
                value: SecretText::copy_of(value),
            }),
            _ => Vec::new(),
        },
        Event::FieldProtected(at, protected) => match field(at) {
            Some(field) => one(EditorAction::SetFieldProtected {
                field: field.id,
                protected,
            }),
            None => Vec::new(),
        },
        Event::ToggleField(at) => match field(at) {
            Some(field) if field.protected => vec![reveal_or_conceal(
                revealed,
                RevealTarget::EditorField(field.id),
            )],
            _ => Vec::new(),
        },
        Event::RemoveField(at) => match field(at) {
            Some(field) => one(EditorAction::RemoveField(field.id)),
            None => Vec::new(),
        },
        Event::AddAttachment => one(EditorAction::AddAttachment),
        Event::SaveAttachment(at) => match attachment(at) {
            Some(row) => one(EditorAction::SaveAttachment(row.id)),
            None => Vec::new(),
        },
        Event::ReplaceAttachment(at) => match attachment(at) {
            Some(row) => one(EditorAction::ReplaceAttachment(row.id)),
            None => Vec::new(),
        },
        Event::RenameAttachment(at, name) => match attachment(at) {
            // a name left as it was asks nothing (the box also reports when it loses the focus)
            Some(row) if row.name != name && !name.trim().is_empty() => {
                one(EditorAction::RenameAttachment {
                    attachment: row.id,
                    name: name.trim().to_owned(),
                })
            }
            _ => Vec::new(),
        },
        Event::RemoveAttachment(at) => match attachment(at) {
            Some(row) => one(EditorAction::RemoveAttachment(row.id)),
            None => Vec::new(),
        },
        Event::ViewVersion(at) => match version(at) {
            Some(row) => one(EditorAction::ViewVersion(row.id)),
            None => Vec::new(),
        },
        Event::RestoreVersion(at) => match version(at) {
            Some(row) => one(EditorAction::RestoreVersion(row.id)),
            None => Vec::new(),
        },
        Event::DeleteVersion(at) => match version(at) {
            Some(row) => one(EditorAction::DeleteVersion(row.id)),
            None => Vec::new(),
        },
        Event::TotpSetUp(text) => {
            let text = text.trim();
            if text.is_empty() {
                return Vec::new();
            }
            one(EditorAction::SetTotpFromText(SecretText::copy_of(text)))
        }
        Event::TotpToggleSecret => {
            if !matches!(editor.totp.status, TotpStatus::Configured { .. }) {
                return Vec::new();
            }
            vec![reveal_or_conceal(revealed, RevealTarget::EditorTotpSecret)]
        }
        Event::TotpToggleCode => {
            if !matches!(editor.totp.status, TotpStatus::Configured { .. }) {
                return Vec::new();
            }
            let watching = if revealed.totp(TotpOwner::Editor).is_some() {
                None
            } else {
                Some(TotpOwner::Editor)
            };
            vec![Action::WatchTotp(watching)]
        }
        Event::TotpAlgorithm(code) => totp_params(editor, |params| {
            if let Some(algorithm) = algorithm_of_code(code) {
                params.algorithm = algorithm;
            }
        }),
        Event::TotpDigits(digits) => totp_params(editor, |params| {
            let bounds = editor.totp.digits;
            let digits = bounds.clamp(u64::try_from(digits).unwrap_or(0));
            params.digits = u8::try_from(digits).unwrap_or(params.digits);
        }),
        Event::TotpPeriod(period) => totp_params(editor, |params| {
            let bounds = editor.totp.period;
            let period = bounds.clamp(u64::try_from(period).unwrap_or(0));
            params.period = u32::try_from(period).unwrap_or(params.period);
        }),
        Event::TotpSteam(steam) => totp_params(editor, |params| params.steam = steam),
        Event::TotpRemove => {
            let mut actions = vec![editor_action(EditorAction::RemoveTotp)];
            // what the box showed of the secret goes with it
            if revealed.revealed(RevealTarget::EditorTotpSecret).is_some() {
                actions.push(Action::Conceal(RevealTarget::EditorTotpSecret));
            }
            actions
        }
        Event::ClearHistory if editor.history.is_empty() => Vec::new(),
        Event::ClearHistory => one(EditorAction::ClearHistory),
        Event::GeneratorToggle => one(EditorAction::Generator(if editor.generator.is_some() {
            GeneratorAction::Close
        } else {
            GeneratorAction::Open
        })),
        Event::GeneratorClose => one(EditorAction::Generator(GeneratorAction::Close)),
        Event::GeneratorLength(length) => match editor.generator.as_ref() {
            Some(panel) => {
                let bounds = panel.length;
                let length = u32::try_from(bounds.clamp(u64::try_from(length).unwrap_or(0)))
                    .unwrap_or(panel.options.length);
                // the box also reports a length it was only given: no new password for that
                if length == panel.options.length {
                    return Vec::new();
                }
                let mut options = panel.options;
                options.length = length;
                one(EditorAction::Generator(GeneratorAction::SetOptions(
                    options,
                )))
            }
            None => Vec::new(),
        },
        Event::GeneratorOption(option, on) => match editor.generator.as_ref() {
            Some(panel) => {
                let mut options = panel.options;
                option.set(&mut options, on);
                if options == panel.options {
                    return Vec::new();
                }
                one(EditorAction::Generator(GeneratorAction::SetOptions(
                    options,
                )))
            }
            None => Vec::new(),
        },
        Event::GeneratorRegenerate if editor.generator.is_some() => {
            one(EditorAction::Generator(GeneratorAction::Regenerate))
        }
        Event::GeneratorUse => match editor.generator.as_ref() {
            Some(panel) if panel.has_preview => {
                let mut actions =
                    vec![editor_action(EditorAction::Generator(GeneratorAction::Use))];
                // the password the box shows (typed or revealed) is not the entry's any more
                if revealed.revealed(RevealTarget::EditorPassword).is_some() {
                    actions.push(Action::Conceal(RevealTarget::EditorPassword));
                }
                actions
            }
            _ => Vec::new(),
        },
        Event::GeneratorTogglePreview => match editor.generator.as_ref() {
            Some(panel) if panel.has_preview => {
                vec![reveal_or_conceal(revealed, RevealTarget::GeneratorPreview)]
            }
            _ => Vec::new(),
        },
        Event::GeneratorRegenerate => Vec::new(),
        Event::Save => one(EditorAction::Save),
        Event::Cancel => one(EditorAction::Cancel),
    }
}

/// The action that changes the settings of a configured one-time password, or none when the
/// change leaves them as they are (a box also reports a value it was only given).
fn totp_params(editor: &EntryEditor, change: impl FnOnce(&mut TotpParams)) -> Vec<Action> {
    let Some(old) = editor.totp.params else {
        return Vec::new();
    };
    if !matches!(editor.totp.status, TotpStatus::Configured { .. }) {
        return Vec::new();
    }
    let mut params = old;
    change(&mut params);
    if params == old {
        return Vec::new();
    }
    vec![editor_action(EditorAction::SetTotpParams(params))]
}

/// The icon at a position of the picker.
fn icon_at(table: &IconTable, at: usize) -> Option<IconRef> {
    if at < icons::STANDARD_ICON_COUNT {
        u8::try_from(at).ok().map(IconRef::Standard)
    } else {
        table
            .icons
            .get(at - icons::STANDARD_ICON_COUNT)
            .map(|icon| IconRef::Custom(icon.id))
    }
}

/// What a key means in the editor (the keys no box takes itself reach this).
pub(crate) fn on_key(input: KeyInput) -> Vec<Action> {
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
        (Key::Char('s'), true) => vec![editor_action(EditorAction::Save)],
        (Key::Char('l'), true) => vec![Action::App(aegis_ui_api::AppAction::Lock)],
        (Key::Escape, false) => vec![editor_action(EditorAction::Cancel)],
        _ => Vec::new(),
    }
}

// ---- the icon picker ---------------------------------------------------------------------------

/// Where an arrow key takes the cursor of the picker. The picker shows the 69 standard icons in
/// rows of [`PICKER_COLUMNS`], then the custom ones in rows of the same width; `cursor` counts
/// them in that order. `None`: the key is not a movement, or the cursor stays where it is.
pub(crate) fn picker_move(key: Key, cursor: usize, custom: usize) -> Option<usize> {
    let standard = icons::STANDARD_ICON_COUNT;
    let total = standard + custom;
    let last_standard_row = (standard - 1) / PICKER_COLUMNS;
    let target = match key {
        Key::Left => cursor.saturating_sub(1),
        Key::Right => (cursor + 1).min(total - 1),
        Key::Home => 0,
        Key::End => total - 1,
        Key::Down if cursor < standard => {
            let (row, column) = (cursor / PICKER_COLUMNS, cursor % PICKER_COLUMNS);
            if cursor + PICKER_COLUMNS < standard {
                cursor + PICKER_COLUMNS
            } else if row < last_standard_row {
                // the row below is shorter and has no icon in this column
                standard - 1
            } else if custom > 0 {
                standard + column.min(custom - 1)
            } else {
                cursor
            }
        }
        Key::Down => {
            let at = cursor - standard;
            if at + PICKER_COLUMNS < custom {
                cursor + PICKER_COLUMNS
            } else if at / PICKER_COLUMNS < (custom - 1) / PICKER_COLUMNS {
                total - 1
            } else {
                cursor
            }
        }
        Key::Up if cursor < standard => cursor.saturating_sub(PICKER_COLUMNS),
        Key::Up => {
            let at = cursor - standard;
            if at >= PICKER_COLUMNS {
                cursor - PICKER_COLUMNS
            } else {
                // from the first row of the custom icons to the last row of the standard ones
                (last_standard_row * PICKER_COLUMNS
                    + at.min(standard - 1 - last_standard_row * PICKER_COLUMNS))
                .min(standard - 1)
            }
        }
        Key::PageUp => cursor.saturating_sub(PICKER_COLUMNS * 3),
        Key::PageDown => (cursor + PICKER_COLUMNS * 3).min(total - 1),
        _ => return None,
    };
    (target != cursor).then_some(target)
}

// ---- the boxes ---------------------------------------------------------------------------------

/// A text box of the editor that can hold the keyboard, as the markup numbers them
/// (`field-focus`): while the user types in one, the app's copy of its text is not written over
/// it (the copy may be a keystroke behind).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EditBox {
    Title,
    Username,
    Url,
    Notes,
    Password,
    TagInput,
    FieldName(FieldId),
    FieldValue(FieldId),
    /// One of the five boxes of the expiry date (the number is the markup's code, 8 to 12).
    Expiry(u8),
    AttachmentName(AttachmentId),
    GeneratorLength,
    /// The digits and the period of the one-time password.
    TotpDigits,
    TotpPeriod,
    /// The box of an other URL.
    OtherUrl(UrlId),
}

impl EditBox {
    /// The box of a code of the markup; `index` is the position of the row for the boxes of a
    /// custom field, of an attachment or of an other URL, and `ids`, `attachments` and `urls` the
    /// fields, the attachments and the other URLs in the order of the rows.
    pub(crate) fn from_code(
        code: i32,
        index: i32,
        ids: &[FieldId],
        attachments: &[AttachmentId],
        urls: &[UrlId],
    ) -> Option<Self> {
        let at = usize::try_from(index).ok();
        let row = || at.and_then(|at| ids.get(at)).copied();
        match code {
            0 => Some(Self::Title),
            1 => Some(Self::Username),
            2 => Some(Self::Url),
            3 => Some(Self::Notes),
            4 => Some(Self::Password),
            5 => Some(Self::TagInput),
            6 => row().map(Self::FieldName),
            7 => row().map(Self::FieldValue),
            8..=12 => u8::try_from(code).ok().map(Self::Expiry),
            13 => at
                .and_then(|at| attachments.get(at))
                .copied()
                .map(Self::AttachmentName),
            14 => Some(Self::GeneratorLength),
            15 => Some(Self::TotpDigits),
            16 => Some(Self::TotpPeriod),
            17 => at.and_then(|at| urls.get(at)).copied().map(Self::OtherUrl),
            _ => None,
        }
    }
}

/// The text a plain box must take from the app, if any: nothing when it already shows it, and
/// nothing while the user types in it (unless the editor was just opened).
pub(crate) fn text_to_write(shown: &str, app: &str, typing: bool, fresh: bool) -> Option<String> {
    if shown == app || (typing && !fresh) {
        None
    } else {
        Some(app.to_owned())
    }
}

/// The text a box of a secret must take: what the user typed is the box's own and is never
/// overwritten by the app, except when the secret is revealed (the box takes the revealed text) or
/// concealed again (the box is emptied, and the mask shows).
pub(crate) fn secret_to_write(was_revealed: bool, now: Option<&str>) -> Option<String> {
    match (was_revealed, now) {
        (false, Some(text)) => Some(text.to_owned()),
        (true, None) => Some(String::new()),
        _ => None,
    }
}

/// True when a secret box holds text the app does not know of: the app says the secret was not
/// changed in this editing session, the box is not showing a revealed value and the user is not
/// typing in it. It happens when a history version is restored over the draft: the box must not
/// keep what was typed before.
pub(crate) fn stale_secret(changed: bool, revealed: bool, typing: bool) -> bool {
    !changed && !revealed && !typing
}

/// What a row of custom fields holds in the markup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RowState {
    pub id: FieldId,
    pub name: String,
    pub value: String,
    pub protected: bool,
    pub has_value: bool,
    pub revealed: bool,
    pub error: String,
}

/// The rows to put in the markup: the new ones from the state, with the text the user is typing
/// kept. Rows are matched by field, not by position, so removing a row in the middle does not
/// move a typed secret to its neighbour.
pub(crate) fn merge_rows(
    old: &[RowState],
    new: Vec<RowView>,
    typing: Option<EditBox>,
) -> Vec<RowState> {
    new.into_iter()
        .map(|row| {
            let before = old.iter().find(|candidate| candidate.id == row.id);
            let name = match (before, typing) {
                (Some(before), Some(EditBox::FieldName(id))) if id == row.id => before.name.clone(),
                _ => row.name.clone(),
            };
            let value = match before {
                Some(before) if !row.protected && !before.protected => {
                    if typing == Some(EditBox::FieldValue(row.id)) {
                        before.value.clone()
                    } else {
                        row.value.clone()
                    }
                }
                // a field that has just been protected: what it showed is not a secret's text
                Some(before) if row.protected && before.protected => {
                    let now = row.revealed.then_some(row.value.as_str());
                    let typing_here = typing == Some(EditBox::FieldValue(row.id));
                    match secret_to_write(before.revealed, now) {
                        Some(text) => text,
                        None if stale_secret(row.changed, row.revealed, typing_here) => {
                            String::new()
                        }
                        None => before.value.clone(),
                    }
                }
                _ => row.value.clone(),
            };
            RowState {
                id: row.id,
                name,
                value,
                protected: row.protected,
                has_value: row.has_value,
                revealed: row.revealed,
                error: row.error,
            }
        })
        .collect()
}

/// The other URLs to put in the markup: the new ones from the state, with the text the user is
/// typing kept (matched by URL, like the rows of the fields).
pub(crate) fn merge_urls(
    old: &[UrlView],
    new: Vec<UrlView>,
    typing: Option<EditBox>,
) -> Vec<UrlView> {
    new.into_iter()
        .map(|mut row| {
            if typing == Some(EditBox::OtherUrl(row.id))
                && let Some(before) = old.iter().find(|candidate| candidate.id == row.id)
            {
                row.url.clone_from(&before.url);
            }
            row
        })
        .collect()
}

/// The attachments to put in the markup: the new ones from the state, with the name the user is
/// typing kept (matched by attachment, like the rows of the fields).
pub(crate) fn merge_attachments(
    old: &[AttachmentView],
    new: Vec<AttachmentView>,
    typing: Option<EditBox>,
) -> Vec<AttachmentView> {
    new.into_iter()
        .map(|mut row| {
            if typing == Some(EditBox::AttachmentName(row.id))
                && let Some(before) = old.iter().find(|candidate| candidate.id == row.id)
            {
                row.name.clone_from(&before.name);
            }
            row
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{
        Bounds, CustomIcon, EditorField, FieldError, Language, SecretState, Strength, TotpEditor,
        TotpStatus, UrlRow,
    };

    use super::*;

    struct NoReveals;

    impl Revealed for NoReveals {
        fn revealed(&self, _: RevealTarget) -> Option<&str> {
            None
        }
    }

    struct Shown(Vec<(RevealTarget, &'static str)>);

    impl Revealed for Shown {
        fn revealed(&self, target: RevealTarget) -> Option<&str> {
            self.0
                .iter()
                .find(|(shown, _)| *shown == target)
                .map(|(_, text)| *text)
        }
    }

    fn catalog() -> Catalog {
        Catalog::build(Language::English, |key| format!("<{}>", key.id()))
    }

    fn icon_id(n: u8) -> CustomIconId {
        CustomIconId::from_bytes([n; 16])
    }

    pub(crate) fn table(count: u8) -> IconTable {
        IconTable {
            icons: (1..=count)
                .map(|n| CustomIcon {
                    id: icon_id(n),
                    png: Arc::from(&b"\x89PNG"[..]),
                })
                .collect(),
        }
    }

    /// An editor on an existing entry with two custom fields (one protected) and two tags.
    pub(crate) fn editor() -> EntryEditor {
        EntryEditor {
            target: EditorTarget::Existing(aegis_ui_api::EntryId::from_bytes([1; 16])),
            group_path: "Mail/Work".to_owned(),
            title: "Bank".to_owned(),
            username: "me".to_owned(),
            url: "https://bank.example".to_owned(),
            other_urls: vec![
                UrlRow {
                    id: UrlId::new(20),
                    url: "https://bank.example/pro".to_owned(),
                },
                UrlRow {
                    id: UrlId::new(21),
                    url: "https://bank.example/old".to_owned(),
                },
            ],
            notes: "n".to_owned(),
            password: SecretState {
                has_value: true,
                changed: false,
            },
            password_strength: None,
            tags: vec!["a".to_owned(), "b".to_owned()],
            known_tags: Arc::from(vec![
                "a".to_owned(),
                "b".to_owned(),
                "bank".to_owned(),
                "Banking".to_owned(),
                "work".to_owned(),
            ]),
            expiry: None,
            icon: None,
            fields: vec![
                EditorField {
                    id: FieldId::new(10),
                    name: "PIN".to_owned(),
                    protected: true,
                    value: None,
                    secret: SecretState {
                        has_value: true,
                        changed: false,
                    },
                },
                EditorField {
                    id: FieldId::new(11),
                    name: "Customer".to_owned(),
                    protected: false,
                    value: Some("42".to_owned()),
                    secret: SecretState::default(),
                },
            ],
            attachments: Vec::new(),
            history: Vec::new(),
            totp: TotpEditor {
                status: TotpStatus::None,
                params: None,
                secret: SecretState::default(),
                digits: Bounds { min: 6, max: 8 },
                period: Bounds { min: 1, max: 100 },
            },
            passkeys: Vec::new(),
            generator: None,
            errors: Vec::new(),
            dirty: false,
        }
    }

    fn view_of(editor: &EntryEditor, revealed: &impl Revealed) -> EditorView {
        editor_view(editor, "Database", &table(2), revealed, &catalog())
    }

    fn only(actions: Vec<Action>) -> Action {
        assert_eq!(actions.len(), 1, "{actions:?}");
        actions.into_iter().next().expect("one action")
    }

    fn only_editor(actions: Vec<Action>) -> EditorAction {
        match only(actions) {
            Action::Editor(action) => action,
            other => panic!("not an editor action: {other:?}"),
        }
    }

    fn send(editor: &EntryEditor, event: Event<'_>) -> Vec<Action> {
        actions(editor, &table(2), &NoReveals, event)
    }

    // ---- what is drawn ---------------------------------------------------------------------------

    #[test]
    fn the_view_follows_the_state() {
        let mut state = editor();
        let view = view_of(&state, &NoReveals);
        assert!(!view.is_new);
        assert_eq!(view.place, "Mail/Work");
        assert_eq!(
            (view.title.as_str(), view.url.as_str()),
            ("Bank", "https://bank.example")
        );
        assert_eq!(view.tags, ["a", "b"]);
        assert_eq!(view.expiry, None);
        state.target = EditorTarget::New {
            group: aegis_ui_api::GroupId::from_bytes([2; 16]),
        };
        state.expiry = Some(CivilDateTime {
            year: 2031,
            month: 7,
            day: 9,
            hour: 18,
            minute: 5,
        });
        let view = view_of(&state, &NoReveals);
        assert!(view.is_new);
        assert_eq!(view.expiry, Some([2031, 7, 9, 18, 5]));
    }

    #[test]
    fn a_group_with_no_path_shows_the_database() {
        let mut state = editor();
        state.group_path.clear();
        assert_eq!(view_of(&state, &NoReveals).place, "Database");
    }

    #[test]
    fn secrets_are_masked_until_the_app_sends_them() {
        let state = editor();
        let view = view_of(&state, &NoReveals);
        assert_eq!(
            view.password,
            SecretView {
                has_value: true,
                changed: false,
                revealed: None
            }
        );
        let pin = &view.fields[0];
        assert!(pin.protected && pin.has_value && !pin.revealed);
        assert_eq!(pin.value, "", "the masked text is never made up");
        // a plain field shows its value
        let plain = &view.fields[1];
        assert_eq!(
            (plain.value.as_str(), plain.protected, plain.has_value),
            ("42", false, false)
        );

        let shown = Shown(vec![
            (RevealTarget::EditorPassword, "hunter2"),
            (RevealTarget::EditorField(FieldId::new(10)), "1234"),
        ]);
        let view = view_of(&state, &shown);
        assert_eq!(view.password.revealed.as_deref(), Some("hunter2"));
        assert!(view.fields[0].revealed);
        assert_eq!(view.fields[0].value, "1234");
        // the secret of another field is not this field's
        let other = Shown(vec![(RevealTarget::EditorField(FieldId::new(99)), "x")]);
        assert!(!view_of(&state, &other).fields[0].revealed);
    }

    #[test]
    fn the_strength_has_a_level_and_a_label() {
        let mut state = editor();
        state.password_strength = Some(Strength {
            level: StrengthLevel::Strong,
            entropy_bits: 80,
        });
        let view = view_of(&state, &NoReveals);
        let strength = view.strength.expect("strength");
        assert_eq!(strength.level, 3);
        assert_eq!(strength.label, "<strength.strong>");
        for (level, code) in [
            (StrengthLevel::VeryWeak, 0),
            (StrengthLevel::Weak, 1),
            (StrengthLevel::Fair, 2),
            (StrengthLevel::VeryStrong, 4),
        ] {
            assert_eq!(strength_code(level), code);
        }
    }

    #[test]
    fn the_icon_has_a_place_in_the_picker() {
        let mut state = editor();
        assert_eq!(view_of(&state, &NoReveals).icon.current, -1);
        state.icon = Some(IconRef::Standard(7));
        let view = view_of(&state, &NoReveals);
        assert_eq!(view.icon.current, 7);
        assert_eq!(view.icon.custom, None);
        state.icon = Some(IconRef::Custom(icon_id(2)));
        let view = view_of(&state, &NoReveals);
        assert_eq!(view.icon.current, 70, "after the 69 standard icons");
        assert_eq!(view.icon.custom, Some(icon_id(2)));
        // an icon the table does not have, and a number no file defines
        state.icon = Some(IconRef::Custom(icon_id(9)));
        assert_eq!(view_of(&state, &NoReveals).icon.current, -1);
        state.icon = Some(IconRef::Standard(200));
        assert_eq!(view_of(&state, &NoReveals).icon.current, -1);
    }

    #[test]
    fn messages_go_to_the_part_they_belong_to() {
        let mut state = editor();
        state.errors = vec![
            FieldError {
                part: EditorPart::Title,
                message: "no title".to_owned(),
            },
            FieldError {
                part: EditorPart::Title,
                message: "too long".to_owned(),
            },
            FieldError {
                part: EditorPart::Field(FieldId::new(11)),
                message: "duplicate".to_owned(),
            },
            FieldError {
                part: EditorPart::Field(FieldId::new(77)),
                message: "gone".to_owned(),
            },
            FieldError {
                part: EditorPart::Totp,
                message: "totp".to_owned(),
            },
            FieldError {
                part: EditorPart::General,
                message: "general".to_owned(),
            },
            FieldError {
                part: EditorPart::Expiry,
                message: "date".to_owned(),
            },
        ];
        let view = view_of(&state, &NoReveals);
        assert_eq!(view.errors.title, "no title too long");
        assert_eq!(view.fields[1].error, "duplicate");
        assert_eq!(view.fields[0].error, "");
        assert_eq!(view.errors.expiry, "date");
        // what belongs to no row is not lost
        assert_eq!(view.errors.general, "gone general");
        assert_eq!(view.errors.totp, "totp");
    }

    // ---- what the user does ----------------------------------------------------------------------

    #[test]
    fn plain_boxes_send_their_text() {
        let state = editor();
        let text = |event| match only_editor(send(&state, event)) {
            EditorAction::SetTitle(t)
            | EditorAction::SetUsername(t)
            | EditorAction::SetUrl(t)
            | EditorAction::SetNotes(t) => t,
            other => panic!("{other:?}"),
        };
        assert_eq!(text(Event::Title("a")), "a");
        assert_eq!(text(Event::Username("b")), "b");
        assert_eq!(text(Event::Url("c")), "c");
        assert_eq!(text(Event::Notes("d\ne")), "d\ne");
    }

    #[test]
    fn a_typed_password_replaces_the_old_one() {
        let state = editor();
        match only_editor(send(&state, Event::Password("new pw"))) {
            EditorAction::SetPassword(secret) => assert_eq!(secret.as_str(), "new pw"),
            other => panic!("{other:?}"),
        }
        // the debug text of the action never shows it
        let shown = format!("{:?}", send(&state, Event::Password("new pw")));
        assert!(!shown.contains("new pw"), "{shown}");
        match only_editor(send(&state, Event::FieldSecret(0, "9999"))) {
            EditorAction::SetFieldSecret { field, value } => {
                assert_eq!(field, FieldId::new(10));
                assert_eq!(value.as_str(), "9999");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn showing_the_password_asks_for_it_and_hiding_conceals_it() {
        let state = editor();
        assert!(matches!(
            only(send(&state, Event::TogglePassword)),
            Action::Reveal(RevealTarget::EditorPassword)
        ));
        let shown = Shown(vec![(RevealTarget::EditorPassword, "x")]);
        let again = actions(&state, &table(0), &shown, Event::TogglePassword);
        assert!(matches!(
            only(again),
            Action::Conceal(RevealTarget::EditorPassword)
        ));
        // a field: protected ones only
        assert!(matches!(
            only(send(&state, Event::ToggleField(0))),
            Action::Reveal(RevealTarget::EditorField(id)) if id == FieldId::new(10)
        ));
        assert!(send(&state, Event::ToggleField(1)).is_empty());
        assert!(send(&state, Event::ToggleField(5)).is_empty());
    }

    #[test]
    fn tags_are_added_trimmed_and_once() {
        let state = editor();
        match only_editor(send(&state, Event::AddTag("  new  "))) {
            EditorAction::SetTags(tags) => assert_eq!(tags, ["a", "b", "new"]),
            other => panic!("{other:?}"),
        }
        assert!(send(&state, Event::AddTag("   ")).is_empty());
        assert!(send(&state, Event::AddTag("a")).is_empty());
        match only_editor(send(&state, Event::AddSuggestedTag("bank"))) {
            EditorAction::SetTags(tags) => assert_eq!(tags, ["a", "b", "bank"]),
            other => panic!("{other:?}"),
        }
        match only_editor(send(&state, Event::RemoveTag(0))) {
            EditorAction::SetTags(tags) => assert_eq!(tags, ["b"]),
            other => panic!("{other:?}"),
        }
        assert!(send(&state, Event::RemoveTag(2)).is_empty());
    }

    #[test]
    fn suggestions_are_the_known_tags_that_start_like_the_text() {
        let state = editor();
        assert_eq!(tag_suggestions(&state, "ba"), ["bank", "Banking"]);
        assert_eq!(tag_suggestions(&state, " WO "), ["work"]);
        // not what the entry has, not for an empty box
        assert!(tag_suggestions(&state, "a").is_empty());
        assert!(tag_suggestions(&state, "").is_empty());
        let mut many = editor();
        many.known_tags = Arc::from((0..20).map(|n| format!("tag{n}")).collect::<Vec<_>>());
        assert_eq!(tag_suggestions(&many, "tag").len(), MAX_SUGGESTIONS);
    }

    #[test]
    fn the_expiry_is_off_or_a_date_the_app_accepts() {
        let state = editor();
        assert!(matches!(
            only_editor(send(
                &state,
                Event::Expiry {
                    enabled: false,
                    parts: [2030, 1, 1, 0, 0]
                }
            )),
            EditorAction::SetExpiry(None)
        ));
        // 31 February becomes the last day of February, and every number is kept in range
        let on = |parts| match only_editor(send(
            &state,
            Event::Expiry {
                enabled: true,
                parts,
            },
        )) {
            EditorAction::SetExpiry(Some(at)) => at,
            other => panic!("{other:?}"),
        };
        let at = on([2025, 2, 31, 12, 30]);
        assert_eq!((at.year, at.month, at.day), (2025, 2, 28));
        assert!(at.is_valid());
        assert_eq!(on([2024, 2, 31, 0, 0]).day, 29);
        let wild = on([0, 13, 0, 99, -4]);
        assert!(wild.is_valid(), "{wild:?}");
        assert_eq!(
            (wild.year, wild.month, wild.day, wild.hour, wild.minute),
            (1, 12, 1, 23, 0)
        );
        assert_eq!(on([20_000, 4, 31, 0, 99]).year, 9999);
        assert_eq!(on([2026, 4, 31, 0, 99]).day, 30);
    }

    #[test]
    fn the_default_expiry_is_a_year_from_now() {
        // 2023-11-14 22:13:20 UTC
        assert_eq!(default_expiry_at(1_700_000_000), [2024, 11, 14, 22, 13]);
        assert_eq!(default_expiry_at(0), [1971, 1, 1, 0, 0]);
        // 2024-02-29 12:00:00 UTC: a year later there is no 29 February
        assert_eq!(default_expiry_at(1_709_208_000), [2025, 2, 28, 12, 0]);
        assert!(
            CivilDateTime {
                year: default_expiry()[0],
                month: 1,
                day: 1,
                hour: 0,
                minute: 0
            }
            .is_valid()
        );
        assert_eq!(civil_from_unix(951_782_400), [2000, 2, 29, 0, 0]);
    }

    #[test]
    fn icons_are_chosen_by_their_place_in_the_picker() {
        let state = editor();
        assert!(matches!(
            only_editor(send(&state, Event::PickIcon(0))),
            EditorAction::SetIcon(Some(IconRef::Standard(0)))
        ));
        assert!(matches!(
            only_editor(send(&state, Event::PickIcon(68))),
            EditorAction::SetIcon(Some(IconRef::Standard(68)))
        ));
        assert!(matches!(
            only_editor(send(&state, Event::PickIcon(69))),
            EditorAction::SetIcon(Some(IconRef::Custom(id))) if id == icon_id(1)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::PickIcon(70))),
            EditorAction::SetIcon(Some(IconRef::Custom(id))) if id == icon_id(2)
        ));
        assert!(send(&state, Event::PickIcon(71)).is_empty());
        assert!(matches!(
            only_editor(send(&state, Event::DeleteCustomIcon(1))),
            EditorAction::DeleteCustomIcon(id) if id == icon_id(2)
        ));
        assert!(send(&state, Event::DeleteCustomIcon(2)).is_empty());
        assert!(matches!(
            only_editor(send(&state, Event::AddCustomIcon)),
            EditorAction::AddCustomIcon
        ));
    }

    #[test]
    fn custom_fields_are_added_renamed_changed_and_removed_by_their_row() {
        let state = editor();
        match only_editor(send(
            &state,
            Event::AddField {
                name: " Account ",
                protected: true,
            },
        )) {
            EditorAction::AddField { name, protected } => {
                assert_eq!(name, "Account");
                assert!(protected);
            }
            other => panic!("{other:?}"),
        }
        assert!(
            send(
                &state,
                Event::AddField {
                    name: "  ",
                    protected: false
                }
            )
            .is_empty()
        );
        match only_editor(send(&state, Event::RenameField(1, "Client"))) {
            EditorAction::RenameField { field, name } => {
                assert_eq!(field, FieldId::new(11));
                assert_eq!(name, "Client");
            }
            other => panic!("{other:?}"),
        }
        // the same name, an empty one, a row that is not there: nothing to ask
        assert!(send(&state, Event::RenameField(1, "Customer")).is_empty());
        assert!(send(&state, Event::RenameField(1, "  ")).is_empty());
        assert!(send(&state, Event::RenameField(4, "x")).is_empty());
        // a value goes to the call of its kind
        assert!(matches!(
            only_editor(send(&state, Event::FieldValue(1, "43"))),
            EditorAction::SetFieldValue { field, value } if field == FieldId::new(11) && value == "43"
        ));
        assert!(send(&state, Event::FieldValue(0, "43")).is_empty());
        assert!(send(&state, Event::FieldSecret(1, "43")).is_empty());
        assert!(matches!(
            only_editor(send(&state, Event::FieldProtected(1, true))),
            EditorAction::SetFieldProtected { field, protected: true } if field == FieldId::new(11)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::RemoveField(0))),
            EditorAction::RemoveField(field) if field == FieldId::new(10)
        ));
        assert!(send(&state, Event::RemoveField(2)).is_empty());
    }

    #[test]
    fn the_other_urls_send_their_own_actions() {
        let state = editor();
        assert!(matches!(
            only_editor(send(&state, Event::AddOtherUrl)),
            EditorAction::AddOtherUrl
        ));
        assert!(matches!(
            only_editor(send(&state, Event::OtherUrl(1, "https://x.example"))),
            EditorAction::SetOtherUrl { url, value }
                if url == UrlId::new(21) && value == "https://x.example"
        ));
        // text left as it was asks nothing, and neither does a row that is not there
        assert!(send(&state, Event::OtherUrl(0, "https://bank.example/pro")).is_empty());
        assert!(send(&state, Event::OtherUrl(2, "x")).is_empty());
        assert!(matches!(
            only_editor(send(&state, Event::RemoveOtherUrl(0))),
            EditorAction::RemoveOtherUrl(url) if url == UrlId::new(20)
        ));
        assert!(send(&state, Event::RemoveOtherUrl(2)).is_empty());
    }

    #[test]
    fn the_other_urls_are_drawn_in_order_and_keep_what_is_typed() {
        let state = editor();
        let table = table(0);
        let shown = editor_view(&state, "Fixture", &table, &NoReveals, &catalog());
        let urls: Vec<&str> = shown.other_urls.iter().map(|u| u.url.as_str()).collect();
        assert_eq!(
            urls,
            ["https://bank.example/pro", "https://bank.example/old"]
        );
        let view = |text: &str| UrlView {
            id: UrlId::new(20),
            url: text.to_owned(),
        };
        let old = vec![view("https://typ")];
        let new = vec![view("https://t")];
        assert_eq!(merge_urls(&old, new.clone(), None)[0].url, "https://t");
        assert_eq!(
            merge_urls(&old, new.clone(), Some(EditBox::OtherUrl(UrlId::new(20))))[0].url,
            "https://typ"
        );
        assert_eq!(
            merge_urls(&old, new, Some(EditBox::OtherUrl(UrlId::new(21))))[0].url,
            "https://t"
        );
    }

    #[test]
    fn save_and_cancel_are_the_apps_to_decide() {
        let state = editor();
        assert!(matches!(
            only_editor(send(&state, Event::Save)),
            EditorAction::Save
        ));
        assert!(matches!(
            only_editor(send(&state, Event::Cancel)),
            EditorAction::Cancel
        ));
    }

    // ---- keys ----------------------------------------------------------------------------------

    fn input(key: Key, ctrl: bool, shift: bool, alt: bool) -> KeyInput {
        KeyInput {
            key,
            ctrl,
            shift,
            alt,
        }
    }

    #[test]
    fn ctrl_s_saves_escape_cancels_ctrl_l_locks() {
        assert!(matches!(
            only_editor(on_key(input(Key::Char('s'), true, false, false))),
            EditorAction::Save
        ));
        assert!(matches!(
            only_editor(on_key(input(Key::Escape, false, false, false))),
            EditorAction::Cancel
        ));
        assert!(matches!(
            only(on_key(input(Key::Char('l'), true, false, false))),
            Action::App(aegis_ui_api::AppAction::Lock)
        ));
        // anything else is not the editor's
        assert!(on_key(input(Key::Char('s'), false, false, false)).is_empty());
        assert!(on_key(input(Key::Escape, true, false, false)).is_empty());
        assert!(on_key(input(Key::Char('s'), true, true, false)).is_empty());
        assert!(on_key(input(Key::Char('s'), true, false, true)).is_empty());
        assert!(on_key(input(Key::Enter, false, false, false)).is_empty());
        assert!(on_key(input(Key::Char('f'), true, false, false)).is_empty());
    }

    // ---- the picker ------------------------------------------------------------------------------

    #[test]
    fn the_picker_cursor_moves_along_rows_and_columns() {
        let standard = icons::STANDARD_ICON_COUNT;
        assert_eq!(standard, 69);
        let go = |key, at, custom| picker_move(key, at, custom);
        assert_eq!(go(Key::Right, 0, 0), Some(1));
        assert_eq!(go(Key::Left, 5, 0), Some(4));
        assert_eq!(go(Key::Left, 0, 0), None, "stays at the start");
        assert_eq!(go(Key::Right, 68, 0), None, "stays at the end");
        assert_eq!(go(Key::Right, 68, 2), Some(69), "on to the custom icons");
        assert_eq!(go(Key::Down, 3, 0), Some(15));
        assert_eq!(go(Key::Up, 15, 0), Some(3));
        assert_eq!(go(Key::Up, 3, 0), Some(0), "the top row goes to its start");
        assert_eq!(go(Key::Home, 40, 0), Some(0));
        assert_eq!(go(Key::End, 3, 0), Some(68));
        assert_eq!(go(Key::End, 3, 4), Some(72));
        // down from the row above the short last row, in a column it has no icon in
        assert_eq!(go(Key::Down, 57, 0), Some(68));
        assert_eq!(go(Key::Down, 52, 0), Some(64));
        // from the last standard row to the custom icons, keeping the column when it can
        assert_eq!(go(Key::Down, 62, 3), Some(69 + 2));
        assert_eq!(go(Key::Down, 62, 1), Some(69));
        assert_eq!(go(Key::Down, 62, 0), None);
        // and back up
        assert_eq!(go(Key::Up, 69, 3), Some(60));
        assert_eq!(go(Key::Up, 69 + 2, 3), Some(62));
        assert_eq!(go(Key::Up, 69 + 20, 30), Some(69 + 8));
        // two rows of custom icons
        assert_eq!(go(Key::Down, 69 + 3, 15), Some(69 + 14));
        assert_eq!(
            go(Key::Down, 69 + 11, 15),
            Some(69 + 14),
            "the short row ends at its last icon"
        );
        assert_eq!(go(Key::Down, 69 + 14, 15), None);
        assert_eq!(go(Key::PageDown, 0, 0), Some(36));
        assert_eq!(go(Key::PageUp, 40, 0), Some(4));
        assert_eq!(go(Key::Char('x'), 3, 0), None);
    }

    // ---- the boxes ---------------------------------------------------------------------------------

    #[test]
    fn boxes_have_numbers() {
        let ids = [FieldId::new(10), FieldId::new(11)];
        let attachments = [AttachmentId::new(5)];
        let urls = [UrlId::new(20), UrlId::new(21)];
        let of = |code, index| EditBox::from_code(code, index, &ids, &attachments, &urls);
        assert_eq!(
            of(13, 0),
            Some(EditBox::AttachmentName(AttachmentId::new(5)))
        );
        assert_eq!(of(13, 1), None, "a row that is not there");
        assert_eq!(of(14, 0), Some(EditBox::GeneratorLength));
        assert_eq!(of(0, 0), Some(EditBox::Title));
        assert_eq!(of(3, 0), Some(EditBox::Notes));
        assert_eq!(of(4, 0), Some(EditBox::Password));
        assert_eq!(of(5, 0), Some(EditBox::TagInput));
        assert_eq!(of(6, 1), Some(EditBox::FieldName(FieldId::new(11))));
        assert_eq!(of(7, 0), Some(EditBox::FieldValue(FieldId::new(10))));
        assert_eq!(of(7, 2), None, "a row that is not there");
        assert_eq!(of(7, -1), None);
        assert_eq!(of(9, 0), Some(EditBox::Expiry(9)));
        assert_eq!(of(15, 0), Some(EditBox::TotpDigits));
        assert_eq!(of(16, 0), Some(EditBox::TotpPeriod));
        assert_eq!(of(17, 1), Some(EditBox::OtherUrl(UrlId::new(21))));
        assert_eq!(of(17, 2), None, "a row that is not there");
        assert_eq!(of(18, 0), None);
        assert_eq!(of(-1, 0), None);
    }

    #[test]
    fn a_box_keeps_what_the_user_is_typing() {
        // the same text: nothing to do
        assert_eq!(text_to_write("a", "a", false, false), None);
        // another text while the user does not type there: the app's wins
        assert_eq!(text_to_write("a", "b", false, false).as_deref(), Some("b"));
        // while the user types, the app's copy may be a keystroke behind
        assert_eq!(text_to_write("ab", "a", true, false), None);
        // a new editor takes the app's text whatever the box held
        assert_eq!(text_to_write("ab", "a", true, true).as_deref(), Some("a"));
    }

    #[test]
    fn a_secret_box_is_the_users_except_when_revealed_or_concealed() {
        // revealed now, not before: the box takes the text
        assert_eq!(secret_to_write(false, Some("pw")).as_deref(), Some("pw"));
        // concealed again: the box is emptied
        assert_eq!(secret_to_write(true, None).as_deref(), Some(""));
        // otherwise what is in the box stays, typed or revealed
        assert_eq!(secret_to_write(false, None), None);
        assert_eq!(secret_to_write(true, Some("pw")), None);
    }

    fn row(id: u64, name: &str, value: &str, protected: bool, revealed: bool) -> RowView {
        RowView {
            id: FieldId::new(id),
            name: name.to_owned(),
            value: value.to_owned(),
            protected,
            has_value: protected,
            changed: protected,
            revealed,
            error: String::new(),
        }
    }

    fn state(id: u64, name: &str, value: &str, protected: bool, revealed: bool) -> RowState {
        RowState {
            id: FieldId::new(id),
            name: name.to_owned(),
            value: value.to_owned(),
            protected,
            has_value: protected,
            revealed,
            error: String::new(),
        }
    }

    #[test]
    fn rows_keep_the_text_being_typed() {
        let old = vec![state(1, "Nam", "va", false, false)];
        let new = vec![row(1, "Name", "val", false, false)];
        // not typing: the app's text
        let merged = merge_rows(&old, new.clone(), None);
        assert_eq!(
            (merged[0].name.as_str(), merged[0].value.as_str()),
            ("Name", "val")
        );
        // typing in the name
        let merged = merge_rows(&old, new.clone(), Some(EditBox::FieldName(FieldId::new(1))));
        assert_eq!(
            (merged[0].name.as_str(), merged[0].value.as_str()),
            ("Nam", "val")
        );
        // typing in the value
        let merged = merge_rows(
            &old,
            new.clone(),
            Some(EditBox::FieldValue(FieldId::new(1))),
        );
        assert_eq!(
            (merged[0].name.as_str(), merged[0].value.as_str()),
            ("Name", "va")
        );
        // typing in another row changes nothing here
        let merged = merge_rows(&old, new, Some(EditBox::FieldValue(FieldId::new(2))));
        assert_eq!(merged[0].value, "val");
    }

    #[test]
    fn a_protected_row_keeps_what_was_typed_until_it_is_revealed_or_concealed() {
        // typed (not revealed): the state says "no text", the row keeps the typing
        let typed = vec![state(1, "PIN", "4815", true, false)];
        let masked = vec![row(1, "PIN", "", true, false)];
        assert_eq!(merge_rows(&typed, masked.clone(), None)[0].value, "4815");
        // revealed: the row takes the app's text
        let revealed = vec![row(1, "PIN", "4815", true, true)];
        let merged = merge_rows(&typed, revealed.clone(), None);
        assert_eq!(merged[0].value, "4815");
        assert!(merged[0].revealed);
        // revealed and edited meanwhile: the edit stays
        let edited = vec![state(1, "PIN", "48155", true, true)];
        assert_eq!(merge_rows(&edited, revealed, None)[0].value, "48155");
        // concealed: the row is emptied
        assert_eq!(merge_rows(&edited, masked, None)[0].value, "");
    }

    #[test]
    fn rows_are_matched_by_field_so_a_removed_row_does_not_pass_its_text_on() {
        let old = vec![
            state(1, "A", "", true, false),
            state(2, "B", "typed in B", true, false),
        ];
        // the first field was removed: B is now the only row, and it keeps its own text
        let merged = merge_rows(&old, vec![row(2, "B", "", true, false)], None);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].value, "typed in B");
        // a field that was added starts from what the app says
        let merged = merge_rows(
            &old,
            vec![
                row(2, "B", "", true, false),
                row(3, "C", "", true, false),
                row(4, "D", "d", false, false),
            ],
            None,
        );
        assert_eq!(merged[1].value, "");
        assert_eq!(merged[2].value, "d");
    }

    #[test]
    fn protecting_or_unprotecting_a_row_does_not_lose_its_text() {
        // protected just now (the box flipped first): the typed text stays in the secret box
        let flipped = vec![state(1, "F", "plain text", true, false)];
        let merged = merge_rows(&flipped, vec![row(1, "F", "", true, false)], None);
        assert_eq!(merged[0].value, "plain text");
        // unprotected just now: the app's plain value comes back
        let flipped = vec![state(1, "F", "secret", false, false)];
        let merged = merge_rows(&flipped, vec![row(1, "F", "secret", false, false)], None);
        assert_eq!(merged[0].value, "secret");
    }

    // ---- attachments, history, generator (4.4b) ----------------------------------------------------

    use aegis_ui_api::{AttachmentRow, Bounds as ApiBounds, GeneratorPanel, HistoryRow, VersionId};

    fn with_attachments(mut state: EntryEditor) -> EntryEditor {
        state.attachments = vec![
            AttachmentRow {
                id: AttachmentId::new(7),
                name: "a.txt".to_owned(),
                size_bytes: 12,
                size_text: "12 B".to_owned(),
            },
            AttachmentRow {
                id: AttachmentId::new(8),
                name: "b.bin".to_owned(),
                size_bytes: 2048,
                size_text: "2 KB".to_owned(),
            },
        ];
        state.history = vec![
            HistoryRow {
                id: VersionId::new(0),
                modified: "2026-01-01".to_owned(),
                title: "Old".to_owned(),
            },
            HistoryRow {
                id: VersionId::new(1),
                modified: "2026-02-01".to_owned(),
                title: "Newer".to_owned(),
            },
        ];
        state
    }

    fn options() -> GeneratorOptions {
        GeneratorOptions {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: false,
            exclude_ambiguous: false,
            require_each_class: true,
        }
    }

    fn with_generator(mut state: EntryEditor, has_preview: bool) -> EntryEditor {
        state.generator = Some(GeneratorPanel {
            options: options(),
            length: ApiBounds { min: 1, max: 256 },
            strength: Some(Strength {
                level: StrengthLevel::VeryStrong,
                entropy_bits: 119,
            }),
            has_preview,
            error: None,
        });
        state
    }

    #[test]
    fn attachments_and_history_are_drawn_from_the_state() {
        let mut state = with_attachments(editor());
        state.errors = vec![
            FieldError {
                part: EditorPart::Attachment(AttachmentId::new(8)),
                message: "duplicate".to_owned(),
            },
            FieldError {
                part: EditorPart::Version(VersionId::new(1)),
                message: "gone".to_owned(),
            },
            FieldError {
                part: EditorPart::Attachment(AttachmentId::new(99)),
                message: "elsewhere".to_owned(),
            },
        ];
        let view = view_of(&state, &NoReveals);
        assert_eq!(view.attachments.len(), 2);
        assert_eq!(view.attachments[0].name, "a.txt");
        assert_eq!(view.attachments[1].size, "2 KB");
        assert_eq!(view.attachments[1].error, "duplicate");
        assert_eq!(view.attachments[0].error, "");
        assert_eq!(view.history[1].title, "Newer");
        assert_eq!(view.history[1].error, "gone");
        assert_eq!(
            view.errors.general, "elsewhere",
            "an attachment that is not there"
        );
        assert!(view.generator.is_none());
    }

    #[test]
    fn attachment_events_go_to_the_attachment_at_the_position() {
        let state = with_attachments(editor());
        assert!(matches!(
            only_editor(send(&state, Event::AddAttachment)),
            EditorAction::AddAttachment
        ));
        assert!(matches!(
            only_editor(send(&state, Event::SaveAttachment(1))),
            EditorAction::SaveAttachment(id) if id == AttachmentId::new(8)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::ReplaceAttachment(0))),
            EditorAction::ReplaceAttachment(id) if id == AttachmentId::new(7)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::RemoveAttachment(0))),
            EditorAction::RemoveAttachment(id) if id == AttachmentId::new(7)
        ));
        match only_editor(send(&state, Event::RenameAttachment(1, "  c.bin "))) {
            EditorAction::RenameAttachment { attachment, name } => {
                assert_eq!(attachment, AttachmentId::new(8));
                assert_eq!(name, "c.bin");
            }
            other => panic!("{other:?}"),
        }
        // the same name, an empty one, a position that is not there: nothing to ask
        assert!(send(&state, Event::RenameAttachment(1, "b.bin")).is_empty());
        assert!(send(&state, Event::RenameAttachment(1, " ")).is_empty());
        assert!(send(&state, Event::SaveAttachment(2)).is_empty());
        assert!(send(&state, Event::ReplaceAttachment(2)).is_empty());
        assert!(send(&state, Event::RemoveAttachment(2)).is_empty());
    }

    #[test]
    fn history_events_go_to_the_version_at_the_position() {
        let state = with_attachments(editor());
        assert!(matches!(
            only_editor(send(&state, Event::ViewVersion(1))),
            EditorAction::ViewVersion(id) if id == VersionId::new(1)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::RestoreVersion(0))),
            EditorAction::RestoreVersion(id) if id == VersionId::new(0)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::DeleteVersion(0))),
            EditorAction::DeleteVersion(id) if id == VersionId::new(0)
        ));
        assert!(matches!(
            only_editor(send(&state, Event::ClearHistory)),
            EditorAction::ClearHistory
        ));
        assert!(send(&state, Event::ViewVersion(2)).is_empty());
        assert!(send(&state, Event::RestoreVersion(2)).is_empty());
        assert!(send(&state, Event::DeleteVersion(2)).is_empty());
        // nothing to clear
        assert!(send(&editor(), Event::ClearHistory).is_empty());
    }

    #[test]
    fn the_generator_is_drawn_from_the_state_and_its_password_only_when_revealed() {
        let state = with_generator(editor(), true);
        let view = view_of(&state, &NoReveals);
        let generator = view.generator.expect("generator");
        assert_eq!(generator.options, options());
        assert_eq!((generator.length_min, generator.length_max), (1, 256));
        assert_eq!(generator.strength.expect("strength").level, 4);
        assert!(generator.has_preview);
        assert_eq!(generator.preview, None, "masked: the text is never made up");
        assert_eq!(generator.error, "");
        let shown = Shown(vec![(RevealTarget::GeneratorPreview, "Xk9-proposal")]);
        let view = view_of(&state, &shown);
        assert_eq!(
            view.generator.expect("generator").preview.as_deref(),
            Some("Xk9-proposal")
        );
        // the proposal is not the entry's password
        assert_eq!(view.password.revealed, None);
        // an error of the generator
        let mut state = with_generator(editor(), false);
        state.generator.as_mut().expect("panel").error = Some("no class".to_owned());
        state.generator.as_mut().expect("panel").strength = None;
        let generator = view_of(&state, &NoReveals).generator.expect("generator");
        assert_eq!(generator.error, "no class");
        assert!(generator.strength.is_none() && !generator.has_preview);
    }

    #[test]
    fn the_generator_button_opens_and_closes_it() {
        assert!(matches!(
            only_editor(send(&editor(), Event::GeneratorToggle)),
            EditorAction::Generator(GeneratorAction::Open)
        ));
        let open = with_generator(editor(), true);
        assert!(matches!(
            only_editor(send(&open, Event::GeneratorToggle)),
            EditorAction::Generator(GeneratorAction::Close)
        ));
        assert!(matches!(
            only_editor(send(&open, Event::GeneratorClose)),
            EditorAction::Generator(GeneratorAction::Close)
        ));
        assert!(matches!(
            only_editor(send(&open, Event::GeneratorRegenerate)),
            EditorAction::Generator(GeneratorAction::Regenerate)
        ));
        // no panel: nothing to regenerate, use or show
        assert!(send(&editor(), Event::GeneratorRegenerate).is_empty());
        assert!(send(&editor(), Event::GeneratorUse).is_empty());
        assert!(send(&editor(), Event::GeneratorTogglePreview).is_empty());
        assert!(send(&editor(), Event::GeneratorLength(10)).is_empty());
        assert!(
            send(
                &editor(),
                Event::GeneratorOption(GeneratorOption::Digits, false)
            )
            .is_empty()
        );
    }

    #[test]
    fn generator_options_change_one_thing_at_a_time() {
        let state = with_generator(editor(), true);
        match only_editor(send(&state, Event::GeneratorLength(32))) {
            EditorAction::Generator(GeneratorAction::SetOptions(o)) => {
                assert_eq!(
                    o,
                    GeneratorOptions {
                        length: 32,
                        ..options()
                    }
                );
            }
            other => panic!("{other:?}"),
        }
        // within the bounds the app gave
        match only_editor(send(&state, Event::GeneratorLength(9999))) {
            EditorAction::Generator(GeneratorAction::SetOptions(o)) => assert_eq!(o.length, 256),
            other => panic!("{other:?}"),
        }
        match only_editor(send(&state, Event::GeneratorLength(-4))) {
            EditorAction::Generator(GeneratorAction::SetOptions(o)) => assert_eq!(o.length, 1),
            other => panic!("{other:?}"),
        }
        // the length it has already: no new password
        assert!(send(&state, Event::GeneratorLength(20)).is_empty());
        for (option, check) in [
            (GeneratorOption::Lowercase, 0),
            (GeneratorOption::Uppercase, 1),
            (GeneratorOption::Digits, 2),
            (GeneratorOption::Symbols, 3),
            (GeneratorOption::ExcludeAmbiguous, 4),
            (GeneratorOption::RequireEachClass, 5),
        ] {
            assert_eq!(GeneratorOption::from_code(check), Some(option));
            let now = match option {
                GeneratorOption::Lowercase => options().lowercase,
                GeneratorOption::Uppercase => options().uppercase,
                GeneratorOption::Digits => options().digits,
                GeneratorOption::Symbols => options().symbols,
                GeneratorOption::ExcludeAmbiguous => options().exclude_ambiguous,
                GeneratorOption::RequireEachClass => options().require_each_class,
            };
            match only_editor(send(&state, Event::GeneratorOption(option, !now))) {
                EditorAction::Generator(GeneratorAction::SetOptions(o)) => {
                    assert_ne!(o, options(), "{option:?}");
                    assert_eq!(o.length, 20);
                }
                other => panic!("{other:?}"),
            }
            // the same value again asks nothing
            assert!(send(&state, Event::GeneratorOption(option, now)).is_empty());
        }
        assert_eq!(GeneratorOption::from_code(6), None);
    }

    #[test]
    fn using_the_password_masks_the_one_the_box_showed() {
        let state = with_generator(editor(), true);
        // the box does not show the password: only "use"
        assert!(matches!(
            only_editor(send(&state, Event::GeneratorUse)),
            EditorAction::Generator(GeneratorAction::Use)
        ));
        // the box shows it: it is concealed too, or the window would show the old one
        let shown = Shown(vec![(RevealTarget::EditorPassword, "old")]);
        let actions = actions(&state, &table(2), &shown, Event::GeneratorUse);
        assert_eq!(actions.len(), 2, "{actions:?}");
        assert!(matches!(
            actions[0],
            Action::Editor(EditorAction::Generator(GeneratorAction::Use))
        ));
        assert!(matches!(
            actions[1],
            Action::Conceal(RevealTarget::EditorPassword)
        ));
        // no password proposed (an error): nothing to use
        let none = with_generator(editor(), false);
        assert!(send(&none, Event::GeneratorUse).is_empty());
        assert!(send(&none, Event::GeneratorTogglePreview).is_empty());
    }

    #[test]
    fn the_proposed_password_is_revealed_and_concealed_like_the_password() {
        let state = with_generator(editor(), true);
        assert!(matches!(
            only(send(&state, Event::GeneratorTogglePreview)),
            Action::Reveal(RevealTarget::GeneratorPreview)
        ));
        let shown = Shown(vec![(RevealTarget::GeneratorPreview, "x")]);
        assert!(matches!(
            only(actions(
                &state,
                &table(2),
                &shown,
                Event::GeneratorTogglePreview
            )),
            Action::Conceal(RevealTarget::GeneratorPreview)
        ));
    }

    // ---- the one-time password section (4.5) --------------------------------------------------

    fn params() -> TotpParams {
        TotpParams {
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            steam: false,
        }
    }

    fn with_totp(status: TotpStatus) -> EntryEditor {
        let mut state = editor();
        state.totp.status = status;
        state.totp.params = match status {
            TotpStatus::Configured { .. } => Some(params()),
            _ => None,
        };
        state.totp.secret = SecretState {
            has_value: matches!(status, TotpStatus::Configured { .. }),
            changed: false,
        };
        state
    }

    fn configured() -> EntryEditor {
        with_totp(TotpStatus::Configured { period: 30 })
    }

    /// A window that shows the editor's code and its secret.
    struct ShowsCode;

    impl Revealed for ShowsCode {
        fn revealed(&self, target: RevealTarget) -> Option<&str> {
            (target == RevealTarget::EditorTotpSecret).then_some("JBSWY3DPEHPK3PXP")
        }

        fn totp(&self, owner: TotpOwner) -> Option<views::TotpShown<'_>> {
            (owner == TotpOwner::Editor).then_some(views::TotpShown {
                code: "492817",
                seconds_remaining: 3,
                period: 30,
            })
        }
    }

    #[test]
    fn the_totp_section_follows_the_state() {
        let none = view_of(&with_totp(TotpStatus::None), &NoReveals).totp;
        assert_eq!(none.state, 0);
        assert!(none.code.is_none() && none.secret.revealed.is_none());
        assert_eq!((none.digits_min, none.digits_max), (6, 8));
        let invalid = view_of(&with_totp(TotpStatus::Invalid), &NoReveals).totp;
        assert_eq!(invalid.state, 2);
        let mut state = configured();
        state.totp.params = Some(TotpParams {
            algorithm: TotpAlgorithm::Sha512,
            digits: 8,
            period: 60,
            steam: true,
        });
        let view = view_of(&state, &NoReveals).totp;
        assert_eq!(view.state, 1);
        assert_eq!(
            (view.algorithm, view.digits, view.period, view.steam),
            (2, 8, 60, true)
        );
        assert!(view.secret.has_value && view.secret.revealed.is_none());
        assert!(
            view.code.is_none(),
            "masked and hidden until asked (D58/139, 141)"
        );
    }

    #[test]
    fn the_secret_and_the_code_are_drawn_only_while_the_app_sends_them() {
        let view = view_of(&configured(), &ShowsCode).totp;
        assert_eq!(view.secret.revealed.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        let code = view.code.expect("code");
        assert_eq!(code.code, "492 817");
        assert!(code.urgent);
        // a field that cannot be used, or none, has neither
        for status in [TotpStatus::None, TotpStatus::Invalid] {
            let view = view_of(&with_totp(status), &ShowsCode).totp;
            assert!(view.code.is_none() && view.secret.revealed.is_none());
        }
    }

    #[test]
    fn setting_up_sends_the_trimmed_text_once_and_nothing_for_an_empty_box() {
        let state = with_totp(TotpStatus::None);
        match only(send(
            &state,
            Event::TotpSetUp("  otpauth://totp/x?secret=ABC  "),
        )) {
            Action::Editor(EditorAction::SetTotpFromText(text)) => {
                assert_eq!(text.as_str(), "otpauth://totp/x?secret=ABC");
            }
            other => panic!("{other:?}"),
        }
        assert!(send(&state, Event::TotpSetUp("   ")).is_empty());
        assert!(send(&state, Event::TotpSetUp("")).is_empty());
    }

    #[test]
    fn the_code_is_asked_for_and_stopped_by_the_same_button() {
        let state = configured();
        assert!(matches!(
            only(send(&state, Event::TotpToggleCode)),
            Action::WatchTotp(Some(TotpOwner::Editor))
        ));
        assert!(matches!(
            only(actions(
                &state,
                &table(2),
                &ShowsCode,
                Event::TotpToggleCode
            )),
            Action::WatchTotp(None)
        ));
        // nothing to show
        for status in [TotpStatus::None, TotpStatus::Invalid] {
            assert!(send(&with_totp(status), Event::TotpToggleCode).is_empty());
            assert!(send(&with_totp(status), Event::TotpToggleSecret).is_empty());
        }
    }

    #[test]
    fn the_secret_is_revealed_and_concealed_like_the_password() {
        let state = configured();
        assert!(matches!(
            only(send(&state, Event::TotpToggleSecret)),
            Action::Reveal(RevealTarget::EditorTotpSecret)
        ));
        assert!(matches!(
            only(actions(
                &state,
                &table(2),
                &ShowsCode,
                Event::TotpToggleSecret
            )),
            Action::Conceal(RevealTarget::EditorTotpSecret)
        ));
    }

    #[test]
    fn settings_change_one_thing_at_a_time_and_ask_nothing_when_nothing_changed() {
        let state = configured();
        let params_of = |event| match only(send(&state, event)) {
            Action::Editor(EditorAction::SetTotpParams(params)) => params,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            params_of(Event::TotpAlgorithm(2)).algorithm,
            TotpAlgorithm::Sha512
        );
        assert_eq!(params_of(Event::TotpDigits(8)).digits, 8);
        assert_eq!(params_of(Event::TotpPeriod(60)).period, 60);
        assert!(params_of(Event::TotpSteam(true)).steam);
        // what the boxes were only given
        assert!(send(&state, Event::TotpAlgorithm(0)).is_empty());
        assert!(send(&state, Event::TotpDigits(6)).is_empty());
        assert!(send(&state, Event::TotpPeriod(30)).is_empty());
        assert!(send(&state, Event::TotpSteam(false)).is_empty());
        assert!(
            send(&state, Event::TotpAlgorithm(7)).is_empty(),
            "no such algorithm"
        );
        // a number outside the limits is brought inside them
        assert_eq!(params_of(Event::TotpDigits(99)).digits, 8);
        assert!(
            send(&state, Event::TotpDigits(-4)).is_empty(),
            "brought up to 6, which it already is"
        );
        assert_eq!(params_of(Event::TotpPeriod(1_000_000)).period, 100);
        // without a configured one-time password there is nothing to change
        for status in [TotpStatus::None, TotpStatus::Invalid] {
            assert!(send(&with_totp(status), Event::TotpDigits(8)).is_empty());
        }
    }

    #[test]
    fn removing_also_conceals_the_secret_that_was_shown() {
        let state = configured();
        let sent = send(&state, Event::TotpRemove);
        assert_eq!(sent.len(), 1);
        assert!(matches!(sent[0], Action::Editor(EditorAction::RemoveTotp)));
        let sent = actions(&state, &table(2), &ShowsCode, Event::TotpRemove);
        assert_eq!(sent.len(), 2);
        assert!(matches!(sent[0], Action::Editor(EditorAction::RemoveTotp)));
        assert!(matches!(
            sent[1],
            Action::Conceal(RevealTarget::EditorTotpSecret)
        ));
        // an unusable one can be removed too
        assert!(matches!(
            only(send(&with_totp(TotpStatus::Invalid), Event::TotpRemove)),
            Action::Editor(EditorAction::RemoveTotp)
        ));
    }

    #[test]
    fn a_secret_box_is_out_of_date_only_when_nothing_explains_its_text() {
        assert!(stale_secret(false, false, false));
        assert!(!stale_secret(true, false, false), "typed this session");
        assert!(
            !stale_secret(false, true, false),
            "showing the revealed value"
        );
        assert!(!stale_secret(false, false, true), "the user is typing");
    }

    #[test]
    fn a_restored_version_empties_the_boxes_of_secrets_typed_before() {
        // the app says the secret was not changed: the typed text is gone
        let typed = vec![state(1, "PIN", "4815", true, false)];
        let mut restored = row(1, "PIN", "", true, false);
        restored.changed = false;
        assert_eq!(
            merge_rows(&typed, vec![restored.clone()], None)[0].value,
            ""
        );
        // unless the user is typing in it right now
        assert_eq!(
            merge_rows(
                &typed,
                vec![restored],
                Some(EditBox::FieldValue(FieldId::new(1)))
            )[0]
            .value,
            "4815"
        );
    }

    #[test]
    fn an_attachment_keeps_the_name_being_typed() {
        let view = |name: &str| AttachmentView {
            id: AttachmentId::new(7),
            name: name.to_owned(),
            size: "1 B".to_owned(),
            error: String::new(),
        };
        let old = vec![view("na")];
        let new = vec![view("name.txt")];
        assert_eq!(
            merge_attachments(&old, new.clone(), None)[0].name,
            "name.txt"
        );
        assert_eq!(
            merge_attachments(
                &old,
                new.clone(),
                Some(EditBox::AttachmentName(AttachmentId::new(7)))
            )[0]
            .name,
            "na"
        );
        assert_eq!(
            merge_attachments(
                &old,
                new,
                Some(EditBox::AttachmentName(AttachmentId::new(8)))
            )[0]
            .name,
            "name.txt"
        );
    }
}
