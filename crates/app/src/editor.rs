//! The entry editor: the draft the app keeps for the GUI, and how it is applied to the vault.
//!
//! The draft lives here, not in the GUI: it survives the GUI being released (V2) and the app
//! always knows whether there are unsaved changes. It is applied to the vault in one go when the
//! user saves, as the difference from what the vault holds; every vault operation that changes
//! an entry records a history version, so the app removes the intermediate ones afterwards and
//! leaves one version for the whole save (question 149).
//!
//! The password is **not loaded** into the draft (D58/139): the editor shows it masked,
//! typing replaces the whole value, and "show" fetches it on request.

use std::cell::RefCell;

use aegis_core::pwgen;
use aegis_core::totp::{Algorithm, Encoder, TotpConfig};
use aegis_core::urlmatch::free_additional_url_name;
use aegis_core::vault::{self as core, EntryFields, Vault};
use aegis_platform::PickRequest;
use aegis_ui_api::{
    AttachmentId, AttachmentRow, Bounds, ChoiceRole, CivilDateTime, DialogKind, EditorAction,
    EditorField, EditorPart, EditorTarget, EntryEditor, FieldError, FieldId, GeneratorAction,
    GeneratorOptions, GeneratorPanel, HistoryRow, IconRef, Language, NoticeKind, RevealTarget,
    SecretState, SecretText, StateUpdate, Strength, StrengthLevel, Surface, TextKey, TotpAlgorithm,
    TotpEditor, TotpParams, TotpStatus, UrlId, UrlRow, VersionId,
};
use zeroize::Zeroizing;

use crate::App;
use crate::convert::{
    civil_from_timestamp, core_icon_ref, entry_id, group_id, icon_ref, timestamp_from_civil,
};
use crate::db::{Ctx, group_path_of, history_rows};
use crate::dialogs::{Label, Pending};
use crate::errors::{edit_msg, edit_part, totp_error_msg, totp_msg};
use crate::services::Clock;
use crate::text::Msg;
use crate::unlock::PickPurpose;

/// Largest file accepted as an attachment, so that one click cannot fill the memory (V1).
pub(crate) const MAX_ATTACHMENT_BYTES: u64 = 64 * 1024 * 1024;

/// The password of the draft.
enum PasswordDraft {
    /// Not touched: the entry keeps the password it has (not loaded).
    Unchanged,
    /// Typed or generated: replaces the password at save.
    Set(SecretText),
}

/// The value of a custom field of the draft.
enum FieldValue {
    /// A value that is not protected, shown as text.
    Plain(String),
    /// A protected value: not loaded; `current` is a new value typed in this session.
    Secret {
        current: Option<SecretText>,
        /// The saved field has a non-empty value.
        original_present: bool,
    },
}

struct DraftField {
    id: u64,
    /// The name the field has in the vault now, `None` for a field not added yet.
    orig: Option<String>,
    name: String,
    protected: bool,
    value: FieldValue,
}

/// One of the entry's other URLs (an additional URL field, see `urlmatch`) in the draft.
struct DraftUrl {
    id: u64,
    /// The name the field has in the vault now (`KP2A_URL`, `KP2A_URL_1`, ...), `None` for a
    /// URL not added yet. An existing URL keeps its name when the text changes.
    orig: Option<String>,
    value: String,
}

struct DraftAttachment {
    id: u64,
    /// The name the attachment has in the vault now, `None` for one not added yet.
    orig: Option<String>,
    name: String,
    size: u64,
    /// New or replacement content, wiped when dropped.
    data: Option<Zeroizing<Vec<u8>>>,
}

struct TotpDraft {
    config: Option<TotpConfig>,
    /// The saved TOTP is unusable.
    invalid: bool,
    /// The TOTP differs from what the vault holds.
    changed: bool,
}

struct Generator {
    options: GeneratorOptions,
    preview: Option<pwgen::Password>,
    error: Option<Msg>,
}

/// What the editor shows apart from secrets, to tell whether anything changed.
#[derive(PartialEq, Eq)]
struct Content {
    title: String,
    username: String,
    url: String,
    /// The texts of the other URLs that are not empty.
    other_urls: Vec<String>,
    notes: String,
    tags: Vec<String>,
    expiry: Option<CivilDateTime>,
    icon: Option<IconRef>,
    fields: Vec<(String, bool, Option<String>)>,
    attachments: Vec<String>,
}

/// Formatted history rows cached on [`Draft`], invalidated when the vault revision or language
/// changes (or when the draft's history is explicitly invalidated).
struct HistoryCache {
    revision: u64,
    language: Language,
    rows: Vec<HistoryRow>,
}

/// The entry editor's draft.
pub(crate) struct Draft {
    entry: Option<core::EntryId>,
    group: core::GroupId,
    title: String,
    username: String,
    url: String,
    other_urls: Vec<DraftUrl>,
    removed_urls: Vec<String>,
    notes: String,
    password: PasswordDraft,
    password_present: bool,
    tags: Vec<String>,
    expiry: Option<CivilDateTime>,
    icon: Option<IconRef>,
    fields: Vec<DraftField>,
    removed_fields: Vec<String>,
    attachments: Vec<DraftAttachment>,
    removed_attachments: Vec<String>,
    totp: TotpDraft,
    generator: Option<Generator>,
    errors: Vec<(EditorPart, Msg)>,
    next_id: u64,
    original: Option<Content>,
    history_cache: RefCell<Option<HistoryCache>>,
}

impl Draft {
    fn content(&self) -> Content {
        Content {
            title: self.title.clone(),
            username: self.username.clone(),
            url: self.url.clone(),
            other_urls: self
                .other_urls
                .iter()
                .map(|u| u.value.trim().to_owned())
                .filter(|v| !v.is_empty())
                .collect(),
            notes: self.notes.clone(),
            tags: self.tags.clone(),
            expiry: self.expiry,
            icon: self.icon,
            fields: self
                .fields
                .iter()
                .map(|f| {
                    let value = match &f.value {
                        FieldValue::Plain(v) => Some(v.clone()),
                        FieldValue::Secret { .. } => None,
                    };
                    (f.name.clone(), f.protected, value)
                })
                .collect(),
            attachments: self.attachments.iter().map(|a| a.name.clone()).collect(),
        }
    }

    /// True when the non-secret fields still equal `original`, comparing by reference with zero
    /// heap allocations.
    fn matches_original(&self) -> bool {
        let Some(orig) = self.original.as_ref() else {
            return false;
        };
        if self.title != orig.title
            || self.username != orig.username
            || self.url != orig.url
            || self.notes != orig.notes
            || self.tags != orig.tags
            || self.expiry != orig.expiry
            || self.icon != orig.icon
        {
            return false;
        }
        let other_urls_same = self
            .other_urls
            .iter()
            .map(|u| u.value.trim())
            .filter(|v| !v.is_empty())
            .eq(orig.other_urls.iter().map(String::as_str));
        if !other_urls_same {
            return false;
        }
        let fields_same = self.fields.len() == orig.fields.len()
            && self
                .fields
                .iter()
                .zip(&orig.fields)
                .all(|(f, (name, protected, value))| {
                    f.name == *name
                        && f.protected == *protected
                        && match (&f.value, value) {
                            (FieldValue::Plain(v), Some(orig_v)) => v == orig_v,
                            (FieldValue::Secret { .. }, None) => true,
                            _ => false,
                        }
                });
        if !fields_same {
            return false;
        }
        self.attachments.len() == orig.attachments.len()
            && self
                .attachments
                .iter()
                .zip(&orig.attachments)
                .all(|(a, name)| a.name == *name)
    }

    /// True when the draft differs from what was loaded.
    pub(crate) fn is_dirty(&self) -> bool {
        matches!(self.password, PasswordDraft::Set(_))
            || self.totp.changed
            || self.attachments.iter().any(|a| a.data.is_some())
            || self.fields.iter().any(|f| {
                matches!(
                    &f.value,
                    FieldValue::Secret {
                        current: Some(_),
                        ..
                    }
                )
            })
            || !self.removed_fields.is_empty()
            || !self.removed_urls.is_empty()
            || !self.removed_attachments.is_empty()
            || !self.matches_original()
    }

    fn invalidate_history(&mut self) {
        *self.history_cache.get_mut() = None;
    }

    fn token(&mut self) -> u64 {
        let token = self.next_id;
        self.next_id += 1;
        token
    }

    fn fresh(group: core::GroupId, username: &str) -> Self {
        let mut draft = Self {
            entry: None,
            group,
            title: String::new(),
            username: username.to_owned(),
            url: String::new(),
            other_urls: Vec::new(),
            removed_urls: Vec::new(),
            notes: String::new(),
            password: PasswordDraft::Unchanged,
            password_present: false,
            tags: Vec::new(),
            expiry: None,
            icon: None,
            fields: Vec::new(),
            removed_fields: Vec::new(),
            attachments: Vec::new(),
            removed_attachments: Vec::new(),
            totp: TotpDraft {
                config: None,
                invalid: false,
                changed: false,
            },
            generator: None,
            errors: Vec::new(),
            next_id: 1,
            original: None,
            history_cache: RefCell::new(None),
        };
        draft.original = Some(draft.content());
        draft
    }

    /// Loads an existing entry. The password is not read.
    fn load(vault: &Vault, id: core::EntryId, clock: &dyn Clock) -> Option<Self> {
        let entry = vault.entry(id)?;
        let mut draft = Self::fresh(entry.group(), entry.username());
        draft.entry = Some(id);
        draft.title = entry.title().to_owned();
        draft.url = entry.url().to_owned();
        draft.notes = entry.notes().to_owned();
        draft.password_present = entry.password().is_some_and(|p| !p.is_empty());
        draft.tags = entry.tags().into_iter().map(str::to_owned).collect();
        draft.expiry = entry
            .times()
            .expiry
            .map(|t| civil_from_timestamp(t, clock.utc_offset_seconds_at(t.unix_seconds())));
        draft.icon = icon_ref(entry.icon());
        for field in entry.custom_fields().filter(|f| f.is_additional_url()) {
            let value = entry.unprotected_field(field.name).unwrap_or_default();
            // an empty one stays in the entry, untouched (KeePassXC ignores it too)
            if !value.trim().is_empty() {
                let id = draft.token();
                draft.other_urls.push(DraftUrl {
                    id,
                    orig: Some(field.name.to_owned()),
                    value: value.to_owned(),
                });
            }
        }
        for field in entry.custom_fields().filter(crate::db::is_listed) {
            let id = draft.token();
            let value = if field.protected {
                FieldValue::Secret {
                    current: None,
                    original_present: entry
                        .field_secret(field.name)
                        .is_some_and(|s| !s.is_empty()),
                }
            } else {
                FieldValue::Plain(
                    entry
                        .unprotected_field(field.name)
                        .unwrap_or_default()
                        .to_owned(),
                )
            };
            draft.fields.push(DraftField {
                id,
                orig: Some(field.name.to_owned()),
                name: field.name.to_owned(),
                protected: field.protected,
                value,
            });
        }
        for attachment in entry.attachments() {
            let id = draft.token();
            draft.attachments.push(DraftAttachment {
                id,
                orig: Some(attachment.name.to_owned()),
                name: attachment.name.to_owned(),
                size: attachment.size as u64,
                data: None,
            });
        }
        match entry.totp() {
            Ok(config) => draft.totp.config = Some(config),
            Err(core::TotpError::NotSet) => {}
            Err(_) => draft.totp.invalid = true,
        }
        draft.original = Some(draft.content());
        Some(draft)
    }

    /// The draft's TOTP configuration, for the code shown in the editor.
    pub(crate) fn totp_config(&self) -> Option<&TotpConfig> {
        self.totp.config.as_ref()
    }

    fn field_mut(&mut self, id: FieldId) -> Option<&mut DraftField> {
        self.fields.iter_mut().find(|f| f.id == id.get())
    }

    fn error(&mut self, part: EditorPart, msg: Msg) {
        self.errors.retain(|(p, _)| *p != part);
        self.errors.push((part, msg));
    }
}

/// A rough strength estimate from the character classes used and the length.
fn strength_of_text(text: &str) -> Strength {
    let mut pool = 0u32;
    if text.chars().any(|c| c.is_ascii_lowercase()) {
        pool += 26;
    }
    if text.chars().any(|c| c.is_ascii_uppercase()) {
        pool += 26;
    }
    if text.chars().any(|c| c.is_ascii_digit()) {
        pool += 10;
    }
    if text.chars().any(|c| c.is_ascii_punctuation()) {
        pool += 33;
    }
    if !text.is_ascii() {
        pool += 100;
    }
    let bits = if pool == 0 {
        0.0
    } else {
        text.chars().count() as f64 * f64::from(pool).log2()
    };
    strength_from_bits(bits)
}

fn strength_from_bits(bits: f64) -> Strength {
    let level = if bits < 28.0 {
        StrengthLevel::VeryWeak
    } else if bits < 36.0 {
        StrengthLevel::Weak
    } else if bits < 60.0 {
        StrengthLevel::Fair
    } else if bits < 128.0 {
        StrengthLevel::Strong
    } else {
        StrengthLevel::VeryStrong
    };
    Strength {
        level,
        entropy_bits: bits.round().clamp(0.0, f64::from(u16::MAX)) as u16,
    }
}

const GENERATOR_LENGTH: Bounds = Bounds { min: 1, max: 256 };
const TOTP_DIGITS: Bounds = Bounds { min: 6, max: 8 };
const TOTP_PERIOD: Bounds = Bounds {
    min: 1,
    max: 86_400,
};

fn generator_options_default() -> GeneratorOptions {
    let defaults = pwgen::Options::default();
    GeneratorOptions {
        length: u32::try_from(defaults.length).unwrap_or(20),
        lowercase: defaults.lowercase,
        uppercase: defaults.uppercase,
        digits: defaults.digits,
        symbols: defaults.symbols,
        exclude_ambiguous: defaults.exclude_ambiguous,
        require_each_class: defaults.require_each_class,
    }
}

fn pwgen_options(options: &GeneratorOptions) -> pwgen::Options {
    pwgen::Options {
        length: usize::try_from(options.length).unwrap_or(usize::MAX),
        lowercase: options.lowercase,
        uppercase: options.uppercase,
        digits: options.digits,
        symbols: options.symbols,
        exclude_ambiguous: options.exclude_ambiguous,
        require_each_class: options.require_each_class,
    }
}

fn totp_params(config: &TotpConfig) -> TotpParams {
    TotpParams {
        algorithm: match config.algorithm() {
            Algorithm::Sha1 => TotpAlgorithm::Sha1,
            Algorithm::Sha256 => TotpAlgorithm::Sha256,
            Algorithm::Sha512 => TotpAlgorithm::Sha512,
        },
        digits: config.digits(),
        period: config.period(),
        steam: config.encoder() == Encoder::Steam,
    }
}

fn apply_params(
    config: &mut TotpConfig,
    params: &TotpParams,
) -> Result<(), aegis_core::totp::Error> {
    config.set_encoder(if params.steam {
        Encoder::Steam
    } else {
        Encoder::Decimal
    });
    config.set_algorithm(match params.algorithm {
        TotpAlgorithm::Sha1 => Algorithm::Sha1,
        TotpAlgorithm::Sha256 => Algorithm::Sha256,
        TotpAlgorithm::Sha512 => Algorithm::Sha512,
    });
    config.set_digits(params.digits)?;
    config.set_period(params.period)
}

impl App {
    // ---- view ----------------------------------------------------------------------------

    /// The editor as the GUI draws it; `None` when there is no database behind it.
    pub(crate) fn editor_view(&self, draft: &Draft) -> Option<EntryEditor> {
        let db = self.db.as_ref()?;
        let vault = db.vault();
        let group_path = group_path_of(vault, draft.group);
        let history = match draft.entry {
            None => Vec::new(),
            Some(id) => {
                let language = self.settings.values.language;
                let mut cache = draft.history_cache.borrow_mut();
                let hit = cache
                    .as_ref()
                    .is_some_and(|c| c.revision == db.revision && c.language == language);
                if !hit {
                    let ctx = Ctx::new(self.texts, &*self.services.clock);
                    let rows = vault
                        .entry(id)
                        .map(|entry| history_rows(&entry, &ctx))
                        .unwrap_or_default();
                    *cache = Some(HistoryCache {
                        revision: db.revision,
                        language,
                        rows,
                    });
                }
                cache
                    .as_ref()
                    .map(|c| c.rows.clone())
                    .unwrap_or_default()
            }
        };
        let password_strength = match &draft.password {
            PasswordDraft::Set(secret) if !secret.is_empty() => {
                Some(strength_of_text(secret.as_str()))
            }
            _ => None,
        };
        let status = if draft.totp.invalid && !draft.totp.changed {
            TotpStatus::Invalid
        } else {
            match &draft.totp.config {
                Some(config) => TotpStatus::Configured {
                    period: config.period(),
                },
                None => TotpStatus::None,
            }
        };
        Some(EntryEditor {
            target: match draft.entry {
                Some(id) => EditorTarget::Existing(entry_id(id)),
                None => EditorTarget::New {
                    group: group_id(draft.group),
                },
            },
            group_path,
            title: draft.title.clone(),
            username: draft.username.clone(),
            url: draft.url.clone(),
            other_urls: draft
                .other_urls
                .iter()
                .map(|u| UrlRow {
                    id: UrlId::new(u.id),
                    url: u.value.clone(),
                })
                .collect(),
            notes: draft.notes.clone(),
            password: match &draft.password {
                PasswordDraft::Set(secret) => SecretState {
                    has_value: !secret.is_empty(),
                    changed: true,
                },
                PasswordDraft::Unchanged => SecretState {
                    has_value: draft.password_present,
                    changed: false,
                },
            },
            password_strength,
            tags: draft.tags.clone(),
            known_tags: db.known_tags(),
            expiry: draft.expiry,
            icon: draft.icon,
            fields: draft
                .fields
                .iter()
                .map(|field| match &field.value {
                    FieldValue::Plain(value) => EditorField {
                        id: FieldId::new(field.id),
                        name: field.name.clone(),
                        protected: false,
                        value: Some(value.clone()),
                        secret: SecretState::default(),
                    },
                    FieldValue::Secret {
                        current,
                        original_present,
                    } => EditorField {
                        id: FieldId::new(field.id),
                        name: field.name.clone(),
                        protected: true,
                        value: None,
                        secret: SecretState {
                            has_value: match current {
                                Some(text) => !text.is_empty(),
                                None => *original_present,
                            },
                            changed: current.is_some(),
                        },
                    },
                })
                .collect(),
            attachments: draft
                .attachments
                .iter()
                .map(|a| AttachmentRow {
                    id: AttachmentId::new(a.id),
                    name: a.name.clone(),
                    size_bytes: a.size,
                    size_text: self.texts.size(a.size),
                })
                .collect(),
            history,
            totp: TotpEditor {
                status,
                params: draft.totp.config.as_ref().map(totp_params),
                secret: SecretState {
                    has_value: draft.totp.config.is_some(),
                    changed: draft.totp.changed,
                },
                digits: TOTP_DIGITS,
                period: TOTP_PERIOD,
            },
            passkeys: Vec::new(),
            generator: draft.generator.as_ref().map(|generator| GeneratorPanel {
                options: generator.options,
                length: GENERATOR_LENGTH,
                strength: generator.preview.as_ref().map(|_| {
                    strength_from_bits(pwgen::entropy_bits(&pwgen_options(&generator.options)))
                }),
                has_preview: generator.preview.is_some(),
                error: generator.error.as_ref().map(|msg| self.texts.msg(msg)),
            }),
            errors: draft
                .errors
                .iter()
                .map(|(part, msg)| FieldError {
                    part: *part,
                    message: self.texts.msg(msg),
                })
                .collect(),
            dirty: draft.is_dirty(),
        })
    }

    /// Sends the whole editor (every change of the draft is one of these).
    pub(crate) fn push_editor(&mut self) {
        let view = self
            .draft
            .as_ref()
            .and_then(|draft| self.editor_view(draft))
            .map(Box::new);
        if self.surface_open(Surface::Editor) {
            self.push_global(StateUpdate::Editor(view));
        }
    }

    /// A secret the editor can reveal on request.
    pub(crate) fn editor_secret(&self, target: RevealTarget) -> Option<SecretText> {
        let draft = self.draft.as_ref()?;
        let db = self.db.as_ref()?;
        match target {
            RevealTarget::EditorPassword => match &draft.password {
                PasswordDraft::Set(secret) => Some(SecretText::copy_of(secret.as_str())),
                PasswordDraft::Unchanged => match draft.entry {
                    Some(id) => {
                        let secret = db.vault().entry(id)?.password()?;
                        Some(SecretText::copy_of(secret.as_str()))
                    }
                    None => Some(SecretText::copy_of("")),
                },
            },
            RevealTarget::EditorField(id) => {
                let field = draft.fields.iter().find(|f| f.id == id.get())?;
                match &field.value {
                    FieldValue::Plain(value) => Some(SecretText::copy_of(value)),
                    FieldValue::Secret {
                        current: Some(text),
                        ..
                    } => Some(SecretText::copy_of(text.as_str())),
                    FieldValue::Secret { current: None, .. } => {
                        let name = field.orig.as_deref()?;
                        let secret = db.vault().entry(draft.entry?)?.field_secret(name)?;
                        Some(SecretText::copy_of(secret.as_str()))
                    }
                }
            }
            RevealTarget::EditorTotpSecret => {
                let secret = draft.totp.config.as_ref()?.secret_base32();
                Some(SecretText::copy_of(secret.as_str()))
            }
            RevealTarget::GeneratorPreview => {
                let preview = draft.generator.as_ref()?.preview.as_ref()?;
                Some(SecretText::copy_of(preview.as_str()))
            }
            // values of the detail pane are served by `secret_for`, not by the editor
            RevealTarget::EntryPassword(_)
            | RevealTarget::EntryField(..)
            | RevealTarget::VersionPassword(_)
            | RevealTarget::VersionField(..) => None,
        }
    }

    // ---- opening and closing -------------------------------------------------------------

    pub(crate) fn open_editor_new(&mut self, group: core::GroupId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        if self.draft.is_some() {
            self.transient(aegis_ui_api::Transient::Raise(Surface::Editor));
            return;
        }
        if db.vault().group(group).is_none() {
            return;
        }
        let username = db
            .vault()
            .metadata()
            .default_username()
            .unwrap_or("")
            .to_owned();
        self.draft = Some(Draft::fresh(group, &username));
        self.editor_opened();
    }

    pub(crate) fn open_editor_existing(&mut self, id: core::EntryId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        if self.draft.is_some() {
            self.transient(aegis_ui_api::Transient::Raise(Surface::Editor));
            return;
        }
        let Some(draft) = Draft::load(db.vault(), id, &*self.services.clock) else {
            return;
        };
        self.draft = Some(draft);
        self.editor_opened();
    }

    fn editor_opened(&mut self) {
        let view = self
            .draft
            .as_ref()
            .and_then(|draft| self.editor_view(draft))
            .map(Box::new);
        self.push_global(StateUpdate::Editor(view));
    }

    /// Closes the editor and forgets the draft.
    pub(crate) fn close_editor(&mut self) {
        self.draft = None;
        self.conceal_editor_reveals();
        self.stop_editor_totp();
        self.push_global(StateUpdate::Editor(None));
    }

    pub(crate) fn discard_draft(&mut self) {
        self.close_editor();
    }

    pub(crate) fn editor_cancel(&mut self) {
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        if draft.is_dirty() {
            self.open_dialog(
                DialogKind::Confirm,
                Msg::DiscardDraftTitle,
                Msg::DiscardDraftText,
                None,
                vec![
                    (
                        Label::Msg(Msg::ButtonDiscard),
                        ChoiceRole::Destructive,
                        Pending::DiscardDraft,
                    ),
                    (
                        Label::Msg(Msg::ButtonKeepEditing),
                        ChoiceRole::Cancel,
                        Pending::Nothing,
                    ),
                ],
                Some(1),
                Some(1),
            );
        } else {
            self.close_editor();
        }
    }

    // ---- actions -------------------------------------------------------------------------

    pub(crate) fn on_editor_action(&mut self, action: EditorAction) {
        if self.draft.is_none() {
            return;
        }
        match action {
            EditorAction::Save => {
                self.editor_save();
                return;
            }
            EditorAction::Cancel => {
                self.editor_cancel();
                return;
            }
            EditorAction::Generator(action) => {
                self.generator_action(action);
                return;
            }
            EditorAction::AddCustomIcon => {
                self.request_pick(PickPurpose::EditorAddIcon, PickRequest::OpenIcon);
                return;
            }
            EditorAction::DeleteCustomIcon(icon) => {
                self.ask_delete_icon(crate::convert::core_icon_id(icon));
                return;
            }
            EditorAction::AddAttachment => {
                self.request_pick(
                    PickPurpose::EditorAddAttachment,
                    PickRequest::OpenAttachment,
                );
                return;
            }
            EditorAction::SaveAttachment(attachment) => {
                self.editor_save_attachment(attachment);
                return;
            }
            EditorAction::ReplaceAttachment(attachment) => {
                self.request_pick(
                    PickPurpose::EditorReplaceAttachment(attachment.get()),
                    PickRequest::OpenAttachment,
                );
                return;
            }
            EditorAction::ViewVersion(version) => {
                self.view_version_from_editor(version);
                return;
            }
            EditorAction::RestoreVersion(version) => {
                self.ask_restore_version(version);
                return;
            }
            EditorAction::DeleteVersion(version) => {
                self.ask_delete_version(version);
                return;
            }
            EditorAction::ClearHistory => {
                self.ask_clear_history();
                return;
            }
            EditorAction::DeletePasskey(_) => return,
            // removals ask first (D123); the draft changes when the answer is yes
            EditorAction::RemoveField(field) => {
                self.ask_remove_field(field);
                return;
            }
            EditorAction::RemoveAttachment(attachment) => {
                self.ask_remove_attachment(attachment);
                return;
            }
            EditorAction::RemoveOtherUrl(url) => {
                self.ask_remove_other_url(url);
                return;
            }
            EditorAction::RemoveTotp => {
                self.ask_removal(
                    Msg::RemoveTotpTitle,
                    Msg::RemoveTotpText,
                    TextKey::Remove,
                    Pending::RemoveTotp,
                );
                return;
            }
            EditorAction::SetTags(tags) if self.ask_remove_tag(&tags) => return,
            other => self.edit_draft(other),
        }
        self.push_editor();
    }

    /// The actions that only change the draft.
    fn edit_draft(&mut self, action: EditorAction) {
        let clock = &*self.services.clock;
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        match action {
            EditorAction::SetTitle(text) => draft.title = text,
            EditorAction::SetUsername(text) => draft.username = text,
            EditorAction::SetUrl(text) => draft.url = text,
            EditorAction::AddOtherUrl => {
                let id = draft.token();
                draft.other_urls.push(DraftUrl {
                    id,
                    orig: None,
                    value: String::new(),
                });
            }
            EditorAction::SetOtherUrl { url, value } => {
                if let Some(found) = draft.other_urls.iter_mut().find(|u| u.id == url.get()) {
                    found.value = value;
                }
            }
            EditorAction::RemoveOtherUrl(url) => {
                if let Some(position) = draft.other_urls.iter().position(|u| u.id == url.get()) {
                    let removed = draft.other_urls.remove(position);
                    if let Some(orig) = removed.orig {
                        draft.removed_urls.push(orig);
                    }
                }
            }
            EditorAction::SetNotes(text) => draft.notes = text,
            EditorAction::SetPassword(secret) => draft.password = PasswordDraft::Set(secret),
            EditorAction::SetTags(tags) => {
                draft.errors.retain(|(p, _)| *p != EditorPart::Tags);
                draft.tags = tags;
            }
            EditorAction::SetExpiry(expiry) => {
                draft.errors.retain(|(p, _)| *p != EditorPart::Expiry);
                match expiry {
                    Some(civil)
                        if timestamp_from_civil(civil, |t| clock.utc_offset_seconds_at(t))
                            .is_none() =>
                    {
                        draft.error(EditorPart::Expiry, Msg::ExpiryInvalid);
                    }
                    other => draft.expiry = other,
                }
            }
            EditorAction::SetIcon(icon) => draft.icon = icon,
            EditorAction::AddField { name, protected } => {
                let trimmed = name.trim().to_owned();
                if trimmed.is_empty() {
                    draft.error(EditorPart::General, Msg::FieldNameEmpty);
                } else if draft.fields.iter().any(|f| f.name == trimmed) {
                    draft.error(EditorPart::General, Msg::FieldNameDuplicate);
                } else {
                    let id = draft.token();
                    draft.fields.push(DraftField {
                        id,
                        orig: None,
                        name: trimmed,
                        protected,
                        value: if protected {
                            FieldValue::Secret {
                                current: Some(SecretText::copy_of("")),
                                original_present: false,
                            }
                        } else {
                            FieldValue::Plain(String::new())
                        },
                    });
                }
            }
            EditorAction::RenameField { field, name } => {
                let duplicate = draft
                    .fields
                    .iter()
                    .any(|f| f.id != field.get() && f.name == name.trim());
                draft.errors.retain(|(p, _)| *p != EditorPart::Field(field));
                if name.trim().is_empty() {
                    draft.error(EditorPart::Field(field), Msg::FieldNameEmpty);
                } else if duplicate {
                    draft.error(EditorPart::Field(field), Msg::FieldNameDuplicate);
                } else if let Some(found) = draft.field_mut(field) {
                    found.name = name.trim().to_owned();
                }
            }
            EditorAction::SetFieldValue { field, value } => {
                if let Some(found) = draft.field_mut(field)
                    && let FieldValue::Plain(current) = &mut found.value
                {
                    *current = value;
                }
            }
            EditorAction::SetFieldSecret { field, value } => {
                if let Some(found) = draft.field_mut(field)
                    && let FieldValue::Secret { current, .. } = &mut found.value
                {
                    *current = Some(value);
                }
            }
            EditorAction::SetFieldProtected { field, protected } => {
                self.set_field_protected(field, protected);
            }
            EditorAction::RemoveField(field) => {
                if let Some(position) = draft.fields.iter().position(|f| f.id == field.get()) {
                    let removed = draft.fields.remove(position);
                    if let Some(orig) = removed.orig {
                        draft.removed_fields.push(orig);
                    }
                }
            }
            EditorAction::RenameAttachment { attachment, name } => {
                let name = name.trim().to_owned();
                draft
                    .errors
                    .retain(|(p, _)| *p != EditorPart::Attachment(attachment));
                if name.is_empty() {
                    draft.error(EditorPart::Attachment(attachment), Msg::AttachmentNameEmpty);
                } else if draft
                    .attachments
                    .iter()
                    .any(|a| a.id != attachment.get() && a.name == name)
                {
                    draft.error(
                        EditorPart::Attachment(attachment),
                        Msg::AttachmentNameDuplicate,
                    );
                } else if let Some(found) = draft
                    .attachments
                    .iter_mut()
                    .find(|a| a.id == attachment.get())
                {
                    found.name = name;
                }
            }
            EditorAction::RemoveAttachment(attachment) => {
                if let Some(position) = draft
                    .attachments
                    .iter()
                    .position(|a| a.id == attachment.get())
                {
                    let removed = draft.attachments.remove(position);
                    if let Some(orig) = removed.orig {
                        draft.removed_attachments.push(orig);
                    }
                }
            }
            EditorAction::SetTotpFromText(text) => self.set_totp_from_text(&text),
            EditorAction::SetTotp { secret, params } => self.set_totp(&secret, &params),
            EditorAction::SetTotpParams(params) => self.set_totp_params(&params),
            EditorAction::RemoveTotp => {
                draft.totp.config = None;
                draft.totp.invalid = false;
                draft.totp.changed = true;
                draft.errors.retain(|(p, _)| *p != EditorPart::Totp);
                self.stop_editor_totp();
            }
            // routed elsewhere by `on_editor_action`, which never passes them here
            EditorAction::Save
            | EditorAction::Cancel
            | EditorAction::Generator(_)
            | EditorAction::AddCustomIcon
            | EditorAction::DeleteCustomIcon(_)
            | EditorAction::AddAttachment
            | EditorAction::SaveAttachment(_)
            | EditorAction::ReplaceAttachment(_)
            | EditorAction::ViewVersion(_)
            | EditorAction::RestoreVersion(_)
            | EditorAction::DeleteVersion(_)
            | EditorAction::ClearHistory
            | EditorAction::DeletePasskey(_) => {}
        }
    }

    fn ask_remove_field(&mut self, field: FieldId) {
        let Some(name) = self
            .draft
            .as_ref()
            .and_then(|d| d.fields.iter().find(|f| f.id == field.get()))
            .map(|f| f.name.clone())
        else {
            return;
        };
        self.ask_removal(
            Msg::RemoveFieldTitle,
            Msg::RemoveFieldText(name),
            TextKey::Remove,
            Pending::RemoveField(field),
        );
    }

    fn ask_remove_other_url(&mut self, url: UrlId) {
        let Some(text) = self
            .draft
            .as_ref()
            .and_then(|d| d.other_urls.iter().find(|u| u.id == url.get()))
            .map(|u| u.value.clone())
        else {
            return;
        };
        self.ask_removal(
            Msg::RemoveOtherUrlTitle,
            Msg::RemoveOtherUrlText(text),
            TextKey::Remove,
            Pending::RemoveOtherUrl(url),
        );
    }

    fn ask_remove_attachment(&mut self, attachment: AttachmentId) {
        let Some(name) = self
            .draft
            .as_ref()
            .and_then(|d| d.attachments.iter().find(|a| a.id == attachment.get()))
            .map(|a| a.name.clone())
        else {
            return;
        };
        self.ask_removal(
            Msg::RemoveAttachmentTitle,
            Msg::RemoveAttachmentText(name),
            TextKey::Remove,
            Pending::RemoveAttachment(attachment),
        );
    }

    /// A new list of tags that drops a tag the draft has is a removal (the chip's "x"): it asks
    /// first, and the draft keeps its tags. True when it asked.
    fn ask_remove_tag(&mut self, tags: &[String]) -> bool {
        let Some(gone) = self
            .draft
            .as_ref()
            .and_then(|d| d.tags.iter().find(|tag| !tags.contains(tag)))
            .cloned()
        else {
            return false;
        };
        self.ask_removal(
            Msg::RemoveTagTitle,
            Msg::RemoveTagText(gone.clone()),
            TextKey::Remove,
            Pending::ReplaceTags(tags.to_vec()),
        );
        true
    }

    pub(crate) fn remove_field_confirmed(&mut self, field: FieldId) {
        self.remove_from_draft(EditorAction::RemoveField(field));
    }

    pub(crate) fn remove_other_url_confirmed(&mut self, url: UrlId) {
        self.remove_from_draft(EditorAction::RemoveOtherUrl(url));
    }

    pub(crate) fn remove_attachment_confirmed(&mut self, attachment: AttachmentId) {
        self.remove_from_draft(EditorAction::RemoveAttachment(attachment));
    }

    pub(crate) fn remove_totp_confirmed(&mut self) {
        self.remove_from_draft(EditorAction::RemoveTotp);
    }

    pub(crate) fn replace_tags_confirmed(&mut self, tags: Vec<String>) {
        self.remove_from_draft(EditorAction::SetTags(tags));
    }

    fn remove_from_draft(&mut self, action: EditorAction) {
        if self.draft.is_none() {
            return;
        }
        self.edit_draft(action);
        self.push_editor();
    }

    fn set_field_protected(&mut self, field: FieldId, protected: bool) {
        let entry = self.draft.as_ref().and_then(|d| d.entry);
        // the value of a protected field that becomes plain text is read from the vault now
        let stored: Option<String> = {
            let draft = self.draft.as_ref();
            let db = self.db.as_ref();
            draft
                .and_then(|d| d.fields.iter().find(|f| f.id == field.get()))
                .filter(|f| {
                    matches!(f.value, FieldValue::Secret { current: None, .. }) && !protected
                })
                .and_then(|f| f.orig.clone())
                .and_then(|name| {
                    let vault = db?.vault();
                    let secret = vault.entry(entry?)?.field_secret(&name)?;
                    Some(secret.as_str().to_owned())
                })
        };
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        let Some(found) = draft.field_mut(field) else {
            return;
        };
        if found.protected == protected {
            return;
        }
        found.protected = protected;
        let old = std::mem::replace(&mut found.value, FieldValue::Plain(String::new()));
        found.value = match (old, protected) {
            (FieldValue::Plain(text), true) => FieldValue::Secret {
                current: Some(SecretText::from_string(text)),
                original_present: false,
            },
            (
                FieldValue::Secret {
                    current: Some(text),
                    ..
                },
                false,
            ) => FieldValue::Plain(text.as_str().to_owned()),
            (FieldValue::Secret { current: None, .. }, false) => {
                FieldValue::Plain(stored.unwrap_or_default())
            }
            (other, _) => other,
        };
    }

    fn set_totp_from_text(&mut self, text: &SecretText) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        draft.errors.retain(|(p, _)| *p != EditorPart::Totp);
        match TotpConfig::parse(text.as_str().trim()) {
            Ok(config) => {
                draft.totp.config = Some(config);
                draft.totp.invalid = false;
                draft.totp.changed = true;
            }
            Err(error) => draft.error(EditorPart::Totp, totp_msg(&error)),
        }
    }

    fn set_totp(&mut self, secret: &SecretText, params: &TotpParams) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        draft.errors.retain(|(p, _)| *p != EditorPart::Totp);
        let built = TotpConfig::from_base32(secret.as_str().trim()).and_then(|mut config| {
            apply_params(&mut config, params)?;
            Ok(config)
        });
        match built {
            Ok(config) => {
                draft.totp.config = Some(config);
                draft.totp.invalid = false;
                draft.totp.changed = true;
            }
            Err(error) => draft.error(EditorPart::Totp, totp_msg(&error)),
        }
    }

    fn set_totp_params(&mut self, params: &TotpParams) {
        let Some(draft) = self.draft.as_mut() else {
            return;
        };
        draft.errors.retain(|(p, _)| *p != EditorPart::Totp);
        let Some(mut config) = draft.totp.config.clone() else {
            draft.error(EditorPart::Totp, Msg::TotpNoSecret);
            return;
        };
        match apply_params(&mut config, params) {
            Ok(()) => {
                draft.totp.config = Some(config);
                draft.totp.changed = true;
            }
            Err(error) => draft.error(EditorPart::Totp, totp_msg(&error)),
        }
    }

    // ---- files picked ----------------------------------------------------------------------

    /// A file the user picked for the editor (or an attachment to save from the detail pane).
    pub(crate) fn editor_picked(&mut self, purpose: PickPurpose, path: &std::path::Path) {
        match purpose {
            PickPurpose::MainSaveAttachment {
                entry,
                name,
                version,
            } => self.write_detail_attachment(entry, &name, version, path),
            PickPurpose::EditorSaveAttachment(id) => self.write_draft_attachment(id, path),
            PickPurpose::EditorAddAttachment => {
                if self.draft.is_none() {
                    return;
                }
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let Some(data) = self.read_picked(path, MAX_ATTACHMENT_BYTES) else {
                    return;
                };
                if let Some(draft) = self.draft.as_mut() {
                    let id = draft.token();
                    if draft.attachments.iter().any(|a| a.name == name) {
                        draft.error(
                            EditorPart::Attachment(AttachmentId::new(id)),
                            Msg::AttachmentNameDuplicate,
                        );
                    } else {
                        draft.attachments.push(DraftAttachment {
                            id,
                            orig: None,
                            name,
                            size: data.len() as u64,
                            data: Some(data),
                        });
                    }
                }
                self.push_editor();
            }
            PickPurpose::EditorReplaceAttachment(id) => {
                let Some(data) = self.read_picked(path, MAX_ATTACHMENT_BYTES) else {
                    return;
                };
                if let Some(found) = self
                    .draft
                    .as_mut()
                    .and_then(|d| d.attachments.iter_mut().find(|a| a.id == id))
                {
                    found.size = data.len() as u64;
                    found.data = Some(data);
                }
                self.push_editor();
            }
            PickPurpose::EditorAddIcon => self.add_icon_from(path),
            // answered by the unlock screen and the database settings, never routed here
            PickPurpose::UnlockDatabase
            | PickPurpose::UnlockKeyFile
            | PickPurpose::CreatePath
            | PickPurpose::CreateKeyFileExisting
            | PickPurpose::CreateKeyFileNew
            | PickPurpose::DbSettingsKeyFile => {}
        }
    }

    fn read_picked(&mut self, path: &std::path::Path, max: u64) -> Option<Zeroizing<Vec<u8>>> {
        match self.services.files.read(path, max) {
            Ok(data) => Some(data),
            Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
                self.notify(NoticeKind::Error, Msg::AttachmentTooLarge);
                None
            }
            Err(error) => {
                self.notify(NoticeKind::Error, Msg::FileReadFailed(error.to_string()));
                None
            }
        }
    }

    fn add_icon_from(&mut self, path: &std::path::Path) {
        let Some(data) = self.read_picked(path, core::MAX_CUSTOM_ICON_BYTES as u64) else {
            return;
        };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
        let Some(db) = self.db.as_mut() else {
            return;
        };
        match db.vault_mut().add_custom_icon(&data, name.as_deref()) {
            Ok(icon) => {
                if let Some(draft) = self.draft.as_mut() {
                    draft.icon = Some(IconRef::Custom(crate::convert::icon_id(icon)));
                }
                self.after_mutation();
                self.push_editor();
                self.push_icons();
            }
            Err(error) => {
                if let Some(draft) = self.draft.as_mut() {
                    draft.error(EditorPart::Icon, edit_msg(&error));
                }
                self.push_editor();
            }
        }
    }

    pub(crate) fn push_icons(&mut self) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let icons = db.icons();
        self.push_global(StateUpdate::Icons(icons));
    }

    fn editor_save_attachment(&mut self, attachment: AttachmentId) {
        let Some(found) = self
            .draft
            .as_ref()
            .and_then(|d| d.attachments.iter().find(|a| a.id == attachment.get()))
        else {
            return;
        };
        let name = found.name.clone();
        self.request_pick(
            PickPurpose::EditorSaveAttachment(attachment.get()),
            PickRequest::SaveAttachment {
                suggested_name: name,
            },
        );
    }

    fn write_draft_attachment(&mut self, id: u64, path: &std::path::Path) {
        let Some(draft) = self.draft.as_ref() else {
            return;
        };
        let Some(found) = draft.attachments.iter().find(|a| a.id == id) else {
            return;
        };
        let result = match (&found.data, &found.orig, draft.entry, self.db.as_ref()) {
            (Some(data), _, _, _) => self.services.files.write(path, data),
            (None, Some(orig), Some(entry), Some(db)) => {
                match db.vault().read_attachment(entry, orig) {
                    Ok(data) => self.services.files.write(path, data.as_slice()),
                    Err(error) => {
                        self.notify(NoticeKind::Error, edit_msg(&error));
                        return;
                    }
                }
            }
            _ => return,
        };
        if let Err(error) = result {
            self.notify(NoticeKind::Error, Msg::FileWriteFailed(error.to_string()));
        }
    }

    // ---- icons, history: confirmed operations on the vault -----------------------------

    fn ask_delete_icon(&mut self, icon: core::CustomIconId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let Some(usage) = db.vault().custom_icon_usage(icon) else {
            return;
        };
        self.open_dialog(
            DialogKind::Confirm,
            Msg::DeleteIconTitle,
            Msg::DeleteIconText(usage.entries + usage.groups),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonDeleteForever),
                    ChoiceRole::Destructive,
                    Pending::DeleteIcon(icon),
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            Some(1),
            Some(1),
        );
    }

    pub(crate) fn delete_icon_confirmed(&mut self, icon: core::CustomIconId) {
        let result = self.vault_edit(|v| v.delete_custom_icon(icon));
        if result.is_ok() {
            let gone = IconRef::Custom(crate::convert::icon_id(icon));
            // an entry that used the icon went back to a standard one: the draft follows
            let fallback = self
                .draft
                .as_ref()
                .and_then(|draft| draft.entry)
                .and_then(|id| {
                    self.db
                        .as_ref()?
                        .vault()
                        .entry(id)
                        .map(|e| icon_ref(e.icon()))
                })
                .flatten();
            if let Some(draft) = self.draft.as_mut()
                && draft.icon == Some(gone)
            {
                draft.icon = fallback;
            }
            self.push_icons();
            self.after_mutation();
            self.push_editor();
        } else {
            self.finish_edit(result);
        }
    }

    fn version_index(version: VersionId) -> usize {
        usize::try_from(version.get()).unwrap_or(usize::MAX)
    }

    fn history_target(&self, version: VersionId) -> Option<(core::EntryId, usize, String)> {
        let id = self.draft.as_ref()?.entry?;
        let index = Self::version_index(version);
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let entry = self.db.as_ref()?.vault().entry(id)?;
        let found = entry.history_version(index)?;
        let date = ctx
            .date(found.times().modified)
            .unwrap_or_else(|| ctx.texts.msg(&Msg::UnknownTime));
        Some((id, index, date))
    }

    fn ask_restore_version(&mut self, version: VersionId) {
        let Some((id, index, date)) = self.history_target(version) else {
            return;
        };
        let dirty = self.draft.as_ref().is_some_and(Draft::is_dirty);
        self.open_dialog(
            DialogKind::Confirm,
            Msg::RestoreVersionTitle,
            Msg::RestoreVersionText(date, dirty),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonRestoreVersion),
                    ChoiceRole::Primary,
                    Pending::RestoreVersion(id, index),
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            Some(1),
            Some(1),
        );
    }

    fn ask_delete_version(&mut self, version: VersionId) {
        let Some((id, index, date)) = self.history_target(version) else {
            return;
        };
        self.open_dialog(
            DialogKind::Confirm,
            Msg::DeleteVersionTitle,
            Msg::DeleteVersionText(date),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonDeleteForever),
                    ChoiceRole::Destructive,
                    Pending::DeleteVersion(id, index),
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            Some(1),
            Some(1),
        );
    }

    fn ask_clear_history(&mut self) {
        let Some(id) = self.draft.as_ref().and_then(|d| d.entry) else {
            return;
        };
        let count = self
            .db
            .as_ref()
            .and_then(|db| db.vault().entry(id))
            .map_or(0, |entry| entry.history_count());
        if count == 0 {
            return;
        }
        self.open_dialog(
            DialogKind::Confirm,
            Msg::ClearHistoryTitle,
            Msg::ClearHistoryText(count),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonDeleteForever),
                    ChoiceRole::Destructive,
                    Pending::ClearHistory(id),
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            Some(1),
            Some(1),
        );
    }

    pub(crate) fn restore_version_confirmed(&mut self, entry: core::EntryId, index: usize) {
        let result = self.vault_edit(|v| v.restore_history_version(entry, index));
        let ok = result.is_ok();
        self.finish_edit(result);
        if ok {
            // the draft goes back to what the entry is now
            if let Some(db) = self.db.as_ref() {
                self.draft = Draft::load(db.vault(), entry, &*self.services.clock);
            }
            self.push_editor();
        }
    }

    pub(crate) fn delete_version_confirmed(&mut self, entry: core::EntryId, index: usize) {
        let result = self.vault_edit(|v| v.delete_history_version(entry, index));
        let ok = result.is_ok();
        self.finish_edit(result);
        if ok {
            self.push_editor();
        }
    }

    pub(crate) fn clear_history_confirmed(&mut self, entry: core::EntryId) {
        let result = self.vault_edit(|v| v.clear_history(entry));
        let ok = result.is_ok();
        self.finish_edit(result);
        if ok {
            self.push_editor();
        }
    }

    /// "View version" from the editor: the contract has no read-only version view in the
    /// editor, so the main window's detail pane shows it and is brought to the front.
    fn view_version_from_editor(&mut self, version: VersionId) {
        let Some(id) = self.draft.as_ref().and_then(|d| d.entry) else {
            return;
        };
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let index = Self::version_index(version);
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if db
            .vault()
            .entry(id)
            .and_then(|e| e.history_version(index))
            .is_none()
        {
            return;
        }
        db.selected = Some(id);
        db.viewing = Some(index);
        let updates = vec![
            StateUpdate::SelectedEntry(Some(entry_id(id))),
            StateUpdate::Detail(db.detail(&ctx).map(Box::new)),
        ];
        self.conceal_detail_reveals();
        self.push_all(Surface::Main, updates);
        self.transient(aegis_ui_api::Transient::Raise(Surface::Main));
    }

    // ---- generator -----------------------------------------------------------------------

    fn generator_action(&mut self, action: GeneratorAction) {
        match action {
            GeneratorAction::Open => {
                let Some(draft) = self.draft.as_mut() else {
                    return;
                };
                if draft.generator.is_none() {
                    draft.generator = Some(Generator {
                        options: generator_options_default(),
                        preview: None,
                        error: None,
                    });
                    self.generate_preview();
                }
            }
            GeneratorAction::Close => {
                if let Some(draft) = self.draft.as_mut() {
                    draft.generator = None;
                }
                self.conceal(RevealTarget::GeneratorPreview);
            }
            GeneratorAction::SetOptions(mut options) => {
                options.length =
                    u32::try_from(GENERATOR_LENGTH.clamp(u64::from(options.length))).unwrap_or(1);
                if let Some(generator) = self.draft.as_mut().and_then(|d| d.generator.as_mut()) {
                    generator.options = options;
                }
                self.generate_preview();
            }
            GeneratorAction::Regenerate => self.generate_preview(),
            GeneratorAction::Use => {
                let Some(draft) = self.draft.as_mut() else {
                    return;
                };
                let used = draft
                    .generator
                    .as_mut()
                    .and_then(|g| g.preview.take())
                    .map(|password| SecretText::copy_of(password.as_str()));
                if let Some(secret) = used {
                    draft.password = PasswordDraft::Set(secret);
                    draft.generator = None;
                    self.conceal(RevealTarget::GeneratorPreview);
                }
            }
        }
        self.push_editor();
    }

    /// Makes a new password with the generator's options. The GUI gets its text only when it asks
    /// ("show", D90/305); if it is shown now, the new one replaces it, otherwise nothing is sent.
    fn generate_preview(&mut self) {
        let was_shown = self
            .reveals
            .iter()
            .any(|r| r.target == RevealTarget::GeneratorPreview);
        let Some(generator) = self.draft.as_mut().and_then(|d| d.generator.as_mut()) else {
            return;
        };
        match pwgen::generate(&pwgen_options(&generator.options)) {
            Ok(password) => {
                generator.preview = Some(password);
                generator.error = None;
            }
            Err(error) => {
                generator.preview = None;
                generator.error = Some(match error {
                    pwgen::Error::NoCharacterClass => Msg::GeneratorNoClass,
                    pwgen::Error::ZeroLength => Msg::GeneratorZeroLength,
                    pwgen::Error::LengthBelowClassCount { .. } => Msg::GeneratorTooShort,
                    pwgen::Error::Random(_) => Msg::GeneratorRandomFailed,
                });
            }
        }
        let has_preview = generator.preview.is_some();
        if !was_shown {
            return;
        }
        if has_preview {
            self.reveal(RevealTarget::GeneratorPreview);
        } else {
            self.conceal(RevealTarget::GeneratorPreview);
        }
    }

    // ---- saving the draft ------------------------------------------------------------------

    fn editor_save(&mut self) {
        match self.apply_draft() {
            Some(id) => {
                self.close_editor();
                if let Some(db) = self.db.as_mut() {
                    db.selected = Some(id);
                    db.viewing = None;
                    db.reveal_group(db.vault().entry(id).map_or(db.group, |e| e.group()));
                }
                self.after_mutation();
            }
            None => self.push_editor(),
        }
    }

    /// Applies the draft for "save and lock/quit": true when it was applied.
    pub(crate) fn apply_draft_for_leave(&mut self) -> bool {
        match self.apply_draft() {
            Some(_) => {
                self.close_editor();
                self.after_mutation();
                true
            }
            None => {
                self.push_editor();
                false
            }
        }
    }

    /// Applies the draft to the vault. `Some(entry)` on success; on failure the first problem is
    /// recorded in the draft and nothing more is done (what was applied before stays applied,
    /// and a second try applies only the rest).
    fn apply_draft(&mut self) -> Option<core::EntryId> {
        let clock = &*self.services.clock;
        let draft = self.draft.as_mut()?;
        let db = self.db.as_mut()?;
        draft.errors.clear();
        match apply(db.vault_mut(), draft, clock) {
            Ok(id) => Some(id),
            Err((part, msg)) => {
                draft.invalidate_history();
                draft.error(part, msg);
                None
            }
        }
    }
}

type Problem = (EditorPart, Msg);

fn general(error: &core::EditError) -> Problem {
    (edit_part(error), edit_msg(error))
}

/// Applies the draft as the difference from the vault.
fn apply(
    vault: &mut Vault,
    draft: &mut Draft,
    clock: &dyn Clock,
) -> Result<core::EntryId, Problem> {
    let is_new = draft.entry.is_none();
    let password_text = match &draft.password {
        PasswordDraft::Set(secret) => Some(secret.as_str().to_owned()),
        PasswordDraft::Unchanged => None,
    };
    let password_text = password_text.map(Zeroizing::new);
    let id = match draft.entry {
        Some(id) => id,
        None => {
            let mut fields = EntryFields::new()
                .title(&draft.title)
                .username(&draft.username)
                .url(&draft.url)
                .notes(&draft.notes);
            if let Some(text) = &password_text {
                fields = fields.password(text);
            }
            let id = vault
                .create_entry(draft.group, &fields)
                .map_err(|e| general(&e))?;
            draft.entry = Some(id);
            draft.password = PasswordDraft::Unchanged;
            draft.password_present = password_text.as_ref().is_some_and(|t| !t.is_empty());
            id
        }
    };
    let mut changes = 0usize;

    // the five standard fields
    if !is_new {
        let mut fields = EntryFields::new()
            .title(&draft.title)
            .username(&draft.username)
            .url(&draft.url)
            .notes(&draft.notes);
        if let Some(text) = &password_text {
            fields = fields.password(text);
        }
        if vault.update_entry(id, &fields).map_err(|e| general(&e))? {
            changes += 1;
        }
        if password_text.is_some() {
            draft.password = PasswordDraft::Unchanged;
            draft.password_present = password_text.as_ref().is_some_and(|t| !t.is_empty());
        }
    }

    let tags: Vec<&str> = draft.tags.iter().map(String::as_str).collect();
    if vault.set_tags(id, &tags).map_err(|e| general(&e))? {
        changes += 1;
    }
    let expiry = match draft.expiry {
        Some(civil) => Some(
            timestamp_from_civil(civil, |t| clock.utc_offset_seconds_at(t))
                .ok_or((EditorPart::Expiry, Msg::ExpiryInvalid))?,
        ),
        None => None,
    };
    if vault.set_expiry(id, expiry).map_err(|e| general(&e))? {
        changes += 1;
    }
    let current_icon = vault.entry(id).and_then(|e| icon_ref(e.icon()));
    if draft.icon != current_icon {
        let wanted = draft.icon.map_or(core::IconRef::Standard(0), core_icon_ref);
        if vault.set_entry_icon(id, wanted).map_err(|e| general(&e))? {
            changes += 1;
        }
    }

    changes += apply_fields(vault, draft, id)?;
    changes += apply_other_urls(vault, draft, id)?;
    changes += apply_attachments(vault, draft, id)?;

    if draft.totp.changed {
        let changed = match &draft.totp.config {
            Some(config) => vault
                .set_totp(id, config)
                .map_err(|e| (EditorPart::Totp, totp_error_msg(&e)))?,
            None => vault.remove_totp(id).map_err(|e| general(&e))?,
        };
        if changed {
            changes += 1;
        }
        draft.totp.changed = false;
        draft.totp.invalid = false;
    }

    // one history version for the whole save: keep the oldest new one (the state before the
    // save), drop the intermediate ones
    if is_new {
        vault.clear_history(id).map_err(|e| general(&e))?;
    } else if changes > 1 {
        for _ in 1..changes {
            let count = vault.entry(id).map_or(0, |e| e.history_count());
            if count == 0 {
                break;
            }
            vault
                .delete_history_version(id, count - 1)
                .map_err(|e| general(&e))?;
        }
    }
    Ok(id)
}

fn apply_fields(vault: &mut Vault, draft: &mut Draft, id: core::EntryId) -> Result<usize, Problem> {
    let mut changes = 0usize;
    let removed: Vec<String> = std::mem::take(&mut draft.removed_fields);
    for name in removed {
        match vault.delete_custom_field(id, &name) {
            Ok(()) => changes += 1,
            Err(core::EditError::FieldNotFound(_)) => {}
            Err(error) => return Err(general(&error)),
        }
    }
    for index in 0..draft.fields.len() {
        let field_id = FieldId::new(draft.fields[index].id);
        let part = EditorPart::Field(field_id);
        let fail = |error: core::EditError| (part, edit_msg(&error));
        let (orig, name, protected) = {
            let field = &draft.fields[index];
            (field.orig.clone(), field.name.clone(), field.protected)
        };
        match orig {
            None => {
                let text: Zeroizing<String> = match &draft.fields[index].value {
                    FieldValue::Plain(v) => Zeroizing::new(v.clone()),
                    FieldValue::Secret { current, .. } => Zeroizing::new(
                        current
                            .as_ref()
                            .map(|s| s.as_str().to_owned())
                            .unwrap_or_default(),
                    ),
                };
                vault
                    .add_custom_field(id, &name, &text, protected)
                    .map_err(fail)?;
                changes += 1;
                let field = &mut draft.fields[index];
                field.orig = Some(name);
                if let FieldValue::Secret {
                    current,
                    original_present,
                } = &mut field.value
                {
                    *original_present = !text.is_empty();
                    *current = None;
                }
            }
            Some(old) => {
                let mut current_name = old.clone();
                if old != name {
                    if vault.rename_custom_field(id, &old, &name).map_err(fail)? {
                        changes += 1;
                    }
                    current_name = name.clone();
                    draft.fields[index].orig = Some(name.clone());
                }
                let stored_protected = vault
                    .entry(id)
                    .and_then(|e| {
                        e.custom_fields()
                            .find(|f| f.name == current_name)
                            .map(|f| f.protected)
                    })
                    .unwrap_or(protected);
                if stored_protected != protected
                    && vault
                        .set_custom_field_protected(id, &current_name, protected)
                        .map_err(fail)?
                {
                    changes += 1;
                }
                let new_value: Option<Zeroizing<String>> = match &draft.fields[index].value {
                    FieldValue::Plain(v) => Some(Zeroizing::new(v.clone())),
                    FieldValue::Secret { current, .. } => current
                        .as_ref()
                        .map(|s| Zeroizing::new(s.as_str().to_owned())),
                };
                if let Some(value) = new_value {
                    if vault
                        .set_custom_field_value(id, &current_name, &value)
                        .map_err(fail)?
                    {
                        changes += 1;
                    }
                    if let FieldValue::Secret {
                        current,
                        original_present,
                    } = &mut draft.fields[index].value
                    {
                        *original_present = !value.is_empty();
                        *current = None;
                    }
                }
            }
        }
    }
    Ok(changes)
}

/// Saves the other URLs as KeePassXC 2.8 keeps them, in fields named `KP2A_URL`, `KP2A_URL_1`, ...:
/// a URL that was there keeps its field (and name), a new one takes the first free name, one
/// that was emptied or removed loses its field, and no empty field is written.
fn apply_other_urls(
    vault: &mut Vault,
    draft: &mut Draft,
    id: core::EntryId,
) -> Result<usize, Problem> {
    let fail = |error: core::EditError| general(&error);
    let mut changes = 0usize;
    let removed: Vec<String> = std::mem::take(&mut draft.removed_urls);
    for name in removed {
        match vault.delete_custom_field(id, &name) {
            Ok(()) => changes += 1,
            Err(core::EditError::FieldNotFound(_)) => {}
            Err(error) => return Err(fail(error)),
        }
    }
    for index in 0..draft.other_urls.len() {
        let value = draft.other_urls[index].value.trim().to_owned();
        match draft.other_urls[index].orig.clone() {
            Some(name) if value.is_empty() => {
                vault.delete_custom_field(id, &name).map_err(fail)?;
                changes += 1;
                draft.other_urls[index].orig = None;
            }
            Some(name) => {
                if vault
                    .set_custom_field_value(id, &name, &value)
                    .map_err(fail)?
                {
                    changes += 1;
                }
            }
            None if value.is_empty() => {}
            None => {
                let taken: Vec<String> = vault
                    .entry(id)
                    .map(|e| e.custom_fields().map(|f| f.name.to_owned()).collect())
                    .unwrap_or_default();
                let name = free_additional_url_name(taken.iter().map(String::as_str));
                vault
                    .add_custom_field(id, &name, &value, false)
                    .map_err(fail)?;
                changes += 1;
                draft.other_urls[index].orig = Some(name);
            }
        }
    }
    Ok(changes)
}

fn apply_attachments(
    vault: &mut Vault,
    draft: &mut Draft,
    id: core::EntryId,
) -> Result<usize, Problem> {
    let mut changes = 0usize;
    let removed: Vec<String> = std::mem::take(&mut draft.removed_attachments);
    for name in removed {
        match vault.delete_attachment(id, &name) {
            Ok(()) => changes += 1,
            Err(core::EditError::AttachmentNotFound(_)) => {}
            Err(error) => return Err(general(&error)),
        }
    }
    for index in 0..draft.attachments.len() {
        let part = EditorPart::Attachment(AttachmentId::new(draft.attachments[index].id));
        let fail = |error: core::EditError| (part, edit_msg(&error));
        let (orig, name) = {
            let a = &draft.attachments[index];
            (a.orig.clone(), a.name.clone())
        };
        match orig {
            None => {
                let data = draft.attachments[index].data.take();
                let Some(data) = data else {
                    continue;
                };
                if let Err(error) = vault.add_attachment(id, &name, &data) {
                    draft.attachments[index].data = Some(data);
                    return Err(fail(error));
                }
                changes += 1;
                draft.attachments[index].orig = Some(name);
            }
            Some(old) => {
                if let Some(data) = draft.attachments[index].data.take() {
                    match vault.replace_attachment(id, &old, &data) {
                        Ok(changed) => {
                            if changed {
                                changes += 1;
                            }
                        }
                        Err(error) => {
                            draft.attachments[index].data = Some(data);
                            return Err(fail(error));
                        }
                    }
                }
                if old != name {
                    if vault.rename_attachment(id, &old, &name).map_err(fail)? {
                        changes += 1;
                    }
                    draft.attachments[index].orig = Some(name);
                }
            }
        }
    }
    Ok(changes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_core::vault::{CreateOptions, Credentials, CryptoSettings, Kdf};

    #[test]
    fn draft_is_dirty_compares_by_reference_and_matches_content_equality() {
        let settings = CryptoSettings {
            kdf: Kdf::AesKdf { rounds: 1 },
            ..CryptoSettings::default()
        };
        let vault = Vault::create(
            "Test",
            Credentials::new().with_password("pw"),
            &settings,
            &CreateOptions::default(),
        )
        .unwrap();
        let root = vault.root().id();
        let mut draft = Draft::fresh(root, "user");
        assert!(!draft.is_dirty());

        // title change & revert
        draft.title = "Bank".into();
        assert!(draft.is_dirty());
        draft.title.clear();
        assert!(!draft.is_dirty());

        // whitespace-only other URL counts as empty (matches content() filtering)
        let uid = draft.token();
        draft.other_urls.push(DraftUrl {
            id: uid,
            orig: None,
            value: "   ".into(),
        });
        assert!(!draft.is_dirty());
        draft.other_urls[0].value = " https://a.example ".into();
        assert!(draft.is_dirty());
        draft.other_urls[0].value.clear();
        assert!(!draft.is_dirty());

        // custom fields: plain & secret
        let fid = draft.token();
        draft.fields.push(DraftField {
            id: fid,
            orig: Some("Note".into()),
            name: "Note".into(),
            protected: false,
            value: FieldValue::Plain("v1".into()),
        });
        draft.original = Some(draft.content());
        assert!(!draft.is_dirty());
        draft.fields[0].value = FieldValue::Plain("v2".into());
        assert!(draft.is_dirty());
        draft.fields[0].value = FieldValue::Plain("v1".into());
        assert!(!draft.is_dirty());

        // password set marks dirty
        draft.password = PasswordDraft::Set(SecretText::copy_of("new-secret"));
        assert!(draft.is_dirty());
        draft.password = PasswordDraft::Unchanged;
        assert!(!draft.is_dirty());

        // tags change & revert
        draft.tags.push("work".into());
        assert!(draft.is_dirty());
        draft.tags.clear();
        assert!(!draft.is_dirty());
    }
}
