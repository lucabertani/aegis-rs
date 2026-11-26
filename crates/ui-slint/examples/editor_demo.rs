//! The entry editor with made-up data: the real GUI (`aegis_ui_slint::Gui`) driven by a small fake
//! app that stands in for `aegis-app`, so the editor can be tried by hand and photographed (step
//! 4.4a). It opens no file and writes nothing: the fake app keeps a few entries in memory, applies
//! what the editor sends to a draft, and answers the way the real one does (the password is not
//! sent until it is revealed, a typed value replaces it, cancelling a changed draft asks first).
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example editor_demo
//! cargo run --release -p aegis-ui-slint --example editor_demo -- --editor --light --italian
//! ```
//!
//! Options: `--editor` (opens the editor on the first entry at the start), `--new` (opens it on a
//! new entry), `--light`, `--italian`, `--select <n>` (selects the n-th entry of the list),
//! `--generator` (opens the password generator in the editor). The first entry has attachments
//! and a history (4.4b); the demo changes the made-up data and writes nothing. The eye button of a
//! history version shows it over the editor, as the app does.
//! The icons the demo adds are little coloured discs drawn by this file as PNG images, so that the
//! custom icons of the editor, of the list and of the tree can be seen.
//!
//! The texts of this file are demo texts: this is an example, not the library.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, Bounds, Catalog, ChoiceId, ChoiceRole,
    CivilDateTime, CustomIcon, CustomIconId, DatabaseHeader, Dialog, DialogChoice, DialogId,
    DialogKind, EditorAction, EditorField, EditorPart, EditorTarget, EntryDetail, EntryEditor,
    EntryId, EntryList, EntryRow, FieldError, FieldId, FieldRow, GroupId, GroupNode, GroupTree,
    IconRef, IconTable, Language, Lifecycle, MainAction, MainWindow, Notice, NoticeKind, Pane,
    RevealTarget, Revision, RowOrder, RowTable, RowView, SecretState, SecretText, Snapshot,
    StateUpdate, Strength, StrengthLevel, TextKey, Theme, TotpEditor, TotpStatus, Transient,
    UiUpdate, UpdateSink,
};
use aegis_ui_api::{
    AttachmentId, AttachmentRow, GeneratorAction, GeneratorOptions, GeneratorPanel, HistoryRow,
    VersionId,
};
use aegis_ui_slint::Gui;

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::Ok => ("OK", "OK"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::Save => ("Save", "Salva"),
        TextKey::Delete => ("Delete", "Elimina"),
        TextKey::Restore => ("Restore", "Ripristina"),
        TextKey::Copy => ("Copy", "Copia"),
        TextKey::Reveal => ("Show", "Mostra"),
        TextKey::Conceal => ("Hide", "Nascondi"),
        TextKey::Back => ("Back", "Indietro"),
        TextKey::Add => ("Add", "Aggiungi"),
        TextKey::Remove => ("Remove", "Rimuovi"),
        TextKey::AppLock => ("Lock the database", "Blocca il database"),
        TextKey::AppSaveDatabase => ("Save the database", "Salva il database"),
        TextKey::MainGroups => ("Groups", "Gruppi"),
        TextKey::MainEntries => ("Entries", "Voci"),
        TextKey::MainDetails => ("Details", "Dettagli"),
        TextKey::MainSearchPlaceholder => ("Search", "Cerca"),
        TextKey::MainClearSearch => ("Clear the search", "Cancella la ricerca"),
        TextKey::MainNoSelection => ("Select an entry", "Seleziona una voce"),
        TextKey::MainNoEntries => ("No entries", "Nessuna voce"),
        TextKey::MainNewEntry => ("New entry", "Nuova voce"),
        TextKey::MainEditEntry => ("Edit entry", "Modifica voce"),
        TextKey::MainDeleteEntry => ("Delete entry", "Elimina voce"),
        TextKey::MainNewGroup => ("New group", "Nuovo gruppo"),
        TextKey::MainRenameGroup => ("Rename group", "Rinomina gruppo"),
        TextKey::MainDeleteGroup => ("Delete group", "Elimina gruppo"),
        TextKey::MainEmptyRecycleBin => ("Empty recycle bin", "Svuota il cestino"),
        TextKey::MainOpenUrl => ("Open URL", "Apri URL"),
        TextKey::MainUnsaved => ("Unsaved changes", "Modifiche non salvate"),
        TextKey::MainReadOnly => ("Read-only file", "File di sola lettura"),
        TextKey::MainExpired => ("Expired", "Scaduta"),
        TextKey::FieldTitle => ("Title", "Titolo"),
        TextKey::FieldUsername => ("User name", "Nome utente"),
        TextKey::FieldPassword => ("Password", "Password"),
        TextKey::FieldUrl => ("URL", "URL"),
        TextKey::FieldNotes => ("Notes", "Note"),
        TextKey::FieldTags => ("Tags", "Etichette"),
        TextKey::FieldExpiry => ("Expires", "Scade"),
        TextKey::FieldNeverExpires => ("Never expires", "Non scade"),
        TextKey::FieldIcon => ("Icon", "Icona"),
        TextKey::FieldCustomFields => ("Custom fields", "Campi personalizzati"),
        TextKey::FieldProtected => ("Protected", "Protetto"),
        TextKey::FieldAttachments => ("Attachments", "Allegati"),
        TextKey::FieldHistory => ("History", "Cronologia"),
        TextKey::FieldTotp => ("One-time password", "Password monouso"),
        TextKey::FieldCreated => ("Created", "Creata"),
        TextKey::FieldModified => ("Modified", "Modificata"),
        TextKey::EditorTitleNew => ("New entry", "Nuova voce"),
        TextKey::EditorTitleEdit => ("Edit entry", "Modifica voce"),
        TextKey::EditorAddField => ("Add field", "Aggiungi campo"),
        TextKey::EditorFieldName => ("Field name", "Nome del campo"),
        TextKey::EditorFieldValue => ("Value", "Valore"),
        TextKey::EditorStandardIcons => ("Standard icons", "Icone standard"),
        TextKey::EditorCustomIcons => ("Custom icons", "Icone personalizzate"),
        TextKey::EditorAddCustomIcon => ("Add custom icon", "Aggiungi icona personalizzata"),
        TextKey::EditorAddAttachment => ("Add attachment", "Aggiungi allegato"),
        TextKey::EditorSaveAttachment => ("Save to file…", "Salva su file…"),
        TextKey::EditorReplaceAttachment => ("Replace…", "Sostituisci…"),
        TextKey::EditorHistoryView => ("Show this version", "Mostra questa versione"),
        TextKey::EditorHistoryRestore => ("Restore this version", "Ripristina questa versione"),
        TextKey::EditorHistoryDelete => ("Delete this version", "Elimina questa versione"),
        TextKey::EditorHistoryClear => ("Delete all versions", "Elimina tutte le versioni"),
        TextKey::EditorViewingVersion => (
            "Viewing an older version",
            "Stai vedendo una versione precedente",
        ),
        TextKey::GenTitle => ("Password generator", "Generatore di password"),
        TextKey::GenLength => ("Length", "Lunghezza"),
        TextKey::GenLowercase => ("Lowercase (a-z)", "Minuscole (a-z)"),
        TextKey::GenUppercase => ("Uppercase (A-Z)", "Maiuscole (A-Z)"),
        TextKey::GenDigits => ("Digits (0-9)", "Cifre (0-9)"),
        TextKey::GenSymbols => ("Symbols", "Simboli"),
        TextKey::GenExcludeAmbiguous => (
            "Leave out look-alike characters",
            "Escludi caratteri simili",
        ),
        TextKey::GenEachClass => ("At least one of each type", "Almeno uno per tipo"),
        TextKey::GenRegenerate => ("Generate another", "Genera un'altra"),
        TextKey::GenUse => ("Use this password", "Usa questa password"),
        TextKey::GenStrength => ("Strength", "Robustezza"),
        TextKey::Close => ("Close", "Chiudi"),
        TextKey::StrengthVeryWeak => ("Very weak", "Molto debole"),
        TextKey::StrengthWeak => ("Weak", "Debole"),
        TextKey::StrengthFair => ("Fair", "Discreta"),
        TextKey::StrengthStrong => ("Strong", "Forte"),
        TextKey::StrengthVeryStrong => ("Very strong", "Molto forte"),
        TextKey::TotpInvalid => ("Invalid one-time password", "Password monouso non valida"),
        _ => return key.id().to_owned(),
    };
    if italian { it } else { en }.to_owned()
}

// ---- a PNG, drawn here, so that there is a custom icon to show ---------------------------------

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for byte in bytes {
        a = (a + u32::from(*byte)) % 65_521;
        b = (b + a) % 65_521;
    }
    (b << 16) | a
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend((data.len() as u32).to_be_bytes());
    let mut body = kind.to_vec();
    body.extend(data);
    out.extend(&body);
    out.extend(crc32(&body).to_be_bytes());
}

/// A `size` x `size` PNG: a disc of `color` with a lighter ring, on a transparent background.
fn disc_png(size: u32, color: [u8; 3]) -> Vec<u8> {
    let centre = (size as f32 - 1.0) / 2.0;
    let radius = size as f32 / 2.0 - 1.0;
    let mut raw = Vec::new();
    for y in 0..size {
        raw.push(0);
        for x in 0..size {
            let (dx, dy) = (x as f32 - centre, y as f32 - centre);
            let distance = (dx * dx + dy * dy).sqrt();
            if distance <= radius * 0.55 {
                raw.extend([255, 255, 255, 255]);
            } else if distance <= radius {
                raw.extend([color[0], color[1], color[2], 255]);
            } else {
                raw.extend([0, 0, 0, 0]);
            }
        }
    }
    // zlib, with stored (uncompressed) blocks
    let mut zlib = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (at, block) in blocks.iter().enumerate() {
        zlib.push(u8::from(at + 1 == blocks.len()));
        let length = block.len() as u16;
        zlib.extend(length.to_le_bytes());
        zlib.extend((!length).to_le_bytes());
        zlib.extend(*block);
    }
    zlib.extend(adler32(&raw).to_be_bytes());
    let mut header = Vec::new();
    header.extend(size.to_be_bytes());
    header.extend(size.to_be_bytes());
    header.extend([8, 6, 0, 0, 0]);
    let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    chunk(&mut png, b"IHDR", &header);
    chunk(&mut png, b"IDAT", &zlib);
    chunk(&mut png, b"IEND", &[]);
    png
}

fn attachment_rows(list: &[(u64, String, u64)]) -> Vec<AttachmentRow> {
    list.iter()
        .map(|(id, name, size)| AttachmentRow {
            id: AttachmentId::new(*id),
            name: name.clone(),
            size_bytes: *size,
            size_text: if *size >= 1024 {
                format!("{} KB", size / 1024)
            } else {
                format!("{size} B")
            },
        })
        .collect()
}

fn history_rows(list: &[(String, String)]) -> Vec<HistoryRow> {
    list.iter()
        .enumerate()
        .map(|(n, (modified, title))| HistoryRow {
            id: VersionId::new(n as u64),
            modified: modified.clone(),
            title: title.clone(),
        })
        .collect()
}

fn icon_id(n: u8) -> CustomIconId {
    CustomIconId::from_bytes([n; 16])
}

// ---- the data ------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct Field {
    name: String,
    value: String,
    protected: bool,
}

#[derive(Debug, Clone, PartialEq)]
struct Entry {
    title: String,
    username: String,
    url: String,
    notes: String,
    password: String,
    tags: Vec<String>,
    expiry: Option<CivilDateTime>,
    icon: Option<IconRef>,
    fields: Vec<Field>,
    /// Id, name and size in bytes.
    attachments: Vec<(u64, String, u64)>,
    /// When it was replaced, and its title (oldest first).
    history: Vec<(String, String)>,
    group: usize,
}

struct Proposal {
    options: GeneratorOptions,
    password: Option<String>,
    error: Option<String>,
}

struct Draft {
    generator: Option<Proposal>,
    next_attachment: u64,
    /// The entry being edited; `None`: a new one.
    index: Option<usize>,
    entry: Entry,
    original: Entry,
    password_changed: bool,
    /// The ids of the custom fields, in order.
    ids: Vec<u64>,
    next_id: u64,
    errors: Vec<FieldError>,
}

const GROUPS: [(&str, u8); 3] = [("Email", 19), ("Work", 48), ("Shopping", 48)];

fn gid(n: usize) -> GroupId {
    GroupId::from_bytes([n as u8 + 1; 16])
}

fn eid(n: usize) -> EntryId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    EntryId::from_bytes(bytes)
}

struct Demo {
    entries: Vec<Entry>,
    icons: Vec<(u8, Vec<u8>)>,
    group: usize,
    selected: Option<usize>,
    revision: u64,
    draft: Option<Draft>,
    dialogs: Vec<Dialog>,
    discard: Option<(DialogId, ChoiceId)>,
    next_token: u64,
    italian: bool,
    dark: bool,
    unsaved: bool,
    /// The history version the detail pane shows.
    viewing: Option<usize>,
    counter: u64,
}

fn expiry(year: i32, month: u8, day: u8) -> CivilDateTime {
    CivilDateTime {
        year,
        month,
        day,
        hour: 12,
        minute: 0,
    }
}

impl Demo {
    fn new(italian: bool, dark: bool) -> Self {
        let site = |title: &str, group: usize, icon: Option<IconRef>| Entry {
            title: title.to_owned(),
            username: format!("luca@{}.example.com", title.to_lowercase()),
            url: format!("https://www.{}.example.com/login", title.to_lowercase()),
            notes: "Recovery codes are in the safe.\nAsk before changing the phone number."
                .to_owned(),
            password: "correct-horse-battery-staple-9".to_owned(),
            tags: vec!["personal".to_owned(), "2fa".to_owned()],
            expiry: None,
            icon,
            fields: vec![
                Field {
                    name: "Customer number".to_owned(),
                    value: "48 220 917".to_owned(),
                    protected: false,
                },
                Field {
                    name: "PIN".to_owned(),
                    value: "4815".to_owned(),
                    protected: true,
                },
            ],
            attachments: Vec::new(),
            history: Vec::new(),
            group,
        };
        let mut entries = vec![
            site("GitHub", 0, Some(IconRef::Custom(icon_id(1)))),
            site("Gmail", 0, Some(IconRef::Standard(19))),
            site("Amazon", 0, None),
            site("Netflix", 1, Some(IconRef::Custom(icon_id(2)))),
            site("Spotify", 1, Some(IconRef::Standard(37))),
        ];
        entries[2].expiry = Some(expiry(2026, 3, 31));
        entries[0].attachments = vec![
            (1, "recovery-codes.txt".to_owned(), 1_843),
            (2, "contract.pdf".to_owned(), 482_113),
        ];
        entries[0].history = vec![
            ("2025-06-02 10:14".to_owned(), "GitHub (old)".to_owned()),
            ("2026-01-19 08:40".to_owned(), "GitHub personal".to_owned()),
            ("2026-09-30 21:05".to_owned(), "GitHub".to_owned()),
        ];
        Self {
            entries,
            icons: vec![
                (1, disc_png(64, [214, 80, 60])),
                (2, disc_png(64, [40, 150, 110])),
            ],
            group: 0,
            selected: None,
            revision: 1,
            draft: None,
            dialogs: Vec::new(),
            discard: None,
            next_token: 100,
            italian,
            dark,
            unsaved: false,
            viewing: None,
            counter: 0,
        }
    }

    fn token(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn catalog(&self) -> Arc<Catalog> {
        let italian = self.italian;
        let language = if italian {
            Language::Italian
        } else {
            Language::English
        };
        Arc::new(Catalog::build(language, |key| text_of(key, italian)))
    }

    fn icon_table(&self) -> IconTable {
        IconTable {
            icons: self
                .icons
                .iter()
                .map(|(n, png)| CustomIcon {
                    id: icon_id(*n),
                    png: Arc::from(png.as_slice()),
                })
                .collect(),
        }
    }

    fn header(&self) -> DatabaseHeader {
        DatabaseHeader {
            // the root group of this database has no name: the tree shows the database's
            name: "Family".to_owned(),
            path: "C:\\demo\\Family.kdbx".to_owned(),
            unsaved: self.unsaved,
            read_only: false,
        }
    }

    fn tree(&self) -> GroupTree {
        let mut nodes = vec![GroupNode {
            id: gid(99),
            depth: 0,
            name: String::new(),
            icon: Some(IconRef::Custom(icon_id(2))),
            entry_count: 0,
            has_children: true,
            expanded: true,
            is_recycle_bin: false,
            in_recycle_bin: false,
        }];
        for (n, (name, icon)) in GROUPS.iter().enumerate() {
            nodes.push(GroupNode {
                id: gid(n),
                depth: 1,
                name: (*name).to_owned(),
                icon: Some(IconRef::Standard(*icon)),
                entry_count: self.entries.iter().filter(|e| e.group == n).count() as u32,
                has_children: false,
                expanded: false,
                is_recycle_bin: false,
                in_recycle_bin: false,
            });
        }
        GroupTree {
            nodes: Arc::from(nodes),
        }
    }

    fn list(&self) -> EntryList {
        let rows: Vec<EntryRow> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| EntryRow {
                id: eid(i),
                title: e.title.clone(),
                username: e.username.clone(),
                url: e.url.clone(),
                group_path: GROUPS[e.group].0.to_owned(),
                icon: e.icon,
                expired: e.expiry.is_some_and(|d| d.year < 2027),
                has_totp: false,
                has_attachments: false,
                in_recycle_bin: false,
            })
            .collect();
        let indices: Vec<u32> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.group == self.group)
            .map(|(i, _)| i as u32)
            .collect();
        EntryList {
            rows: RowView {
                table: RowTable {
                    revision: Revision::new(self.revision),
                    rows: Arc::from(rows),
                },
                order: RowOrder {
                    table: Revision::new(self.revision),
                    indices: Arc::from(indices),
                },
            },
            selected: self.selected.map(eid),
        }
    }

    fn detail(&self) -> Option<Box<EntryDetail>> {
        let i = self.selected?;
        let e = self.entries.get(i)?;
        let viewing = self.viewing.filter(|v| *v < e.history.len());
        Some(Box::new(EntryDetail {
            id: eid(i),
            version: viewing.map(|v| VersionId::new(v as u64)),
            title: viewing.map_or_else(|| e.title.clone(), |v| e.history[v].1.clone()),
            username: e.username.clone(),
            url: e.url.clone(),
            notes: e.notes.clone(),
            has_password: !e.password.is_empty(),
            tags: e.tags.clone(),
            icon: e.icon,
            expiry: e.expiry.map(|d| {
                format!(
                    "{}-{:02}-{:02} {:02}:{:02}",
                    d.year, d.month, d.day, d.hour, d.minute
                )
            }),
            expired: e.expiry.is_some_and(|d| d.year < 2027),
            created: Some("2025-03-14 09:21".to_owned()),
            modified: Some("2026-11-02 18:05".to_owned()),
            fields: e
                .fields
                .iter()
                .enumerate()
                .map(|(n, f)| FieldRow {
                    id: FieldId::new(n as u64 + 1),
                    name: f.name.clone(),
                    protected: f.protected,
                    value: (!f.protected).then(|| f.value.clone()),
                })
                .collect(),
            attachments: attachment_rows(&e.attachments),
            totp: TotpStatus::None,
            history: history_rows(&e.history),
            passkeys: Vec::new(),
            in_recycle_bin: false,
        }))
    }

    fn editor(&self) -> Option<Box<EntryEditor>> {
        let draft = self.draft.as_ref()?;
        let e = &draft.entry;
        Some(Box::new(EntryEditor {
            target: match draft.index {
                Some(i) => EditorTarget::Existing(eid(i)),
                None => EditorTarget::New {
                    group: gid(e.group),
                },
            },
            group_path: GROUPS[e.group].0.to_owned(),
            title: e.title.clone(),
            username: e.username.clone(),
            url: e.url.clone(),
            notes: e.notes.clone(),
            password: SecretState {
                has_value: !e.password.is_empty(),
                changed: draft.password_changed,
            },
            password_strength: (draft.password_changed && !e.password.is_empty()).then(|| {
                let level = match e.password.len() {
                    0..=5 => StrengthLevel::VeryWeak,
                    6..=8 => StrengthLevel::Weak,
                    9..=11 => StrengthLevel::Fair,
                    12..=17 => StrengthLevel::Strong,
                    _ => StrengthLevel::VeryStrong,
                };
                Strength {
                    level,
                    entropy_bits: (e.password.len() * 5) as u16,
                }
            }),
            tags: e.tags.clone(),
            known_tags: Arc::from(vec![
                "bank".to_owned(),
                "family".to_owned(),
                "personal".to_owned(),
                "2fa".to_owned(),
                "work".to_owned(),
            ]),
            expiry: e.expiry,
            icon: e.icon,
            fields: e
                .fields
                .iter()
                .zip(&draft.ids)
                .map(|(f, id)| EditorField {
                    id: FieldId::new(*id),
                    name: f.name.clone(),
                    protected: f.protected,
                    value: (!f.protected).then(|| f.value.clone()),
                    secret: SecretState {
                        has_value: !f.value.is_empty(),
                        changed: false,
                    },
                })
                .collect(),
            attachments: attachment_rows(&e.attachments),
            history: history_rows(&e.history),
            totp: TotpEditor {
                status: TotpStatus::None,
                params: None,
                secret: SecretState::default(),
                digits: Bounds { min: 6, max: 8 },
                period: Bounds {
                    min: 1,
                    max: 86_400,
                },
            },
            passkeys: Vec::new(),
            generator: draft.generator.as_ref().map(|g| GeneratorPanel {
                options: g.options,
                length: Bounds { min: 1, max: 256 },
                strength: g.password.as_ref().map(|_| Strength {
                    level: match g.options.length {
                        0..=7 => StrengthLevel::Weak,
                        8..=11 => StrengthLevel::Fair,
                        12..=19 => StrengthLevel::Strong,
                        _ => StrengthLevel::VeryStrong,
                    },
                    entropy_bits: (g.options.length * 6) as u16,
                }),
                has_preview: g.password.is_some(),
                error: g.error.clone(),
            }),
            errors: draft.errors.clone(),
            dirty: draft.entry != draft.original,
        }))
    }

    fn open(&mut self, index: Option<usize>, group: usize) {
        let entry = match index {
            Some(i) => self.entries[i].clone(),
            None => Entry {
                title: String::new(),
                username: "luca".to_owned(),
                url: String::new(),
                notes: String::new(),
                password: String::new(),
                tags: Vec::new(),
                expiry: None,
                icon: None,
                fields: Vec::new(),
                attachments: Vec::new(),
                history: Vec::new(),
                group,
            },
        };
        let ids: Vec<u64> = (1..=entry.fields.len() as u64).collect();
        self.draft = Some(Draft {
            index,
            original: entry.clone(),
            entry,
            password_changed: false,
            generator: None,
            next_attachment: 100,
            next_id: ids.len() as u64 + 1,
            ids,
            errors: Vec::new(),
        });
    }

    fn snapshot(&self, editor: bool) -> Snapshot {
        let language = if self.italian {
            Language::Italian
        } else {
            Language::English
        };
        let mut snapshot = Snapshot::new(
            self.catalog(),
            Appearance {
                theme: if self.dark { Theme::Dark } else { Theme::Light },
                language,
            },
            Lifecycle::Unlocked,
        );
        snapshot.icons = self.icon_table();
        snapshot.main = Some(Box::new(MainWindow {
            header: self.header(),
            groups: self.tree(),
            selected_group: Some(gid(self.group)),
            search_query: String::new(),
            list: self.list(),
            detail: self.detail(),
            focus: Pane::Entries,
        }));
        if editor {
            snapshot.editor = self.editor();
        }
        snapshot.dialogs = self.dialogs.clone();
        snapshot
    }
}

struct FakeApp {
    state: Mutex<Demo>,
    gui: Arc<dyn UpdateSink>,
    start: Start,
}

struct Start {
    generator: bool,
    editor: bool,
    new: bool,
    select: Option<usize>,
}

impl FakeApp {
    fn lock(&self) -> MutexGuard<'_, Demo> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self, change: StateUpdate) {
        self.gui.send(UiUpdate::State(change));
    }

    fn say(&self, kind: NoticeKind, text: &str) {
        self.state(StateUpdate::Notice(Some(Notice {
            kind,
            text: text.to_owned(),
        })));
    }

    fn push_editor(&self, demo: &Demo) {
        self.state(StateUpdate::Editor(demo.editor()));
    }

    fn refresh(&self, demo: &mut Demo) {
        demo.revision += 1;
        self.state(StateUpdate::EntryList(demo.list()));
        self.state(StateUpdate::Groups {
            tree: demo.tree(),
            selected: Some(gid(demo.group)),
        });
        self.state(StateUpdate::Detail(demo.detail()));
        self.state(StateUpdate::Header(demo.header()));
    }

    fn close_editor(&self, demo: &mut Demo) {
        demo.draft = None;
        self.gui.send(UiUpdate::Transient(Transient::ConcealAll));
        self.state(StateUpdate::Editor(None));
    }

    fn main(&self, action: MainAction) {
        let mut demo = self.lock();
        match action {
            MainAction::SelectGroup(id) => {
                if let Some(group) = (0..GROUPS.len()).find(|g| gid(*g) == id) {
                    demo.group = group;
                    demo.selected = None;
                    demo.revision += 1;
                    self.state(StateUpdate::EntryList(demo.list()));
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: Some(id),
                    });
                    self.state(StateUpdate::Detail(None));
                }
            }
            MainAction::SelectEntry(entry) => {
                demo.selected =
                    entry.and_then(|id| (0..demo.entries.len()).find(|i| eid(*i) == id));
                self.gui.send(UiUpdate::Transient(Transient::ConcealAll));
                self.state(StateUpdate::SelectedEntry(demo.selected.map(eid)));
                self.state(StateUpdate::Detail(demo.detail()));
            }
            MainAction::NewEntry { group } => {
                let group = (0..GROUPS.len()).find(|g| gid(*g) == group).unwrap_or(0);
                demo.open(None, group);
                self.push_editor(&demo);
            }
            MainAction::EditEntry(id) => {
                if let Some(i) = (0..demo.entries.len()).find(|i| eid(*i) == id) {
                    let group = demo.entries[i].group;
                    demo.open(Some(i), group);
                    self.push_editor(&demo);
                }
            }
            MainAction::Focus(_) => {}
            MainAction::ShowVersion(version) => {
                demo.viewing = version.map(|v| v.get() as usize);
                self.gui.send(UiUpdate::Transient(Transient::ConcealAll));
                self.state(StateUpdate::Detail(demo.detail()));
            }
            other => {
                drop(demo);
                self.say(
                    NoticeKind::Info,
                    &format!("Demo: {other:?} does nothing here"),
                );
            }
        }
    }

    fn editor_action(&self, action: EditorAction) {
        let mut demo = self.lock();
        if demo.draft.is_none() {
            return;
        }
        match action {
            EditorAction::Save => {
                let draft = demo.draft.as_mut().expect("draft");
                if draft.entry.title.trim().is_empty() {
                    draft.errors = vec![FieldError {
                        part: EditorPart::Title,
                        message: "The title cannot be empty".to_owned(),
                    }];
                    self.push_editor(&demo);
                    return;
                }
                let draft = demo.draft.take().expect("draft");
                match draft.index {
                    Some(i) => demo.entries[i] = draft.entry,
                    None => {
                        demo.entries.push(draft.entry);
                        demo.selected = Some(demo.entries.len() - 1);
                    }
                }
                demo.unsaved = true;
                self.close_editor(&mut demo);
                self.refresh(&mut demo);
                drop(demo);
                self.say(
                    NoticeKind::Success,
                    "Entry saved (demo: nothing was written)",
                );
            }
            EditorAction::Cancel => {
                let dirty = demo.draft.as_ref().is_some_and(|d| d.entry != d.original);
                if dirty {
                    let id = DialogId::new(demo.token());
                    let discard = ChoiceId::new(demo.token());
                    let keep = ChoiceId::new(demo.token());
                    demo.dialogs.push(Dialog {
                        id,
                        kind: DialogKind::Confirm,
                        title: "Discard the changes?".to_owned(),
                        message: "The entry has changes that are not saved.".to_owned(),
                        detail: None,
                        choices: vec![
                            DialogChoice {
                                id: discard,
                                label: "Discard".to_owned(),
                                role: ChoiceRole::Destructive,
                            },
                            DialogChoice {
                                id: keep,
                                label: "Keep editing".to_owned(),
                                role: ChoiceRole::Cancel,
                            },
                        ],
                        default_choice: Some(keep),
                        cancel_choice: Some(keep),
                    });
                    demo.discard = Some((id, discard));
                    self.state(StateUpdate::Dialogs(demo.dialogs.clone()));
                } else {
                    self.close_editor(&mut demo);
                }
            }
            EditorAction::AddCustomIcon => {
                // the real app opens a file picker; the demo makes a disc of a new colour
                let n = demo.icons.len() as u8 + 1;
                let color = [
                    n.wrapping_mul(70),
                    n.wrapping_mul(130).wrapping_add(60),
                    n.wrapping_mul(40).wrapping_add(150),
                ];
                demo.icons.push((n, disc_png(64, color)));
                let table = demo.icon_table();
                self.state(StateUpdate::Icons(table));
                if let Some(draft) = demo.draft.as_mut() {
                    draft.entry.icon = Some(IconRef::Custom(icon_id(n)));
                }
                self.push_editor(&demo);
            }
            EditorAction::DeleteCustomIcon(id) => {
                demo.icons.retain(|(n, _)| icon_id(*n) != id);
                let table = demo.icon_table();
                self.state(StateUpdate::Icons(table));
                if let Some(draft) = demo.draft.as_mut()
                    && draft.entry.icon == Some(IconRef::Custom(id))
                {
                    draft.entry.icon = None;
                }
                self.push_editor(&demo);
            }
            EditorAction::Generator(action) => {
                self.generator(&mut demo, action);
                self.push_editor(&demo);
            }
            EditorAction::ViewVersion(version) => {
                // like the real app: the detail pane of the main window shows it
                if let Some(i) = demo.draft.as_ref().and_then(|d| d.index) {
                    demo.selected = Some(i);
                    demo.viewing = Some(version.get() as usize);
                    self.state(StateUpdate::SelectedEntry(Some(eid(i))));
                    self.state(StateUpdate::Detail(demo.detail()));
                    self.gui.send(UiUpdate::Transient(Transient::Raise(
                        aegis_ui_api::Surface::Main,
                    )));
                }
            }
            EditorAction::RestoreVersion(version) => {
                let at = version.get() as usize;
                let draft = demo.draft.as_mut().expect("draft");
                if let Some((_, title)) = draft.entry.history.get(at).cloned() {
                    draft.entry.title = title;
                    draft.entry.password = "restored-from-the-history-1".to_owned();
                    draft.password_changed = false;
                }
                // the draft is the version now: what the boxes held is gone
                self.gui
                    .send(UiUpdate::Transient(Transient::ClearSecretInputs));
                self.push_editor(&demo);
            }
            EditorAction::DeleteVersion(version) => {
                let at = version.get() as usize;
                let draft = demo.draft.as_mut().expect("draft");
                if at < draft.entry.history.len() {
                    draft.entry.history.remove(at);
                }
                self.push_editor(&demo);
            }
            EditorAction::ClearHistory => {
                demo.draft.as_mut().expect("draft").entry.history.clear();
                self.push_editor(&demo);
            }
            EditorAction::AddAttachment => {
                let draft = demo.draft.as_mut().expect("draft");
                let id = draft.next_attachment;
                draft.next_attachment += 1;
                let name = format!("scan-{id}.png");
                if draft.entry.attachments.iter().any(|a| a.1 == name) {
                    draft.errors.push(FieldError {
                        part: EditorPart::General,
                        message: "There is an attachment with this name already".to_owned(),
                    });
                } else {
                    draft.entry.attachments.push((id, name, 90_000 + id * 37));
                }
                self.push_editor(&demo);
            }
            EditorAction::ReplaceAttachment(id) => {
                let draft = demo.draft.as_mut().expect("draft");
                if let Some(a) = draft.entry.attachments.iter_mut().find(|a| a.0 == id.get()) {
                    a.2 += 4_096;
                }
                self.push_editor(&demo);
            }
            EditorAction::RenameAttachment { attachment, name } => {
                let draft = demo.draft.as_mut().expect("draft");
                draft.errors.clear();
                let taken = draft
                    .entry
                    .attachments
                    .iter()
                    .any(|a| a.0 != attachment.get() && a.1 == name);
                if taken {
                    draft.errors.push(FieldError {
                        part: EditorPart::Attachment(attachment),
                        message: "There is an attachment with this name already".to_owned(),
                    });
                } else if let Some(a) = draft
                    .entry
                    .attachments
                    .iter_mut()
                    .find(|a| a.0 == attachment.get())
                {
                    a.1 = name;
                }
                self.push_editor(&demo);
            }
            EditorAction::RemoveAttachment(id) => {
                let draft = demo.draft.as_mut().expect("draft");
                draft.entry.attachments.retain(|a| a.0 != id.get());
                self.push_editor(&demo);
            }
            EditorAction::SaveAttachment(_) => {
                drop(demo);
                self.say(NoticeKind::Info, "Demo: the real app asks where to save it");
            }
            other => {
                {
                    let draft = demo.draft.as_mut().expect("draft");
                    draft.errors.clear();
                    apply(draft, other);
                }
                self.push_editor(&demo);
            }
        }
    }

    fn secret_of(demo: &Demo, target: RevealTarget) -> Option<String> {
        let draft = demo.draft.as_ref()?;
        match target {
            RevealTarget::EditorPassword => Some(draft.entry.password.clone()),
            RevealTarget::EditorField(id) => {
                let at = draft.ids.iter().position(|n| *n == id.get())?;
                Some(draft.entry.fields[at].value.clone())
            }
            RevealTarget::GeneratorPreview => draft.generator.as_ref()?.password.clone(),
            _ => None,
        }
    }

    /// The generator, the way the real app answers: a password is made at once and revealed.
    fn generator(&self, demo: &mut Demo, action: GeneratorAction) {
        let preview = RevealTarget::GeneratorPreview;
        match action {
            GeneratorAction::Open => {
                let draft = demo.draft.as_mut().expect("draft");
                if draft.generator.is_none() {
                    draft.generator = Some(Proposal {
                        options: GeneratorOptions {
                            length: 20,
                            lowercase: true,
                            uppercase: true,
                            digits: true,
                            symbols: false,
                            exclude_ambiguous: false,
                            require_each_class: true,
                        },
                        password: None,
                        error: None,
                    });
                    self.generate(demo);
                }
            }
            GeneratorAction::Close => {
                demo.draft.as_mut().expect("draft").generator = None;
                self.gui
                    .send(UiUpdate::Transient(Transient::Conceal(preview)));
            }
            GeneratorAction::SetOptions(options) => {
                if let Some(g) = demo.draft.as_mut().and_then(|d| d.generator.as_mut()) {
                    g.options = options;
                    g.options.length = options.length.clamp(1, 256);
                }
                self.generate(demo);
            }
            GeneratorAction::Regenerate => self.generate(demo),
            GeneratorAction::Use => {
                let draft = demo.draft.as_mut().expect("draft");
                if let Some(password) = draft.generator.as_ref().and_then(|g| g.password.clone()) {
                    draft.entry.password = password;
                    draft.password_changed = true;
                    draft.generator = None;
                    self.gui
                        .send(UiUpdate::Transient(Transient::Conceal(preview)));
                }
            }
        }
    }

    fn generate(&self, demo: &mut Demo) {
        demo.counter = demo
            .counter
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407 + 17);
        let mut seed = demo.counter;
        let Some(g) = demo.draft.as_mut().and_then(|d| d.generator.as_mut()) else {
            return;
        };
        let mut alphabet = String::new();
        let o = g.options;
        if o.lowercase {
            alphabet.push_str("abcdefghijkmnopqrstuvwxyz");
        }
        if o.uppercase {
            alphabet.push_str("ABCDEFGHJKLMNPQRSTUVWXYZ");
        }
        if o.digits {
            alphabet.push_str("23456789");
        }
        if o.symbols {
            alphabet.push_str("!#$%&*+-=?@");
        }
        let chars: Vec<char> = alphabet.chars().collect();
        if chars.is_empty() {
            g.password = None;
            g.error = Some("Choose at least one kind of character.".to_owned());
            self.gui.send(UiUpdate::Transient(Transient::Conceal(
                RevealTarget::GeneratorPreview,
            )));
            return;
        }
        let password: String = (0..o.length)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                chars[(seed >> 33) as usize % chars.len()]
            })
            .collect();
        g.error = None;
        g.password = Some(password.clone());
        self.gui.send(UiUpdate::Transient(Transient::Reveal {
            target: RevealTarget::GeneratorPreview,
            value: SecretText::copy_of(&password),
        }));
    }
}

fn apply(draft: &mut Draft, action: EditorAction) {
    let field_at = |draft: &Draft, id: FieldId| draft.ids.iter().position(|n| *n == id.get());
    match action {
        EditorAction::SetTitle(text) => draft.entry.title = text,
        EditorAction::SetUsername(text) => draft.entry.username = text,
        EditorAction::SetUrl(text) => draft.entry.url = text,
        EditorAction::SetNotes(text) => draft.entry.notes = text,
        EditorAction::SetPassword(secret) => {
            draft.entry.password = secret.as_str().to_owned();
            draft.password_changed = true;
        }
        EditorAction::SetTags(mut tags) => {
            tags.sort();
            tags.dedup();
            draft.entry.tags = tags;
        }
        EditorAction::SetExpiry(at) => draft.entry.expiry = at,
        EditorAction::SetIcon(icon) => draft.entry.icon = icon,
        EditorAction::AddField { name, protected } => {
            if draft.entry.fields.iter().any(|f| f.name == name) {
                draft.errors.push(FieldError {
                    part: EditorPart::General,
                    message: format!("There is a field named \"{name}\" already"),
                });
            } else {
                draft.entry.fields.push(Field {
                    name,
                    value: String::new(),
                    protected,
                });
                draft.ids.push(draft.next_id);
                draft.next_id += 1;
            }
        }
        EditorAction::RenameField { field, name } => {
            if let Some(at) = field_at(draft, field) {
                if name.eq_ignore_ascii_case("otp") {
                    draft.errors.push(FieldError {
                        part: EditorPart::Field(field),
                        message: "This name is kept for the one-time password".to_owned(),
                    });
                } else {
                    draft.entry.fields[at].name = name;
                }
            }
        }
        EditorAction::SetFieldValue { field, value } => {
            if let Some(at) = field_at(draft, field) {
                draft.entry.fields[at].value = value;
            }
        }
        EditorAction::SetFieldSecret { field, value } => {
            if let Some(at) = field_at(draft, field) {
                draft.entry.fields[at].value = value.as_str().to_owned();
            }
        }
        EditorAction::SetFieldProtected { field, protected } => {
            if let Some(at) = field_at(draft, field) {
                draft.entry.fields[at].protected = protected;
            }
        }
        EditorAction::RemoveField(field) => {
            if let Some(at) = field_at(draft, field) {
                draft.entry.fields.remove(at);
                draft.ids.remove(at);
            }
        }
        _ => {}
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        match action {
            Action::App(AppAction::Ready) => {
                let mut demo = self.lock();
                if let Some(n) = self.start.select {
                    demo.selected = Some(n.min(demo.entries.len() - 1));
                }
                if self.start.new {
                    demo.open(None, 0);
                } else if self.start.editor {
                    demo.open(Some(0), 0);
                    demo.selected = Some(0);
                }
                let editor_open = self.start.editor || self.start.new;
                let snapshot = demo.snapshot(editor_open);
                drop(demo);
                self.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
                if self.start.generator && editor_open {
                    self.editor_action(EditorAction::Generator(GeneratorAction::Open));
                }
            }
            Action::App(AppAction::CloseRequested(_) | AppAction::Quit) => std::process::exit(0),
            Action::App(AppAction::Activity | AppAction::WindowActivated) => {}
            Action::App(AppAction::Save) => {
                let mut demo = self.lock();
                demo.unsaved = false;
                self.state(StateUpdate::Header(demo.header()));
                drop(demo);
                self.say(NoticeKind::Success, "Saved (demo: nothing was written)");
            }
            Action::App(other) => {
                self.say(
                    NoticeKind::Info,
                    &format!("Demo: {other:?} does nothing here"),
                );
            }
            Action::Main(action) => self.main(action),
            Action::Editor(action) => self.editor_action(action),
            Action::Dialog { dialog, choice } => {
                let mut demo = self.lock();
                if demo.dialogs.last().map(|d| d.id) != Some(dialog) {
                    return;
                }
                demo.dialogs.pop();
                self.state(StateUpdate::Dialogs(demo.dialogs.clone()));
                if let Some((id, discard)) = demo.discard.take()
                    && id == dialog
                    && choice == discard
                {
                    self.close_editor(&mut demo);
                }
            }
            Action::Reveal(target) => {
                let demo = self.lock();
                if let Some(text) = Self::secret_of(&demo, target) {
                    self.gui.send(UiUpdate::Transient(Transient::Reveal {
                        target,
                        value: SecretText::copy_of(&text),
                    }));
                } else {
                    // the detail pane: a made-up secret
                    self.gui.send(UiUpdate::Transient(Transient::Reveal {
                        target,
                        value: SecretText::copy_of("correct-horse-battery-staple-9"),
                    }));
                }
            }
            Action::Conceal(target) => {
                self.gui
                    .send(UiUpdate::Transient(Transient::Conceal(target)));
            }
            other => {
                self.say(
                    NoticeKind::Info,
                    &format!("Demo: {other:?} does nothing here"),
                );
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let value_of = |name: &str| {
        args.windows(2)
            .find(|pair| pair[0] == name)
            .map(|pair| pair[1].clone())
    };
    let demo = Demo::new(
        args.iter().any(|a| a == "--italian"),
        !args.iter().any(|a| a == "--light"),
    );
    let gui = Gui::new()?;
    let app = Arc::new(FakeApp {
        state: Mutex::new(demo),
        gui: gui.update_sink(),
        start: Start {
            generator: args.iter().any(|a| a == "--generator"),
            editor: args.iter().any(|a| a == "--editor"),
            new: args.iter().any(|a| a == "--new"),
            select: value_of("--select").and_then(|n| n.parse().ok()),
        },
    });
    gui.run(app)?;
    Ok(())
}
