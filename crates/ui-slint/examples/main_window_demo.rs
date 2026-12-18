//! The main window with made-up data: the real GUI (`aegis_ui_slint::Gui`) driven by a small fake
//! app that stands in for `aegis-app`, so the window can be tried by hand (and photographed)
//! before the unlock screen exists (step 4.3).
//!
//! It opens no file and writes nothing. The fake app does only what the window needs to be
//! alive: selecting, searching, expanding, a confirmation before a deletion, revealing a made-up
//! secret, naming groups. Run:
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example main_window_demo
//! cargo run --release -p aegis-ui-slint --example main_window_demo -- --entries 5000
//! ```
//!
//! Options: `--entries <n>` (default 24), `--light`, `--italian` (a few labels), `--dialog` (opens
//! a question at the start), `--notice` (a notice that stays), `--select <n>` (selects the n-th
//! entry of the first group), `--search <text>`, `--passkey-dialog` (with `--select`: opens the question about removing the passkey of that entry; the first three sites have a made-up one), `--short` (no custom fields, for pictures), `--print-handle` (prints the native window
//! handle after a second, to check what Windows Hello and the file pickers attach to).
//!
//! The texts of this file are English demo texts: this is an example, not the library.

use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use aegis_ui_api::{
    Action, ActionSink, AppAction, Appearance, AttachmentId, AttachmentRow, Catalog, ChoiceId,
    ChoiceRole, ColumnWidths, Credential, DatabaseHeader, Dialog, DialogChoice, DialogId,
    DialogKind, EntryDetail, EntryId, EntryList, EntryRow, FieldId, FieldRow, GroupId, GroupNode,
    GroupTree, HistoryRow, IconRef, Language, Lifecycle, MainAction, MainWindow, Notice,
    NoticeKind, Pane, PasskeyId, PasskeyRow, RevealTarget, Revision, RowOrder, RowTable, RowText,
    RowView, SecretText, Snapshot, StateUpdate, TextKey, Theme, TotpStatus, Transient, UiUpdate,
    UpdateSink, UrlId, UrlRow, VersionId,
};
use aegis_ui_slint::Gui;

const SITES: [&str; 12] = [
    "GitHub", "Gmail", "Amazon", "Netflix", "Spotify", "Dropbox", "Slack", "Notion", "PayPal",
    "Steam", "Reddit", "LinkedIn",
];

/// The names of the groups: (name, parent, standard icon).
const GROUPS: [(&str, Option<usize>, u8); 9] = [
    ("Passwords", None, 48),
    ("Email", Some(0), 19),
    ("Work", Some(0), 48),
    ("Projects", Some(2), 48),
    ("Banking", Some(0), 37),
    ("Shopping", Some(0), 48),
    ("Social", Some(0), 48),
    ("Recycle Bin", Some(0), 43),
    ("Old accounts", Some(7), 48),
];
const BIN: usize = 7;

fn text_of(key: TextKey, italian: bool) -> String {
    let (en, it) = match key {
        TextKey::AppName => ("Aegis", "Aegis"),
        TextKey::Ok => ("OK", "OK"),
        TextKey::Cancel => ("Cancel", "Annulla"),
        TextKey::Restore => ("Restore", "Ripristina"),
        TextKey::Copy => ("Copy", "Copia"),
        TextKey::Reveal => ("Show", "Mostra"),
        TextKey::Conceal => ("Hide", "Nascondi"),
        TextKey::Back => ("Back", "Indietro"),
        TextKey::AppLock => ("Lock the database", "Blocca il database"),
        TextKey::AppSaveDatabase => ("Save the database", "Salva il database"),
        TextKey::MainGroups => ("Groups", "Gruppi"),
        TextKey::MainAutomaticWidths => ("Automatic widths", "Larghezze automatiche"),
        TextKey::MainEntries => ("Entries", "Voci"),
        TextKey::MainDetails => ("Details", "Dettagli"),
        TextKey::MainSearchPlaceholder => ("Search", "Cerca"),
        TextKey::MainClearSearch => ("Clear the search", "Cancella la ricerca"),
        TextKey::MainNoSelection => ("Select an entry", "Seleziona una voce"),
        TextKey::MainNoEntries => ("No entries", "Nessuna voce"),
        TextKey::MainDeleteEntry => ("Delete entry", "Elimina voce"),
        TextKey::MainNewGroup => ("New group", "Nuovo gruppo"),
        TextKey::MainRenameGroup => ("Rename group", "Rinomina gruppo"),
        TextKey::MainDeleteGroup => ("Delete group", "Elimina gruppo"),
        TextKey::MainEmptyRecycleBin => ("Empty recycle bin", "Svuota il cestino"),
        TextKey::MainOpenUrl => ("Open URL", "Apri URL"),
        TextKey::MainCopyUrl => ("Copy URL", "Copia URL"),
        TextKey::MainKeyEnter => ("Enter", "Invio"),
        TextKey::MainKeyDelete => ("Del", "Canc"),
        TextKey::MainKeyCopyUsername => ("Ctrl+B", "Ctrl+B"),
        TextKey::MainKeyCopyPassword => ("Ctrl+P", "Ctrl+P"),
        TextKey::MainKeyCopyTotp => ("Ctrl+T", "Ctrl+T"),
        TextKey::MainKeyOpenUrl => ("Ctrl+U", "Ctrl+U"),
        TextKey::MainUnsaved => ("Unsaved changes", "Modifiche non salvate"),
        TextKey::MainReadOnly => ("Read-only file", "File di sola lettura"),
        TextKey::MainExpired => ("Expired", "Scaduta"),
        TextKey::FieldTitle => ("Title", "Titolo"),
        TextKey::FieldUsername => ("User name", "Nome utente"),
        TextKey::FieldPassword => ("Password", "Password"),
        TextKey::FieldUrl => ("URL", "URL"),
        TextKey::FieldOtherUrls => ("Other URLs", "Altri indirizzi"),
        TextKey::FieldNotes => ("Notes", "Note"),
        TextKey::FieldTags => ("Tags", "Etichette"),
        TextKey::FieldExpiry => ("Expires", "Scade"),
        TextKey::FieldNeverExpires => ("Never expires", "Non scade"),
        TextKey::FieldCustomFields => ("Custom fields", "Campi personalizzati"),
        TextKey::FieldAttachments => ("Attachments", "Allegati"),
        TextKey::FieldHistory => ("History", "Cronologia"),
        TextKey::FieldTotp => ("One-time password", "Password monouso"),
        TextKey::FieldCreated => ("Created", "Creata"),
        TextKey::FieldModified => ("Modified", "Modificata"),
        TextKey::FieldPasskeys => ("Passkeys", "Passkey"),
        TextKey::EditorSaveAttachment => ("Save to file\u{2026}", "Salva su file\u{2026}"),
        TextKey::EditorHistoryView => ("View", "Visualizza"),
        TextKey::EditorViewingVersion => (
            "Viewing an older version",
            "Stai vedendo una versione precedente",
        ),
        TextKey::PasskeyDelete => ("Remove passkey", "Rimuovi passkey"),
        TextKey::TotpInvalid => ("Invalid one-time password", "Password monouso non valida"),
        TextKey::DbName => ("Name", "Nome"),
        _ => {
            // the rest is not drawn by this window
            return key.id().to_owned();
        }
    };
    if italian { it } else { en }.to_owned()
}

fn gid(n: usize) -> GroupId {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    GroupId::from_bytes(bytes)
}

fn eid(n: usize) -> EntryId {
    let mut bytes = [0u8; 16];
    bytes[8..].copy_from_slice(&(n as u64 + 1).to_le_bytes());
    EntryId::from_bytes(bytes)
}

struct DemoEntry {
    title: String,
    username: String,
    url: String,
    group: usize,
    deleted: bool,
}

struct Demo {
    entries: Vec<DemoEntry>,
    names: Vec<String>,
    /// Groups added while running, by parent.
    extra: Vec<(String, usize)>,
    expanded: HashSet<usize>,
    group: Option<usize>,
    query: String,
    selected: Option<usize>,
    viewing: Option<VersionId>,
    revision: u64,
    dialogs: Vec<Dialog>,
    pending_delete: Option<(DialogId, ChoiceId, usize)>,
    /// The question about removing a passkey: (dialog, the "remove" choice, entry).
    pending_passkey: Option<(DialogId, ChoiceId, usize)>,
    /// Entries whose made-up passkey was removed.
    passkey_removed: HashSet<usize>,
    /// `--short`: no custom fields, so the passkey section fits in the window.
    short: bool,
    next_token: u64,
    italian: bool,
    dark: bool,
    unsaved: bool,
    /// The widths the user chose for the list columns; `None`: fitted to the rows shown.
    columns: Option<ColumnWidths>,
    /// The room the GUI said the three columns have together.
    space: Option<u16>,
}

impl Demo {
    /// The column widths: the user's, or a rough fit to the rows shown (7 px a character).
    fn widths(&self) -> ColumnWidths {
        if let Some(own) = self.columns {
            return own;
        }
        let list = self.list();
        let searching = !self.query.is_empty();
        let mut longest = [0usize; 3];
        for position in 0..list.rows.len() {
            if let Some(row) = list.rows.row(position) {
                longest[0] = longest[0].max(row.title().chars().count());
                longest[1] = longest[1].max(row.username().chars().count());
                let third = if searching {
                    row.group_path.chars().count()
                } else {
                    row.url().chars().count()
                };
                longest[2] = longest[2].max(third);
            }
        }
        let width = |n: usize| u16::try_from(n * 7 + 10).unwrap_or(u16::MAX).clamp(60, 420);
        let fitted = ColumnWidths {
            title: width(longest[0]),
            username: width(longest[1]),
            third: width(longest[2]),
        };
        // the fitted columns stay inside the room of the list (D139/913)
        match self.space {
            Some(space) => fitted.fitted_into(space, [false; 3]),
            None => fitted,
        }
    }

    fn new(count: usize, italian: bool, dark: bool) -> Self {
        let entries = (0..count)
            .map(|i| {
                let site = SITES[i % SITES.len()];
                let group = match i % 10 {
                    0..=2 => 1,
                    3 | 4 => 2,
                    5 => 3,
                    6 => 4,
                    7 => 5,
                    8 => 6,
                    _ => 0,
                };
                DemoEntry {
                    title: if count > SITES.len() {
                        format!("{site} {}", i / SITES.len() + 1)
                    } else {
                        site.to_owned()
                    },
                    username: format!("luca.{}@example.com", site.to_lowercase()),
                    url: format!("https://www.{}.example.com/login", site.to_lowercase()),
                    group: if i % 50 == 49 { BIN } else { group },
                    deleted: false,
                }
            })
            .collect();
        Self {
            entries,
            names: GROUPS.iter().map(|g| g.0.to_owned()).collect(),
            extra: Vec::new(),
            expanded: [0, 2].into_iter().collect(),
            group: Some(1),
            query: String::new(),
            selected: None,
            viewing: None,
            revision: 1,
            dialogs: Vec::new(),
            pending_delete: None,
            pending_passkey: None,
            passkey_removed: HashSet::new(),
            short: false,
            next_token: 100,
            italian,
            dark,
            unsaved: false,
            columns: None,
            space: None,
        }
    }

    fn token(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn total_groups(&self) -> usize {
        GROUPS.len() + self.extra.len()
    }

    fn parent_of(&self, group: usize) -> Option<usize> {
        if group < GROUPS.len() {
            GROUPS[group].1
        } else {
            Some(self.extra[group - GROUPS.len()].1)
        }
    }

    fn in_bin(&self, group: usize) -> bool {
        let mut current = Some(group);
        while let Some(g) = current {
            if g == BIN {
                return true;
            }
            current = self.parent_of(g);
        }
        false
    }

    fn depth_of(&self, group: usize) -> u16 {
        let mut depth = 0;
        let mut current = self.parent_of(group);
        while let Some(g) = current {
            depth += 1;
            current = self.parent_of(g);
        }
        depth
    }

    fn name_of(&self, group: usize) -> String {
        if group < GROUPS.len() {
            self.names[group].clone()
        } else {
            self.extra[group - GROUPS.len()].0.clone()
        }
    }

    fn children(&self, group: usize) -> Vec<usize> {
        (0..self.total_groups())
            .filter(|g| self.parent_of(*g) == Some(group))
            .collect()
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

    fn appearance(&self) -> Appearance {
        Appearance {
            theme: if self.dark { Theme::Dark } else { Theme::Light },
            language: if self.italian {
                Language::Italian
            } else {
                Language::English
            },
        }
    }

    fn tree(&self) -> GroupTree {
        let mut nodes = Vec::new();
        let mut stack = vec![0usize];
        while let Some(group) = stack.pop() {
            let children = self.children(group);
            let direct = self
                .entries
                .iter()
                .filter(|e| !e.deleted && e.group == group)
                .count();
            nodes.push(GroupNode {
                id: gid(group),
                depth: self.depth_of(group),
                name: self.name_of(group),
                icon: if group < GROUPS.len() {
                    Some(IconRef::Standard(GROUPS[group].2))
                } else {
                    None
                },
                entry_count: u32::try_from(direct).unwrap_or(u32::MAX),
                has_children: !children.is_empty(),
                expanded: self.expanded.contains(&group),
                is_recycle_bin: group == BIN,
                in_recycle_bin: group != BIN && self.in_bin(group),
            });
            if self.expanded.contains(&group) {
                stack.extend(children.into_iter().rev());
            }
        }
        GroupTree {
            nodes: Arc::from(nodes),
        }
    }

    fn path_of(&self, group: usize) -> String {
        let mut parts = Vec::new();
        let mut current = Some(group);
        while let Some(g) = current {
            if self.parent_of(g).is_some() {
                parts.push(self.name_of(g));
            }
            current = self.parent_of(g);
        }
        parts.reverse();
        parts.join("/")
    }

    fn table(&self) -> RowTable {
        let rows: Vec<EntryRow> = self
            .entries
            .iter()
            .enumerate()
            .map(|(i, e)| EntryRow {
                id: eid(i),
                text: RowText::new(&e.title, &e.username, &e.url),
                group_path: self.path_of(e.group).into(),
                group: gid(e.group),
                icon: Some(IconRef::Standard(match i % 4 {
                    0 => 0,
                    1 => 1,
                    2 => 19,
                    _ => 37,
                })),
                expired: i % 17 == 5,
                has_totp: i % 3 == 0,
                has_attachments: i % 7 == 0,
                in_recycle_bin: self.in_bin(e.group),
            })
            .collect();
        RowTable {
            revision: Revision::new(self.revision),
            rows: Arc::from(rows),
        }
    }

    /// The positions in the table that the list shows now.
    fn order(&self) -> RowOrder {
        let query = self.query.to_lowercase();
        let indices: Vec<u32> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| !e.deleted)
            .filter(|(_, e)| {
                if query.is_empty() {
                    self.group == Some(e.group)
                } else {
                    e.title.to_lowercase().contains(&query)
                        || e.username.to_lowercase().contains(&query)
                        || e.url.to_lowercase().contains(&query)
                }
            })
            .map(|(i, _)| u32::try_from(i).unwrap_or(u32::MAX))
            .collect();
        RowOrder {
            table: Revision::new(self.revision),
            indices: Arc::from(indices),
        }
    }

    fn list(&self) -> EntryList {
        EntryList {
            rows: RowView {
                table: self.table(),
                order: self.order(),
            },
            selected: self.selected.map(eid),
        }
    }

    fn detail(&self) -> Option<Box<EntryDetail>> {
        let i = self.selected?;
        let e = self.entries.get(i)?;
        let in_bin = self.in_bin(e.group);
        let versions = if i % 4 == 0 {
            vec![
                HistoryRow {
                    id: VersionId::new(0),
                    modified: "2026-09-02 08:15".to_owned(),
                    title: format!("{} (old)", e.title),
                },
                HistoryRow {
                    id: VersionId::new(1),
                    modified: "2026-10-20 17:40".to_owned(),
                    title: e.title.clone(),
                },
            ]
        } else {
            Vec::new()
        };
        Some(Box::new(EntryDetail {
            id: eid(i),
            version: self.viewing,
            title: e.title.clone(),
            username: e.username.clone(),
            url: e.url.clone(),
            other_urls: if i % 3 == 0 {
                vec![
                    UrlRow {
                        id: UrlId::new(0),
                        url: format!("https://accounts.{}.example.org", e.title.to_lowercase()),
                    },
                    UrlRow {
                        id: UrlId::new(1),
                        url: format!("{}.example.net/app", e.title.to_lowercase()),
                    },
                ]
            } else {
                Vec::new()
            },
            notes: if i % 3 == 0 {
                "Recovery codes are in the safe.\nAsk before changing the phone number.".to_owned()
            } else {
                String::new()
            },
            has_password: true,
            tags: if i % 2 == 0 {
                vec!["personal".to_owned(), "2fa".to_owned()]
            } else {
                vec!["work".to_owned()]
            },
            icon: Some(IconRef::Standard(match i % 4 {
                0 => 0,
                1 => 1,
                2 => 19,
                _ => 37,
            })),
            expiry: (i % 17 == 5).then(|| "2026-06-30 12:00".to_owned()),
            expired: i % 17 == 5,
            created: Some("2025-03-14 09:21".to_owned()),
            modified: Some("2026-11-02 18:05".to_owned()),
            fields: if self.short {
                Vec::new()
            } else {
                vec![
                    FieldRow {
                        id: FieldId::new(1),
                        name: "Customer number".to_owned(),
                        protected: false,
                        value: Some("48 220 917".to_owned()),
                    },
                    FieldRow {
                        id: FieldId::new(2),
                        name: "PIN".to_owned(),
                        protected: true,
                        value: None,
                    },
                ]
            },
            attachments: if i % 7 == 0 {
                vec![AttachmentRow {
                    id: AttachmentId::new(1),
                    name: "recovery-codes.txt".to_owned(),
                    size_bytes: 2048,
                    size_text: "2 KB".to_owned(),
                }]
            } else {
                Vec::new()
            },
            totp: if i % 3 == 0 {
                TotpStatus::Configured { period: 30 }
            } else if i % 11 == 1 {
                TotpStatus::Invalid
            } else {
                TotpStatus::None
            },
            history: versions,
            // made-up passkeys: the first three sites have one (no key, no credential ID here)
            passkeys: if i % SITES.len() < 3
                && self.viewing.is_none()
                && !self.passkey_removed.contains(&i)
            {
                vec![PasskeyRow {
                    id: PasskeyId::from_bytes(*eid(i).as_bytes()),
                    relying_party: format!("{}.com", SITES[i % SITES.len()].to_lowercase()),
                    user_name: e.username.clone(),
                    created: None,
                }]
            } else {
                Vec::new()
            },
            in_recycle_bin: in_bin,
        }))
    }

    fn header(&self) -> DatabaseHeader {
        DatabaseHeader {
            name: "Family".to_owned(),
            path: "C:\\demo\\Family.kdbx".to_owned(),
            unsaved: self.unsaved,
            read_only: false,
        }
    }

    fn snapshot(&self, notice: Option<Notice>) -> Snapshot {
        let mut snapshot = Snapshot::new(self.catalog(), self.appearance(), Lifecycle::Unlocked);
        snapshot.main = Some(Box::new(MainWindow {
            header: self.header(),
            groups: self.tree(),
            selected_group: if self.query.is_empty() {
                self.group.map(gid)
            } else {
                None
            },
            search_query: self.query.clone(),
            list: self.list(),
            detail: self.detail(),
            focus: Pane::Entries,
            columns: self.widths(),
            groups_width: 200,
        }));
        snapshot.dialogs = self.dialogs.clone();
        snapshot.notice = notice;
        snapshot
    }
}

struct FakeApp {
    state: Mutex<Demo>,
    gui: Arc<dyn UpdateSink>,
    start: Start,
}

/// What the command line asks for at the start.
struct Start {
    dialog: bool,
    /// Opens the question about removing the passkey of the entry selected with `--select`.
    passkey_dialog: bool,
    notice: bool,
    select: Option<usize>,
    search: Option<String>,
}

fn notice(kind: NoticeKind, text: &str) -> Option<Notice> {
    Some(Notice {
        kind,
        text: text.to_owned(),
    })
}

impl FakeApp {
    fn lock(&self) -> MutexGuard<'_, Demo> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn state(&self, change: StateUpdate) {
        self.gui.send(UiUpdate::State(change));
    }

    fn say(&self, kind: NoticeKind, text: &str) {
        self.state(StateUpdate::Notice(notice(kind, text)));
    }

    fn open_question(&self, demo: &mut Demo, title: &str, message: &str, entry: usize) {
        let id = DialogId::new(demo.token());
        let delete = ChoiceId::new(demo.token());
        let cancel = ChoiceId::new(demo.token());
        demo.dialogs.push(Dialog {
            id,
            kind: DialogKind::Confirm,
            title: title.to_owned(),
            message: message.to_owned(),
            detail: None,
            choices: vec![
                DialogChoice {
                    id: delete,
                    label: "Delete for good".to_owned(),
                    role: ChoiceRole::Destructive,
                },
                DialogChoice {
                    id: cancel,
                    label: "Cancel".to_owned(),
                    role: ChoiceRole::Cancel,
                },
            ],
            default_choice: Some(cancel),
            cancel_choice: Some(cancel),
        });
        demo.pending_delete = Some((id, delete, entry));
        self.state(StateUpdate::Dialogs(demo.dialogs.clone()));
    }

    /// The question before a passkey is removed (the real app words it from its catalogue).
    fn open_passkey_question(&self, demo: &mut Demo, entry: usize) {
        let site = format!("{}.com", SITES[entry % SITES.len()].to_lowercase());
        let who = format!("{site} ({})", demo.entries[entry].username);
        let (title, message, remove, cancel_label) = if demo.italian {
            (
                "Rimuovi la passkey",
                format!(
                    "La passkey di {who} verrà rimossa da questa voce. La voce resta. Non potrai più accedere con questa passkey, a meno di crearla di nuovo sul sito."
                ),
                "Rimuovi",
                "Annulla",
            )
        } else {
            (
                "Remove the passkey",
                format!(
                    "The passkey for {who} will be removed from this entry. The entry itself stays. You will no longer be able to sign in with it, unless you create the passkey again on the site."
                ),
                "Remove",
                "Cancel",
            )
        };
        let id = DialogId::new(demo.token());
        let remove_id = ChoiceId::new(demo.token());
        let cancel = ChoiceId::new(demo.token());
        demo.dialogs.push(Dialog {
            id,
            kind: DialogKind::Confirm,
            title: title.to_owned(),
            message,
            detail: None,
            choices: vec![
                DialogChoice {
                    id: remove_id,
                    label: remove.to_owned(),
                    role: ChoiceRole::Destructive,
                },
                DialogChoice {
                    id: cancel,
                    label: cancel_label.to_owned(),
                    role: ChoiceRole::Cancel,
                },
            ],
            default_choice: Some(cancel),
            cancel_choice: Some(cancel),
        });
        demo.pending_passkey = Some((id, remove_id, entry));
        self.state(StateUpdate::Dialogs(demo.dialogs.clone()));
    }

    fn refresh_list(&self, demo: &mut Demo) {
        demo.revision += 1;
        self.state(StateUpdate::EntryList(demo.list()));
        self.state(StateUpdate::Groups {
            tree: demo.tree(),
            selected: demo.group.map(gid),
        });
        self.state(StateUpdate::Detail(demo.detail()));
    }

    fn main(&self, action: MainAction) {
        let mut demo = self.lock();
        match action {
            MainAction::Search(query) => {
                let was_searching = !demo.query.is_empty();
                demo.query = query;
                demo.selected = None;
                demo.viewing = None;
                let searching = !demo.query.is_empty();
                if was_searching != searching {
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: if searching { None } else { demo.group.map(gid) },
                    });
                }
                self.state(StateUpdate::EntryOrder {
                    query: demo.query.clone(),
                    order: demo.order(),
                    selected: None,
                });
                self.state(StateUpdate::Columns(demo.widths()));
                self.state(StateUpdate::Detail(None));
            }
            MainAction::SetColumnWidths(widths) => {
                let widths = widths.clamped();
                demo.columns = Some(widths);
                self.state(StateUpdate::Columns(widths));
            }
            MainAction::SetColumnSpace(space) => {
                demo.space = Some(space);
                self.state(StateUpdate::Columns(demo.widths()));
            }
            MainAction::SetGroupsWidth(width) => {
                self.state(StateUpdate::GroupsWidth(
                    width.map_or(200, |w| w.clamp(140, 1200)),
                ));
            }
            MainAction::AutomaticColumns => {
                demo.columns = None;
                self.state(StateUpdate::Columns(demo.widths()));
            }
            MainAction::FitColumn(column) => {
                let mut widths = demo.widths();
                let fitted = {
                    let saved = demo.columns.take();
                    let fitted = demo.widths();
                    demo.columns = saved;
                    fitted
                };
                widths.set(column, fitted.get(column));
                demo.columns = Some(widths);
                self.state(StateUpdate::Columns(widths));
            }
            MainAction::ClearSearch => {
                drop(demo);
                self.main(MainAction::Search(String::new()));
            }
            MainAction::SelectGroup(id) => {
                if let Some(group) = (0..demo.total_groups()).find(|g| gid(*g) == id) {
                    demo.group = Some(group);
                    demo.query.clear();
                    demo.selected = None;
                    demo.viewing = None;
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: Some(id),
                    });
                    self.state(StateUpdate::EntryOrder {
                        query: String::new(),
                        order: demo.order(),
                        selected: None,
                    });
                    self.state(StateUpdate::Columns(demo.widths()));
                    self.state(StateUpdate::Detail(None));
                }
            }
            MainAction::SetGroupExpanded { group, expanded } => {
                if let Some(group) = (0..demo.total_groups()).find(|g| gid(*g) == group) {
                    if expanded {
                        demo.expanded.insert(group);
                    } else {
                        demo.expanded.remove(&group);
                    }
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: if demo.query.is_empty() {
                            demo.group.map(gid)
                        } else {
                            None
                        },
                    });
                }
            }
            MainAction::SelectEntry(entry) => {
                demo.selected =
                    entry.and_then(|id| (0..demo.entries.len()).find(|i| eid(*i) == id));
                demo.viewing = None;
                self.gui.send(UiUpdate::Transient(Transient::ConcealAll));
                self.state(StateUpdate::SelectedEntry(demo.selected.map(eid)));
                self.state(StateUpdate::Detail(demo.detail()));
            }
            MainAction::DeletePasskey(_) => {
                if let Some(entry) = demo.selected {
                    self.open_passkey_question(&mut demo, entry);
                }
            }
            MainAction::ShowVersion(version) => {
                demo.viewing = version;
                self.state(StateUpdate::Detail(demo.detail()));
            }
            MainAction::DeleteEntry(id) => {
                if let Some(i) = (0..demo.entries.len()).find(|i| eid(*i) == id) {
                    let title = demo.entries[i].title.clone();
                    self.open_question(
                        &mut demo,
                        "Delete for good?",
                        &format!("\"{title}\" will be deleted for good. This cannot be undone."),
                        i,
                    );
                }
            }
            MainAction::NewGroup { parent, name } => {
                let name = name.trim().to_owned();
                if name.is_empty() {
                    self.say(NoticeKind::Error, "A group needs a name");
                } else if let Some(parent) = (0..demo.total_groups()).find(|g| gid(*g) == parent) {
                    demo.extra.push((name, parent));
                    demo.expanded.insert(parent);
                    demo.unsaved = true;
                    self.state(StateUpdate::Header(demo.header()));
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: demo.group.map(gid),
                    });
                }
            }
            MainAction::RenameGroup { group, name } => {
                let name = name.trim().to_owned();
                if name.is_empty() {
                    self.say(NoticeKind::Error, "A group needs a name");
                } else if let Some(group) = (0..demo.total_groups()).find(|g| gid(*g) == group) {
                    if group < GROUPS.len() {
                        demo.names[group] = name;
                    } else {
                        demo.extra[group - GROUPS.len()].0 = name;
                    }
                    demo.unsaved = true;
                    self.state(StateUpdate::Header(demo.header()));
                    self.state(StateUpdate::Groups {
                        tree: demo.tree(),
                        selected: demo.group.map(gid),
                    });
                    self.refresh_list(&mut demo);
                }
            }
            MainAction::Focus(_) => {}
            other => {
                drop(demo);
                self.say(
                    NoticeKind::Info,
                    &format!("Demo: {other:?} does nothing here"),
                );
            }
        }
    }

    fn secret_of(target: RevealTarget) -> String {
        match target {
            RevealTarget::EntryField(..) | RevealTarget::VersionField(..) => "4 8 1 5".to_owned(),
            _ => "correct-horse-battery-staple-9".to_owned(),
        }
    }
}

impl ActionSink for FakeApp {
    fn send(&self, action: Action) {
        match action {
            Action::App(AppAction::Ready) => {
                let mut snapshot = self.lock().snapshot(None);
                if self.start.notice {
                    snapshot.notice = notice(
                        NoticeKind::Warning,
                        "The database was locked by itself and some changes were lost.",
                    );
                }
                self.gui.send(UiUpdate::Snapshot(Box::new(snapshot)));
                if let Some(text) = self.start.search.clone() {
                    self.main(MainAction::Search(text));
                }
                if let Some(n) = self.start.select {
                    let first = self.lock().order().indices.get(n).copied();
                    if let Some(i) = first {
                        self.main(MainAction::SelectEntry(Some(eid(i as usize))));
                    }
                }
                if self.start.passkey_dialog {
                    let mut demo = self.lock();
                    if let Some(entry) = demo.selected {
                        self.open_passkey_question(&mut demo, entry);
                    }
                }
                if self.start.dialog {
                    let mut demo = self.lock();
                    self.open_question(
                        &mut demo,
                        "Delete for good?",
                        "\"GitHub\" will be deleted for good. This cannot be undone.",
                        0,
                    );
                }
            }
            Action::App(AppAction::WindowActivated) => {
                eprintln!("window activated: the app would check the file now");
            }
            Action::App(AppAction::Activity) => {}
            Action::App(AppAction::CloseRequested(_) | AppAction::Quit) => {
                // there is no tray here: closing the window ends the demo
                std::process::exit(0);
            }
            Action::App(AppAction::MinimizeRequested) => {}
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
            Action::Dialog { dialog, choice } => {
                let mut demo = self.lock();
                if demo.dialogs.last().map(|d| d.id) != Some(dialog) {
                    return;
                }
                demo.dialogs.pop();
                self.state(StateUpdate::Dialogs(demo.dialogs.clone()));
                if let Some((id, delete, entry)) = demo.pending_delete.take()
                    && id == dialog
                    && choice == delete
                {
                    demo.entries[entry].deleted = true;
                    demo.selected = None;
                    demo.unsaved = true;
                    self.state(StateUpdate::Header(demo.header()));
                    self.refresh_list(&mut demo);
                    drop(demo);
                    self.say(NoticeKind::Info, "Deleted for good");
                } else if let Some((id, remove, entry)) = demo.pending_passkey.take()
                    && id == dialog
                    && choice == remove
                {
                    demo.passkey_removed.insert(entry);
                    demo.unsaved = true;
                    self.state(StateUpdate::Header(demo.header()));
                    self.state(StateUpdate::Detail(demo.detail()));
                    drop(demo);
                    self.say(NoticeKind::Info, "Passkey removed");
                }
            }
            Action::Reveal(target) => {
                self.gui.send(UiUpdate::Transient(Transient::Reveal {
                    target,
                    value: SecretText::copy_of(&Self::secret_of(target)),
                }));
            }
            Action::Conceal(target) => {
                self.gui
                    .send(UiUpdate::Transient(Transient::Conceal(target)));
            }
            Action::Deliver { credential, .. } => {
                let what = match credential {
                    Credential::Username => "User name",
                    Credential::Password => "Password",
                    Credential::Totp => "One-time code",
                    Credential::Url | Credential::OtherUrl(_) => "URL",
                    Credential::Field(_) => "Field",
                };
                self.say(
                    NoticeKind::Success,
                    &format!("{what} copied, the clipboard is cleared in 15 s (demo)"),
                );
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
    let count = value_of("--entries")
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(24);
    let mut demo = Demo::new(
        count,
        args.iter().any(|a| a == "--italian"),
        !args.iter().any(|a| a == "--light"),
    );

    demo.short = args.iter().any(|a| a == "--short");
    let gui = Gui::new()?;
    if args.iter().any(|a| a == "--print-handle") {
        let handle = gui.window_handle();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(2));
            eprintln!("window handle: {:?}", handle.get());
        });
    }
    let app = Arc::new(FakeApp {
        state: Mutex::new(demo),
        gui: gui.update_sink(),
        start: Start {
            dialog: args.iter().any(|a| a == "--dialog"),
            passkey_dialog: args.iter().any(|a| a == "--passkey-dialog"),
            notice: args.iter().any(|a| a == "--notice"),
            select: value_of("--select").and_then(|n| n.parse().ok()),
            search: value_of("--search"),
        },
    });
    gui.run(app)?;
    Ok(())
}
