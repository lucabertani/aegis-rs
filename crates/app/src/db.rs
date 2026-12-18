//! The open database as the main window sees it: the vault bound to its file, the search index,
//! the shared row table, and the view state (selected group and entry, expansion, search text).
//!
//! Everything here is a pure function of the vault and that view state; sending updates is the
//! job of `App`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, OnceLock};

use aegis_core::search::{SearchIndex, SearchOptions};
use aegis_core::vault::{
    self as core, EntryView, GroupView, Timestamp, TotpError, Vault, VaultFile, VersionView,
};
use aegis_ui_api as ui;

use crate::columns::{self, UserColumns};
use crate::convert;
use crate::event::CredentialMemo;
use crate::services::Clock;
use crate::text::Texts;

/// What the views need besides the vault: language, the clock (for the local time offset of
/// each date) and "now".
#[derive(Clone, Copy)]
pub(crate) struct Ctx<'a> {
    pub texts: Texts,
    pub clock: &'a dyn Clock,
    pub now: Timestamp,
}

impl<'a> Ctx<'a> {
    /// The context for the texts and clock of the app. Built from the two fields rather than
    /// from the whole app, so that the database can be borrowed mutably while it is in use.
    pub(crate) fn new(texts: Texts, clock: &'a dyn Clock) -> Self {
        Self {
            texts,
            clock,
            now: Timestamp::from_unix_seconds(clock.unix_seconds()),
        }
    }

    /// A date as shown to the user, with the offset from UTC that held on that very day.
    pub(crate) fn date(&self, time: Option<Timestamp>) -> Option<String> {
        time.map(|t| {
            let offset = self.clock.utc_offset_seconds_at(t.unix_seconds());
            self.texts
                .date_time(convert::civil_from_timestamp(t, offset))
        })
    }
}

/// Cached row order and unconstrained natural column widths for `(revision, group, query)`.
struct ListCache {
    revision: u64,
    group: core::GroupId,
    query: String,
    order: ui::RowOrder,
    /// Unconstrained natural widths (`columns::fit`) for `order`, computed lazily.
    natural_widths: Option<ui::ColumnWidths>,
}

/// An unlocked database and the state of the main window over it.
pub(crate) struct Db {
    pub file: VaultFile,
    /// The credentials the user typed, to read the file again (D7). Empty when the vault was
    /// opened from key custody (it is then read again with its file key).
    pub memo: CredentialMemo,
    /// What the master key is made of, when the vault was opened from key custody and cannot
    /// tell by itself (it holds no password or key file); `None` otherwise.
    pub custody_flags: Option<crate::custody::KeyFlags>,
    /// The master password or key file were changed since the unlock (D38): no key is kept
    /// for the start already unlocked until the next unlock with the master password.
    pub custody_blocked: bool,
    pub index: SearchIndex,
    pub revision: u64,
    pub table: ui::RowTable,
    pub positions: HashMap<core::EntryId, u32>,
    pub expanded: HashSet<core::GroupId>,
    /// The group whose entries are listed when there is no search.
    pub group: core::GroupId,
    pub query: String,
    pub selected: Option<core::EntryId>,
    /// The history version shown in the detail pane (index in the entry's history).
    pub viewing: Option<usize>,
    pub focus: ui::Pane,
    /// Cached sorted tags across the vault, invalidated whenever `revision` changes.
    known_tags: OnceLock<Arc<[String]>>,
    /// Cached row order and natural column widths, invalidated when `revision`, `group` or
    /// `query` changes.
    list_cache: RefCell<Option<ListCache>>,
}

impl Db {
    pub(crate) fn new(file: VaultFile, memo: CredentialMemo, ctx: &Ctx) -> Self {
        let root = file.vault().root().id();
        let mut expanded = HashSet::new();
        expanded.insert(root);
        let mut db = Self {
            index: SearchIndex::build(file.vault()),
            file,
            memo,
            custody_flags: None,
            custody_blocked: false,
            revision: 0,
            table: ui::RowTable::empty(ui::Revision::new(0)),
            positions: HashMap::new(),
            expanded,
            group: root,
            query: String::new(),
            selected: None,
            viewing: None,
            focus: ui::Pane::Entries,
            known_tags: OnceLock::new(),
            list_cache: RefCell::new(None),
        };
        // the index was just built: only the rows
        db.rebuild_rows(ctx);
        db
    }

    /// The open database again, from a vault reopened after the tray (see `park`) and the view
    /// state it had: the same group, selection, expansion and search, and a new table revision.
    pub(crate) fn restore(
        file: VaultFile,
        memo: CredentialMemo,
        view: crate::park::DbView,
        ctx: &Ctx,
    ) -> Self {
        let mut db = Self {
            index: SearchIndex::build(file.vault()),
            file,
            memo,
            custody_flags: view.custody_flags,
            custody_blocked: view.custody_blocked,
            revision: view.revision,
            table: ui::RowTable::empty(ui::Revision::new(view.revision)),
            positions: HashMap::new(),
            expanded: view.expanded,
            group: view.group,
            query: view.query,
            selected: view.selected,
            viewing: view.viewing,
            focus: view.focus,
            known_tags: OnceLock::new(),
            list_cache: RefCell::new(None),
        };
        db.rebuild_rows(ctx);
        db
    }

    /// What [`restore`](Self::restore) needs besides the vault and the password: nothing secret.
    pub(crate) fn view(&self) -> crate::park::DbView {
        crate::park::DbView {
            key_file: self.memo.key_file.clone(),
            custody_flags: self.custody_flags,
            custody_blocked: self.custody_blocked,
            revision: self.revision,
            expanded: self.expanded.clone(),
            group: self.group,
            query: self.query.clone(),
            selected: self.selected,
            viewing: self.viewing,
            focus: self.focus,
        }
    }

    pub(crate) fn vault(&self) -> &Vault {
        self.file.vault()
    }

    pub(crate) fn vault_mut(&mut self) -> &mut Vault {
        self.file.vault_mut()
    }

    /// Rebuilds the index and the row table after the vault changed, and repairs the view state
    /// (a deleted group or entry is no longer selected). The table gets a new revision.
    pub(crate) fn rebuild(&mut self, ctx: &Ctx) {
        self.index = SearchIndex::build(self.file.vault());
        self.rebuild_rows(ctx);
    }

    /// [`rebuild`](Self::rebuild) without the index (built already).
    fn rebuild_rows(&mut self, ctx: &Ctx) {
        let vault = self.file.vault();
        self.revision += 1;
        self.known_tags = OnceLock::new();
        *self.list_cache.get_mut() = None;
        let paths = group_paths(vault);
        let mut rows = Vec::with_capacity(vault.entry_count());
        let mut positions = HashMap::with_capacity(vault.entry_count());
        for entry in vault.entries() {
            let position = u32::try_from(rows.len()).unwrap_or(u32::MAX);
            positions.insert(entry.id(), position);
            rows.push(row_of(&entry, &paths, ctx));
        }
        self.positions = positions;
        self.table = ui::RowTable {
            revision: ui::Revision::new(self.revision),
            rows: rows.into(),
        };
        if vault.group(self.group).is_none() {
            self.group = vault.root().id();
        }
        self.expanded.retain(|id| vault.group(*id).is_some());
        self.expanded.insert(vault.root().id());
        if self.selected.is_some_and(|id| vault.entry(id).is_none()) {
            self.selected = None;
            self.viewing = None;
        }
    }

    /// True while the list shows search results instead of a group.
    pub(crate) fn searching(&self) -> bool {
        !self.query.trim().is_empty()
    }

    /// The group listed (or `None` while a search lists the whole database).
    pub(crate) fn listed_group(&self) -> Option<core::GroupId> {
        (!self.searching()).then_some(self.group)
    }

    /// All tags in the vault, sorted, cached for the current revision.
    pub(crate) fn known_tags(&self) -> Arc<[String]> {
        Arc::clone(
            self.known_tags
                .get_or_init(|| Arc::from(self.vault().all_tags())),
        )
    }

    fn cache_matches(&self, cache: &ListCache) -> bool {
        cache.revision == self.revision && cache.group == self.group && cache.query == self.query
    }

    /// The rows shown, in order: the matches of the search, or the entries of the group.
    /// Cached for `(revision, group, query)`.
    pub(crate) fn order(&self) -> ui::RowOrder {
        let mut slot = self.list_cache.borrow_mut();
        if let Some(cache) = slot.as_ref()
            && self.cache_matches(cache)
        {
            return cache.order.clone();
        }
        let order = self.compute_order();
        *slot = Some(ListCache {
            revision: self.revision,
            group: self.group,
            query: self.query.clone(),
            order: order.clone(),
            natural_widths: None,
        });
        order
    }

    fn compute_order(&self) -> ui::RowOrder {
        let table = ui::Revision::new(self.revision);
        let indices: Vec<u32> = if self.searching() {
            let include_bin = self.vault().is_in_recycle_bin(self.group);
            let options = SearchOptions {
                include_recycle_bin: include_bin,
                limit: None,
            };
            self.index
                .search(&self.query, &options)
                .iter()
                .filter_map(|hit| self.positions.get(&hit.id).copied())
                .collect()
        } else {
            self.group_order(self.group)
        };
        ui::RowOrder {
            table,
            indices: indices.into(),
        }
    }

    /// Positions of the entries directly in `group`, by title.
    fn group_order(&self, group: core::GroupId) -> Vec<u32> {
        let Some(view) = self.vault().group(group) else {
            return Vec::new();
        };
        let mut entries: Vec<(String, core::EntryId)> = view
            .entries()
            .map(|entry| (entry.title().to_lowercase(), entry.id()))
            .collect();
        entries.sort();
        entries
            .iter()
            .filter_map(|(_, id)| self.positions.get(id).copied())
            .collect()
    }

    /// Unconstrained natural column widths for the current list, cached alongside `order`.
    pub(crate) fn natural_column_widths(&self) -> ui::ColumnWidths {
        let mut slot = self.list_cache.borrow_mut();
        if !slot.as_ref().is_some_and(|c| self.cache_matches(c)) {
            let order = self.compute_order();
            *slot = Some(ListCache {
                revision: self.revision,
                group: self.group,
                query: self.query.clone(),
                order,
                natural_widths: None,
            });
        }
        let cache = slot.as_mut().expect("list cache was just populated");
        if let Some(fitted) = cache.natural_widths {
            return fitted;
        }
        let rows = ui::RowView {
            table: self.table.clone(),
            order: cache.order.clone(),
        };
        let fitted = columns::fit(&rows, self.searching());
        cache.natural_widths = Some(fitted);
        fitted
    }

    /// The column widths for the list as it is now: the user's where there are any, the rest
    /// fitted to the rows (from cache) and to the room `space`.
    pub(crate) fn column_widths(&self, user: UserColumns, space: Option<u16>) -> ui::ColumnWidths {
        let searching = self.searching();
        if let Some(fixed) = columns::all_user(user, searching) {
            return fixed;
        }
        let fitted = self.natural_column_widths();
        columns::widths_from_fitted(user, fitted, searching, space)
    }

    pub(crate) fn entry_list(&self) -> ui::EntryList {
        ui::EntryList {
            rows: ui::RowView {
                table: self.table.clone(),
                order: self.order(),
            },
            selected: self.selected.map(convert::entry_id),
        }
    }

    /// How the root group is named where groups are listed by path: its own name, or else the
    /// database's, or else the file's.
    pub(crate) fn root_label(&self) -> String {
        let vault = self.vault();
        let own = vault.root().name();
        if !own.trim().is_empty() {
            return own.to_owned();
        }
        vault
            .metadata()
            .name()
            .filter(|name| !name.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| file_stem(self.file.path()))
    }

    pub(crate) fn header(&self, ctx: &Ctx, read_only: bool) -> ui::DatabaseHeader {
        let vault = self.vault();
        let name = vault
            .metadata()
            .name()
            .filter(|name| !name.trim().is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| file_stem(self.file.path()));
        let _ = ctx;
        ui::DatabaseHeader {
            name,
            path: self.file.path().display().to_string(),
            unsaved: self.file.has_unsaved_changes(),
            read_only,
        }
    }

    /// The visible part of the group tree, in display order.
    pub(crate) fn group_tree(&self) -> ui::GroupTree {
        let vault = self.vault();
        let mut nodes = Vec::new();
        self.walk(vault.root(), 0, false, &mut nodes);
        ui::GroupTree {
            nodes: nodes.into(),
        }
    }

    fn walk(&self, group: GroupView<'_>, depth: u16, in_bin: bool, out: &mut Vec<ui::GroupNode>) {
        let vault = self.vault();
        let id = group.id();
        let is_bin = vault.metadata().recycle_bin() == Some(id);
        let has_children = group.child_count() > 0;
        let expanded = has_children && self.expanded.contains(&id);
        out.push(ui::GroupNode {
            id: convert::group_id(id),
            depth,
            name: group.name().to_owned(),
            icon: convert::icon_ref(group.icon()),
            entry_count: u32::try_from(group.entry_count()).unwrap_or(u32::MAX),
            has_children,
            expanded,
            is_recycle_bin: is_bin,
            in_recycle_bin: in_bin,
        });
        if expanded {
            for child in group.children() {
                self.walk(child, depth.saturating_add(1), in_bin || is_bin, out);
            }
        }
    }

    /// Makes `group` visible in the tree by expanding its ancestors.
    pub(crate) fn reveal_group(&mut self, group: core::GroupId) {
        let mut current = self.vault().group(group).and_then(|g| g.parent());
        while let Some(parent) = current {
            self.expanded.insert(parent);
            current = self.vault().group(parent).and_then(|g| g.parent());
        }
    }

    pub(crate) fn icons(&self) -> ui::IconTable {
        let icons: Vec<ui::CustomIcon> = self
            .vault()
            .custom_icons()
            .map(|icon| ui::CustomIcon {
                id: convert::icon_id(icon.id()),
                png: Arc::from(icon.data()),
            })
            .collect();
        ui::IconTable {
            icons: icons.into(),
        }
    }

    pub(crate) fn main_window(
        &self,
        ctx: &Ctx,
        read_only: bool,
        user_columns: UserColumns,
        space: Option<u16>,
        groups_width: Option<u16>,
    ) -> ui::MainWindow {
        let list = self.entry_list();
        let columns = self.column_widths(user_columns, space);
        ui::MainWindow {
            header: self.header(ctx, read_only),
            groups: self.group_tree(),
            selected_group: self.listed_group().map(convert::group_id),
            search_query: self.query.clone(),
            list,
            detail: self.detail(ctx).map(Box::new),
            focus: self.focus,
            columns,
            groups_width: groups_width.unwrap_or(ui::MainWindow::GROUPS_WIDTH_DEFAULT),
        }
    }

    /// The detail pane for the selected entry, or the history version being viewed.
    pub(crate) fn detail(&self, ctx: &Ctx) -> Option<ui::EntryDetail> {
        let id = self.selected?;
        let entry = self.vault().entry(id)?;
        let history = history_rows(&entry, ctx);
        match self.viewing.and_then(|index| entry.history_version(index)) {
            Some(version) => Some(version_detail(&entry, &version, history, ctx)),
            None => Some(entry_detail(&entry, history, ctx)),
        }
    }
}

/// File name without extension, for a database with no name of its own.
pub(crate) fn file_stem(path: &Path) -> String {
    path.file_stem()
        .or_else(|| path.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The path of one group, root excluded ("Mail/Work"), or the root's own name when `id` is the
/// root, has an empty path, or does not exist in `vault`. Walks only the group's ancestors
/// (`O(depth)`).
pub(crate) fn group_path_of(vault: &Vault, id: core::GroupId) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let mut current = Some(id);
    while let Some(gid) = current {
        let Some(group) = vault.group(gid) else {
            break;
        };
        match group.parent() {
            None => break,
            Some(parent) => {
                parts.push(group.name());
                current = Some(parent);
            }
        }
    }
    let mut out = String::new();
    for name in parts.into_iter().rev() {
        if out.is_empty() {
            out.push_str(name);
        } else {
            out.push('/');
            out.push_str(name);
        }
    }
    if out.is_empty() {
        vault.root().name().to_owned()
    } else {
        out
    }
}

/// The path of every group, root excluded ("Mail/Work"; empty for the root).
/// The path of every group (root excluded), one shared allocation each: the rows of a group
/// share it (step 4.13).
pub(crate) fn group_paths(vault: &Vault) -> HashMap<core::GroupId, Arc<str>> {
    let mut paths: HashMap<core::GroupId, Arc<str>> = HashMap::new();
    for group in vault.groups() {
        let path: Arc<str> = match group.parent() {
            None => Arc::from(""),
            Some(parent) => {
                let base = paths.get(&parent).map(|p| &**p).unwrap_or("");
                if base.is_empty() {
                    Arc::from(group.name())
                } else {
                    Arc::from(format!("{base}/{}", group.name()))
                }
            }
        };
        paths.insert(group.id(), path);
    }
    paths
}

fn row_of(
    entry: &EntryView<'_>,
    paths: &HashMap<core::GroupId, Arc<str>>,
    ctx: &Ctx,
) -> ui::EntryRow {
    ui::EntryRow {
        id: convert::entry_id(entry.id()),
        text: ui::RowText::new(entry.title(), entry.username(), entry.url()),
        group: convert::group_id(entry.group()),
        group_path: paths
            .get(&entry.group())
            .cloned()
            .unwrap_or_else(|| Arc::from("")),
        icon: convert::icon_ref(entry.icon()),
        expired: entry.is_expired_at(ctx.now),
        has_totp: entry.has_totp(),
        has_attachments: entry.attachments().next().is_some(),
        in_recycle_bin: entry.in_recycle_bin(),
    }
}

fn totp_status(totp: Result<aegis_core::totp::TotpConfig, TotpError>) -> ui::TotpStatus {
    match totp {
        Ok(config) => ui::TotpStatus::Configured {
            period: config.period(),
        },
        Err(TotpError::NotSet) => ui::TotpStatus::None,
        Err(_) => ui::TotpStatus::Invalid,
    }
}

/// History rows, oldest first. The identifier of a version is its position.
pub(crate) fn history_rows(entry: &EntryView<'_>, ctx: &Ctx) -> Vec<ui::HistoryRow> {
    entry
        .history()
        .map(|version| ui::HistoryRow {
            id: ui::VersionId::new(version.index() as u64),
            modified: ctx
                .date(version.times().modified)
                .unwrap_or_else(|| ctx.texts.msg(&crate::text::Msg::UnknownTime)),
            title: version.title().to_owned(),
        })
        .collect()
}

/// True for the custom fields the detail pane and the editor list: not the TOTP fields (D37), the
/// passkey fields (they have their own section) nor the other URLs (shown under the URL). The
/// identifier of a field, and the position the reveal and copy actions use, count only these.
pub(crate) fn is_listed(field: &core::FieldInfo<'_>) -> bool {
    !field.is_totp() && !field.is_passkey() && !field.is_additional_url()
}

/// The other URL of an entry that a detail pane identifier stands for.
pub(crate) fn other_url(entry: &EntryView<'_>, id: ui::UrlId) -> Option<String> {
    other_url_rows(entry.custom_fields(), |name| {
        entry.unprotected_field(name).map(str::to_owned)
    })
    .into_iter()
    .find(|row| row.id == id)
    .map(|row| row.url)
}

/// The other URLs of an entry or version, for the detail pane: the additional URL fields with a
/// text, in the order of the file. The identifier of a URL is its position in this list.
pub(crate) fn other_url_rows<'a>(
    fields: impl Iterator<Item = core::FieldInfo<'a>>,
    unprotected: impl Fn(&str) -> Option<String>,
) -> Vec<ui::UrlRow> {
    fields
        .filter(core::FieldInfo::is_additional_url)
        .filter_map(|field| unprotected(field.name))
        .filter(|url| !url.trim().is_empty())
        .enumerate()
        .map(|(position, url)| ui::UrlRow {
            id: ui::UrlId::new(position as u64),
            url,
        })
        .collect()
}

/// The custom fields shown in the detail pane or the editor (see [`is_listed`]). The
/// identifier of a field is its position in this list.
pub(crate) fn field_rows<'a>(
    fields: impl Iterator<Item = core::FieldInfo<'a>>,
    unprotected: impl Fn(&str) -> Option<String>,
) -> Vec<ui::FieldRow> {
    fields
        .filter(is_listed)
        .enumerate()
        .map(|(position, field)| ui::FieldRow {
            id: ui::FieldId::new(position as u64),
            name: field.name.to_owned(),
            protected: field.protected,
            value: if field.protected {
                None
            } else {
                Some(unprotected(field.name).unwrap_or_default())
            },
        })
        .collect()
}

fn attachment_rows<'a>(
    attachments: impl Iterator<Item = core::AttachmentInfo<'a>>,
    ctx: &Ctx,
) -> Vec<ui::AttachmentRow> {
    attachments
        .enumerate()
        .map(|(position, attachment)| ui::AttachmentRow {
            id: ui::AttachmentId::new(position as u64),
            name: attachment.name.to_owned(),
            size_bytes: attachment.size as u64,
            size_text: ctx.texts.size(attachment.size as u64),
        })
        .collect()
}

fn entry_detail(entry: &EntryView<'_>, history: Vec<ui::HistoryRow>, ctx: &Ctx) -> ui::EntryDetail {
    let times = entry.times();
    ui::EntryDetail {
        id: convert::entry_id(entry.id()),
        version: None,
        title: entry.title().to_owned(),
        username: entry.username().to_owned(),
        url: entry.url().to_owned(),
        other_urls: other_url_rows(entry.custom_fields(), |name| {
            entry.unprotected_field(name).map(str::to_owned)
        }),
        notes: entry.notes().to_owned(),
        has_password: entry.password().is_some_and(|p| !p.is_empty()),
        tags: entry.tags().into_iter().map(str::to_owned).collect(),
        icon: convert::icon_ref(entry.icon()),
        expiry: ctx.date(times.expiry),
        expired: times.is_expired_at(ctx.now),
        created: ctx.date(times.created),
        modified: ctx.date(times.modified),
        fields: field_rows(entry.custom_fields(), |name| {
            entry.unprotected_field(name).map(str::to_owned)
        }),
        attachments: attachment_rows(entry.attachments(), ctx),
        totp: totp_status(entry.totp()),
        history,
        passkeys: passkey_rows(entry, ctx),
        in_recycle_bin: entry.in_recycle_bin(),
    }
}

/// The passkey of an entry for the detail pane: the site and the user name, never the private
/// key or the credential ID. An entry with passkey fields that cannot be read (a field is
/// missing) still gets a row, so the user can remove what is hidden from the custom fields.
fn passkey_rows(entry: &EntryView<'_>, ctx: &Ctx) -> Vec<ui::PasskeyRow> {
    if !entry.has_passkey() {
        return Vec::new();
    }
    let (relying_party, user_name) = match entry.passkey() {
        Ok(info) => (info.relying_party, info.username),
        Err(_) => (
            ctx.texts.label(ui::TextKey::PasskeyUnreadable).into_owned(),
            String::new(),
        ),
    };
    vec![ui::PasskeyRow {
        id: convert::passkey_id(entry.id()),
        relying_party,
        user_name,
        created: None,
    }]
}

fn version_detail(
    entry: &EntryView<'_>,
    version: &VersionView<'_>,
    history: Vec<ui::HistoryRow>,
    ctx: &Ctx,
) -> ui::EntryDetail {
    let times = version.times();
    ui::EntryDetail {
        id: convert::entry_id(entry.id()),
        version: Some(ui::VersionId::new(version.index() as u64)),
        title: version.title().to_owned(),
        username: version.username().to_owned(),
        url: version.url().to_owned(),
        other_urls: other_url_rows(version.custom_fields(), |name| {
            version.unprotected_field(name).map(str::to_owned)
        }),
        notes: version.notes().to_owned(),
        has_password: version.password().is_some_and(|p| !p.is_empty()),
        tags: version.tags().into_iter().map(str::to_owned).collect(),
        icon: convert::icon_ref(version.icon()),
        expiry: ctx.date(times.expiry),
        expired: times.is_expired_at(ctx.now),
        created: ctx.date(times.created),
        modified: ctx.date(times.modified),
        fields: field_rows(version.custom_fields(), |name| {
            version.unprotected_field(name).map(str::to_owned)
        }),
        attachments: attachment_rows(version.attachments(), ctx),
        totp: totp_status(version.totp()),
        history,
        passkeys: Vec::new(),
        in_recycle_bin: entry.in_recycle_bin(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use aegis_core::vault::{
        CreateOptions, Credentials, CryptoSettings, EntryFields, Kdf, Vault, VaultFile,
    };

    use super::*;

    struct FixedClock;

    impl Clock for FixedClock {
        fn unix_seconds(&self) -> i64 {
            1_700_000_000
        }

        fn monotonic_ms(&self) -> u64 {
            0
        }

        fn utc_offset_seconds_at(&self, _unix_seconds: i64) -> i32 {
            0
        }
    }

    fn sample_db() -> (Db, core::GroupId, core::GroupId) {
        let settings = CryptoSettings {
            kdf: Kdf::AesKdf { rounds: 1 },
            ..CryptoSettings::default()
        };
        let mut vault = Vault::create(
            "Test",
            Credentials::new().with_password("pw"),
            &settings,
            &CreateOptions::new().root_group_name("Root"),
        )
        .expect("create vault");
        let root = vault.root().id();
        let mail = vault.create_group(root, "Mail").expect("mail group");
        let work = vault.create_group(mail, "Work").expect("work group");
        let e1 = vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Bank")
                    .username("me")
                    .url("https://bank.example"),
            )
            .expect("e1");
        vault.set_tags(e1, &["finance", "bank"]).expect("tags");
        vault
            .create_entry(
                work,
                &EntryFields::new()
                    .title("A much longer work mail entry title")
                    .username("alice@corp.example")
                    .url("https://mail.corp.example/inbox"),
            )
            .expect("e2");
        let file = VaultFile::new(vault, Path::new("mem.kdbx"));
        let memo = CredentialMemo {
            password: None,
            key_file: Option::<PathBuf>::None,
        };
        let clock = FixedClock;
        let ctx = Ctx::new(Texts::new(ui::Language::English), &clock);
        (Db::new(file, memo, &ctx), mail, work)
    }

    #[test]
    fn group_path_of_matches_group_paths_for_every_group() {
        let (db, mail, work) = sample_db();
        let vault = db.vault();
        let all = group_paths(vault);
        for group in vault.groups() {
            let expected = match all.get(&group.id()) {
                Some(path) if !path.is_empty() => path.to_string(),
                _ => vault.root().name().to_owned(),
            };
            assert_eq!(group_path_of(vault, group.id()), expected);
        }
        assert_eq!(group_path_of(vault, vault.root().id()), "Root");
        assert_eq!(group_path_of(vault, mail), "Mail");
        assert_eq!(group_path_of(vault, work), "Mail/Work");
    }

    #[test]
    fn known_tags_cache_reuses_arc_and_invalidates_on_rebuild() {
        let (mut db, _, _) = sample_db();
        let first = db.known_tags();
        let second = db.known_tags();
        assert!(Arc::ptr_eq(&first, &second), "cached within same revision");
        assert_eq!(&*first, &["bank".to_owned(), "finance".to_owned()]);

        let root = db.vault().root().id();
        let added = db
            .vault_mut()
            .create_entry(root, &EntryFields::new().title("Shop"))
            .unwrap();
        db.vault_mut().set_tags(added, &["shopping"]).unwrap();
        let clock = FixedClock;
        let ctx = Ctx::new(Texts::new(ui::Language::English), &clock);
        db.rebuild(&ctx);
        let after = db.known_tags();
        assert!(!Arc::ptr_eq(&first, &after), "invalidated on revision bump");
        assert_eq!(
            &*after,
            &[
                "bank".to_owned(),
                "finance".to_owned(),
                "shopping".to_owned()
            ]
        );
    }

    #[test]
    fn list_cache_reuses_order_and_widths_and_invalidates_on_revision_group_and_query() {
        let (mut db, _, work) = sample_db();
        // when all 3 columns are user-fixed, column_widths returns early without populating cache
        let fixed = UserColumns {
            title: Some(150),
            username: Some(120),
            url: Some(200),
            group: None,
        };
        assert!(db.list_cache.borrow().is_none());
        let shown = db.column_widths(fixed, Some(100));
        assert_eq!((shown.title, shown.username, shown.third), (150, 120, 200));
        assert!(
            db.list_cache.borrow().is_none(),
            "all-user widths must not compute row order or scan rows"
        );

        // repeated order() and column_widths() share the exact cached Arc<[u32]> and natural widths
        let order1 = db.order();
        let order2 = db.order();
        assert!(Arc::ptr_eq(&order1.indices, &order2.indices));
        let natural = db.column_widths(UserColumns::default(), None);
        let narrow = db.column_widths(UserColumns::default(), Some(220));
        assert!(narrow.title + narrow.username + narrow.third <= 220);
        assert_eq!(
            db.list_cache.borrow().as_ref().unwrap().natural_widths,
            Some(natural)
        );
        assert!(Arc::ptr_eq(&order1.indices, &db.order().indices));

        // changing group invalidates cache
        db.group = work;
        let work_order = db.order();
        assert!(!Arc::ptr_eq(&order1.indices, &work_order.indices));
        let work_widths = db.column_widths(UserColumns::default(), None);
        assert!(work_widths.title > natural.title);

        // changing query invalidates cache
        db.query = "bank".to_owned();
        let search_order = db.order();
        assert!(!Arc::ptr_eq(&work_order.indices, &search_order.indices));
        assert_eq!(search_order.indices.len(), 1);

        // rebuilding (revision change) invalidates cache
        let clock = FixedClock;
        let ctx = Ctx::new(Texts::new(ui::Language::English), &clock);
        db.rebuild(&ctx);
        assert!(db.list_cache.borrow().is_none());
        let after_rebuild = db.order();
        assert_eq!(after_rebuild.table, ui::Revision::new(db.revision));
    }
}
