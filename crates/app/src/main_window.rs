//! The main window: group tree, entry list, search, detail pane, and the commands that change
//! the database from there (create, rename, move, delete, restore).

use aegis_core::vault::{self as core, Deletion, Vault};
use aegis_platform::PickRequest;
use aegis_ui_api::{
    ChoiceRole, Column, ColumnWidths, DialogKind, EntryId, GroupId, MainAction, MainWindow,
    NoticeKind, Pane, StateUpdate, Surface, TextKey, VersionId,
};

use crate::App;
use crate::columns::{self, UserColumns};
use crate::convert::{
    core_entry_id, core_group_id, core_icon_ref, core_passkey_entry, entry_id, group_id,
};
use crate::db::{Ctx, Db};
use crate::dialogs::{Label, Pending};
use crate::errors::edit_msg;
use crate::text::Msg;
use crate::unlock::PickPurpose;

impl App {
    pub(crate) fn on_main_action(&mut self, action: MainAction) {
        if let MainAction::SetColumnSpace(space) = action {
            // known before a database is open: the first list is fitted to it
            self.set_column_space(space);
            return;
        }
        if self.db.is_none() {
            return;
        }
        match action {
            MainAction::Search(query) => self.search(query),
            MainAction::ClearSearch => self.search(String::new()),
            MainAction::SelectGroup(group) => self.select_group(group),
            MainAction::SetGroupExpanded { group, expanded } => self.set_expanded(group, expanded),
            MainAction::SelectEntry(entry) => self.select_entry(entry),
            MainAction::Focus(pane) => self.set_focus(pane),
            MainAction::ShowVersion(version) => self.show_version(version),
            MainAction::NewEntry { group } => self.open_editor_new(core_group_id(group)),
            MainAction::EditEntry(entry) => self.open_editor_existing(core_entry_id(entry)),
            MainAction::DeleteEntry(entry) => self.delete_entry(core_entry_id(entry)),
            MainAction::RestoreEntry(entry) => self.restore_entry(core_entry_id(entry)),
            MainAction::ChooseEntryGroup(entry) => self.choose_entry_group(core_entry_id(entry)),
            MainAction::MoveEntry { entry, group } => {
                self.move_entry(core_entry_id(entry), core_group_id(group));
            }
            MainAction::NewGroup { parent, name } => self.new_group(parent, &name),
            MainAction::RenameGroup { group, name } => {
                let name = name.trim().to_owned();
                if name.is_empty() {
                    self.notify(NoticeKind::Error, Msg::BadGroupName);
                    return;
                }
                let result = self.vault_edit(|v| v.rename_group(core_group_id(group), &name));
                self.finish_edit(result);
            }
            MainAction::MoveGroup { group, parent } => {
                let result =
                    self.vault_edit(|v| v.move_group(core_group_id(group), core_group_id(parent)));
                if result.is_ok()
                    && let Some(db) = self.db.as_mut()
                {
                    db.reveal_group(core_group_id(parent));
                    db.expanded.insert(core_group_id(parent));
                }
                self.finish_edit(result);
            }
            MainAction::SetGroupIcon { group, icon } => {
                let result = match icon {
                    Some(icon) => self.vault_edit(|v| {
                        v.set_group_icon(core_group_id(group), core_icon_ref(icon))
                    }),
                    // the default icon is the folder icon, number 48
                    None => self.vault_edit(|v| {
                        v.set_group_icon(core_group_id(group), core::IconRef::Standard(48))
                    }),
                };
                self.finish_edit(result);
            }
            MainAction::DeleteGroup(group) => self.delete_group(core_group_id(group)),
            MainAction::RestoreGroup(group) => {
                let result = self.vault_edit(|v| v.restore_group(core_group_id(group)));
                if result.is_ok() {
                    self.notify(NoticeKind::Success, Msg::Restored);
                }
                self.finish_edit(result);
            }
            MainAction::EmptyRecycleBin => self.empty_bin(),
            MainAction::OpenUrl(entry) => self.open_url(core_entry_id(entry)),
            MainAction::OpenOtherUrl(entry, url) => self.open_other_url(core_entry_id(entry), url),
            MainAction::SaveAttachment(attachment) => self.save_detail_attachment(attachment.get()),
            MainAction::DeletePasskey(passkey) => self.delete_passkey(core_passkey_entry(passkey)),
            MainAction::SetColumnWidths(widths) => self.set_column_widths(widths),
            MainAction::FitColumn(column) => self.fit_column(column),
            MainAction::SetColumnSpace(_) => {}
            MainAction::AutomaticColumns => self.automatic_columns(),
            MainAction::SetGroupsWidth(width) => self.set_groups_width(width),
        }
    }

    /// Asks before removing the passkey of an entry. The identifier must be that of the entry
    /// shown in the detail pane, current version, and the entry must still have a passkey.
    fn delete_passkey(&mut self, id: core::EntryId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        if db.selected != Some(id) || db.viewing.is_some() {
            return;
        }
        let Some(entry) = db.vault().entry(id).filter(|e| e.has_passkey()) else {
            return;
        };
        let (site, user) = match entry.passkey() {
            Ok(info) => (info.relying_party, info.username),
            Err(_) => (
                self.texts.label(TextKey::PasskeyUnreadable).into_owned(),
                String::new(),
            ),
        };
        self.open_dialog(
            DialogKind::Confirm,
            Msg::PasskeyRemoveTitle,
            Msg::PasskeyRemoveText(site, user),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonRemovePasskey),
                    ChoiceRole::Destructive,
                    Pending::DeletePasskey(id),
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

    pub(crate) fn delete_passkey_confirmed(&mut self, id: core::EntryId) {
        let result = self.vault_edit(|v| v.remove_passkey(id));
        if matches!(result, Ok(true)) {
            self.notify(NoticeKind::Info, Msg::PasskeyRemoved);
        }
        self.finish_edit(result);
    }

    /// Runs an edit of the vault; `None` when no database is open.
    pub(crate) fn vault_edit<T, E>(
        &mut self,
        edit: impl FnOnce(&mut Vault) -> Result<T, E>,
    ) -> Result<T, EditFailure<E>> {
        match self.db.as_mut() {
            Some(db) => edit(db.vault_mut()).map_err(EditFailure::Refused),
            None => Err(EditFailure::NoDatabase),
        }
    }

    /// Ends an edit from the main window: refreshes the views, or tells why it was refused.
    pub(crate) fn finish_edit<T>(&mut self, result: Result<T, EditFailure<core::EditError>>) {
        match result {
            Ok(_) => self.after_mutation(),
            Err(EditFailure::Refused(error)) => {
                self.notify(NoticeKind::Error, edit_msg(&error));
            }
            Err(EditFailure::NoDatabase) => {}
        }
    }

    /// Rebuilds the model after the vault changed, tells the GUI, and requests a save when the
    /// app saves after every change.
    pub(crate) fn after_mutation(&mut self) {
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        {
            let Some(db) = self.db.as_mut() else {
                return;
            };
            db.rebuild(&ctx);
        }
        self.conceal_detail_reveals();
        self.validate_totp_watch();
        self.push_main_refresh();
        self.refresh_popup();
        if self.settings.values.save_automatically {
            self.request_save(false);
        }
    }

    /// Sends header, tree, list and detail pane.
    pub(crate) fn push_main_refresh(&mut self) {
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let read_only = self.read_only;
        let user_columns = self.persist.columns;
        let space = self.column_space;
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let list = db.entry_list();
        let columns = db.column_widths(user_columns, space);
        let updates = vec![
            StateUpdate::Header(db.header(&ctx, read_only)),
            StateUpdate::Groups {
                tree: db.group_tree(),
                selected: db.listed_group().map(group_id),
            },
            StateUpdate::EntryList(list),
            StateUpdate::Columns(columns),
            StateUpdate::Detail(db.detail(&ctx).map(Box::new)),
        ];
        self.push_all(Surface::Main, updates);
    }

    /// Sends the header alone (the unsaved marker changed).
    pub(crate) fn push_header(&mut self) {
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let read_only = self.read_only;
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let header = db.header(&ctx, read_only);
        self.push(Surface::Main, StateUpdate::Header(header));
    }

    /// The user dragged a border of the list header (D136): these widths are theirs from now
    /// on, for the third column the one of the URL or of the group, whichever the list shows
    /// (D139/915); they are kept, written to the settings file and no longer fitted.
    fn set_column_widths(&mut self, widths: ColumnWidths) {
        let widths = widths.clamped();
        let Some(searching) = self.db.as_ref().map(Db::searching) else {
            return;
        };
        let mut user = self.persist.columns;
        user.set_all(widths, searching);
        self.set_user_columns(user);
        // the widths are pushed even when the settings did not change: the GUI may have moved
        // a border to a width the app wants back
        self.push(Surface::Main, StateUpdate::Columns(widths));
    }

    /// The user dragged the border of the groups pane (D144), or double-clicked it (`None`): the
    /// width is kept within the limits and saved; the default is not written.
    fn set_groups_width(&mut self, width: Option<u16>) {
        let width =
            width.map(|w| w.clamp(MainWindow::GROUPS_WIDTH_MIN, MainWindow::GROUPS_WIDTH_MAX));
        self.set_user_groups_width(width);
        // pushed even when nothing changed: the GUI may have moved the border to a width the
        // app wants back
        self.push(
            Surface::Main,
            StateUpdate::GroupsWidth(width.unwrap_or(MainWindow::GROUPS_WIDTH_DEFAULT)),
        );
    }

    /// The user double-clicked a border of the list header: that column is fitted to all the
    /// rows shown, within the room the others leave. Like a drag, it makes the widths the user's.
    fn fit_column(&mut self, column: Column) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let rows = db.entry_list().rows;
        let searching = db.searching();
        let space = self.column_space;
        let mut widths = db.column_widths(self.persist.columns, space);
        let fitted = columns::fit_column(&rows, searching, column, widths, space);
        widths.set(column, fitted);
        self.set_column_widths(widths);
    }

    /// The menu of the list header: back to automatic widths (D139/916).
    fn automatic_columns(&mut self) {
        self.set_user_columns(UserColumns::default());
        self.push_columns();
    }

    /// The GUI says how much room the list has for its columns (D139/913): the fitted columns
    /// are narrowed to it; the user's are left as they are.
    fn set_column_space(&mut self, space: u16) {
        if self.column_space == Some(space) {
            return;
        }
        self.column_space = Some(space);
        if self
            .db
            .as_ref()
            .is_some_and(|db| columns::all_user(self.persist.columns, db.searching()).is_some())
        {
            return;
        }
        self.push_columns();
    }

    /// Sends the widths the list shows now.
    fn push_columns(&mut self) {
        let (user, space) = (self.persist.columns, self.column_space);
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let widths = db.column_widths(user, space);
        self.push(Surface::Main, StateUpdate::Columns(widths));
    }

    fn search(&mut self, query: String) {
        let user_columns = self.persist.columns;
        let space = self.column_space;
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let was_searching = db.searching();
        db.query = query;
        let order = db.order();
        let selected = db.selected.map(entry_id);
        let columns = db.column_widths(user_columns, space);
        let mut updates = Vec::new();
        if was_searching != db.searching() {
            // the list changes between "a group" and "the whole database"
            updates.push(StateUpdate::Groups {
                tree: db.group_tree(),
                selected: db.listed_group().map(group_id),
            });
        }
        updates.push(StateUpdate::EntryOrder {
            query: db.query.clone(),
            order,
            selected,
        });
        updates.push(StateUpdate::Columns(columns));
        self.push_all(Surface::Main, updates);
    }

    fn select_group(&mut self, group: GroupId) {
        let group = core_group_id(group);
        let user_columns = self.persist.columns;
        let space = self.column_space;
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if db.vault().group(group).is_none() {
            return;
        }
        db.group = group;
        db.query.clear();
        db.selected = None;
        db.viewing = None;
        let order = db.order();
        let mut updates = vec![StateUpdate::Groups {
            tree: db.group_tree(),
            selected: Some(group_id(group)),
        }];
        updates.push(StateUpdate::Columns(db.column_widths(user_columns, space)));
        updates.push(StateUpdate::EntryOrder {
            query: String::new(),
            order,
            selected: None,
        });
        updates.push(StateUpdate::Detail(None));
        self.conceal_detail_reveals();
        self.stop_entry_totp();
        self.push_all(Surface::Main, updates);
    }

    fn set_expanded(&mut self, group: GroupId, expanded: bool) {
        let group = core_group_id(group);
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if expanded {
            db.expanded.insert(group);
        } else {
            db.expanded.remove(&group);
        }
        let update = StateUpdate::Groups {
            tree: db.group_tree(),
            selected: db.listed_group().map(group_id),
        };
        self.push(Surface::Main, update);
    }

    fn select_entry(&mut self, entry: Option<EntryId>) {
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let entry = entry
            .map(core_entry_id)
            .filter(|id| db.vault().entry(*id).is_some());
        if db.selected == entry && db.viewing.is_none() {
            return;
        }
        db.selected = entry;
        db.viewing = None;
        let updates = vec![
            StateUpdate::SelectedEntry(entry.map(entry_id)),
            StateUpdate::Detail(db.detail(&ctx).map(Box::new)),
        ];
        self.conceal_detail_reveals();
        self.stop_entry_totp();
        self.push_all(Surface::Main, updates);
    }

    fn set_focus(&mut self, pane: Pane) {
        let Some(db) = self.db.as_mut() else {
            return;
        };
        db.focus = pane;
        self.push(Surface::Main, StateUpdate::Focus(pane));
    }

    fn show_version(&mut self, version: Option<VersionId>) {
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let Some(selected) = db.selected else {
            return;
        };
        let index = version.and_then(|v| usize::try_from(v.get()).ok());
        let valid = match (index, db.vault().entry(selected)) {
            (Some(index), Some(entry)) => entry.history_version(index).is_some(),
            (None, Some(_)) => true,
            _ => false,
        };
        if !valid {
            return;
        }
        db.viewing = index;
        let detail = db.detail(&ctx).map(Box::new);
        self.conceal_detail_reveals();
        self.push(Surface::Main, StateUpdate::Detail(detail));
    }

    /// The groups `entry` can move to, as (id, readable path): every group but the recycle bin,
    /// what is inside it and the entry's own group. Empty for an entry in the recycle bin (it is
    /// restored, not moved).
    pub(crate) fn move_targets(
        db: &Db,
        id: core::EntryId,
    ) -> Vec<crate::browser_group::GroupChoice> {
        let vault = db.vault();
        let Some(entry) = vault.entry(id) else {
            return Vec::new();
        };
        if entry.in_recycle_bin() {
            return Vec::new();
        }
        let own = entry.group();
        crate::browser_group::choices(vault, &db.root_label())
            .into_iter()
            .filter(|choice| choice.id != own)
            .collect()
    }

    /// Asks where to move an entry: a list of the groups it can go to.
    fn choose_entry_group(&mut self, id: core::EntryId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let targets = Self::move_targets(db, id);
        let Some(title) = db.vault().entry(id).map(|e| e.title().to_owned()) else {
            return;
        };
        if targets.is_empty() {
            self.notify(NoticeKind::Info, Msg::NoGroupToMoveTo);
            return;
        }
        let mut choices: Vec<_> = targets
            .into_iter()
            .map(|t| {
                (
                    Label::Text(t.label),
                    ChoiceRole::Neutral,
                    Pending::MoveEntry(id, t.id),
                )
            })
            .collect();
        choices.push((
            Label::Key(TextKey::Cancel),
            ChoiceRole::Cancel,
            Pending::Nothing,
        ));
        let cancel = choices.len() - 1;
        self.open_dialog(
            DialogKind::GroupPicker,
            Msg::MoveEntryTitle,
            Msg::MoveEntryText(title),
            None,
            choices,
            Some(0),
            Some(cancel),
        );
    }

    /// Moves an entry to a group (an ordinary unsaved change); the view stays where it was.
    /// Outside a search the entry leaves the list, so it is no longer selected and the detail
    /// pane empties (D146/952); search results still list it, and it stays selected there.
    pub(crate) fn move_entry(&mut self, entry: core::EntryId, group: core::GroupId) {
        let result = self.vault_edit(|v| v.move_entry(entry, group));
        let searching = self.db.as_ref().is_some_and(|db| db.searching());
        if result.is_ok() && !searching {
            self.deselect_entry(entry);
        }
        self.finish_edit(result);
    }

    fn delete_entry(&mut self, id: core::EntryId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let Some(entry) = db.vault().entry(id) else {
            return;
        };
        let permanent = entry.in_recycle_bin() || !db.vault().metadata().recycle_bin_enabled();
        if permanent {
            // permanent deletion asks first (D58/146)
            let title = entry.title().to_owned();
            self.open_dialog(
                DialogKind::Confirm,
                Msg::DeleteForeverTitle,
                Msg::DeleteEntryForeverText(title),
                None,
                vec![
                    (
                        Label::Msg(Msg::ButtonDeleteForever),
                        ChoiceRole::Destructive,
                        Pending::DeleteEntryForever(id),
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
            return;
        }
        // into the bin: asked too (D123)
        let title = entry.title().to_owned();
        self.ask_removal(
            Msg::DeleteToBinTitle,
            Msg::DeleteEntryToBinText(title),
            TextKey::Delete,
            Pending::DeleteEntryToBin(id),
        );
    }

    pub(crate) fn delete_entry_to_bin(&mut self, id: core::EntryId) {
        let result = self.vault_edit(|v| v.delete_entry(id));
        if result.is_ok() {
            // D60/157: what was deleted is no longer selected
            self.deselect_entry(id);
        }
        if matches!(result, Ok(Deletion::Recycled)) {
            self.notify(NoticeKind::Info, Msg::MovedToBin);
        }
        self.finish_edit(result);
    }

    pub(crate) fn delete_entry_forever(&mut self, id: core::EntryId) {
        let result = self.vault_edit(|v| v.delete_entry(id));
        if result.is_ok() {
            self.deselect_entry(id);
            self.notify(NoticeKind::Info, Msg::DeletedForGood);
        }
        self.finish_edit(result);
    }

    fn restore_entry(&mut self, id: core::EntryId) {
        let result = self.vault_edit(|v| v.restore_entry(id));
        if result.is_ok() {
            self.notify(NoticeKind::Success, Msg::Restored);
        }
        self.finish_edit(result);
    }

    fn new_group(&mut self, parent: GroupId, name: &str) {
        let name = name.trim().to_owned();
        if name.is_empty() {
            self.notify(NoticeKind::Error, Msg::BadGroupName);
            return;
        }
        let parent = core_group_id(parent);
        let result = self.vault_edit(|v| v.create_group(parent, &name));
        if result.is_ok()
            && let Some(db) = self.db.as_mut()
        {
            db.expanded.insert(parent);
        }
        self.finish_edit(result);
    }

    fn delete_group(&mut self, group: core::GroupId) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let vault = db.vault();
        let Some(view) = vault.group(group) else {
            return;
        };
        if view.parent().is_none() {
            self.notify(NoticeKind::Error, Msg::RootGroupFixed);
            return;
        }
        let permanent = !vault.metadata().recycle_bin_enabled()
            || vault.is_in_recycle_bin(group)
            || holds_recycle_bin(vault, group);
        if permanent {
            let name = view.name().to_owned();
            let entries = subtree_counts(vault, group).0;
            self.open_dialog(
                DialogKind::Confirm,
                Msg::DeleteForeverTitle,
                Msg::DeleteGroupForeverText(name, entries),
                None,
                vec![
                    (
                        Label::Msg(Msg::ButtonDeleteForever),
                        ChoiceRole::Destructive,
                        Pending::DeleteGroupForever(group),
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
            return;
        }
        // into the bin: asked too (D123)
        let name = view.name().to_owned();
        let entries = subtree_counts(vault, group).0;
        self.ask_removal(
            Msg::DeleteToBinTitle,
            Msg::DeleteGroupToBinText(name, entries),
            TextKey::Delete,
            Pending::DeleteGroupToBin(group),
        );
    }

    pub(crate) fn delete_group_to_bin(&mut self, group: core::GroupId) {
        let effects = self.group_delete_effects(group);
        let result = self.vault_edit(|v| v.delete_group(group));
        if result.is_ok() {
            self.apply_group_delete_effects(effects);
        }
        if matches!(result, Ok(Deletion::Recycled)) {
            self.notify(NoticeKind::Info, Msg::MovedToBin);
        }
        self.finish_edit(result);
    }

    pub(crate) fn delete_group_forever(&mut self, group: core::GroupId) {
        let effects = self.group_delete_effects(group);
        let result = self.vault_edit(|v| v.delete_group(group));
        if result.is_ok() {
            self.apply_group_delete_effects(effects);
            self.notify(NoticeKind::Info, Msg::DeletedForGood);
        }
        self.finish_edit(result);
    }

    /// D60/157: after the entry `id` was deleted (to the bin or for good) it is no longer
    /// selected, so the detail pane is empty. Another selected entry is left alone. Revealed
    /// values and the TOTP code of the pane are concealed as on any selection change.
    fn deselect_entry(&mut self, id: core::EntryId) {
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if db.selected == Some(id) {
            db.selected = None;
            db.viewing = None;
            self.conceal_detail_reveals();
            self.stop_entry_totp();
        }
    }

    /// What deleting `group` does to the view: read before the deletion, applied after it.
    fn group_delete_effects(&self, group: core::GroupId) -> GroupDeleteEffects {
        let none = GroupDeleteEffects::default();
        let Some(db) = self.db.as_ref() else {
            return none;
        };
        let vault = db.vault();
        let inside = |candidate: core::GroupId| {
            let mut current = Some(candidate);
            while let Some(id) = current {
                if id == group {
                    return true;
                }
                current = vault.group(id).and_then(|g| g.parent());
            }
            false
        };
        GroupDeleteEffects {
            listed_inside: inside(db.group),
            selected_inside: db
                .selected
                .and_then(|id| vault.entry(id))
                .is_some_and(|entry| inside(entry.group())),
            parent: vault.group(group).and_then(|g| g.parent()),
        }
    }

    /// D60/157 for a deleted group: no entry of it stays selected, and the group listed moves
    /// to the parent of the deleted group when it was the deleted group or inside it. The plan
    /// does not say where the selection goes; the parent is the nearest group that is not in
    /// the bin because of the deletion (question 167).
    fn apply_group_delete_effects(&mut self, effects: GroupDeleteEffects) {
        let Some(db) = self.db.as_mut() else {
            return;
        };
        if effects.listed_inside
            && let Some(parent) = effects.parent
        {
            db.group = parent;
        }
        if effects.selected_inside {
            db.selected = None;
            db.viewing = None;
            self.conceal_detail_reveals();
            self.stop_entry_totp();
        }
    }

    fn empty_bin(&mut self) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let vault = db.vault();
        let (entries, groups) = match vault.metadata().recycle_bin() {
            Some(bin) if vault.metadata().recycle_bin_enabled() => {
                let (entries, groups) = subtree_counts(vault, bin);
                // the bin itself stays
                (entries, groups.saturating_sub(1))
            }
            _ => (0, 0),
        };
        if entries == 0 && groups == 0 {
            self.notify(NoticeKind::Info, Msg::BinEmptied(0, 0));
            return;
        }
        self.open_dialog(
            DialogKind::Confirm,
            Msg::EmptyBinTitle,
            Msg::EmptyBinText(entries, groups),
            None,
            vec![
                (
                    Label::Msg(Msg::ButtonEmpty),
                    ChoiceRole::Destructive,
                    Pending::EmptyBin,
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

    pub(crate) fn empty_bin_confirmed(&mut self) {
        let result = self.vault_edit(|v| v.empty_recycle_bin());
        if let Ok(removed) = &result {
            let (entries, groups) = (removed.entries, removed.groups);
            self.notify(NoticeKind::Info, Msg::BinEmptied(entries, groups));
        }
        self.finish_edit(result);
    }

    fn open_url(&mut self, id: core::EntryId) {
        let Some(url) = self
            .db
            .as_ref()
            .and_then(|db| db.vault().entry(id))
            .map(|entry| entry.url().trim().to_owned())
        else {
            return;
        };
        self.open_in_browser(url);
    }

    fn open_other_url(&mut self, id: core::EntryId, url: aegis_ui_api::UrlId) {
        let Some(url) = self
            .db
            .as_ref()
            .and_then(|db| db.vault().entry(id))
            .and_then(|entry| crate::db::other_url(&entry, url))
        else {
            return;
        };
        self.open_in_browser(url.trim().to_owned());
    }

    /// Opens a URL of an entry with the system, with the rules of D50: http and https only, and
    /// no scheme means https.
    fn open_in_browser(&mut self, url: String) {
        if url.is_empty() {
            return;
        }
        let lower = url.to_ascii_lowercase();
        let target = if lower.starts_with("http://") || lower.starts_with("https://") {
            url
        } else if url.contains("://") {
            // never hand a file:, javascript: or custom scheme to the system
            self.notify(NoticeKind::Error, Msg::UrlSchemeRefused);
            return;
        } else {
            // no scheme means https (D50)
            format!("https://{url}")
        };
        if let Err(error) = self.services.urls.open(&target) {
            self.notify(NoticeKind::Error, Msg::DeliverFailed(error.detail));
        }
    }

    fn save_detail_attachment(&mut self, position: u64) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let Some(selected) = db.selected else {
            return;
        };
        let Some(entry) = db.vault().entry(selected) else {
            return;
        };
        let version = db.viewing;
        let name = match version.and_then(|i| entry.history_version(i)) {
            Some(version) => version
                .attachments()
                .nth(usize::try_from(position).unwrap_or(usize::MAX))
                .map(|a| a.name.to_owned()),
            None => entry
                .attachments()
                .nth(usize::try_from(position).unwrap_or(usize::MAX))
                .map(|a| a.name.to_owned()),
        };
        let Some(name) = name else {
            return;
        };
        self.request_pick(
            PickPurpose::MainSaveAttachment {
                entry: selected,
                name: name.clone(),
                version,
            },
            PickRequest::SaveAttachment {
                suggested_name: name,
            },
        );
    }

    /// Writes an attachment of the entry in the detail pane to the file the user chose.
    pub(crate) fn write_detail_attachment(
        &mut self,
        entry: core::EntryId,
        name: &str,
        version: Option<usize>,
        path: &std::path::Path,
    ) {
        let Some(db) = self.db.as_ref() else {
            return;
        };
        let data = match version {
            Some(index) => db.vault().read_history_attachment(entry, index, name),
            None => db.vault().read_attachment(entry, name),
        };
        let data = match data {
            Ok(data) => data,
            Err(error) => {
                self.notify(NoticeKind::Error, edit_msg(&error));
                return;
            }
        };
        if let Err(error) = self.services.files.write(path, data.as_slice()) {
            self.notify(NoticeKind::Error, Msg::FileWriteFailed(error.to_string()));
        }
    }
}

/// What deleting a group does to the selection (see `group_delete_effects`).
#[derive(Debug, Default, Clone, Copy)]
struct GroupDeleteEffects {
    /// The group listed is the deleted group or one inside it.
    listed_inside: bool,
    /// The selected entry is in the deleted group or one inside it.
    selected_inside: bool,
    /// The parent of the deleted group.
    parent: Option<core::GroupId>,
}

/// Why an edit did not happen.
#[derive(Debug)]
pub(crate) enum EditFailure<E> {
    /// The core refused it.
    Refused(E),
    /// No database is open.
    NoDatabase,
}

/// True when the recycle bin is inside `group` (deleting the group deletes the bin).
fn holds_recycle_bin(vault: &Vault, group: core::GroupId) -> bool {
    let mut current = vault.metadata().recycle_bin();
    while let Some(id) = current {
        if id == group {
            return true;
        }
        current = vault.group(id).and_then(|g| g.parent());
    }
    false
}

/// `(entries, groups)` in the subtree of `group`, the group itself counted as a group.
fn subtree_counts(vault: &Vault, group: core::GroupId) -> (usize, usize) {
    let mut entries = 0;
    let mut groups = 0;
    let mut pending = vec![group];
    while let Some(id) = pending.pop() {
        let Some(view) = vault.group(id) else {
            continue;
        };
        groups += 1;
        entries += view.entry_count();
        pending.extend(view.children().map(|child| child.id()));
    }
    (entries, groups)
}
