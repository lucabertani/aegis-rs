//! The main window: tree, list, search, detail pane, and the commands that change the database
//! from there.

mod common;

use aegis_core::vault::EntryFields;
use aegis_ui_api::{
    Action, AttachmentId, ChoiceRole, DialogKind, GroupId, MainAction, Pane, RevealTarget,
    TotpStatus, VersionId,
};
use common::{Harness, make_db, standard_db};

fn open_standard() -> Harness {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn group(h: &Harness, name: &str) -> GroupId {
    h.snapshot()
        .main
        .expect("main")
        .groups
        .nodes
        .iter()
        .find(|node| node.name == name)
        .unwrap_or_else(|| panic!("no group {name:?}"))
        .id
}

fn group_names(h: &Harness) -> Vec<String> {
    h.snapshot()
        .main
        .expect("main")
        .groups
        .nodes
        .iter()
        .map(|node| node.name.clone())
        .collect()
}

fn select(h: &Harness, title: &str) {
    h.send(Action::Main(MainAction::SelectEntry(Some(h.entry(title)))));
}

fn detail(h: &Harness) -> aegis_ui_api::EntryDetail {
    *h.snapshot()
        .main
        .expect("main")
        .detail
        .expect("a detail pane")
}

#[test]
fn the_tree_and_the_list_start_on_the_root_sorted_by_title() {
    let h = open_standard();
    assert_eq!(group_names(&h), ["Root", "Mail"]);
    let main = h.snapshot().main.expect("main");
    assert_eq!(main.selected_group, Some(group(&h, "Root")));
    assert_eq!(main.groups.nodes[0].depth, 0);
    assert_eq!(main.groups.nodes[1].depth, 1);
    assert!(main.groups.nodes[0].expanded && main.groups.nodes[0].has_children);
    assert_eq!(main.groups.nodes[0].entry_count, 2);
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    assert!(main.detail.is_none());
    assert!(main.list.selected.is_none());
}

#[test]
fn selecting_a_group_lists_its_entries_and_collapsing_hides_its_children() {
    let h = open_standard();
    let mail = group(&h, "Mail");
    h.send(Action::Main(MainAction::SelectGroup(mail)));
    assert_eq!(h.ui.main_titles(), ["Mail account"]);
    assert_eq!(h.snapshot().main.unwrap().selected_group, Some(mail));
    // the row says where the entry is
    assert_eq!(&*h.row("Mail account").group_path, "Mail");

    h.send(Action::Main(MainAction::SetGroupExpanded {
        group: group(&h, "Root"),
        expanded: false,
    }));
    assert_eq!(group_names(&h), ["Root"]);
    h.send(Action::Main(MainAction::SetGroupExpanded {
        group: group(&h, "Root"),
        expanded: true,
    }));
    assert_eq!(group_names(&h), ["Root", "Mail"]);

    h.send(Action::Main(MainAction::Focus(Pane::Detail)));
    assert_eq!(h.snapshot().main.unwrap().focus, Pane::Detail);
}

#[test]
fn search_lists_matches_from_the_whole_database_and_clearing_goes_back_to_the_group() {
    let h = open_standard();
    h.send(Action::Main(MainAction::Search("mail".into())));
    assert_eq!(h.ui.main_titles(), ["Mail account"]);
    let main = h.snapshot().main.unwrap();
    assert_eq!(main.search_query, "mail");
    assert_eq!(
        main.selected_group, None,
        "a search lists the whole database"
    );

    // by URL, by user name, case and accents do not matter
    h.send(Action::Main(MainAction::Search("EXAMPLE.COM".into())));
    assert_eq!(h.ui.main_titles(), ["Bank"]);
    h.send(Action::Main(MainAction::Search("carol".into())));
    assert_eq!(h.ui.main_titles(), ["Shop"]);
    // two words are both required
    h.send(Action::Main(MainAction::Search("bank alice".into())));
    assert_eq!(h.ui.main_titles(), ["Bank"]);
    h.send(Action::Main(MainAction::Search("bank carol".into())));
    assert!(h.ui.main_titles().is_empty());
    // passwords are never searched
    h.send(Action::Main(MainAction::Search("bank-secret".into())));
    assert!(h.ui.main_titles().is_empty());

    h.send(Action::Main(MainAction::ClearSearch));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
    let main = h.snapshot().main.unwrap();
    assert_eq!(main.search_query, "");
    assert_eq!(main.selected_group, Some(group(&h, "Root")));
}

#[test]
fn the_detail_pane_shows_the_entry_without_any_secret_and_hides_the_totp_field() {
    let h = open_standard();
    select(&h, "Bank");
    let d = detail(&h);
    assert_eq!(d.title, "Bank");
    assert_eq!(d.username, "alice");
    assert_eq!(d.url, "https://bank.example.com/login");
    assert_eq!(d.notes, "my notes");
    assert!(d.has_password);
    assert_eq!(d.tags, ["finance"]);
    assert_eq!(d.totp, TotpStatus::Configured { period: 30 });
    // D37: the `otp` field is not among the custom fields
    let names: Vec<&str> = d.fields.iter().map(|f| f.name.as_str()).collect();
    assert!(!names.contains(&"otp"), "{names:?}");
    assert_eq!(names.len(), 2);
    let pin = d.fields.iter().find(|f| f.name == "PIN").expect("PIN");
    assert!(pin.protected);
    assert_eq!(pin.value, None);
    let account = d
        .fields
        .iter()
        .find(|f| f.name == "Account")
        .expect("Account");
    assert!(!account.protected);
    assert_eq!(account.value.as_deref(), Some("AC-1"));
    assert!(d.created.is_some() && d.modified.is_some());
    assert!(!format!("{d:?}").contains("bank-secret"));

    select(&h, "Shop");
    let d = detail(&h);
    assert_eq!(d.attachments.len(), 1);
    assert_eq!(d.attachments[0].name, "note.txt");
    assert_eq!(d.attachments[0].size_bytes, 15);
    assert_eq!(d.totp, TotpStatus::None);

    h.send(Action::Main(MainAction::SelectEntry(None)));
    assert!(h.snapshot().main.unwrap().detail.is_none());
}

#[test]
fn deleting_an_entry_moves_it_to_the_recycle_bin_without_asking_and_restore_brings_it_back() {
    let h = open_standard();
    let bank = h.entry("Bank");
    select(&h, "Bank");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(bank)));
    // D58/146: no question
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.main_titles(), ["Shop"]);
    let main = h.snapshot().main.unwrap();
    assert!(main.header.unsaved);
    // D60/157: nothing is selected and the detail pane is empty
    assert!(main.detail.is_none());
    assert!(main.list.selected.is_none());
    assert_eq!(h.ui.selected_entry(), None);
    assert!(h.ui.notice().is_some());
    let bin = main
        .groups
        .nodes
        .iter()
        .find(|node| node.is_recycle_bin)
        .expect("the bin appeared");
    assert_eq!(bin.entry_count, 1);

    h.send(Action::Main(MainAction::SelectGroup(bin.id)));
    let row = h.row("Bank");
    assert!(row.in_recycle_bin);
    h.send(Action::Main(MainAction::RestoreEntry(row.id)));
    assert!(h.ui.main_titles().is_empty(), "the bin is empty again");
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Root"))));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn deleting_an_entry_conceals_its_revealed_values_and_totp_code_and_clears_the_selection() {
    let h = open_standard();
    h.clock.set_unix(59);
    let bank = h.entry("Bank");
    select(&h, "Bank");
    let password = RevealTarget::EntryPassword(bank);
    h.send(Action::Reveal(password));
    h.send(Action::WatchTotp(Some(aegis_ui_api::TotpOwner::Entry(
        bank,
    ))));
    assert!(h.ui.revealed_text(password).is_some());
    assert!(
        h.ui.totp_text(aegis_ui_api::TotpOwner::Entry(bank))
            .is_some()
    );

    h.send_confirmed(Action::Main(MainAction::DeleteEntry(bank)));
    assert_eq!(h.ui.revealed_count(), 0);
    assert_eq!(h.ui.totp_text(aegis_ui_api::TotpOwner::Entry(bank)), None);
    assert!(h.snapshot().main.unwrap().detail.is_none());
    // no timer keeps running for what is gone
    common::assert_timers(
        &h,
        &[
            aegis_app::Timer::FilePoll,
            aegis_app::Timer::NoticeExpiry,
            aegis_app::Timer::InactivityLock,
        ],
    );
}

#[test]
fn deleting_for_good_clears_the_selection_too() {
    let h = open_standard();
    let bank = h.entry("Bank");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(bank)));
    let bin = group(&h, "Recycle Bin");
    h.send(Action::Main(MainAction::SelectGroup(bin)));
    let in_bin = h.row("Bank").id;
    h.send(Action::Main(MainAction::SelectEntry(Some(in_bin))));
    assert!(h.snapshot().main.unwrap().detail.is_some());
    h.send(Action::Main(MainAction::DeleteEntry(in_bin)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(h.snapshot().main.unwrap().detail.is_none());
    assert_eq!(h.ui.selected_entry(), None);
}

#[test]
fn deleting_an_entry_that_is_not_selected_leaves_the_selection_alone() {
    let h = open_standard();
    select(&h, "Shop");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    assert_eq!(h.ui.selected_entry(), Some(h.entry("Shop")));
    assert_eq!(detail(&h).title, "Shop");
}

#[test]
fn deleting_the_group_that_is_listed_moves_the_list_to_its_parent_and_clears_the_entry() {
    let h = open_standard();
    let mail = group(&h, "Mail");
    h.send(Action::Main(MainAction::SelectGroup(mail)));
    select(&h, "Mail account");
    assert!(h.snapshot().main.unwrap().detail.is_some());

    h.send_confirmed(Action::Main(MainAction::DeleteGroup(mail)));
    let main = h.snapshot().main.unwrap();
    // question 167: the parent of the deleted group, not the group that is now in the bin
    assert_eq!(main.selected_group, Some(group(&h, "Root")));
    assert!(main.detail.is_none());
    assert_eq!(h.ui.selected_entry(), None);
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn deleting_a_group_clears_an_entry_selected_in_a_search_but_keeps_one_elsewhere() {
    let h = open_standard();
    let mail = group(&h, "Mail");
    // an entry of Mail selected while a search lists the whole database
    h.send(Action::Main(MainAction::Search("mail".into())));
    select(&h, "Mail account");
    h.send_confirmed(Action::Main(MainAction::DeleteGroup(mail)));
    assert_eq!(h.ui.selected_entry(), None);
    assert!(h.snapshot().main.unwrap().detail.is_none());

    // an entry outside the deleted group stays selected
    let h = open_standard();
    let mail = group(&h, "Mail");
    select(&h, "Bank");
    h.send_confirmed(Action::Main(MainAction::DeleteGroup(mail)));
    assert_eq!(h.ui.selected_entry(), Some(h.entry("Bank")));
    assert_eq!(
        h.snapshot().main.unwrap().selected_group,
        Some(group(&h, "Root"))
    );
}

#[test]
fn deleting_a_group_for_good_also_moves_the_list_to_its_parent() {
    let h = open_standard();
    let root = group(&h, "Root");
    h.send(Action::Main(MainAction::NewGroup {
        parent: group(&h, "Mail"),
        name: "Inner".into(),
    }));
    let inner = group(&h, "Inner");
    h.send(Action::Main(MainAction::SelectGroup(inner)));
    // deleting Mail recycles Inner with it: the list leaves the subtree
    h.send_confirmed(Action::Main(MainAction::DeleteGroup(group(&h, "Mail"))));
    assert_eq!(h.snapshot().main.unwrap().selected_group, Some(root));

    // for good: delete a group that is already in the bin
    let bin = group(&h, "Recycle Bin");
    h.send(Action::Main(MainAction::SetGroupExpanded {
        group: bin,
        expanded: true,
    }));
    let mail_in_bin = group(&h, "Mail");
    h.send(Action::Main(MainAction::SelectGroup(mail_in_bin)));
    h.send(Action::Main(MainAction::DeleteGroup(mail_in_bin)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    // the parent of Mail was the bin, which still exists
    assert_eq!(h.snapshot().main.unwrap().selected_group, Some(bin));
}

#[test]
fn deleting_for_good_asks_first_and_cancel_keeps_the_entry() {
    let h = open_standard();
    let bank = h.entry("Bank");
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(bank)));
    let bin = group(&h, "Recycle Bin");
    h.send(Action::Main(MainAction::SelectGroup(bin)));
    let in_bin = h.row("Bank").id;

    h.send(Action::Main(MainAction::DeleteEntry(in_bin)));
    let dialog = h.ui.top_dialog().expect("a confirmation");
    assert_eq!(dialog.kind, DialogKind::Confirm);
    // the safe answer is the default
    let cancel = dialog
        .choices
        .iter()
        .find(|c| c.role == ChoiceRole::Cancel)
        .expect("cancel");
    assert_eq!(dialog.default_choice, Some(cancel.id));
    assert_eq!(dialog.cancel_choice, Some(cancel.id));
    assert!(h.ui.dismiss_top_dialog());
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.main_titles(), ["Bank"]);

    h.send(Action::Main(MainAction::DeleteEntry(in_bin)));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    assert!(h.ui.main_titles().is_empty());
    assert!(h.ui.dialogs().is_empty());
}

#[test]
fn groups_can_be_created_renamed_moved_and_deleted_and_the_root_is_fixed() {
    let h = open_standard();
    let root = group(&h, "Root");
    h.send(Action::Main(MainAction::NewGroup {
        parent: root,
        name: "  Work ".into(),
    }));
    assert_eq!(group_names(&h), ["Root", "Mail", "Work"]);
    // empty names are refused with a notice
    h.send(Action::Main(MainAction::NewGroup {
        parent: root,
        name: "   ".into(),
    }));
    assert_eq!(group_names(&h), ["Root", "Mail", "Work"]);
    assert_eq!(h.ui.notice().unwrap().kind, aegis_ui_api::NoticeKind::Error);

    let work = group(&h, "Work");
    h.send(Action::Main(MainAction::RenameGroup {
        group: work,
        name: "Office".into(),
    }));
    assert_eq!(group_names(&h), ["Root", "Mail", "Office"]);

    // move Office under Mail: it shows under it
    h.send(Action::Main(MainAction::MoveGroup {
        group: group(&h, "Office"),
        parent: group(&h, "Mail"),
    }));
    assert_eq!(group_names(&h), ["Root", "Mail", "Office"]);
    assert_eq!(h.snapshot().main.unwrap().groups.nodes[2].depth, 2);
    // a group cannot go inside itself, and the root cannot be moved or deleted
    h.send(Action::Main(MainAction::MoveGroup {
        group: group(&h, "Mail"),
        parent: group(&h, "Office"),
    }));
    assert_eq!(h.ui.notice().unwrap().kind, aegis_ui_api::NoticeKind::Error);
    h.send(Action::Main(MainAction::MoveGroup {
        group: root,
        parent: group(&h, "Mail"),
    }));
    assert_eq!(h.ui.notice().unwrap().kind, aegis_ui_api::NoticeKind::Error);
    h.send(Action::Main(MainAction::DeleteGroup(root)));
    assert!(h.ui.dialogs().is_empty());
    assert_eq!(h.ui.notice().unwrap().kind, aegis_ui_api::NoticeKind::Error);

    // an entry moves between groups
    h.send(Action::Main(MainAction::MoveEntry {
        entry: h.entry("Shop"),
        group: group(&h, "Office"),
    }));
    assert_eq!(h.ui.main_titles(), ["Bank"]);
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Office"))));
    assert_eq!(h.ui.main_titles(), ["Shop"]);

    // deleting a group with entries recycles it, entries included
    h.send_confirmed(Action::Main(MainAction::DeleteGroup(group(&h, "Office"))));
    assert!(h.ui.dialogs().is_empty());
    assert!(
        !group_names(&h).contains(&"Office".to_owned()),
        "collapsed bin hides it"
    );
    let bin = group(&h, "Recycle Bin");
    h.send(Action::Main(MainAction::SetGroupExpanded {
        group: bin,
        expanded: true,
    }));
    let office = h
        .snapshot()
        .main
        .unwrap()
        .groups
        .nodes
        .iter()
        .find(|n| n.name == "Office")
        .cloned()
        .expect("Office is in the bin");
    assert!(office.in_recycle_bin);
    h.send(Action::Main(MainAction::RestoreGroup(office.id)));
    // back under Mail, with its entry
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Office"))));
    assert_eq!(h.ui.main_titles(), ["Shop"]);
}

#[test]
fn emptying_the_bin_asks_and_removes_everything_in_it() {
    let h = open_standard();
    // an empty bin: nothing to ask
    h.send(Action::Main(MainAction::EmptyRecycleBin));
    assert!(h.ui.dialogs().is_empty());
    assert!(h.ui.notice().is_some());

    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Bank"))));
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    h.send(Action::Main(MainAction::EmptyRecycleBin));
    let dialog = h.ui.top_dialog().expect("a confirmation");
    assert_eq!(dialog.kind, DialogKind::Confirm);
    assert!(h.ui.dismiss_top_dialog());
    let bin = group(&h, "Recycle Bin");
    assert_eq!(
        h.snapshot()
            .main
            .unwrap()
            .groups
            .nodes
            .iter()
            .find(|n| n.id == bin)
            .unwrap()
            .entry_count,
        2
    );
    h.send(Action::Main(MainAction::EmptyRecycleBin));
    assert!(h.ui.answer_top_dialog_with_role(ChoiceRole::Destructive));
    h.check_sync();
    h.send(Action::Main(MainAction::SelectGroup(bin)));
    assert!(h.ui.main_titles().is_empty());
}

#[test]
fn opening_an_address_goes_through_the_url_opener_and_only_for_web_addresses() {
    let h = Harness::new();
    let path = make_db(&h.dir, "urls.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        for (title, url) in [
            ("Plain", "https://a.example/x"),
            ("Bare", "bare.example.org"),
            ("File", "file:///c:/secret.txt"),
            ("Script", "javascript://alert(1)"),
            ("Empty", ""),
        ] {
            vault
                .create_entry(root, &EntryFields::new().title(title).url(url))
                .expect("entry");
        }
    });
    h.open(&path);
    for title in ["Plain", "Bare", "File", "Script", "Empty"] {
        h.send(Action::Main(MainAction::OpenUrl(h.entry(title))));
    }
    // no scheme means https (D50); other schemes are never handed to the system
    assert_eq!(
        h.urls.opened(),
        ["https://a.example/x", "https://bare.example.org"]
    );
}

#[test]
fn history_versions_can_be_viewed_and_their_password_revealed() {
    let h = Harness::new();
    let path = make_db(&h.dir, "hist.kdbx", common::PASSWORD, |vault| {
        let root = vault.root().id();
        let id = vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Hist")
                    .username("u1")
                    .password("pw-v1"),
            )
            .expect("entry");
        vault
            .update_entry(id, &EntryFields::new().username("u2").password("pw-v2"))
            .expect("update");
    });
    h.open(&path);
    select(&h, "Hist");
    let d = detail(&h);
    assert_eq!(d.username, "u2");
    assert_eq!(d.history.len(), 1);
    assert_eq!(d.version, None);
    let version = d.history[0].id;

    h.send(Action::Main(MainAction::ShowVersion(Some(version))));
    let d = detail(&h);
    assert_eq!(d.version, Some(version));
    assert_eq!(d.username, "u1");
    h.send(Action::Reveal(RevealTarget::VersionPassword(version)));
    assert_eq!(
        h.ui.revealed_text(RevealTarget::VersionPassword(version)),
        Some("pw-v1".to_owned())
    );
    // going back to the current entry masks it again
    h.send(Action::Main(MainAction::ShowVersion(None)));
    assert_eq!(h.ui.revealed_count(), 0);
    assert_eq!(detail(&h).username, "u2");
    // a version that does not exist is ignored
    h.send(Action::Main(MainAction::ShowVersion(Some(VersionId::new(
        7,
    )))));
    assert_eq!(detail(&h).version, None);
}

#[test]
fn an_attachment_of_the_selected_entry_is_saved_through_the_picker_and_never_crosses_to_the_gui() {
    let h = open_standard();
    select(&h, "Shop");
    h.send(Action::Main(MainAction::SaveAttachment(AttachmentId::new(
        0,
    ))));
    let request = h.answer_pick(Some("out/copy.txt"));
    assert_eq!(
        request,
        aegis_platform::PickRequest::SaveAttachment {
            suggested_name: "note.txt".into()
        }
    );
    assert_eq!(
        h.files.get("out/copy.txt"),
        Some(b"attachment body".to_vec())
    );
    assert!(!h.sent_log().contains("attachment body"));
    // an attachment that does not exist asks for nothing
    h.send(Action::Main(MainAction::SaveAttachment(AttachmentId::new(
        5,
    ))));
    assert!(h.picker.pending().is_empty());
}

#[test]
fn actions_for_things_that_no_longer_exist_are_ignored() {
    let h = open_standard();
    let ghost = aegis_ui_api::EntryId::from_bytes([9; 16]);
    h.send(Action::Main(MainAction::SelectEntry(Some(ghost))));
    assert!(h.snapshot().main.unwrap().detail.is_none());
    h.send(Action::Main(MainAction::DeleteEntry(ghost)));
    h.send(Action::Main(MainAction::RestoreEntry(ghost)));
    h.send(Action::Main(MainAction::EditEntry(ghost)));
    h.send(Action::Main(MainAction::OpenUrl(ghost)));
    h.send(Action::Main(MainAction::SelectGroup(GroupId::from_bytes(
        [9; 16],
    ))));
    assert!(h.ui.dialogs().is_empty());
    assert!(!h.is_open(aegis_ui_api::Surface::Editor));
    assert_eq!(h.ui.main_titles(), ["Bank", "Shop"]);
}

#[test]
fn move_to_lists_the_other_groups_and_moves_the_entry_where_the_user_picks() {
    let h = open_standard();
    let shop = h.entry("Shop");
    h.send(Action::Main(MainAction::ChooseEntryGroup(shop)));
    let dialog = h.ui.top_dialog().expect("the group picker");
    assert_eq!(dialog.kind, aegis_ui_api::DialogKind::GroupPicker);
    // the groups, then the cancel button last (Escape means it)
    let (cancel, groups) = dialog.choices.split_last().expect("choices");
    assert_eq!(cancel.role, aegis_ui_api::ChoiceRole::Cancel);
    assert_eq!(dialog.cancel_choice, Some(cancel.id));
    assert!(!groups.is_empty());
    let labels: Vec<&str> = groups.iter().map(|c| c.label.as_str()).collect();
    assert!(
        labels.iter().all(|l| !l.contains("Recycle")),
        "no recycle bin: {labels:?}"
    );
    // escape closes it and changes nothing
    assert!(h.ui.dismiss_top_dialog());
    assert!(h.ui.dialogs().is_empty());
    assert!(!h.snapshot().main.unwrap().header.unsaved);

    // pick "Mail" (or whatever path ends in it) that is not the entry's group
    h.send(Action::Main(MainAction::ChooseEntryGroup(shop)));
    let dialog = h.ui.top_dialog().expect("the group picker");
    let pick = dialog
        .choices
        .iter()
        .find(|c| c.label == "Mail")
        .expect("Mail is offered")
        .id;
    assert!(h.ui.answer_top_dialog(pick));
    assert!(h.ui.dialogs().is_empty());
    let main = h.snapshot().main.unwrap();
    assert!(main.header.unsaved, "an ordinary unsaved change");
    assert!(main.list.rows.position_of(shop).is_none(), "left the list");
    h.send(Action::Main(MainAction::SelectGroup(group(&h, "Mail"))));
    assert!(h.ui.main_titles().contains(&"Shop".to_owned()));
    // its own group is no longer offered
    h.send(Action::Main(MainAction::ChooseEntryGroup(shop)));
    let dialog = h.ui.top_dialog().expect("the group picker");
    assert!(dialog.choices.iter().all(|c| c.label != "Mail"));
}

#[test]
fn a_moved_entry_that_leaves_the_list_is_no_longer_selected() {
    let h = open_standard();
    let shop = h.entry("Shop");
    h.send(Action::Main(MainAction::SelectEntry(Some(shop))));
    assert!(h.snapshot().main.unwrap().detail.is_some());
    h.send(Action::Main(MainAction::MoveEntry {
        entry: shop,
        group: group(&h, "Mail"),
    }));
    let main = h.snapshot().main.unwrap();
    assert!(main.list.rows.position_of(shop).is_none(), "left the list");
    assert!(main.detail.is_none(), "the detail pane is empty (D146/952)");
}

#[test]
fn a_moved_entry_found_by_a_search_stays_selected() {
    let h = open_standard();
    let shop = h.entry("Shop");
    h.send(Action::Main(MainAction::Search("Shop".to_owned())));
    h.send(Action::Main(MainAction::SelectEntry(Some(shop))));
    h.send(Action::Main(MainAction::MoveEntry {
        entry: shop,
        group: group(&h, "Mail"),
    }));
    let main = h.snapshot().main.unwrap();
    assert!(main.list.rows.position_of(shop).is_some(), "still a result");
    assert!(main.detail.is_some(), "still selected");
}
