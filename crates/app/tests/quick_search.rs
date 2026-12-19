//! The quick-search popup (D14 to D16): opening, results, suggestions for the active window,
//! the type and copy commands, and what `Enter` does (nothing).

mod common;

use aegis_app::{Event, Settings};
use aegis_ui_api::{
    Action, AppAction, Credential, Delivery, Key, KeyChord, MainAction, Modifiers, QuickCommand,
    QuickSearchAction, Surface, System,
};
use common::{Harness, per_system, standard_db};

fn open_standard(settings: Settings) -> Harness {
    let h = Harness::with_settings(settings);
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.open(&path);
    h
}

fn shortcut(h: &Harness, title: Option<&str>) {
    h.event(Event::GlobalShortcut {
        active_window_title: title.map(str::to_owned),
    });
}

fn titles(h: &Harness) -> Vec<String> {
    h.ui.popup_rows()
        .into_iter()
        .map(|row| row.title().to_owned())
        .collect()
}

fn popup_entry(h: &Harness, title: &str) -> aegis_ui_api::EntryId {
    h.ui.popup_rows()
        .into_iter()
        .find(|row| row.title() == title)
        .unwrap_or_else(|| panic!("no result {title:?}"))
        .id
}

fn quick(action: QuickSearchAction) -> Action {
    Action::QuickSearch(action)
}

#[test]
fn the_shortcut_opens_the_popup_over_the_open_window_and_pressing_it_again_closes_it() {
    let h = open_standard(Settings::default());
    shortcut(&h, None);
    assert!(h.is_open(Surface::QuickSearch));
    assert!(h.is_open(Surface::Main), "the main window stays as it was");
    // with no query every entry is listed, the bin never
    assert_eq!(titles(&h), ["Bank", "Mail account", "Shop"]);
    let popup = h.snapshot().quick_search.unwrap();
    assert!(!popup.locked);
    assert_eq!(popup.suggested, 0);
    assert_eq!(popup.selected, Some(h.entry("Bank")));
    assert!(
        h.ui.events()
            .contains(&aegis_ui_null::TransientEvent::Raised(Surface::QuickSearch))
    );
    shortcut(&h, None);
    assert!(!h.is_open(Surface::QuickSearch));
}

#[test]
fn the_keys_are_the_main_modifier_and_digits_and_enter_is_bound_to_nothing() {
    let h = open_standard(Settings::default());
    shortcut(&h, None);
    let popup = h.snapshot().quick_search.unwrap();
    assert_eq!(popup.bindings.len(), 6);
    // Ctrl, and Shift to copy, on Windows; Command, and Option to copy, on macOS (Q7)
    let chord = |copy: bool, digit: char| KeyChord {
        modifiers: match System::CURRENT {
            System::Windows => Modifiers {
                ctrl: true,
                shift: copy,
                ..Modifiers::default()
            },
            System::MacOs => Modifiers {
                logo: true,
                alt: copy,
                ..Modifiers::default()
            },
        },
        key: Key::Char(digit),
    };
    let expected = [
        (chord(false, '1'), Credential::Username, Delivery::Type),
        (chord(true, '1'), Credential::Username, Delivery::Copy),
        (chord(false, '2'), Credential::Password, Delivery::Type),
        (chord(true, '2'), Credential::Password, Delivery::Copy),
        (chord(false, '3'), Credential::Totp, Delivery::Type),
        (chord(true, '3'), Credential::Totp, Delivery::Copy),
    ];
    for (keys, credential, delivery) in expected {
        assert_eq!(
            popup.command_for(&keys),
            Some(QuickCommand {
                credential,
                delivery
            })
        );
    }
    // the shortcuts are written on the popup
    assert!(
        popup
            .bindings
            .iter()
            .all(|b| !b.keys_text.is_empty() && !b.label.is_empty())
    );
    let copy_password = per_system("Ctrl+Shift+2", "\u{2325}\u{2318}2");
    assert!(popup.bindings.iter().any(|b| b.keys_text == copy_password));
    // Enter, alone or with any modifier, does nothing (D15)
    for modifiers in [
        Modifiers::default(),
        Modifiers {
            ctrl: true,
            ..Modifiers::default()
        },
        Modifiers {
            shift: true,
            ..Modifiers::default()
        },
    ] {
        let enter = KeyChord {
            modifiers,
            key: Key::Enter,
        };
        assert_eq!(popup.command_for(&enter), None);
    }
    assert!(popup.bindings.iter().all(|b| b.chord.key != Key::Enter));
    // and the app has no action that stands for Enter: nothing was delivered by merely opening
    assert!(h.clipboard.copies().is_empty() && h.autotype.typed().is_empty());
}

#[test]
fn typing_in_the_popup_filters_and_the_selection_follows_the_best_result() {
    let h = open_standard(Settings::default());
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("mail".into())));
    assert_eq!(titles(&h), ["Mail account"]);
    assert_eq!(
        h.snapshot().quick_search.unwrap().selected,
        Some(popup_entry(&h, "Mail account"))
    );
    assert_eq!(h.snapshot().quick_search.unwrap().query, "mail");
    h.send(quick(QuickSearchAction::Query("zzz".into())));
    assert!(titles(&h).is_empty());
    assert_eq!(h.snapshot().quick_search.unwrap().selected, None);
    h.send(quick(QuickSearchAction::Query(String::new())));
    assert_eq!(titles(&h).len(), 3);

    // selecting another result
    let shop = popup_entry(&h, "Shop");
    h.send(quick(QuickSearchAction::Select(shop)));
    assert_eq!(h.snapshot().quick_search.unwrap().selected, Some(shop));
    // an entry that is not among the results cannot be selected
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Select(shop)));
    assert_eq!(
        h.snapshot().quick_search.unwrap().selected,
        Some(h.entry("Bank"))
    );
}

#[test]
fn entries_that_match_the_active_window_come_first_as_suggestions() {
    let h = open_standard(Settings::default());
    shortcut(&h, Some("Shop - Mozilla Firefox"));
    let popup = h.snapshot().quick_search.unwrap();
    assert_eq!(
        popup.target_window.as_deref(),
        Some("Shop - Mozilla Firefox")
    );
    assert_eq!(popup.suggested, 1);
    assert_eq!(titles(&h), ["Shop", "Bank", "Mail account"]);
    assert_eq!(popup.selected, Some(h.entry("Shop")));
}

#[test]
fn copy_and_type_commands_act_on_the_selected_result_and_close_the_popup() {
    let h = open_standard(Settings::default());
    h.clock.set_unix(59);
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Password,
        delivery: Delivery::Copy,
    })));
    assert_eq!(
        h.clipboard.content(),
        Some(("bank-secret".to_owned(), true))
    );
    assert!(!h.is_open(Surface::QuickSearch));
    h.advance(15);
    assert_eq!(
        h.clipboard.content(),
        None,
        "the clipboard clears after D17's time"
    );

    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("shop".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Username,
        delivery: Delivery::Type,
    })));
    assert_eq!(h.autotype.typed(), ["carol"]);
    // the popup was closed before the keystrokes were sent
    assert_eq!(h.autotype.popup_was_open(), [false]);
    assert!(!h.is_open(Surface::QuickSearch));

    h.clock.set_unix(59);
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Totp,
        delivery: Delivery::Type,
    })));
    assert_eq!(
        h.autotype.typed().last().map(String::as_str),
        Some("287082")
    );
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Totp,
        delivery: Delivery::Copy,
    })));
    assert_eq!(h.clipboard.content(), Some(("287082".to_owned(), true)));

    // a command with no result to act on delivers nothing
    let copies = h.clipboard.copies().len();
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("zzz".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Password,
        delivery: Delivery::Copy,
    })));
    assert_eq!(h.clipboard.copies().len(), copies);
}

/// From the tray the popup is all there is: the main window comes back, to show the dialog.
#[test]
fn typing_from_the_tray_without_the_permission_brings_the_window_back_with_the_dialog() {
    let mut settings = Settings::default();
    settings.values.minimize_to_tray = true;
    let h = open_standard(settings);
    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(!h.is_open(Surface::Main));
    h.autotype
        .set_failing(Some(aegis_platform::PlatformErrorKind::PermissionNeeded));
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Username,
        delivery: Delivery::Type,
    })));
    assert!(!h.is_open(Surface::QuickSearch));
    assert!(h.is_open(Surface::Main));
    assert!(h.ui.top_dialog().is_some());
    assert!(h.autotype.typed().is_empty());
}

#[test]
fn close_and_the_close_button_dismiss_the_popup() {
    let h = open_standard(Settings::default());
    shortcut(&h, None);
    h.send(quick(QuickSearchAction::Close));
    assert!(!h.is_open(Surface::QuickSearch));
    shortcut(&h, None);
    h.send(Action::App(AppAction::CloseRequested(Surface::QuickSearch)));
    assert!(!h.is_open(Surface::QuickSearch));
    // actions for a popup that is not open are ignored
    h.send(quick(QuickSearchAction::Query("x".into())));
    assert!(!h.is_open(Surface::QuickSearch));
}

#[test]
fn from_the_tray_the_popup_is_all_that_is_built_and_closing_it_releases_the_gui_again() {
    let mut settings = Settings::default();
    settings.values.minimize_to_tray = true;
    let h = open_standard(settings);
    h.send(Action::App(AppAction::MinimizeRequested));
    assert!(h.ui.is_released());

    shortcut(&h, Some("Bank - Edge"));
    assert!(!h.ui.is_released());
    assert!(h.is_open(Surface::QuickSearch));
    assert!(!h.is_open(Surface::Main), "only the popup is built");
    assert_eq!(h.ui.popup_rows().len(), 3);
    assert!(!h.app(|a| a.is_shown()));

    // running a command closes it and the GUI is released again (V2)
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Password,
        delivery: Delivery::Copy,
    })));
    assert_eq!(h.clipboard.text().as_deref(), Some("bank-secret"));
    assert!(h.ui.is_released());
    assert_eq!(h.ui.release_count(), 2);

    // opening it and then showing the main window builds everything
    shortcut(&h, None);
    h.event(Event::ShowMainWindow);
    assert!(h.is_open(Surface::Main));
    assert!(h.is_open(Surface::QuickSearch));
}

#[test]
fn a_locked_database_gives_an_empty_popup_and_unlocking_fills_it() {
    let h = Harness::new();
    let (path, _) = standard_db(&h.dir, "std.kdbx");
    h.start();
    h.send(Action::Unlock(aegis_ui_api::UnlockAction::SetDatabasePath(
        path.display().to_string(),
    )));
    shortcut(&h, None);
    let popup = h.snapshot().quick_search.unwrap();
    assert!(popup.locked);
    assert!(titles(&h).is_empty());
    h.send(quick(QuickSearchAction::Query("bank".into())));
    h.send(quick(QuickSearchAction::Run(QuickCommand {
        credential: Credential::Password,
        delivery: Delivery::Copy,
    })));
    assert!(h.clipboard.copies().is_empty());
    assert!(!h.is_open(Surface::QuickSearch));

    // open, then lock while the popup is up: results disappear
    shortcut(&h, None);
    h.unlock(&path, common::PASSWORD);
    assert!(h.is_open(Surface::QuickSearch));
    assert!(!h.snapshot().quick_search.unwrap().locked);
    assert_eq!(titles(&h).len(), 3);
    h.send(Action::App(AppAction::Lock));
    assert!(h.snapshot().quick_search.unwrap().locked);
    assert!(titles(&h).is_empty());
}

#[test]
fn the_popup_follows_changes_of_the_database_and_never_lists_the_bin() {
    let h = open_standard(Settings::default());
    shortcut(&h, None);
    assert_eq!(titles(&h).len(), 3);
    // the popup is a window of its own: the main list is changed through its actions
    h.send_confirmed(Action::Main(MainAction::DeleteEntry(h.entry("Shop"))));
    assert_eq!(titles(&h), ["Bank", "Mail account"]);
}
