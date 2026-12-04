//! The database settings window in the Slint window (step 4.10): copies the settings of the state
//! into `DbSettingsState` and connects what the user does in `dbsettings.slint` to the app.
//! What a box shows and what an event sends are decided in `crate::dbsettings`, in plain Rust.

use std::rc::Rc;

use aegis_ui_api::{Catalog, DatabaseSettings, Snapshot, TextKey};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use super::{
    DbLabels, DbSettingsState, Inner, WindowState, WindowUi, crypto_data, crypto_labels,
    crypto_view, label, limits_data,
};
use crate::dbsettings::{self, DbView, Event, TextBox};
use crate::model::Dirty;
use crate::nav;

/// The labels of the window, from the catalogue.
fn labels(catalog: &Catalog) -> DbLabels {
    DbLabels {
        title: label(catalog, TextKey::DbTitle),
        format: label(catalog, TextKey::DbFormat),
        name: label(catalog, TextKey::DbName),
        description: label(catalog, TextKey::DbDescription),
        default_username: label(catalog, TextKey::DbDefaultUsername),
        browser_group: label(catalog, TextKey::DbBrowserGroup),
        recycle_bin: label(catalog, TextKey::DbRecycleBinEnabled),
        history_items: label(catalog, TextKey::DbHistoryMaxItems),
        history_size: label(catalog, TextKey::DbHistoryMaxSizeMib),
        unlimited: label(catalog, TextKey::DbUnlimited),
        master_key: label(catalog, TextKey::DbCredentials),
        password: label(catalog, TextKey::UnlockPassword),
        repeat_password: label(catalog, TextKey::CreateConfirmPassword),
        change_password: label(catalog, TextKey::DbChangePassword),
        remove_password: label(catalog, TextKey::DbRemovePassword),
        password_set: label(catalog, TextKey::DbPasswordSet),
        password_none: label(catalog, TextKey::DbPasswordNone),
        password_pending: label(catalog, TextKey::DbPasswordPending),
        key_file: label(catalog, TextKey::UnlockKeyFile),
        no_key_file: label(catalog, TextKey::UnlockNoKeyFile),
        key_file_set: label(catalog, TextKey::DbKeyFileSet),
        key_file_pending: label(catalog, TextKey::DbKeyFilePending),
        credentials_locked: label(catalog, TextKey::DbCredentialsLocked),
        browse: label(catalog, TextKey::Browse),
        change_key_file: label(catalog, TextKey::DbChangeKeyFile),
        generate_key_file: label(catalog, TextKey::CreateKeyFileGenerate),
        remove_key_file: label(catalog, TextKey::DbRemoveKeyFile),
        encryption: label(catalog, TextKey::DbEncryption),
        apply: label(catalog, TextKey::Apply),
        cancel: label(catalog, TextKey::Cancel),
        show: label(catalog, TextKey::Reveal),
        hide: label(catalog, TextKey::Conceal),
    }
}

/// Writes `text` in a box that shows something else (and does not write what it already shows).
fn put(shown: SharedString, wanted: Option<String>, set: impl FnOnce(SharedString)) {
    if let Some(text) = wanted
        && shown.as_str() != text
    {
        set(text.into());
    }
}

/// Copies the settings of the state into the window, or closes the window when the state has none.
pub(super) fn sync(window: &WindowState, inner: &Inner, state: &Snapshot, dirty: Dirty) {
    let ds = window.ui.global::<DbSettingsState>();
    if dirty.labels {
        ds.set_t(labels(&state.catalog));
        ds.set_ct(crypto_labels(&state.catalog));
    }
    let Some(settings) = state.database_settings.as_deref() else {
        close(window, inner);
        return;
    };
    if !dirty.dbsettings && !dirty.labels && ds.get_open() {
        return;
    }
    let fresh = !ds.get_open();
    let view = dbsettings::view(settings);
    if fresh {
        // a window that opens (or is built again with the settings open) starts clean
        reset(window, inner);
    }
    let typing = inner.db_typing.get();
    let write = |shown: SharedString, app: &str, own: TextBox| {
        dbsettings::text_to_write(shown.as_str(), app, typing == Some(own), fresh)
    };
    put(
        ds.get_name(),
        write(ds.get_name(), &view.name, TextBox::Name),
        |text| ds.set_name(text),
    );
    put(
        ds.get_description(),
        write(
            ds.get_description(),
            &view.description,
            TextBox::Description,
        ),
        |text| ds.set_description(text),
    );
    put(
        ds.get_username(),
        write(
            ds.get_username(),
            &view.default_username,
            TextBox::DefaultUsername,
        ),
        |text| ds.set_username(text),
    );
    sync_numbers(&ds, &view);
    sync_groups(&ds, &view);
    if ds.get_recycle_bin() != view.recycle_bin {
        ds.set_recycle_bin(view.recycle_bin);
    }
    let crypto = crypto_data(&view.crypto);
    if ds.get_crypto() != crypto {
        ds.set_crypto(crypto);
    }
    ds.set_limits(limits_data(&view.limits));
    ds.set_has_password(view.has_password);
    ds.set_has_key_file(view.has_key_file);
    ds.set_credentials_locked(view.credentials_locked);
    let mut staging = inner.db_staging.get();
    staging.answered(&view);
    inner.db_staging.set(staging);
    ds.set_password_staged(staging.password);
    ds.set_key_file_staged(staging.key_file);
    ds.set_format(view.format.as_str().into());
    ds.set_dirty(view.dirty);
    ds.set_busy(view.busy);
    ds.set_error(view.error.as_str().into());
    ds.set_open(true);
}

/// The list of groups for the browser (built again only when it changed) and the chosen one.
fn sync_groups(ds: &DbSettingsState<'_>, view: &DbView) {
    let shown = ds.get_browser_groups();
    let same = shown.row_count() == view.browser_groups.len()
        && view
            .browser_groups
            .iter()
            .enumerate()
            .all(|(at, path)| shown.row_data(at).is_some_and(|row| row == path.as_str()));
    if !same {
        let rows: Vec<SharedString> = view
            .browser_groups
            .iter()
            .map(|path| SharedString::from(path.as_str()))
            .collect();
        ds.set_browser_groups(ModelRc::new(VecModel::from(rows)));
    }
    if ds.get_browser_group() != view.browser_group {
        ds.set_browser_group(view.browser_group);
    }
}

/// The history limits: the number keeps the user's last value while the limit is off.
fn sync_numbers(ds: &DbSettingsState<'_>, view: &DbView) {
    if ds.get_items_unlimited() != view.history_items.is_none() {
        ds.set_items_unlimited(view.history_items.is_none());
    }
    if let Some(items) = view.history_items
        && ds.get_items_value() != items
    {
        ds.set_items_value(items);
    }
    if ds.get_size_unlimited() != view.history_size_mib.is_none() {
        ds.set_size_unlimited(view.history_size_mib.is_none());
    }
    if let Some(size) = view.history_size_mib
        && ds.get_size_value() != size
    {
        ds.set_size_value(size);
    }
}

/// What the window holds that the app does not send: the key file path box, the password boxes,
/// the hints and which box has the keyboard.
fn reset(window: &WindowState, inner: &Inner) {
    let ds = window.ui.global::<DbSettingsState>();
    ds.set_key_path(SharedString::new());
    clear_secrets(window);
    inner.db_typing.set(None);
    inner.db_staging.set(dbsettings::Staging::default());
    ds.set_password_staged(false);
    ds.set_key_file_staged(false);
}

/// Closes the window and forgets everything it held, secrets included.
pub(super) fn close(window: &WindowState, inner: &Inner) {
    let ds = window.ui.global::<DbSettingsState>();
    if !ds.get_open() {
        return;
    }
    ds.set_open(false);
    reset(window, inner);
    ds.set_name(SharedString::new());
    ds.set_description(SharedString::new());
    ds.set_username(SharedString::new());
    ds.set_error(SharedString::new());
    ds.set_dirty(false);
}

/// Empties the boxes of the window that hold a password and masks them again.
pub(super) fn clear_secrets(window: &WindowState) {
    let ds = window.ui.global::<DbSettingsState>();
    ds.set_new_password(SharedString::new());
    ds.set_confirm_password(SharedString::new());
    ds.set_password_revealed(false);
    ds.set_confirm_revealed(false);
}

/// Sends what an event asks for.
fn send(inner: &Inner, event: Event<'_>) {
    let actions = {
        let core = inner.core.borrow();
        let Some(settings) = core
            .state()
            .and_then(|state| state.database_settings.as_deref())
        else {
            return;
        };
        dbsettings::actions(&settings.crypto_limits, event)
    };
    let mut staging = inner.db_staging.get();
    staging.sent(&event);
    inner.db_staging.set(staging);
    for action in actions {
        inner.actions.send(action);
    }
}

/// True when the window holds changes not applied.
fn is_dirty(inner: &Inner) -> bool {
    inner
        .core
        .borrow()
        .state()
        .and_then(|state| state.database_settings.as_deref())
        .is_some_and(|settings: &DatabaseSettings| settings.dirty)
}

/// Connects the window to the app.
pub(super) fn connect(ui: &WindowUi, inner: &Rc<Inner>) {
    let ds = ui.global::<DbSettingsState>();
    {
        let inner = Rc::clone(inner);
        ds.on_key(move |text, ctrl, shift, alt| {
            let Some(input) = nav::parse_key(&text, ctrl, shift, alt) else {
                return false;
            };
            let actions = dbsettings::on_key(input, is_dirty(&inner));
            if actions.is_empty() {
                return false;
            }
            for action in actions {
                inner.actions.send(action);
            }
            true
        });
    }
    macro_rules! forward {
        ($on:ident, ($($arg:ident),*) => $event:expr) => {{
            let inner = Rc::clone(inner);
            ds.$on(move |$($arg),*| send(&inner, $event));
        }};
    }
    {
        let inner = Rc::clone(inner);
        ds.on_edited(move |code, text| {
            if let Some(which) = TextBox::from_code(code) {
                send(&inner, Event::Edited(which, &text));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ds.on_box_focus(move |code, focused| {
            let Some(which) = TextBox::from_code(code) else {
                return;
            };
            if focused {
                inner.db_typing.set(Some(which));
            } else if inner.db_typing.get() == Some(which) {
                inner.db_typing.set(None);
            }
        });
    }
    forward!(on_browser_group_chosen, (position) => Event::BrowserGroup(position));
    forward!(on_recycle_toggled, (on) => Event::RecycleBin(on));
    forward!(on_history_items, (unlimited, value) => Event::HistoryItems { unlimited, value });
    forward!(on_history_size, (unlimited, value) => Event::HistorySize { unlimited, value });
    forward!(on_crypto_edited, (data) => Event::Crypto(crypto_view(&data)));
    forward!(on_change_password, (password, confirmation) => Event::ChangePassword {
        password: &password,
        confirmation: &confirmation
    });
    forward!(on_remove_password, () => Event::RemovePassword);
    forward!(on_browse_key_file, () => Event::BrowseKeyFile);
    forward!(on_change_key_file, (path) => Event::UseKeyFile(&path));
    forward!(on_generate_key_file, (path) => Event::GenerateKeyFile(&path));
    forward!(on_remove_key_file, () => Event::RemoveKeyFile);
    forward!(on_apply, () => Event::Apply);
    forward!(on_cancel, () => Event::Cancel);
}
