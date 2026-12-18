//! Contract between the application logic (`aegis-app`) and any GUI (`ui-slint`, `ui-null`).
//!
//! Everything that crosses between logic and interface is defined here, as plain data: the
//! state a GUI draws ([`Snapshot`], [`StateUpdate`]), the secrets it may briefly show
//! ([`Transient`]), and the actions it sends back ([`Action`]). No type of a GUI framework, of
//! `aegis-core`, `platform` or `ipc` appears here, and nothing is specific to an operating
//! system. A `ui-*` crate depends only on this crate and its framework: it draws the state and
//! forwards actions, and contains no logic.
//!
//! # State model: snapshot plus whole-part updates
//!
//! The app owns the state. It sends a full [`Snapshot`] when a GUI is built, and afterwards
//! [`StateUpdate`]s, each of which replaces one part of the snapshot whole (a surface, the
//! group tree, the list order, the dialog stack…). Folding the updates into the last snapshot
//! ([`Snapshot::apply`], [`Mirror`]) gives exactly the app's state.
//!
//! Why: V2 destroys the GUI in the tray ([`UiUpdate::Release`]) and rebuilds it later, so the
//! app must be able to re-send everything at any time — a snapshot does that by construction,
//! with no replay of history. Pure snapshots on every change would copy too much (the editor on
//! every keystroke, the whole list on every search), and fine-grained diffs would put diffing
//! logic on both sides; replacing whole parts keeps updates small and the GUI dumb.
//!
//! # Threading
//!
//! Two one-way, non-blocking channels: the app sends [`UiUpdate`]s through an [`UpdateSink`],
//! the GUI sends [`Action`]s through an [`ActionSink`]. Both are `Send + Sync`, and both
//! payloads are `Send`. The GUI thread (Slint's event loop) never waits for the app: a
//! `ui-slint` sink posts to the event loop and calls [`Frontend::apply`] there; the app handles
//! actions on its own thread in order. `ui-null` implements the sink by applying updates
//! immediately on the caller's thread, so tests drive everything synchronously. No async
//! runtime. Ready-made sinks over `std::sync::mpsc` are provided.
//!
//! # Secrets
//!
//! Secrets are never part of the state, so they never sit in a GUI's long-lived model:
//!
//! - entry passwords, protected fields, TOTP secrets and codes, generated passwords are marked
//!   as present ([`SecretState`], `has_password`) and sent only when the user asks
//!   ([`Action::Reveal`], [`Action::WatchTotp`]) as a [`Transient`] that the GUI shows and then
//!   drops on [`Transient::Conceal`] / [`Transient::ConcealAll`];
//! - copy and auto-type are actions ([`Action::Deliver`], [`QuickSearchAction::Run`]) handled
//!   entirely by the app: the value goes from the core to the clipboard or keyboard without
//!   passing through the GUI;
//! - values typed by the user (master password, editor password, TOTP secret) travel once,
//!   in the action, as a [`SecretText`] that is wiped on drop;
//! - attachment contents never cross: saving, adding and replacing are actions, and the app
//!   opens the file picker and does the I/O.
//!
//! The residue that cannot be avoided is the text inside the framework's own widgets (a
//! password box holds what is typed in it, in non-wiped framework strings): a GUI clears it
//! when told ([`Transient::ClearSecretInputs`]) and destroys it on release.
//!
//! # What a GUI does with snapshots and transients (D59)
//!
//! - A [`UiUpdate::Snapshot`] that arrives **without a [`UiUpdate::Release`] before it** is a
//!   resync (the app sends one when the language changes, when it switches between the unlock
//!   screen and the main window, and so on). The GUI redraws from it and **keeps** what it is
//!   showing of the secrets: revealed values and TOTP codes survive a resync. Only
//!   [`UiUpdate::Release`], [`Transient::Conceal`], [`Transient::ConcealAll`] and
//!   [`Transient::TotpHidden`] make the GUI drop them (the app sends `ConcealAll` itself before
//!   anything that must hide secrets, such as a lock).
//! - A [`Transient::Reveal`], [`Transient::TotpCode`] or [`Transient::Raise`] that arrives while
//!   the GUI has **no windows** (before the first snapshot, or after a release) is **dropped**
//!   by the GUI: there is nothing to show it in, and a rebuilt GUI never gets it again.
//!
//! # Visible text
//!
//! Translations are in the app (D28, step 2.5). Fixed labels are [`TextKey`]s resolved
//! through the [`Catalog`] in the state; dynamic text (errors, dialog texts, dates, sizes,
//! notices, shortcut names) arrives already translated and formatted. Consequence for a
//! `ui-*` crate: it contains no visible string and no formatting of dates or numbers; adding a
//! label means adding a key here and its texts in the app.
//!
//! # Lists
//!
//! The entry list and the popup results are virtualised views over a shared, immutable
//! [`RowTable`] (built once per database change) and a [`RowOrder`] of row positions. A search
//! keystroke sends only a new order (one `u32` per shown entry); a list widget reads row `i`
//! on the GUI thread through [`RowView::row`], with no call to the app and no copy. The group
//! tree is a flat, pre-ordered list of the visible nodes.
//!
//! # Identifiers
//!
//! [`EntryId`], [`GroupId`], [`CustomIconId`], [`PasskeyId`] carry 16 opaque bytes (stable
//! across lock/unlock); [`AttachmentId`], [`FieldId`], [`VersionId`], [`DialogId`],
//! [`ChoiceId`], [`Revision`] are opaque numbers allocated by the app. A GUI never interprets
//! them.

mod action;
mod common;
mod dialog;
mod editor;
mod ids;
mod list;
mod main_window;
mod passkey_prompt;
mod port;
mod quick_search;
mod secret;
mod settings;
mod state;
mod system;
mod text;
mod unlock;

pub use action::{
    Action, AppAction, DatabaseSettingsAction, EditorAction, GeneratorAction, MainAction,
    PasskeyAction, QuickSearchAction, SettingChange, SettingsAction, UnlockAction,
};
pub use common::{
    Appearance, Bounds, CivilDateTime, Credential, CustomIcon, Delivery, IconRef, IconTable, Key,
    KeyChord, Modifiers, Notice, NoticeKind, Strength, StrengthLevel, Theme,
};
pub use dialog::{ChoiceRole, Dialog, DialogChoice, DialogKind};
pub use editor::{
    EditorField, EditorPart, EditorTarget, EntryEditor, FieldError, GeneratorOptions,
    GeneratorPanel, TotpAlgorithm, TotpEditor, TotpParams,
};
pub use ids::{
    AttachmentId, ChoiceId, CustomIconId, DialogId, EntryId, FieldId, GroupId, PasskeyId, Revision,
    UrlId, VersionId,
};
pub use list::{EntryRow, RowOrder, RowTable, RowText, RowView};
pub use main_window::{
    AttachmentRow, Column, ColumnWidths, DatabaseHeader, EntryDetail, EntryList, FieldRow,
    GroupNode, GroupTree, HistoryRow, MainWindow, Pane, PasskeyRow, TotpStatus, UrlRow,
    WindowGeometry, WindowPosition,
};
pub use passkey_prompt::{PasskeyOperation, PasskeyPrompt};
pub use port::{ActionSink, Frontend, UpdateSink};
pub use quick_search::{QuickBinding, QuickCommand, QuickSearch};
pub use secret::{SecretState, SecretText};
pub use settings::{
    AboutScreen, ApprovedBrowser, DatabaseSettings, SettingsValues, SettingsWindow,
};
pub use state::{
    Lifecycle, Mirror, RevealTarget, Snapshot, StateUpdate, Surface, TotpCode, TotpOwner,
    Transient, UiUpdate,
};
pub use system::System;
pub use text::{Catalog, Language, TextKey};
pub use unlock::{
    CipherChoice, CreateForm, CryptoForm, CryptoLimits, KdfChoice, KeyFileChoice, UnlockScreen,
};

#[cfg(test)]
mod tests;
