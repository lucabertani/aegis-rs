//! The part that touches Slint: the real window, driven by [`Core`](crate::model::Core).
//!
//! Everything here runs on the GUI thread (the one that called [`Gui::run`](crate::Gui::run)).
//! Slint components are not `Send`, so the frontend lives in a thread-local; other threads only
//! reach it through the queue of [`Shared`], drained by `invoke_from_event_loop`.
//!
//! What is drawn is decided in plain Rust (`model.rs`, `views.rs`) and what a key or a click means
//! in `nav.rs`; this file copies the first into the Slint window and carries out the second.

use std::any::Any;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aegis_ui_api::{
    Action, ActionSink, AppAction, Catalog, EntryId, Frontend, MainAction, RowView, Snapshot,
    Surface, TextKey, UiUpdate, UpdateSink, VersionId,
};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    CloseRequestResponse, ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker, SharedString,
    VecModel,
};

use crate::WindowIcon;
use crate::icons;
use crate::model::{Core, Dirty, Outcome, View};
use crate::nav::{self, Command, Effect, NameFor};
use crate::signals::Signals;
use crate::views::{self, DetailView, EntryRowView, PasswordView, Tone};

#[allow(missing_docs)]
mod generated {
    slint::include_modules!();
}
use generated::{
    AttachmentData, Cmd, CommandFlags, DetailData, DialogChoiceData, EntryRowData, FieldData,
    GroupRowData, HistoryData, Labels, MainWindow as WindowUi, PasskeyData, Skin,
};

thread_local! {
    /// The frontend of this (GUI) thread.
    static FRONTEND: RefCell<Option<SlintFrontend>> = const { RefCell::new(None) };
}

/// What threads other than the GUI's share with it.
#[derive(Debug)]
pub(crate) struct Shared {
    queue: Mutex<VecDeque<UiUpdate>>,
    /// A drain is already posted to the event loop.
    scheduled: AtomicBool,
    /// The GUI thread has finished: updates are dropped.
    closed: AtomicBool,
    /// Somebody asked the event loop to end.
    quit: AtomicBool,
    /// The native handle of the main window, 0 when there is none.
    pub(crate) window: AtomicIsize,
}

impl Shared {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            scheduled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            quit: AtomicBool::new(false),
            window: AtomicIsize::new(0),
        })
    }

    fn queue(&self) -> MutexGuard<'_, VecDeque<UiUpdate>> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Applies, on the GUI thread, everything that is queued.
    fn drain(&self) {
        // from here a new update posts a new drain
        self.scheduled.store(false, Ordering::Release);
        loop {
            // no lock is held while the updates are applied
            let batch = std::mem::take(&mut *self.queue());
            if batch.is_empty() {
                break;
            }
            FRONTEND.with(|cell| {
                if let Ok(mut slot) = cell.try_borrow_mut()
                    && let Some(frontend) = slot.as_mut()
                {
                    for update in batch {
                        frontend.apply(update);
                    }
                }
            });
        }
    }

    /// Posts a drain to the event loop, unless one is already posted.
    fn schedule(self: &Arc<Self>) {
        if self.scheduled.swap(true, Ordering::AcqRel) {
            return;
        }
        let this = Arc::clone(self);
        if slint::invoke_from_event_loop(move || this.drain()).is_err() {
            // the loop is not running (yet): the update waits in the queue, and `run` drains it
            // when the loop starts
            self.scheduled.store(false, Ordering::Release);
        }
    }

    /// Asks the event loop to end; the window handle is gone with it.
    pub(crate) fn quit(self: &Arc<Self>) {
        self.quit.store(true, Ordering::Release);
        // if the loop has not started, `run` sees the flag
        let _ = slint::invoke_from_event_loop(|| {
            let _ = slint::quit_event_loop();
        });
    }

    pub(crate) fn quit_requested(&self) -> bool {
        self.quit.load(Ordering::Acquire)
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.queue().clear();
    }
}

/// The [`UpdateSink`] of the GUI: queues the update and posts a drain to the event loop.
pub(crate) struct Sink(pub(crate) Arc<Shared>);

impl UpdateSink for Sink {
    fn send(&self, update: UiUpdate) {
        if self.0.closed.load(Ordering::Acquire) {
            return;
        }
        self.0.queue().push_back(update);
        self.0.schedule();
    }
}

/// Installs the frontend of this thread, tells the app the GUI is ready, and runs the event loop
/// until it is asked to end. Returns Slint's own result.
pub(crate) fn run(
    shared: &Arc<Shared>,
    actions: Arc<dyn ActionSink>,
    icon: Option<WindowIcon>,
) -> Result<(), slint::PlatformError> {
    FRONTEND.with(|cell| {
        *cell.borrow_mut() = Some(SlintFrontend::new(
            actions.clone(),
            Arc::clone(shared),
            icon,
        ));
    });
    // updates that arrived before the loop could take them, and a quit asked before it started
    let first = Arc::clone(shared);
    slint::Timer::single_shot(Duration::ZERO, move || {
        first.drain();
        if first.quit_requested() {
            let _ = slint::quit_event_loop();
        }
    });
    // "Nothing is sent until the GUI says it is ready" (`App::new`)
    actions.send(Action::App(AppAction::Ready));
    let result = slint::run_event_loop_until_quit();
    shared.close();
    // destroys the window, if one is left
    FRONTEND.with(|cell| cell.borrow_mut().take());
    result
}

/// What the callbacks of the window share: the state the window draws, where actions go, and the
/// name the box that is open asks for. Callbacks and the frontend each hold a copy of the handle.
struct Inner {
    core: RefCell<Core>,
    actions: Arc<dyn ActionSink>,
    /// What the name box that is open is for.
    asking: Cell<Option<NameFor>>,
}

/// The window of this GUI and what it needs to answer the app.
struct WindowState {
    ui: WindowUi,
    /// What the window shows now.
    shown: View,
    /// The surface a close request refers to.
    surface: Rc<Cell<Surface>>,
    /// The rows of the entry list, read when the list asks for them.
    entries: Rc<EntryModel>,
    /// The entry (and version) the detail pane shows, to tell a new one from a refresh.
    detail_of: Cell<Option<(EntryId, Option<VersionId>)>>,
    /// Counts the times the list or the detail pane must go back to the top.
    entries_token: Cell<i32>,
    detail_token: Cell<i32>,
}

/// The Slint [`Frontend`]: draws what [`Core`] says and forwards what the user does.
pub(crate) struct SlintFrontend {
    inner: Rc<Inner>,
    window: Option<WindowState>,
    shared: Arc<Shared>,
    /// The window icon (the shield); the image is made when a window is built.
    icon: Option<WindowIcon>,
}

impl SlintFrontend {
    fn new(actions: Arc<dyn ActionSink>, shared: Arc<Shared>, icon: Option<WindowIcon>) -> Self {
        Self {
            inner: Rc::new(Inner {
                core: RefCell::new(Core::new()),
                actions,
                asking: Cell::new(None),
            }),
            window: None,
            shared,
            icon,
        }
    }

    fn sync(&mut self, outcome: Outcome) {
        let Some(view) = outcome.view else {
            self.destroy_window();
            return;
        };
        match self.window.as_mut() {
            None => self.build_window(view),
            Some(window) => {
                if window.shown != view {
                    show_in(&window.ui, &view);
                    window.surface.set(view.surface);
                    window.shown = view;
                }
                let core = self.inner.core.borrow();
                sync_parts(window, &core, outcome.dirty, false);
            }
        }
        if outcome.raise
            && let Some(window) = &self.window
        {
            raise(&window.ui);
        }
    }

    fn build_window(&mut self, view: View) {
        let Ok(ui) = WindowUi::new() else {
            // nothing to draw into; the next snapshot tries again
            return;
        };
        ui.global::<Skin>().set_icon_font(icons::icon_font().into());
        show_in(&ui, &view);
        let surface = Rc::new(Cell::new(view.surface));
        let entries = Rc::new(EntryModel::default());
        ui.set_entries(ModelRc::from(Rc::clone(&entries) as Rc<dyn Model<Data = _>>));
        let state = WindowState {
            ui,
            shown: view,
            surface: Rc::clone(&surface),
            entries,
            detail_of: Cell::new(None),
            entries_token: Cell::new(0),
            detail_token: Cell::new(0),
        };
        {
            let core = self.inner.core.borrow();
            sync_parts(&state, &core, Dirty::all(), true);
            if let Some(main) = core.state().and_then(|s| s.main.as_deref()) {
                state.ui.set_last_pane(nav::pane_code(main.focus));
            }
        }
        connect(&state.ui, &self.inner);
        {
            let actions = Arc::clone(&self.inner.actions);
            let surface = Rc::clone(&surface);
            state.ui.window().on_close_requested(move || {
                actions.send(Action::App(AppAction::CloseRequested(surface.get())));
                // the app decides: go to the tray (a release destroys the window) or quit
                CloseRequestResponse::KeepWindowShown
            });
        }
        watch_window_events(&state.ui, &self.inner.actions);
        if state.ui.show().is_err() {
            return;
        }
        // the keyboard goes where the app last knew it (after the window is shown: before, there
        // is no focus to move)
        let focus = self
            .inner
            .core
            .borrow()
            .state()
            .and_then(|s| s.main.as_deref())
            .map(|main| nav::pane_code(main.focus));
        if let Some(code) = focus {
            state.ui.invoke_focus_pane(code);
        }
        finish_native_window(&state.ui, self.icon.clone(), Arc::clone(&self.shared));
        self.window = Some(state);
    }

    /// Hides and drops the window: Slint then frees the window adapter, the native window and the
    /// renderer's surface (V2).
    fn destroy_window(&mut self) {
        self.shared.window.store(0, Ordering::Release);
        if let Some(window) = self.window.take() {
            let _ = window.ui.hide();
        }
    }
}

impl Frontend for SlintFrontend {
    fn apply(&mut self, update: UiUpdate) {
        // the borrow ends before the window is touched: a callback that fires meanwhile reads the
        // state
        let outcome = self.inner.core.borrow_mut().apply(update);
        self.sync(outcome);
    }
}

/// The text of a catalogue key, as Slint's string.
fn label(catalog: &Catalog, key: TextKey) -> SharedString {
    catalog.get(key).into()
}

/// The fixed labels of the window, from the catalogue.
fn labels(catalog: &Catalog) -> Labels {
    Labels {
        title: label(catalog, TextKey::FieldTitle),
        search_placeholder: label(catalog, TextKey::MainSearchPlaceholder),
        clear_search: label(catalog, TextKey::MainClearSearch),
        groups: label(catalog, TextKey::MainGroups),
        entries: label(catalog, TextKey::MainEntries),
        details: label(catalog, TextKey::MainDetails),
        no_selection: label(catalog, TextKey::MainNoSelection),
        no_entries: label(catalog, TextKey::MainNoEntries),
        unsaved: label(catalog, TextKey::MainUnsaved),
        read_only: label(catalog, TextKey::MainReadOnly),
        expired: label(catalog, TextKey::MainExpired),
        save: label(catalog, TextKey::AppSaveDatabase),
        lock: label(catalog, TextKey::AppLock),
        new_group: label(catalog, TextKey::MainNewGroup),
        rename_group: label(catalog, TextKey::MainRenameGroup),
        delete_group: label(catalog, TextKey::MainDeleteGroup),
        empty_bin: label(catalog, TextKey::MainEmptyRecycleBin),
        restore: label(catalog, TextKey::Restore),
        delete_entry: label(catalog, TextKey::MainDeleteEntry),
        open_url: label(catalog, TextKey::MainOpenUrl),
        copy: label(catalog, TextKey::Copy),
        reveal: label(catalog, TextKey::Reveal),
        conceal: label(catalog, TextKey::Conceal),
        username: label(catalog, TextKey::FieldUsername),
        password: label(catalog, TextKey::FieldPassword),
        url: label(catalog, TextKey::FieldUrl),
        notes: label(catalog, TextKey::FieldNotes),
        tags: label(catalog, TextKey::FieldTags),
        expires: label(catalog, TextKey::FieldExpiry),
        created: label(catalog, TextKey::FieldCreated),
        modified: label(catalog, TextKey::FieldModified),
        custom_fields: label(catalog, TextKey::FieldCustomFields),
        attachments: label(catalog, TextKey::FieldAttachments),
        history: label(catalog, TextKey::FieldHistory),
        totp: label(catalog, TextKey::FieldTotp),
        totp_invalid: label(catalog, TextKey::TotpInvalid),
        passkeys: label(catalog, TextKey::FieldPasskeys),
        save_attachment: label(catalog, TextKey::EditorSaveAttachment),
        view_version: label(catalog, TextKey::EditorHistoryView),
        viewing_version: label(catalog, TextKey::EditorViewingVersion),
        back: label(catalog, TextKey::Back),
        name: label(catalog, TextKey::DbName),
        ok: label(catalog, TextKey::Ok),
        cancel: label(catalog, TextKey::Cancel),
    }
}

/// The rows of the entry list, built when the list asks for row `i`: only the rows in view exist
/// as Slint rows, and nothing is done per entry when the list changes.
#[derive(Default)]
struct EntryModel {
    rows: RefCell<(Option<RowView>, bool)>,
    notify: ModelNotify,
}

impl EntryModel {
    /// Shows these rows (`searching`: a search lists the whole database).
    fn replace(&self, rows: Option<RowView>, searching: bool) {
        *self.rows.borrow_mut() = (rows, searching);
        self.notify.reset();
    }

    /// The position of `entry` in the rows, if it is shown.
    fn position_of(&self, entry: EntryId) -> Option<usize> {
        self.rows.borrow().0.as_ref()?.position_of(entry)
    }
}

fn entry_row_data(row: EntryRowView) -> EntryRowData {
    EntryRowData {
        title: row.title.into(),
        username: row.username.into(),
        third: row.third.into(),
        glyph: row.glyph.to_string().into(),
        expired: row.expired,
        in_bin: row.in_bin,
    }
}

impl Model for EntryModel {
    type Data = EntryRowData;

    fn row_count(&self) -> usize {
        self.rows.borrow().0.as_ref().map_or(0, RowView::len)
    }

    fn row_data(&self, row: usize) -> Option<EntryRowData> {
        let rows = self.rows.borrow();
        let (view, searching) = &*rows;
        let entry = view.as_ref()?.row(row)?;
        Some(entry_row_data(views::entry_row_view(entry, *searching)))
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

fn strings(values: &[String]) -> ModelRc<SharedString> {
    ModelRc::new(VecModel::from(
        values
            .iter()
            .map(|v| SharedString::from(v.as_str()))
            .collect::<Vec<_>>(),
    ))
}

fn detail_data(view: &DetailView) -> DetailData {
    let (has_password, password_text, password_revealed) = match &view.password {
        PasswordView::Absent => (false, String::new(), false),
        PasswordView::Masked => (true, views::MASK.to_owned(), false),
        PasswordView::Shown(text) => (true, text.clone(), true),
    };
    DetailData {
        title: view.title.as_str().into(),
        glyph: view.glyph.to_string().into(),
        username: view.username.as_str().into(),
        url: view.url.as_str().into(),
        notes: view.notes.as_str().into(),
        has_password,
        password_text: password_text.into(),
        password_revealed,
        tags: strings(&view.tags),
        expiry: view.expiry.as_str().into(),
        expired: view.expired,
        created: view.created.as_str().into(),
        modified: view.modified.as_str().into(),
        fields: ModelRc::new(VecModel::from(
            view.fields
                .iter()
                .map(|f| FieldData {
                    name: f.name.as_str().into(),
                    value: f.value.as_str().into(),
                    protected: f.protected,
                    revealed: f.revealed,
                })
                .collect::<Vec<_>>(),
        )),
        attachments: ModelRc::new(VecModel::from(
            view.attachments
                .iter()
                .map(|a| AttachmentData {
                    name: a.name.as_str().into(),
                    size: a.size.as_str().into(),
                })
                .collect::<Vec<_>>(),
        )),
        history: ModelRc::new(VecModel::from(
            view.history
                .iter()
                .map(|h| HistoryData {
                    modified: h.modified.as_str().into(),
                    title: h.title.as_str().into(),
                })
                .collect::<Vec<_>>(),
        )),
        passkeys: ModelRc::new(VecModel::from(
            view.passkeys
                .iter()
                .map(|p| PasskeyData {
                    site: p.relying_party.as_str().into(),
                    user: p.user_name.as_str().into(),
                })
                .collect::<Vec<_>>(),
        )),
        totp: match view.totp {
            views::TotpView::None => 0,
            views::TotpView::Configured => 1,
            views::TotpView::Invalid => 2,
        },
        viewing_version: view.viewing_version,
    }
}

/// The number the markup uses for the tone of a notice or a dialog.
fn tone_code(tone: Tone) -> i32 {
    match tone {
        Tone::Info => 0,
        Tone::Success => 1,
        Tone::Warning => 2,
        Tone::Error => 3,
    }
}

/// Copies the parts of the state that changed into the window.
fn sync_parts(window: &WindowState, core: &Core, dirty: Dirty, fresh: bool) {
    let ui = &window.ui;
    let Some(state) = core.state() else {
        return;
    };
    if dirty.labels {
        ui.set_t(labels(&state.catalog));
    }
    let Some(main) = state.main.as_deref() else {
        // the unlock face; the dialog may be open on it too
        ui.set_main_face(false);
        if dirty.dialog {
            sync_dialog(ui, state);
        }
        return;
    };
    ui.set_main_face(true);
    if dirty.window || dirty.labels {
        ui.set_db_name(main.header.name.as_str().into());
        ui.set_unsaved(main.header.unsaved);
        ui.set_read_only(main.header.read_only);
    }
    // The box shows what the app has when the window is new; later the app's copy is never written
    // over it while the user is typing in it (it may be a keystroke behind).
    if (fresh || (dirty.search && !ui.get_search_focused()))
        && ui.get_search_text().as_str() != main.search_query
    {
        ui.set_search_text(main.search_query.as_str().into());
    }
    if dirty.groups {
        let rows = views::group_rows(main)
            .into_iter()
            .map(|row| GroupRowData {
                name: row.name.into(),
                depth: row.depth,
                has_children: row.has_children,
                expanded: row.expanded,
                selected: row.selected,
                glyph: row.glyph.to_string().into(),
                count: row.count.into(),
            })
            .collect::<Vec<_>>();
        ui.set_groups(ModelRc::new(VecModel::from(rows)));
        let selected = views::selected_group_position(main).and_then(|p| i32::try_from(p).ok());
        ui.set_selected_group(selected.unwrap_or(-1));
    }
    if dirty.list {
        let searching = main.selected_group.is_none();
        window
            .entries
            .replace(Some(main.list.rows.clone()), searching);
        ui.set_searching(searching);
        // another set of rows (a group, a search): the list goes back to the top; a snapshot is the
        // same rows again and the list stays where it is
        if dirty.search && dirty != Dirty::all() {
            window
                .entries_token
                .set(window.entries_token.get().wrapping_add(1));
            ui.set_entries_token(window.entries_token.get());
        }
    }
    if dirty.selection || dirty.list {
        let selected = main
            .list
            .selected
            .and_then(|id| window.entries.position_of(id))
            .and_then(|p| i32::try_from(p).ok());
        ui.set_selected_entry(selected.unwrap_or(-1));
    }
    if dirty.detail {
        match main.detail.as_deref() {
            Some(detail) => {
                let key = (detail.id, detail.version);
                if window.detail_of.replace(Some(key)) != Some(key) {
                    window
                        .detail_token
                        .set(window.detail_token.get().wrapping_add(1));
                    ui.set_detail_token(window.detail_token.get());
                }
                ui.set_detail(detail_data(&views::detail_view(
                    detail,
                    core,
                    &state.catalog,
                )));
                ui.set_has_detail(true);
            }
            None => {
                window.detail_of.set(None);
                ui.set_has_detail(false);
            }
        }
    }
    if dirty.commands {
        let can = views::commands(main);
        ui.set_can(CommandFlags {
            save: can.save,
            new_group: can.new_group,
            rename_group: can.rename_group,
            delete_group: can.delete_group,
            empty_bin: can.empty_bin,
            restore_group: can.restore_group,
            delete_entry: can.delete_entry,
            restore_entry: can.restore_entry,
        });
    }
    if dirty.notice {
        match state.notice.as_ref() {
            Some(notice) => {
                ui.set_notice_tone(tone_code(views::notice_tone(notice.kind)));
                ui.set_notice_text(notice.text.as_str().into());
            }
            None => ui.set_notice_text(SharedString::new()),
        }
    }
    if dirty.dialog {
        sync_dialog(ui, state);
    }
}

/// The dialog on top of the stack, or none.
fn sync_dialog(ui: &WindowUi, state: &Snapshot) {
    match state.dialogs.last() {
        Some(dialog) => {
            let view = views::dialog_view(dialog);
            ui.set_dialog_title(view.title.as_str().into());
            ui.set_dialog_message(view.message.as_str().into());
            ui.set_dialog_detail(view.detail.as_str().into());
            ui.set_dialog_tone(tone_code(view.tone));
            ui.set_dialog_default(view.default_index);
            ui.set_dialog_cancel(view.cancel_index);
            ui.set_dialog_choices(ModelRc::new(VecModel::from(
                view.choices
                    .iter()
                    .map(|choice| DialogChoiceData {
                        label: choice.label.as_str().into(),
                        role: choice.role,
                    })
                    .collect::<Vec<_>>(),
            )));
            ui.set_dialog_open(true);
        }
        None => ui.set_dialog_open(false),
    }
}

/// What a button of the markup asks for, in the terms of `nav`.
fn command_of(cmd: Cmd, index: i32) -> Option<Command> {
    let at = usize::try_from(index).ok();
    Some(match cmd {
        Cmd::Save => Command::Save,
        Cmd::Lock => Command::Lock,
        Cmd::NewGroup => Command::NewGroup,
        Cmd::RenameGroup => Command::RenameGroup,
        Cmd::DeleteGroup => Command::DeleteGroup,
        Cmd::EmptyBin => Command::EmptyBin,
        Cmd::RestoreGroup => Command::RestoreGroup,
        Cmd::DeleteEntry => Command::DeleteEntry,
        Cmd::RestoreEntry => Command::RestoreEntry,
        Cmd::CopyUsername => Command::CopyUsername,
        Cmd::CopyPassword => Command::CopyPassword,
        Cmd::CopyUrl => Command::CopyUrl,
        Cmd::CopyTotp => Command::CopyTotp,
        Cmd::OpenUrl => Command::OpenUrl,
        Cmd::TogglePassword => Command::TogglePassword,
        Cmd::ToggleField => Command::ToggleField(at?),
        Cmd::CopyField => Command::CopyField(at?),
        Cmd::SaveAttachment => Command::SaveAttachment(at?),
        Cmd::ShowVersion => Command::ShowVersion(at?),
        Cmd::BackToEntry => Command::BackToEntry,
    })
}

/// Carries out what a key or a click means.
fn run_effects(inner: &Inner, ui: &WindowUi, effects: Vec<Effect>) {
    for effect in effects {
        match effect {
            Effect::Send(action) => inner.actions.send(action),
            Effect::Focus(pane) => ui.invoke_focus_pane(nav::pane_code(pane)),
            Effect::FocusSearch => ui.invoke_focus_search(),
            Effect::ClearSearchText => ui.set_search_text(SharedString::new()),
            Effect::PromptNewGroup(parent) => {
                ask_name(
                    inner,
                    ui,
                    NameFor::NewGroup(parent),
                    TextKey::MainNewGroup,
                    "",
                );
            }
            Effect::PromptRenameGroup(group, name) => {
                ask_name(
                    inner,
                    ui,
                    NameFor::Rename(group),
                    TextKey::MainRenameGroup,
                    &name,
                );
            }
        }
    }
}

/// Opens the box that asks for a name.
fn ask_name(inner: &Inner, ui: &WindowUi, what: NameFor, title: TextKey, current: &str) {
    let core = inner.core.borrow();
    let Some(state) = core.state() else {
        return;
    };
    inner.asking.set(Some(what));
    ui.set_prompt_title(state.catalog.get(title).into());
    ui.set_prompt_text(current.into());
    ui.set_prompt_open(true);
}

/// Connects what the user does in the window to `nav` and the app.
fn connect(ui: &WindowUi, inner: &Rc<Inner>) {
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_key(move |pane, text, ctrl, shift, alt, page| {
            let Some(ui) = weak.upgrade() else {
                return false;
            };
            let Some(input) = nav::parse_key(&text, ctrl, shift, alt) else {
                return false;
            };
            let effects = {
                let core = inner.core.borrow();
                let Some(state) = core.state() else {
                    return false;
                };
                let page = usize::try_from(page).unwrap_or(0);
                nav::on_key(state, nav::pane_of_code(pane), input, page)
            };
            if effects.is_empty() {
                return false;
            }
            run_effects(&inner, &ui, effects);
            true
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_entry_clicked(move |position| {
            if let (Some(ui), Ok(position)) = (weak.upgrade(), usize::try_from(position)) {
                let effects = nav_state(&inner, |state| nav::click_entry(state, position));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_group_clicked(move |position| {
            if let (Some(ui), Ok(position)) = (weak.upgrade(), usize::try_from(position)) {
                let effects = nav_state(&inner, |state| nav::click_group(state, position));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_group_toggled(move |position| {
            if let (Some(ui), Ok(position)) = (weak.upgrade(), usize::try_from(position)) {
                let effects = nav_state(&inner, |state| nav::toggle_group(state, position));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_command(move |cmd, index| {
            let (Some(ui), Some(command)) = (weak.upgrade(), command_of(cmd, index)) else {
                return;
            };
            let effects = {
                let core = inner.core.borrow();
                let Some(state) = core.state() else {
                    return;
                };
                nav::command(state, &*core, command)
            };
            run_effects(&inner, &ui, effects);
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_search_edited(move |text| {
            inner
                .actions
                .send(Action::Main(MainAction::Search(text.to_string())));
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_pane_focused(move |code| {
            if let Some(pane) = nav::pane_of_code(code) {
                inner.actions.send(Action::Main(MainAction::Focus(pane)));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_dialog_chosen(move |index| {
            let Ok(index) = usize::try_from(index) else {
                return;
            };
            let answer = inner
                .core
                .borrow()
                .state()
                .and_then(|state| nav::dialog_answer(state, index));
            if let Some(action) = answer {
                inner.actions.send(action);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_prompt_answered(move |text| {
            if let Some(what) = inner.asking.take() {
                inner.actions.send(nav::name_answer(what, text.to_string()));
            }
        });
    }
}

/// Runs `read` on the state, or gives no effect when there is none.
fn nav_state(inner: &Inner, read: impl FnOnce(&Snapshot) -> Vec<Effect>) -> Vec<Effect> {
    inner.core.borrow().state().map_or_else(Vec::new, read)
}

fn show_in(ui: &WindowUi, view: &View) {
    ui.global::<Skin>().set_dark(view.dark);
    ui.set_window_title(view.title.as_str().into());
    ui.set_status_line(view.line.as_str().into());
}

fn raise(ui: &WindowUi) {
    let _ = ui.show();
    ui.window().with_winit_window(|window| {
        window.set_minimized(false);
        window.focus_window();
    });
}

/// Finishes what needs the native window, which winit creates a moment after `show()`, not
/// during it: the window icon (title bar, taskbar, Alt+Tab) and the handle other threads read
/// (`Shared::window`, the owner of the system dialogs).
///
/// Slint's own `icon` property is not used for the icon: its winit backend ignores an image made
/// from pixels (the image has no cache key), so the pixels go to winit directly. A failure leaves
/// the default icon.
fn finish_native_window(ui: &WindowUi, icon: Option<WindowIcon>, shared: Arc<Shared>) {
    try_finish(ui.as_weak(), icon, shared, 0);
}

/// One attempt of [`finish_native_window`]; when the native window is not there yet it tries again
/// in 10 ms, up to a second, and stops at once if the window has been released.
fn try_finish(
    weak: slint::Weak<WindowUi>,
    icon: Option<WindowIcon>,
    shared: Arc<Shared>,
    attempt: u32,
) {
    let Some(ui) = weak.upgrade() else {
        return;
    };
    let done = ui
        .window()
        .with_winit_window(|window| {
            if let Some(icon) = &icon {
                set_native_icon(window, icon);
            }
            if let Ok(handle) = window.window_handle()
                && let RawWindowHandle::Win32(win32) = handle.as_raw()
            {
                shared.window.store(win32.hwnd.get(), Ordering::Release);
            }
        })
        .is_some();
    drop(ui);
    if !done && attempt < 100 {
        slint::Timer::single_shot(Duration::from_millis(10), move || {
            try_finish(weak, icon, shared, attempt + 1);
        });
    }
}

fn set_native_icon(window: &slint::winit_030::winit::window::Window, icon: &WindowIcon) {
    use slint::winit_030::winit::window::Icon;
    let Ok(native) = Icon::from_rgba(icon.rgba().to_vec(), icon.width(), icon.height()) else {
        return;
    };
    #[cfg(windows)]
    {
        use slint::winit_030::winit::platform::windows::WindowExtWindows;
        window.set_taskbar_icon(Some(native.clone()));
    }
    window.set_window_icon(Some(native));
}

/// Watches the native events the markup does not expose: the window being minimised, the user
/// being active, and the window coming back to the front. What each means for the app is decided
/// in `signals.rs`.
pub(crate) fn watch_window_events(ui: &WindowUi, actions: &Arc<dyn ActionSink>) {
    let actions = Arc::clone(actions);
    let signals = RefCell::new(Signals::default());
    ui.window().on_winit_window_event(move |_, event| {
        let action = match event {
            WindowEvent::Resized(size) => signals.borrow_mut().resized(size.width, size.height),
            WindowEvent::Focused(focused) => signals.borrow().focus_changed(*focused),
            // a key, a click, a scroll or a move of the mouse is activity and nothing else
            WindowEvent::KeyboardInput { .. }
            | WindowEvent::MouseInput { .. }
            | WindowEvent::MouseWheel { .. }
            | WindowEvent::CursorMoved { .. } => signals.borrow_mut().active(Instant::now()),
            _ => None,
        };
        if let Some(action) = action {
            actions.send(action);
        }
        EventResult::Propagate
    });
}
