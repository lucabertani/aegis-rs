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
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aegis_ui_api::{
    Action, ActionSink, AppAction, AttachmentId, Catalog, CustomIconId, EditorTarget, EntryEditor,
    EntryId, FieldId, Frontend, IconTable, MainAction, Modifiers, RowView, Snapshot, Surface,
    System, TextKey, TotpOwner, UiUpdate, UnlockScreen, UpdateSink, UrlId, VersionId,
    WindowGeometry, WindowPosition,
};
use slint::winit_030::winit::dpi::{LogicalPosition, LogicalSize, PhysicalPosition, Position};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::monitor::MonitorHandle;
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    CloseRequestResponse, ComponentHandle, Model, ModelNotify, ModelRc, ModelTracker, SharedString,
    VecModel,
};

use crate::WindowIcon;
use crate::dbsettings;
use crate::editor::{self, EditBox, Event as EditorEvent, RowState};
use crate::icons;
use crate::keys::minimizes;
use crate::model::{Core, Dirty, Outcome, View};
use crate::nav::{self, Command, Effect, NameFor};
use crate::placement::{self, Area, Placement, Seen};
use crate::signals::Signals;
use crate::unlock::{self, Event as UnlockEvent, Face, Field};
use crate::views::{self, DetailView, EntryRowView, PasswordView, Revealed, Tone};

#[cfg(target_os = "macos")]
mod appkit;
mod dbwindow;

mod passkey_window;
mod popup;
pub use popup::PopupStage;

#[allow(missing_docs)]
mod generated {
    slint::include_modules!();
}
mod settings_window;
use generated::{
    AttachmentData, Cmd, CommandFlags, CryptoData, CryptoLabels, CryptoLimitsData, DbLabels,
    DbSettingsState, DetailData, DialogChoiceData, DragBridge, EditorAttachmentData,
    EditorFieldData, EditorLabels, EditorState, EditorUrlData, EditorVersionData,
    EntryMenuItemData, EntryRowData, FieldData, GroupRowData, HistoryData, IconName, IntRange,
    Labels, MainWindow as WindowUi, PasskeyData, Skin, TotpData, UnlockLabels,
};
// (the settings window has its own file; its types are used there)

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
    /// Where the stages of the quick-search popup are reported (a measurement aid).
    popup_probe: popup::ProbeSlot,
}

impl Shared {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            scheduled: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            quit: AtomicBool::new(false),
            window: AtomicIsize::new(0),
            popup_probe: popup::ProbeSlot::default(),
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

    pub(crate) fn set_popup_probe(&self, probe: popup::Probe) {
        self.popup_probe.set(probe);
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
    /// The text box of the unlock screen that has the keyboard: the app's copy of its text is not
    /// written over it while the user types.
    typing_in: Cell<Option<Field>>,
    /// The box of the editor that has the keyboard (same rule).
    editing: Cell<Option<EditBox>>,
    /// The box of the database settings window that has the keyboard (same rule).
    db_typing: Cell<Option<dbsettings::TextBox>>,
    /// The changes of the master key the database settings window believes the app holds.
    db_staging: Cell<dbsettings::Staging>,
    /// The custom fields of the editor, in the order of its rows.
    field_ids: RefCell<Vec<FieldId>>,
    /// The attachments of the editor, in the order of its rows.
    attachment_ids: RefCell<Vec<AttachmentId>>,
    /// The other URLs of the editor, in the order of its rows.
    url_ids: RefCell<Vec<UrlId>>,
    /// The custom icons of the database, decoded when something draws them.
    images: Rc<RefCell<Images>>,
    /// The number box of the settings window that has the keyboard (same rule as `typing_in`).
    settings_typing: Cell<Option<crate::settings::NumberBox>>,
    /// The last key tried while recording the shortcut was refused (D68/216).
    key_rejected: Cell<bool>,
    /// The character on the key pressed last, where what Slint says of it is another one
    /// ([`bare_key`]): read by the recording of the global shortcut.
    bare_key: Cell<Option<char>>,
    /// The entry the right-click context menu was opened for, and the items shown in it.
    entry_menu_target: Cell<Option<EntryId>>,
    entry_menu_items: RefCell<Vec<views::EntryMenuItemView>>,
}

/// Maximum side length (in pixels) accepted when decoding a custom icon PNG for the UI cache.
/// Stored PNG bytes in the vault are never modified (D87/298); oversized icons fall back to the
/// placeholder glyph instead of allocating tens of megabytes of RGBA pixels.
const MAX_ICON_SIDE: u32 = 2048;
/// Maximum pixel count (`width * height`) accepted when decoding a custom icon PNG.
const MAX_ICON_PIXELS: u64 = 2_000_000;
/// Standard 8-byte PNG signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Reads `(width, height)` from a PNG's leading `IHDR` chunk (first 24 bytes).
fn png_dimensions(data: &[u8]) -> Option<(u32, u32)> {
    if data.len() < 24 || data[..8] != PNG_SIGNATURE {
        return None;
    }
    let chunk_len = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    if chunk_len != 13 || &data[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes([data[16], data[17], data[18], data[19]]);
    let height = u32::from_be_bytes([data[20], data[21], data[22], data[23]]);
    Some((width, height))
}

/// True when `data` is a PNG whose `IHDR` dimensions fit within the UI decode safety cap.
fn png_dimensions_allowed(data: &[u8]) -> bool {
    let Some((width, height)) = png_dimensions(data) else {
        return false;
    };
    if width == 0 || height == 0 || width > MAX_ICON_SIDE || height > MAX_ICON_SIDE {
        return false;
    }
    u64::from(width) * u64::from(height) <= MAX_ICON_PIXELS
}

fn decode_png_capped(png: &[u8]) -> Option<slint::Image> {
    if !png_dimensions_allowed(png) {
        return None;
    }
    slint::Image::load_from_data(png, Some("png")).ok()
}

/// The custom icons of the open database. A PNG is decoded the first time something draws it and
/// kept until the table changes or all windows are released to the tray (UI-01).
#[derive(Default)]
struct Images {
    table: IconTable,
    /// Maps each [`CustomIconId`] to its index in `table.icons` for `O(1)` lookup (UI-02).
    index: HashMap<CustomIconId, usize>,
    decoded: HashMap<CustomIconId, Option<slint::Image>>,
}

impl Images {
    /// Takes a new table; `true` when it is not the one it had.
    fn set_table(&mut self, table: IconTable) -> bool {
        if Arc::ptr_eq(&self.table.icons, &table.icons) || self.table == table {
            return false;
        }
        self.index.clear();
        self.index.reserve(table.icons.len());
        for (position, icon) in table.icons.iter().enumerate() {
            self.index.entry(icon.id).or_insert(position);
        }
        self.table = table;
        self.decoded.clear();
        true
    }

    /// Frees the raw PNG table, lookup index and all decoded RGBA bitmaps (tray mode, UI-01).
    fn clear(&mut self) {
        self.table = IconTable::default();
        self.index.clear();
        self.index.shrink_to_fit();
        self.decoded.clear();
        self.decoded.shrink_to_fit();
    }

    fn len(&self) -> usize {
        self.table.icons.len()
    }

    /// The image of a custom icon; an empty image (the markup then draws the glyph) when the table
    /// has none, the PNG exceeds the dimension cap, or the PNG cannot be decoded.
    fn image(&mut self, id: CustomIconId) -> slint::Image {
        if let Some(cached) = self.decoded.get(&id) {
            return cached.clone().unwrap_or_default();
        }
        let decoded = self
            .index
            .get(&id)
            .and_then(|&position| self.table.icons.get(position))
            .and_then(|icon| decode_png_capped(&icon.png));
        self.decoded.insert(id, decoded.clone());
        decoded.unwrap_or_default()
    }

    /// The image of the custom icon at `position` in the table, decoded on demand.
    fn image_at(&mut self, position: usize) -> Option<slint::Image> {
        let id = self.table.icons.get(position)?.id;
        Some(self.image(id))
    }

    fn of(&mut self, id: Option<CustomIconId>) -> slint::Image {
        id.map(|id| self.image(id)).unwrap_or_default()
    }
}

/// Lazy model for the editor's custom icon picker: exposes no rows while the picker is closed and
/// decodes each custom PNG on demand only when Slint requests a row (UI-02).
struct CustomImagesModel {
    images: Rc<RefCell<Images>>,
    picker_open: Cell<bool>,
    notify: ModelNotify,
    #[cfg(test)]
    resets: Cell<usize>,
}

impl CustomImagesModel {
    fn new(images: Rc<RefCell<Images>>) -> Self {
        Self {
            images,
            picker_open: Cell::new(false),
            notify: ModelNotify::default(),
            #[cfg(test)]
            resets: Cell::new(0),
        }
    }

    fn notify_reset(&self) {
        #[cfg(test)]
        self.resets.set(self.resets.get() + 1);
        self.notify.reset();
    }

    fn set_picker_open(&self, open: bool) {
        if self.picker_open.replace(open) != open {
            self.notify_reset();
        }
    }

    /// Notifies the picker when the icon table changed while it is open.
    fn refresh(&self) {
        if self.picker_open.get() {
            self.notify_reset();
        }
    }
}

impl Model for CustomImagesModel {
    type Data = slint::Image;

    fn row_count(&self) -> usize {
        if !self.picker_open.get() {
            return 0;
        }
        self.images.borrow().len()
    }

    fn row_data(&self, row: usize) -> Option<slint::Image> {
        if !self.picker_open.get() {
            return None;
        }
        self.images.borrow_mut().image_at(row)
    }

    fn model_tracker(&self) -> &dyn ModelTracker {
        &self.notify
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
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
    /// The face the window shows now; `None` for a window that has shown nothing yet.
    face: Cell<Option<Face>>,
    /// What the editor edits now, to tell a new editor from a refresh of the same one.
    editor_of: Cell<Option<EditorTarget>>,
    /// The rows of the editor's custom fields, the tags and the custom icon images.
    fields: Rc<VecModel<EditorFieldData>>,
    attachments: Rc<VecModel<EditorAttachmentData>>,
    other_urls: Rc<VecModel<EditorUrlData>>,
    versions: Rc<VecModel<EditorVersionData>>,
    tags: Rc<VecModel<SharedString>>,
    custom_images: Rc<CustomImagesModel>,
    /// Counts the times the unlock screen is asked to take the keyboard.
    focus_token: Cell<i32>,
    /// The size the user gives the window (D147).
    size: Rc<SizeWatch>,
}

/// Gives a new window the fonts of the system. The markup has those of Windows 11.
fn set_fonts(skin: &Skin<'_>) {
    skin.set_icon_font(icons::icon_font().into());
    #[cfg(target_os = "macos")]
    {
        let mut known = slint::fontique_011::shared_collection();
        let family = crate::fonts::text_family(|name| known.family_by_name(name).is_some());
        skin.set_font(family.into());
    }
}

/// The place of a screen, in units of the desktop.
fn screen_area(monitor: &MonitorHandle) -> Area {
    let origin = monitor.position();
    let size = monitor.size();
    let scale = monitor.scale_factor();
    let on_desktop = |physical: f64| placement::on_desktop(System::CURRENT, physical, scale);
    Area {
        x: on_desktop(f64::from(origin.x)),
        y: on_desktop(f64::from(origin.y)),
        width: on_desktop(f64::from(size.width)),
        height: on_desktop(f64::from(size.height)),
    }
}

/// The corner of the frame of a window with this `scale`, as winit gives it, in units of the
/// desktop.
fn window_position(corner: PhysicalPosition<i32>, scale: f64) -> WindowPosition {
    let on_desktop = |physical: i32| {
        placement::pixel(placement::on_desktop(
            System::CURRENT,
            f64::from(physical),
            scale,
        ))
    };
    WindowPosition {
        x: on_desktop(corner.x),
        y: on_desktop(corner.y),
    }
}

/// A place on the desktop as winit wants it.
fn native_position(at: WindowPosition) -> Position {
    match System::CURRENT {
        System::Windows => PhysicalPosition::new(at.x, at.y).into(),
        System::MacOs => LogicalPosition::new(at.x, at.y).into(),
    }
}

/// The same place as Slint wants it before the native window exists. On macOS winit takes that as
/// the corner of the content, with the title bar above it (`WindowAttributes::with_position`):
/// the window opens where [`place_window`] will want it, instead of moving a moment later.
fn slint_position(at: WindowPosition) -> slint::WindowPosition {
    #[cfg(target_os = "macos")]
    let title_bar = appkit::title_bar_height().unwrap_or(0.0);
    #[cfg(not(target_os = "macos"))]
    let title_bar = 0.0;
    match System::CURRENT {
        System::Windows => slint::PhysicalPosition::new(at.x, at.y).into(),
        // within ±31000 (D148), exact in an f32
        System::MacOs => {
            slint::LogicalPosition::new(at.x as f32, (f64::from(at.y) + title_bar) as f32).into()
        }
    }
}

/// What the system keeps for itself at the edges of this screen.
fn screen_edges(monitor: &MonitorHandle) -> placement::Edges {
    #[cfg(target_os = "macos")]
    {
        use slint::winit_030::winit::platform::macos::MonitorHandleExtMacOS;
        if let Some(edges) = appkit::screen_edges(monitor.native_id()) {
            return edges;
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = monitor;
    placement::Edges::of(System::CURRENT)
}

/// Tells the app the size and position the user gave the main window, once settled (D147, D148).
struct SizeWatch {
    placement: RefCell<Placement>,
    timer: slint::Timer,
    actions: Arc<dyn ActionSink>,
}

impl SizeWatch {
    /// The native window has a new size or position.
    fn changed(self: &Rc<Self>, window: &slint::Window) {
        let seen = window.with_winit_window(|w| {
            let scale = w.scale_factor();
            let size = w.inner_size().to_logical::<f64>(scale);
            let position = w.outer_position().ok()?;
            Some(Seen {
                size: (size.width, size.height),
                position: window_position(position, scale),
                maximized: w.is_maximized(),
                screen: w.current_monitor().map(|m| screen_area(&m)),
                unit: placement::unit(System::CURRENT, scale),
            })
        });
        let Some(seen) = seen.flatten() else {
            return;
        };
        if self.placement.borrow_mut().changed(seen) {
            let weak = Rc::downgrade(self);
            self.timer
                .start(slint::TimerMode::SingleShot, placement::SETTLE, move || {
                    if let Some(watch) = weak.upgrade() {
                        watch.flush();
                    }
                });
        }
    }

    /// Tells the app now what is still settling: the window is about to go.
    fn flush(&self) {
        let settled = self.placement.borrow_mut().settled();
        if let Some(window) = settled {
            self.actions
                .send(Action::App(AppAction::WindowPlaced(window)));
        }
    }
}

/// The Slint [`Frontend`]: draws what [`Core`] says and forwards what the user does.
pub(crate) struct SlintFrontend {
    inner: Rc<Inner>,
    window: Option<WindowState>,
    /// The quick-search popup, a window of its own (step 4.7).
    popup: Option<popup::PopupWindow>,
    /// The passkey confirmation window (D126, step 7.8).
    passkey: Option<passkey_window::PasskeyWindow>,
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
                typing_in: Cell::new(None),
                editing: Cell::new(None),
                db_typing: Cell::new(None),
                db_staging: Cell::new(dbsettings::Staging::default()),
                field_ids: RefCell::new(Vec::new()),
                attachment_ids: RefCell::new(Vec::new()),
                url_ids: RefCell::new(Vec::new()),
                images: Rc::new(RefCell::new(Images::default())),
                settings_typing: Cell::new(None),
                key_rejected: Cell::new(false),
                bare_key: Cell::new(None),
                entry_menu_target: Cell::new(None),
                entry_menu_items: RefCell::new(Vec::new()),
            }),
            window: None,
            popup: None,
            passkey: None,
            shared,
            icon,
        }
    }

    fn sync(&mut self, outcome: Outcome) -> bool {
        // before the window comes or goes: it comes as the window of a program in the Dock
        #[cfg(target_os = "macos")]
        appkit::show_in_dock(outcome.view.is_some());
        let Some(view) = outcome.view else {
            self.destroy_window();
            return false;
        };
        let icons_changed = match self.window.as_mut() {
            None => self.build_window(view),
            Some(window) => {
                if window.shown != view {
                    show_in(&window.ui, &view);
                    window.surface.set(view.surface);
                    window.shown = view;
                }
                let core = self.inner.core.borrow();
                sync_parts(window, &self.inner, &core, outcome.dirty, false)
            }
        };
        if outcome.clear_secrets
            && let Some(window) = &self.window
        {
            window.ui.invoke_clear_secrets();
            clear_editor_secrets(window);
            dbwindow::clear_secrets(window);
        }
        if outcome.raise
            && let Some(window) = &self.window
        {
            raise(&window.ui);
        }
        icons_changed
    }

    fn build_window(&mut self, view: View) -> bool {
        let Ok(ui) = WindowUi::new() else {
            // nothing to draw into; the next snapshot tries again
            return false;
        };
        set_fonts(&ui.global::<Skin>());
        show_in(&ui, &view);
        let surface = Rc::new(Cell::new(view.surface));
        let entries = Rc::new(EntryModel::new(Rc::clone(&self.inner.images)));
        ui.set_entries(ModelRc::from(Rc::clone(&entries) as Rc<dyn Model<Data = _>>));
        self.inner.editing.set(None);
        let fields = Rc::new(VecModel::<EditorFieldData>::default());
        let attachments = Rc::new(VecModel::<EditorAttachmentData>::default());
        let other_urls = Rc::new(VecModel::<EditorUrlData>::default());
        let versions = Rc::new(VecModel::<EditorVersionData>::default());
        let tags = Rc::new(VecModel::<SharedString>::default());
        let custom_images = Rc::new(CustomImagesModel::new(Rc::clone(&self.inner.images)));
        {
            let es = ui.global::<EditorState>();
            es.set_fields(ModelRc::from(Rc::clone(&fields) as Rc<dyn Model<Data = _>>));
            es.set_attachments(ModelRc::from(
                Rc::clone(&attachments) as Rc<dyn Model<Data = _>>
            ));
            es.set_other_urls(ModelRc::from(
                Rc::clone(&other_urls) as Rc<dyn Model<Data = _>>
            ));
            es.set_versions(ModelRc::from(
                Rc::clone(&versions) as Rc<dyn Model<Data = _>>
            ));
            es.set_tags(ModelRc::from(Rc::clone(&tags) as Rc<dyn Model<Data = _>>));
            es.set_custom_images(ModelRc::from(
                Rc::clone(&custom_images) as Rc<dyn Model<Data = _>>
            ));
            es.set_std_glyphs(ModelRc::new(VecModel::from(
                (0..icons::STANDARD_ICON_COUNT)
                    .map(|number| {
                        let glyph = u8::try_from(number)
                            .map_or(icons::FALLBACK_GLYPH, icons::standard_glyph);
                        SharedString::from(glyph.to_string())
                    })
                    .collect::<Vec<_>>(),
            )));
        }
        let saved = self.inner.core.borrow().state().and_then(|s| s.window);
        if let Some(saved) = saved {
            ui.window().set_size(slint::LogicalSize::new(
                f32::from(saved.width),
                f32::from(saved.height),
            ));
            if let Some(at) = saved.position {
                ui.window().set_position(slint_position(at));
            }
        }
        let size = Rc::new(SizeWatch {
            placement: RefCell::new(Placement::new(saved)),
            timer: slint::Timer::default(),
            actions: Arc::clone(&self.inner.actions),
        });
        let state = WindowState {
            ui,
            size: Rc::clone(&size),
            shown: view,
            surface: Rc::clone(&surface),
            entries,
            detail_of: Cell::new(None),
            entries_token: Cell::new(0),
            detail_token: Cell::new(0),
            face: Cell::new(None),
            focus_token: Cell::new(0),
            editor_of: Cell::new(None),
            fields,
            attachments,
            other_urls,
            versions,
            tags,
            custom_images,
        };
        let icons_changed = {
            let core = self.inner.core.borrow();
            let icons_changed = sync_parts(&state, &self.inner, &core, Dirty::all(), true);
            if let Some(main) = core.state().and_then(|s| s.main.as_deref()) {
                state.ui.set_last_pane(nav::pane_code(main.focus));
            }
            icons_changed
        };
        connect(&state.ui, &self.inner, &state.custom_images);
        {
            let actions = Arc::clone(&self.inner.actions);
            let surface = Rc::clone(&surface);
            let size = Rc::clone(&size);
            state.ui.window().on_close_requested(move || {
                size.flush();
                actions.send(Action::App(AppAction::CloseRequested(surface.get())));
                // the app decides: go to the tray (a release destroys the window) or quit
                CloseRequestResponse::KeepWindowShown
            });
        }
        watch_window_events(&state.ui, &self.inner, &size);
        if state.ui.show().is_err() {
            return icons_changed;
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
        let editor_open = self
            .inner
            .core
            .borrow()
            .state()
            .is_some_and(|s| s.main.is_some() && s.editor.is_some());
        if editor_open {
            // the window was rebuilt with the editor open: the keyboard goes to its first box
            let es = state.ui.global::<EditorState>();
            es.set_refocus(es.get_refocus().wrapping_add(1));
        } else if let Some(code) = focus {
            state.ui.invoke_focus_pane(code);
        } else {
            // the unlock screen: the keyboard goes to its first box
            ask_unlock_focus(&state);
        }
        finish_native_window(&state.ui, self.icon.clone(), Arc::clone(&self.shared));
        place_window(state.ui.as_weak(), size, saved, 0);
        self.window = Some(state);
        icons_changed
    }

    /// Hides and drops the window: Slint then frees the window adapter, the native window and the
    /// renderer's surface (V2).
    fn destroy_window(&mut self) {
        self.shared.window.store(0, Ordering::Release);
        if let Some(window) = self.window.take() {
            window.size.flush();
            put_away(&window.ui);
        }
        self.release_images_if_idle();
    }

    /// Frees the custom icon cache once no window, popup or passkey prompt is alive (tray mode,
    /// V2 / UI-01). When any window is later built, `Images::set_table` repopulates it cleanly.
    fn release_images_if_idle(&self) {
        if self.window.is_none() && self.popup.is_none() && self.passkey.is_none() {
            self.inner.images.borrow_mut().clear();
        }
    }
}

impl Frontend for SlintFrontend {
    fn apply(&mut self, update: UiUpdate) {
        // the borrow ends before the window is touched: a callback that fires meanwhile reads the
        // state
        let popup_change = crate::quick::PopupChange::of(&update);
        let passkey_change = crate::passkey::PromptChange::of(&update);
        let outcome = self.inner.core.borrow_mut().apply(update);
        let icons_changed = self.sync(outcome);
        self.sync_popup(popup_change, icons_changed);
        self.sync_passkey(passkey_change);
        self.release_images_if_idle();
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
        automatic_widths: label(catalog, TextKey::MainAutomaticWidths),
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
        other_urls: label(catalog, TextKey::FieldOtherUrls),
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
        totp_show_code: label(catalog, TextKey::TotpShowCode),
        passkeys: label(catalog, TextKey::FieldPasskeys),
        delete_passkey: label(catalog, TextKey::PasskeyDelete),
        save_attachment: label(catalog, TextKey::EditorSaveAttachment),
        view_version: label(catalog, TextKey::EditorHistoryView),
        viewing_version: label(catalog, TextKey::EditorViewingVersion),
        back: label(catalog, TextKey::Back),
        name: label(catalog, TextKey::DbName),
        ok: label(catalog, TextKey::Ok),
        cancel: label(catalog, TextKey::Cancel),
        new_entry: label(catalog, TextKey::MainNewEntry),
        edit_entry: label(catalog, TextKey::MainEditEntry),
        db_settings: label(catalog, TextKey::AppDatabaseSettings),
    }
}

/// The labels of the editor, from the catalogue.
fn editor_labels(catalog: &Catalog) -> EditorLabels {
    EditorLabels {
        heading_new: label(catalog, TextKey::EditorTitleNew),
        heading_edit: label(catalog, TextKey::EditorTitleEdit),
        title: label(catalog, TextKey::FieldTitle),
        username: label(catalog, TextKey::FieldUsername),
        password: label(catalog, TextKey::FieldPassword),
        url: label(catalog, TextKey::FieldUrl),
        notes: label(catalog, TextKey::FieldNotes),
        tags: label(catalog, TextKey::FieldTags),
        expires: label(catalog, TextKey::FieldExpiry),
        icon: label(catalog, TextKey::FieldIcon),
        custom_fields: label(catalog, TextKey::FieldCustomFields),
        other_urls: label(catalog, TextKey::FieldOtherUrls),
        add_url: label(catalog, TextKey::EditorAddUrl),
        protected: label(catalog, TextKey::FieldProtected),
        add_field: label(catalog, TextKey::EditorAddField),
        field_name: label(catalog, TextKey::EditorFieldName),
        field_value: label(catalog, TextKey::EditorFieldValue),
        add: label(catalog, TextKey::Add),
        remove: label(catalog, TextKey::Remove),
        save: label(catalog, TextKey::Save),
        cancel: label(catalog, TextKey::Cancel),
        show: label(catalog, TextKey::Reveal),
        hide: label(catalog, TextKey::Conceal),
        standard_icons: label(catalog, TextKey::EditorStandardIcons),
        custom_icons: label(catalog, TextKey::EditorCustomIcons),
        add_custom_icon: label(catalog, TextKey::EditorAddCustomIcon),
        delete: label(catalog, TextKey::Delete),
        attachments: label(catalog, TextKey::FieldAttachments),
        history: label(catalog, TextKey::FieldHistory),
        add_attachment: label(catalog, TextKey::EditorAddAttachment),
        save_attachment: label(catalog, TextKey::EditorSaveAttachment),
        replace_attachment: label(catalog, TextKey::EditorReplaceAttachment),
        view_version: label(catalog, TextKey::EditorHistoryView),
        restore_version: label(catalog, TextKey::EditorHistoryRestore),
        delete_version: label(catalog, TextKey::EditorHistoryDelete),
        clear_history: label(catalog, TextKey::EditorHistoryClear),
        gen_title: label(catalog, TextKey::GenTitle),
        gen_length: label(catalog, TextKey::GenLength),
        gen_lowercase: label(catalog, TextKey::GenLowercase),
        gen_uppercase: label(catalog, TextKey::GenUppercase),
        gen_digits: label(catalog, TextKey::GenDigits),
        gen_symbols: label(catalog, TextKey::GenSymbols),
        gen_exclude_ambiguous: label(catalog, TextKey::GenExcludeAmbiguous),
        gen_each_class: label(catalog, TextKey::GenEachClass),
        gen_regenerate: label(catalog, TextKey::GenRegenerate),
        gen_use: label(catalog, TextKey::GenUse),
        gen_strength: label(catalog, TextKey::GenStrength),
        close: label(catalog, TextKey::Close),
        totp: label(catalog, TextKey::FieldTotp),
        totp_set_up: label(catalog, TextKey::TotpSetUp),
        totp_uri_or_secret: label(catalog, TextKey::TotpUriOrSecret),
        totp_secret: label(catalog, TextKey::TotpSecret),
        totp_algorithm: label(catalog, TextKey::TotpAlgorithm),
        totp_digits: label(catalog, TextKey::TotpDigits),
        totp_period: label(catalog, TextKey::TotpPeriod),
        totp_steam: label(catalog, TextKey::TotpSteam),
        totp_show_code: label(catalog, TextKey::TotpShowCode),
        totp_invalid: label(catalog, TextKey::TotpInvalid),
    }
}

/// The labels of the unlock screen and of the "new database" form, from the catalogue.
fn unlock_labels(catalog: &Catalog) -> UnlockLabels {
    UnlockLabels {
        unlock_title: label(catalog, TextKey::UnlockTitle),
        database_file: label(catalog, TextKey::UnlockDatabaseFile),
        password: label(catalog, TextKey::UnlockPassword),
        key_file: label(catalog, TextKey::UnlockKeyFile),
        no_key_file: label(catalog, TextKey::UnlockNoKeyFile),
        submit: label(catalog, TextKey::UnlockSubmit),
        with_system: label(catalog, TextKey::UnlockWithSystem),
        open_other: label(catalog, TextKey::UnlockOpenOther),
        create_new: label(catalog, TextKey::UnlockCreateNew),
        busy: label(catalog, TextKey::UnlockBusy),
        create_title: label(catalog, TextKey::CreateTitle),
        location: label(catalog, TextKey::CreateLocation),
        create_password: label(catalog, TextKey::CreatePassword),
        confirm_password: label(catalog, TextKey::CreateConfirmPassword),
        key_none: label(catalog, TextKey::CreateKeyFileNone),
        key_existing: label(catalog, TextKey::CreateKeyFileExisting),
        key_generate: label(catalog, TextKey::CreateKeyFileGenerate),
        create_submit: label(catalog, TextKey::CreateSubmit),
        create_busy: label(catalog, TextKey::CreateBusy),
        browse: label(catalog, TextKey::Browse),
        cancel: label(catalog, TextKey::Cancel),
        remove_key_file: label(catalog, TextKey::DbRemoveKeyFile),
        show: label(catalog, TextKey::Reveal),
        hide: label(catalog, TextKey::Conceal),
    }
}

/// The labels of the encryption settings, from the catalogue.
fn crypto_labels(catalog: &Catalog) -> CryptoLabels {
    CryptoLabels {
        title: label(catalog, TextKey::CryptoTitle),
        cipher: label(catalog, TextKey::CryptoCipher),
        aes256: label(catalog, TextKey::CryptoCipherAes256),
        twofish: label(catalog, TextKey::CryptoCipherTwofish),
        chacha20: label(catalog, TextKey::CryptoCipherChaCha20),
        kdf: label(catalog, TextKey::CryptoKdf),
        kdf_aes: label(catalog, TextKey::CryptoKdfAes),
        kdf_argon2d: label(catalog, TextKey::CryptoKdfArgon2d),
        kdf_argon2id: label(catalog, TextKey::CryptoKdfArgon2id),
        aes_rounds: label(catalog, TextKey::CryptoAesRounds),
        iterations: label(catalog, TextKey::CryptoIterations),
        memory_mib: label(catalog, TextKey::CryptoMemoryMib),
        parallelism: label(catalog, TextKey::CryptoParallelism),
        compression: label(catalog, TextKey::CryptoCompression),
        advanced: label(catalog, TextKey::CryptoAdvanced),
    }
}

/// The rows of the entry list, built when the list asks for row `i`: only the rows in view exist
/// as Slint rows, and nothing is done per entry when the list changes.
struct EntryModel {
    rows: RefCell<(Option<RowView>, bool)>,
    notify: ModelNotify,
    /// The custom icons the rows draw.
    images: Rc<RefCell<Images>>,
    #[cfg(test)]
    resets: Cell<usize>,
}

impl EntryModel {
    fn new(images: Rc<RefCell<Images>>) -> Self {
        Self {
            rows: RefCell::new((None, false)),
            notify: ModelNotify::default(),
            images,
            #[cfg(test)]
            resets: Cell::new(0),
        }
    }

    fn notify_reset(&self) {
        #[cfg(test)]
        self.resets.set(self.resets.get() + 1);
        self.notify.reset();
    }

    /// The rows are drawn again (the custom icons changed).
    fn redraw(&self) {
        self.notify_reset();
    }

    /// Shows these rows (`searching`: a search lists the whole database).
    ///
    /// Returns `true` when the displayed rows changed and listeners were notified; returns `false`
    /// without resetting when `(searching, table.revision, table.rows, order.table, order.indices)`
    /// are unchanged (UI-03), so visible row widgets are kept intact while moving the selection.
    fn replace(&self, rows: Option<RowView>, searching: bool) -> bool {
        let mut current = self.rows.borrow_mut();
        let unchanged = current.1 == searching
            && match (&current.0, &rows) {
                (None, None) => true,
                (Some(prev), Some(next)) => {
                    prev.table.revision == next.table.revision
                        && Arc::ptr_eq(&prev.table.rows, &next.table.rows)
                        && prev.order.table == next.order.table
                        && Arc::ptr_eq(&prev.order.indices, &next.order.indices)
                }
                _ => false,
            };
        if unchanged {
            return false;
        }
        *current = (rows, searching);
        drop(current);
        self.notify_reset();
        true
    }

    /// The position of `entry` in the rows, if it is shown.
    fn position_of(&self, entry: EntryId) -> Option<usize> {
        self.rows.borrow().0.as_ref()?.position_of(entry)
    }
}

fn entry_row_data(row: EntryRowView, images: &mut Images) -> EntryRowData {
    EntryRowData {
        title: row.title.into(),
        username: row.username.into(),
        third: row.third.into(),
        glyph: row.glyph.to_string().into(),
        image: images.of(row.custom),
        expired: row.expired,
        in_bin: row.in_bin,
        drag_key: row.drag_key.into(),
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
        Some(entry_row_data(
            views::entry_row_view(entry, *searching),
            &mut self.images.borrow_mut(),
        ))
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

fn detail_data(view: &DetailView, images: &mut Images) -> DetailData {
    let (has_password, password_text, password_revealed) = match &view.password {
        PasswordView::Absent => (false, String::new(), false),
        PasswordView::Masked => (true, views::MASK.to_owned(), false),
        PasswordView::Shown(text) => (true, text.clone(), true),
    };
    DetailData {
        title: view.title.as_str().into(),
        glyph: view.glyph.to_string().into(),
        image: images.of(view.custom),
        username: view.username.as_str().into(),
        url: view.url.as_str().into(),
        other_urls: strings(&view.other_urls),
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
            views::TotpView::Configured | views::TotpView::Shown(_) => 1,
            views::TotpView::Invalid => 2,
        },
        viewing_version: view.viewing_version,
    }
}

/// The code of a one-time password and its countdown, as the markup draws them; `None`: nothing
/// is shown.
fn totp_data(display: Option<&views::TotpDisplay>) -> TotpData {
    match display {
        Some(display) => TotpData {
            shown: true,
            code: display.code.as_str().into(),
            left: display.left.as_str().into(),
            permille: i32::try_from(display.permille).unwrap_or(0),
            urgent: display.urgent,
        },
        None => TotpData {
            shown: false,
            code: SharedString::new(),
            left: SharedString::new(),
            permille: 0,
            urgent: false,
        },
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

fn entry_menu_icon(icon: views::EntryMenuIcon) -> IconName {
    match icon {
        views::EntryMenuIcon::None => IconName::None,
        views::EntryMenuIcon::User => IconName::User,
        views::EntryMenuIcon::Key => IconName::Key,
        views::EntryMenuIcon::Globe => IconName::Globe,
        views::EntryMenuIcon::Totp => IconName::Totp,
        views::EntryMenuIcon::ExternalLink => IconName::ExternalLink,
        views::EntryMenuIcon::Edit => IconName::Edit,
        views::EntryMenuIcon::Restore => IconName::Restore,
        views::EntryMenuIcon::Delete => IconName::Delete,
        views::EntryMenuIcon::Add => IconName::Add,
        views::EntryMenuIcon::Folder => IconName::Folder,
    }
}

fn set_entry_menu(ui: &WindowUi, inner: &Inner, items: Vec<views::EntryMenuItemView>) {
    let mut actions = 0i32;
    let mut separators = 0i32;
    let model: Vec<EntryMenuItemData> = items
        .iter()
        .map(|item| {
            if item.separator {
                separators += 1;
            } else {
                actions += 1;
            }
            EntryMenuItemData {
                separator: item.separator,
                danger: item.danger,
                enabled: item.enabled,
                icon: entry_menu_icon(item.icon),
                label: item.label.as_str().into(),
                shortcut: item.shortcut.as_str().into(),
            }
        })
        .collect();
    *inner.entry_menu_items.borrow_mut() = items;
    ui.set_entry_menu_actions(actions);
    ui.set_entry_menu_separators(separators);
    ui.set_entry_menu_items(ModelRc::new(VecModel::from(model)));
}

/// Keeps the entry context menu in sync if detail/commands/language arrive for its target entry.
fn refresh_entry_menu_if_open(
    ui: &WindowUi,
    inner: &Inner,
    state: &Snapshot,
    main: &aegis_ui_api::MainWindow,
) {
    let Some(target) = inner.entry_menu_target.get() else {
        return;
    };
    let Some(row) = main
        .list
        .rows
        .position_of(target)
        .and_then(|pos| main.list.rows.row(pos))
    else {
        return;
    };
    let items = views::entry_menu_items(main, &state.catalog, row);
    if *inner.entry_menu_items.borrow() != items {
        set_entry_menu(ui, inner, items);
    }
}

/// Copies the parts of the state that changed into the window. Returns `true` when the custom icon
/// table changed.
fn sync_parts(window: &WindowState, inner: &Inner, core: &Core, dirty: Dirty, fresh: bool) -> bool {
    let ui = &window.ui;
    let Some(state) = core.state() else {
        return false;
    };
    // the custom icons first: the parts below draw them
    let icons_changed = dirty.icons && inner.images.borrow_mut().set_table(state.icons.clone());
    if icons_changed {
        window.custom_images.refresh();
    }
    if dirty.labels {
        ui.set_t(labels(&state.catalog));
        ui.set_ut(unlock_labels(&state.catalog));
        ui.set_ct(crypto_labels(&state.catalog));
    }
    // the settings window and the About screen are over either face
    if dirty.settings || dirty.labels {
        settings_window::sync(ui, inner, state, dirty);
    }
    // both faces have the notice bar: what went wrong at the start is said before an unlock
    if dirty.notice {
        match state.notice.as_ref() {
            Some(notice) => {
                ui.set_notice_tone(tone_code(views::notice_tone(notice.kind)));
                ui.set_notice_text(notice.text.as_str().into());
            }
            None => ui.set_notice_text(SharedString::new()),
        }
    }
    // a face that comes or goes: no box of the old one has the keyboard any more, nothing typed in
    // a password box stays behind, and the new one takes the keyboard
    let face = unlock::face_of(state);
    let face_changed = window.face.replace(face) != face;
    if face_changed {
        inner.typing_in.set(None);
        inner.entry_menu_target.set(None);
        inner.entry_menu_items.borrow_mut().clear();
        ui.invoke_clear_secrets();
        clear_editor_secrets(window);
        dbwindow::clear_secrets(window);
    }
    let Some(main) = state.main.as_deref() else {
        // the unlock face; the dialog may be open on it too
        close_editor(window, inner);
        dbwindow::close(window, inner);
        ui.set_main_face(false);
        if let Some(screen) = state.unlock.as_deref()
            && (dirty.unlock || face_changed)
        {
            sync_unlock(ui, &inner.typing_in, screen);
        }
        if face_changed {
            ask_unlock_focus(window);
        }
        if dirty.dialog {
            sync_dialog(ui, state);
        }
        return icons_changed;
    };
    ui.set_main_face(true);
    if face_changed && !fresh {
        // the database was just unlocked: the keyboard goes where the app last knew it
        ui.invoke_focus_pane(nav::pane_code(main.focus));
    }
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
                image: inner.images.borrow_mut().of(row.custom),
                count: row.count.into(),
            })
            .collect::<Vec<_>>();
        ui.set_groups(ModelRc::new(VecModel::from(rows)));
        let selected = views::selected_group_position(main).and_then(|p| i32::try_from(p).ok());
        ui.set_selected_group(selected.unwrap_or(-1));
    }
    let mut entries_reset = false;
    if dirty.list {
        let searching = main.selected_group.is_none();
        entries_reset = window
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
    if icons_changed && !entries_reset {
        window.entries.redraw();
    }
    if dirty.groups_width {
        ui.set_groups_width(f32::from(main.groups_width));
    }
    if dirty.columns {
        ui.set_col_title(f32::from(main.columns.title));
        ui.set_col_username(f32::from(main.columns.username));
        ui.set_col_third(f32::from(main.columns.third));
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
                ui.set_detail(detail_data(
                    &views::detail_view(detail, core, &state.catalog),
                    &mut inner.images.borrow_mut(),
                ));
                ui.set_has_detail(true);
            }
            None => {
                window.detail_of.set(None);
                ui.set_has_detail(false);
            }
        }
    }
    if dirty.detail || dirty.totp {
        ui.set_detail_totp(match main.detail.as_deref() {
            Some(detail) => match views::totp_view(detail, core, &state.catalog) {
                views::TotpView::Shown(display) => totp_data(Some(&display)),
                _ => totp_data(None),
            },
            None => totp_data(None),
        });
    }
    if dirty.commands {
        let can = views::commands(main);
        ui.set_can(CommandFlags {
            save: can.save,
            new_entry: can.new_entry,
            edit_entry: can.edit_entry,
            new_group: can.new_group,
            rename_group: can.rename_group,
            delete_group: can.delete_group,
            empty_bin: can.empty_bin,
            restore_group: can.restore_group,
            delete_entry: can.delete_entry,
            restore_entry: can.restore_entry,
        });
    }
    if dirty.detail || dirty.commands || dirty.labels {
        refresh_entry_menu_if_open(ui, inner, state, main);
    }
    if dirty.editor || dirty.labels || dirty.icons {
        sync_editor(window, inner, core, state, dirty);
    } else if dirty.totp && state.editor.is_some() {
        // a new second of the code in the editor: nothing else changed
        let display = core
            .totp(TotpOwner::Editor)
            .map(|shown| views::totp_display(shown, &state.catalog));
        set_totp_code(&window.ui.global::<EditorState>(), display.as_ref());
    }
    if dirty.dbsettings || dirty.labels {
        dbwindow::sync(window, inner, state, dirty);
    }
    if dirty.dialog {
        sync_dialog(ui, state);
    }
    icons_changed
}

/// Puts `rows` in a model, row by row: a row that is the same is left alone, so that the boxes of
/// the rows keep the keyboard; rows are added or taken off at the end.
fn sync_model<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: Vec<T>) {
    let keep = model.row_count().min(rows.len());
    for (position, row) in rows.iter().take(keep).enumerate() {
        if model.row_data(position).as_ref() != Some(row) {
            model.set_row_data(position, row.clone());
        }
    }
    while model.row_count() > rows.len() {
        model.remove(model.row_count() - 1);
    }
    for row in rows.into_iter().skip(keep) {
        model.push(row);
    }
}

fn field_data(row: &RowState) -> EditorFieldData {
    EditorFieldData {
        name: row.name.as_str().into(),
        value: row.value.as_str().into(),
        protected: row.protected,
        has_value: row.has_value,
        revealed: row.revealed,
        error: row.error.as_str().into(),
    }
}

fn attachment_data(row: &editor::AttachmentView) -> EditorAttachmentData {
    EditorAttachmentData {
        name: row.name.as_str().into(),
        size: row.size.as_str().into(),
        error: row.error.as_str().into(),
    }
}

/// What the rows of the attachments hold now, with the attachments they stand for.
fn attachment_rows(window: &WindowState, inner: &Inner) -> Vec<editor::AttachmentView> {
    let ids = inner.attachment_ids.borrow();
    (0..window.attachments.row_count())
        .filter_map(|position| {
            let data = window.attachments.row_data(position)?;
            Some(editor::AttachmentView {
                id: *ids.get(position)?,
                name: data.name.to_string(),
                size: data.size.to_string(),
                error: data.error.to_string(),
            })
        })
        .collect()
}

/// What the rows of the other URLs hold now, with the URLs they stand for.
fn url_rows(window: &WindowState, inner: &Inner) -> Vec<editor::UrlView> {
    let ids = inner.url_ids.borrow();
    (0..window.other_urls.row_count())
        .filter_map(|position| {
            let data = window.other_urls.row_data(position)?;
            Some(editor::UrlView {
                id: *ids.get(position)?,
                url: data.value.to_string(),
            })
        })
        .collect()
}

/// What the rows of the custom fields hold now, with the fields they stand for.
fn field_rows(window: &WindowState, inner: &Inner) -> Vec<RowState> {
    let ids = inner.field_ids.borrow();
    (0..window.fields.row_count())
        .filter_map(|position| {
            let data = window.fields.row_data(position)?;
            Some(RowState {
                id: *ids.get(position)?,
                name: data.name.to_string(),
                value: data.value.to_string(),
                protected: data.protected,
                has_value: data.has_value,
                revealed: data.revealed,
                error: data.error.to_string(),
            })
        })
        .collect()
}

/// Copies the editor of the state into the window.
///
/// The boxes the user is typing in keep their text (the app's copy may be a keystroke behind), and
/// so does every secret box (the app never sends a secret back unasked); see `editor.rs`.
fn sync_editor(window: &WindowState, inner: &Inner, core: &Core, state: &Snapshot, dirty: Dirty) {
    let es = window.ui.global::<EditorState>();
    if dirty.labels {
        es.set_t(editor_labels(&state.catalog));
    }
    let Some(editor) = state.editor.as_deref() else {
        close_editor(window, inner);
        return;
    };
    let database = state
        .main
        .as_deref()
        .map_or("", |main| main.header.name.as_str());
    let view = editor::editor_view(editor, database, &state.icons, core, &state.catalog);
    let fresh = window.editor_of.replace(Some(editor.target)) != Some(editor.target);
    let typing = inner.editing.get();
    let write = |shown: SharedString, app: &str, own: EditBox| -> Option<SharedString> {
        editor::text_to_write(&shown, app, typing == Some(own), fresh).map(SharedString::from)
    };
    es.set_is_new(view.is_new);
    es.set_place(view.place.as_str().into());
    if let Some(text) = write(es.get_title(), &view.title, EditBox::Title) {
        es.set_title(text);
    }
    if let Some(text) = write(es.get_username(), &view.username, EditBox::Username) {
        es.set_username(text);
    }
    if let Some(text) = write(es.get_url(), &view.url, EditBox::Url) {
        es.set_url(text);
    }
    if let Some(text) = write(es.get_notes(), &view.notes, EditBox::Notes) {
        es.set_notes(text);
    }
    // the password: a box of its own that holds what the user typed, or what the app revealed
    if fresh {
        es.set_password(SharedString::new());
    }
    let shown = view.password.revealed.as_deref();
    if let Some(text) = editor::secret_to_write(es.get_password_revealed() && !fresh, shown) {
        es.set_password(text.into());
    } else if !es.get_password().is_empty()
        && editor::stale_secret(
            view.password.changed,
            shown.is_some(),
            typing == Some(EditBox::Password),
        )
    {
        // a version was restored over the draft: what was typed is not the password any more
        es.set_password(SharedString::new());
    }
    es.set_password_revealed(shown.is_some());
    es.set_password_has_value(view.password.has_value);
    es.set_strength_level(view.strength.as_ref().map_or(-1, |strength| strength.level));
    es.set_strength_label(
        view.strength
            .as_ref()
            .map_or_else(SharedString::new, |strength| strength.label.as_str().into()),
    );
    // tags
    sync_model(
        &window.tags,
        view.tags
            .iter()
            .map(|tag| SharedString::from(tag.as_str()))
            .collect(),
    );
    if fresh {
        es.set_tag_input(SharedString::new());
    }
    set_suggestions(&es, editor);
    // expiry: not while one of its boxes has the keyboard (a number half typed is not a date)
    match view.expiry {
        Some(parts) => {
            if !matches!(typing, Some(EditBox::Expiry(_))) {
                es.set_exp_year(parts[0]);
                es.set_exp_month(parts[1]);
                es.set_exp_day(parts[2]);
                es.set_exp_hour(parts[3]);
                es.set_exp_minute(parts[4]);
            }
            es.set_expires(true);
        }
        None => es.set_expires(false),
    }
    // icon
    {
        let mut images = inner.images.borrow_mut();
        es.set_icon_glyph(view.icon.glyph.to_string().into());
        es.set_icon_image(images.of(view.icon.custom));
        es.set_icon_current(view.icon.current);
    }
    if fresh {
        es.set_picker_open(false);
        window.custom_images.set_picker_open(false);
    }
    // custom fields
    {
        if fresh {
            window.fields.set_vec(Vec::new());
            inner.field_ids.borrow_mut().clear();
        }
        let old = field_rows(window, inner);
        let ids = view.fields.iter().map(|row| row.id).collect::<Vec<_>>();
        let rows = editor::merge_rows(&old, view.fields, typing);
        sync_model(&window.fields, rows.iter().map(field_data).collect());
        *inner.field_ids.borrow_mut() = ids;
    }
    if fresh {
        es.set_new_field_name(SharedString::new());
        es.set_new_field_protected(false);
    }
    // other URLs
    {
        if fresh {
            window.other_urls.set_vec(Vec::new());
            inner.url_ids.borrow_mut().clear();
        }
        let old = url_rows(window, inner);
        let ids = view.other_urls.iter().map(|row| row.id).collect::<Vec<_>>();
        let rows = editor::merge_urls(&old, view.other_urls, typing);
        sync_model(
            &window.other_urls,
            rows.iter()
                .map(|row| EditorUrlData {
                    value: row.url.as_str().into(),
                })
                .collect(),
        );
        *inner.url_ids.borrow_mut() = ids;
    }
    // attachments and history
    {
        if fresh {
            window.attachments.set_vec(Vec::new());
            inner.attachment_ids.borrow_mut().clear();
        }
        let old = attachment_rows(window, inner);
        let ids = view
            .attachments
            .iter()
            .map(|row| row.id)
            .collect::<Vec<_>>();
        let rows = editor::merge_attachments(&old, view.attachments, typing);
        sync_model(
            &window.attachments,
            rows.iter().map(attachment_data).collect(),
        );
        *inner.attachment_ids.borrow_mut() = ids;
        sync_model(
            &window.versions,
            view.history
                .iter()
                .map(|version| EditorVersionData {
                    modified: version.modified.as_str().into(),
                    title: version.title.as_str().into(),
                    error: version.error.as_str().into(),
                })
                .collect(),
        );
    }
    // the generator: its numbers and boxes first, then it opens (the length box reads its value
    // when it is built)
    match view.generator.as_ref() {
        Some(generator) => {
            if typing != Some(EditBox::GeneratorLength) {
                es.set_gen_length(i32::try_from(generator.options.length).unwrap_or(i32::MAX));
            }
            es.set_gen_min(generator.length_min);
            es.set_gen_max(generator.length_max);
            es.set_gen_lowercase(generator.options.lowercase);
            es.set_gen_uppercase(generator.options.uppercase);
            es.set_gen_digits(generator.options.digits);
            es.set_gen_symbols(generator.options.symbols);
            es.set_gen_exclude_ambiguous(generator.options.exclude_ambiguous);
            es.set_gen_each_class(generator.options.require_each_class);
            es.set_gen_has_preview(generator.has_preview);
            // the proposed password is in the window only while the app has revealed it
            es.set_gen_preview(generator.preview.as_deref().unwrap_or_default().into());
            es.set_gen_revealed(generator.preview.is_some());
            es.set_gen_error(generator.error.as_str().into());
            es.set_gen_strength_level(
                generator
                    .strength
                    .as_ref()
                    .map_or(-1, |strength| strength.level),
            );
            es.set_gen_strength_label(
                generator
                    .strength
                    .as_ref()
                    .map_or_else(SharedString::new, |strength| strength.label.as_str().into()),
            );
            es.set_gen_open(true);
        }
        None => {
            es.set_gen_open(false);
            clear_generator_secret(&es);
        }
    }
    es.set_err_title(view.errors.title.as_str().into());
    es.set_err_username(view.errors.username.as_str().into());
    es.set_err_password(view.errors.password.as_str().into());
    es.set_err_url(view.errors.url.as_str().into());
    es.set_err_notes(view.errors.notes.as_str().into());
    es.set_err_tags(view.errors.tags.as_str().into());
    es.set_err_expiry(view.errors.expiry.as_str().into());
    es.set_err_icon(view.errors.icon.as_str().into());
    es.set_err_totp(view.errors.totp.as_str().into());
    sync_totp(&es, &view.totp, typing, fresh);
    es.set_err_general(view.errors.general.as_str().into());
    es.set_open(true);
}

/// The one-time password section: its state, settings and secret (not the numbers the user is
/// typing in), and the code the app sends.
fn sync_totp(
    es: &EditorState<'_>,
    totp: &editor::TotpSection,
    typing: Option<EditBox>,
    fresh: bool,
) {
    if fresh || totp.state == 1 {
        // what was typed to set it up has been taken, or the editor is another one
        es.set_totp_input(SharedString::new());
        es.set_totp_input_revealed(false);
    }
    es.set_totp_state(totp.state);
    es.set_totp_algorithm(totp.algorithm);
    if typing != Some(EditBox::TotpDigits) {
        es.set_totp_digits(totp.digits);
    }
    if typing != Some(EditBox::TotpPeriod) {
        es.set_totp_period(totp.period);
    }
    es.set_totp_steam(totp.steam);
    es.set_totp_digits_min(totp.digits_min);
    es.set_totp_digits_max(totp.digits_max);
    es.set_totp_period_min(totp.period_min);
    es.set_totp_period_max(totp.period_max);
    es.set_totp_secret_has(totp.secret.has_value);
    es.set_totp_secret(totp.secret.revealed.as_deref().unwrap_or_default().into());
    es.set_totp_secret_revealed(totp.secret.revealed.is_some());
    set_totp_code(es, totp.code.as_ref());
}

/// The code and countdown of the editor's one-time password; `None`: nothing is shown.
fn set_totp_code(es: &EditorState<'_>, code: Option<&views::TotpDisplay>) {
    es.set_totp_code_shown(code.is_some());
    es.set_totp_code(code.map_or_else(SharedString::new, |c| c.code.as_str().into()));
    es.set_totp_left(code.map_or_else(SharedString::new, |c| c.left.as_str().into()));
    es.set_totp_permille(code.map_or(0, |c| i32::try_from(c.permille).unwrap_or(0)));
    es.set_totp_urgent(code.is_some_and(|c| c.urgent));
}

/// The suggestions under the tag box, for what is typed in it.
fn set_suggestions(es: &EditorState<'_>, editor: &EntryEditor) {
    let suggestions = editor::tag_suggestions(editor, es.get_tag_input().as_str());
    es.set_tag_suggestions(strings(&suggestions));
}

/// Closes the editor in the window and forgets everything it held, secrets included.
fn close_editor(window: &WindowState, inner: &Inner) {
    let es = window.ui.global::<EditorState>();
    if !es.get_open() && window.editor_of.get().is_none() {
        return;
    }
    es.set_open(false);
    window.editor_of.set(None);
    inner.editing.set(None);
    es.set_title(SharedString::new());
    es.set_username(SharedString::new());
    es.set_url(SharedString::new());
    es.set_notes(SharedString::new());
    es.set_tag_input(SharedString::new());
    es.set_new_field_name(SharedString::new());
    window.fields.set_vec(Vec::new());
    window.attachments.set_vec(Vec::new());
    window.other_urls.set_vec(Vec::new());
    window.versions.set_vec(Vec::new());
    window.tags.set_vec(Vec::new());
    es.set_picker_open(false);
    window.custom_images.set_picker_open(false);
    inner.field_ids.borrow_mut().clear();
    inner.attachment_ids.borrow_mut().clear();
    inner.url_ids.borrow_mut().clear();
    es.set_url_focus(-1);
    es.set_gen_open(false);
    es.set_version_open(false);
    clear_editor_secrets(window);
}

/// Forgets the password the generator proposed (the window keeps no copy of it).
fn clear_generator_secret(es: &EditorState<'_>) {
    es.set_gen_preview(SharedString::new());
    es.set_gen_revealed(false);
    es.set_gen_has_preview(false);
}

/// Empties every box of the editor that holds a secret and masks it again.
fn clear_editor_secrets(window: &WindowState) {
    let es = window.ui.global::<EditorState>();
    es.set_password(SharedString::new());
    es.set_password_revealed(false);
    es.set_totp_input(SharedString::new());
    es.set_totp_input_revealed(false);
    es.set_totp_secret(SharedString::new());
    es.set_totp_secret_revealed(false);
    set_totp_code(&es, None);
    clear_generator_secret(&es);
    for position in 0..window.fields.row_count() {
        if let Some(mut row) = window.fields.row_data(position)
            && row.protected
        {
            row.value = SharedString::new();
            row.revealed = false;
            window.fields.set_row_data(position, row);
        }
    }
}

/// Asks the unlock screen or the form to take the keyboard (its first box).
fn ask_unlock_focus(window: &WindowState) {
    let token = window.focus_token.get().wrapping_add(1);
    window.focus_token.set(token);
    window.ui.set_focus_token(token);
}

/// A text box takes the app's text unless the user is typing in it or it already shows it.
fn app_text(
    typing_in: &Cell<Option<Field>>,
    field: Field,
    shown: &SharedString,
    text: &str,
) -> Option<SharedString> {
    if typing_in.get() == Some(field) || shown.as_str() == text {
        None
    } else {
        Some(text.into())
    }
}

/// Copies the unlock screen and the "new database" form of the state into the window.
fn sync_unlock(ui: &WindowUi, typing_in: &Cell<Option<Field>>, screen: &UnlockScreen) {
    let view = unlock::unlock_view(screen);
    ui.set_unlock_busy(view.busy);
    ui.set_unlock_error(view.error.into());
    ui.set_unlock_hello(view.hello);
    if let Some(text) = app_text(
        typing_in,
        Field::DatabasePath,
        &ui.get_unlock_path(),
        &view.path,
    ) {
        ui.set_unlock_path(text);
    }
    if let Some(text) = app_text(
        typing_in,
        Field::KeyFile,
        &ui.get_unlock_key_file(),
        &view.key_file,
    ) {
        ui.set_unlock_key_file(text);
    }
    let create = unlock::create_view(screen);
    ui.set_create_open(create.is_some());
    let Some(create) = create else {
        return;
    };
    ui.set_create_busy(create.busy);
    ui.set_create_error(create.error.into());
    if let Some(text) = app_text(
        typing_in,
        Field::CreatePath,
        &ui.get_create_path(),
        &create.path,
    ) {
        ui.set_create_path(text);
    }
    ui.set_create_key_kind(create.key_kind);
    // with no key file the box keeps what it has, so that choosing one again finds the path
    if let Some(path) = &create.key_path
        && let Some(text) = app_text(
            typing_in,
            Field::CreateKeyFile,
            &ui.get_create_key_path(),
            path,
        )
    {
        ui.set_create_key_path(text);
    }
    let crypto = crypto_data(&create.crypto);
    if ui.get_create_crypto() != crypto {
        ui.set_create_crypto(crypto);
    }
    ui.set_create_limits(limits_data(&create.limits));
}

fn crypto_data(view: &unlock::CryptoView) -> CryptoData {
    CryptoData {
        cipher: view.cipher,
        kdf: view.kdf,
        aes_rounds: view.aes_rounds,
        iterations: view.iterations,
        memory_mib: view.memory_mib,
        parallelism: view.parallelism,
        compression: view.compression,
    }
}

fn crypto_view(data: &CryptoData) -> unlock::CryptoView {
    unlock::CryptoView {
        cipher: data.cipher,
        kdf: data.kdf,
        aes_rounds: data.aes_rounds,
        iterations: data.iterations,
        memory_mib: data.memory_mib,
        parallelism: data.parallelism,
        compression: data.compression,
    }
}

fn limits_data(view: &unlock::LimitsView) -> CryptoLimitsData {
    let range = |(min, max): (i32, i32)| IntRange { min, max };
    CryptoLimitsData {
        aes_rounds: range(view.aes_rounds),
        iterations: range(view.iterations),
        memory_mib: range(view.memory_mib),
        parallelism: range(view.parallelism),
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
            ui.set_dialog_list(view.list_count);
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
        Cmd::NewEntry => Command::NewEntry,
        Cmd::EditEntry => Command::EditEntry,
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
        Cmd::ToggleTotp => Command::ToggleTotp,
        Cmd::OpenUrl => Command::OpenUrl,
        Cmd::OpenOtherUrl => Command::OpenOtherUrl(at?),
        Cmd::CopyOtherUrl => Command::CopyOtherUrl(at?),
        Cmd::TogglePassword => Command::TogglePassword,
        Cmd::ToggleField => Command::ToggleField(at?),
        Cmd::CopyField => Command::CopyField(at?),
        Cmd::SaveAttachment => Command::SaveAttachment(at?),
        Cmd::DeletePasskey => Command::DeletePasskey(at?),
        Cmd::ShowVersion => Command::ShowVersion(at?),
        Cmd::BackToEntry => Command::BackToEntry,
        Cmd::DbSettings => Command::DatabaseSettings,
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
fn connect(ui: &WindowUi, inner: &Rc<Inner>, custom_images: &Rc<CustomImagesModel>) {
    connect_unlock(ui, inner);
    connect_editor(ui, inner, custom_images);
    dbwindow::connect(ui, inner);
    settings_window::connect(ui, inner);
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
        ui.on_columns_changed(move |title, username, third| {
            if let Some(ui) = weak.upgrade() {
                let effects = nav_state(&inner, |state| {
                    nav::set_columns(state, [title, username, third])
                });
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_groups_width_changed(move |width| {
            if let Some(ui) = weak.upgrade() {
                let effects = nav_state(&inner, |state| nav::set_groups_width(state, Some(width)));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_groups_width_reset(move || {
            if let Some(ui) = weak.upgrade() {
                let effects = nav_state(&inner, |state| nav::set_groups_width(state, None));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_column_space(move |space| {
            if let Some(ui) = weak.upgrade() {
                run_effects(&inner, &ui, nav::set_column_space(space));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_automatic_widths(move || {
            if let Some(ui) = weak.upgrade() {
                let effects = nav_state(&inner, nav::automatic_columns);
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_column_fit(move |column| {
            if let Some(ui) = weak.upgrade() {
                let effects = nav_state(&inner, |state| nav::fit_column(state, column));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_entry_activated(move |position| {
            if let (Some(ui), Ok(position)) = (weak.upgrade(), usize::try_from(position)) {
                let effects = nav_state(&inner, |state| nav::open_entry(state, position));
                run_effects(&inner, &ui, effects);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_entry_context_menu(move |position| {
            let (Some(ui), Ok(position)) = (weak.upgrade(), usize::try_from(position)) else {
                return false;
            };
            let opened = {
                let core = inner.core.borrow();
                let Some(state) = core.state() else {
                    return false;
                };
                let Some((target, effects)) = nav::open_entry_menu(state, position) else {
                    return false;
                };
                let Some(main) = state.main.as_deref() else {
                    return false;
                };
                let Some(row) = main.list.rows.row(position) else {
                    return false;
                };
                let items = views::entry_menu_items(main, &state.catalog, row);
                Some((target, items, effects))
            };
            let Some((target, items, effects)) = opened else {
                return false;
            };
            inner.entry_menu_target.set(Some(target));
            set_entry_menu(&ui, &inner, items);
            run_effects(&inner, &ui, effects);
            true
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_entry_menu_chosen(move |index| {
            let (Some(ui), Ok(index)) = (weak.upgrade(), usize::try_from(index)) else {
                return;
            };
            let Some(target) = inner.entry_menu_target.get() else {
                return;
            };
            let command = {
                let items = inner.entry_menu_items.borrow();
                items
                    .get(index)
                    .filter(|item| !item.separator && item.enabled)
                    .map(|item| item.command)
            };
            let Some(command) = command else {
                return;
            };
            let effects = nav_state(&inner, |state| {
                nav::entry_menu_command(state, target, command)
            });
            run_effects(&inner, &ui, effects);
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_entry_menu_move(move |direction, current| {
            let items = inner.entry_menu_items.borrow();
            nav::menu_move(&items, current, &direction)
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
        // drag and drop of an entry onto a group (D145): the markup asks Rust
        let bridge = ui.global::<DragBridge>();
        bridge.on_to_transfer(slint::DataTransfer::from);
        let inner_accepts = Rc::clone(inner);
        bridge.on_accepts(move |data, position| {
            let (Ok(payload), Ok(position)) = (data.plain_text(), usize::try_from(position)) else {
                return false;
            };
            inner_accepts
                .core
                .borrow()
                .state()
                .is_some_and(|state| nav::can_drop(state, payload.as_str(), position))
        });
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        bridge.on_dropped(move |data, position| {
            let (Some(ui), Ok(payload), Ok(position)) =
                (weak.upgrade(), data.plain_text(), usize::try_from(position))
            else {
                return;
            };
            let effects = nav_state(&inner, |state| {
                nav::drop_entry(state, payload.as_str(), position)
            });
            run_effects(&inner, &ui, effects);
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
        ui.on_dialog_list_move(move |direction, current| {
            let count = inner
                .core
                .borrow()
                .state()
                .and_then(|state| state.dialogs.last())
                .map_or(0, |dialog| views::dialog_view(dialog).list_count);
            nav::list_move(count, current, &direction)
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

/// The editor of the state, read by `read`; `None` when there is none.
fn with_editor<T>(inner: &Inner, read: impl FnOnce(&Snapshot, &EntryEditor) -> T) -> Option<T> {
    let core = inner.core.borrow();
    let state = core.state()?;
    let editor = state.editor.as_deref()?;
    Some(read(state, editor))
}

/// Sends the actions that something the user did in the editor asks for.
fn editor_event(inner: &Inner, event: EditorEvent<'_>) {
    let actions = {
        let core = inner.core.borrow();
        let Some(state) = core.state() else {
            return;
        };
        let Some(editor) = state.editor.as_deref() else {
            return;
        };
        editor::actions(editor, &state.icons, &*core, event)
    };
    for action in actions {
        inner.actions.send(action);
    }
}

/// Connects the editor to the app.
fn connect_editor(ui: &WindowUi, inner: &Rc<Inner>, custom_images: &Rc<CustomImagesModel>) {
    let es = ui.global::<EditorState>();
    {
        let custom_images = Rc::clone(custom_images);
        es.on_picker_toggled(move |open| custom_images.set_picker_open(open));
    }
    {
        let inner = Rc::clone(inner);
        es.on_key(move |text, ctrl, shift, alt| {
            let Some(input) = nav::parse_key(&text, ctrl, shift, alt) else {
                return false;
            };
            let actions = editor::on_key(input);
            let took = !actions.is_empty();
            for action in actions {
                inner.actions.send(action);
            }
            took
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_edited(move |kind, text| {
            let event = match kind {
                0 => EditorEvent::Title(&text),
                1 => EditorEvent::Username(&text),
                2 => EditorEvent::Url(&text),
                3 => EditorEvent::Notes(&text),
                4 => EditorEvent::Password(&text),
                _ => return,
            };
            editor_event(&inner, event);
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_box_focus(move |code, index, focused| {
            let edit_box = EditBox::from_code(
                code,
                index,
                &inner.field_ids.borrow(),
                &inner.attachment_ids.borrow(),
                &inner.url_ids.borrow(),
            );
            let Some(edit_box) = edit_box else {
                return;
            };
            if focused {
                inner.editing.set(Some(edit_box));
            } else if inner.editing.get() == Some(edit_box) {
                inner.editing.set(None);
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_toggle_password(move || editor_event(&inner, EditorEvent::TogglePassword));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_setup(move |text| editor_event(&inner, EditorEvent::TotpSetUp(&text)));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_toggle_secret(move || editor_event(&inner, EditorEvent::TotpToggleSecret));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_toggle_code(move || editor_event(&inner, EditorEvent::TotpToggleCode));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_algorithm_picked(move |code| {
            editor_event(&inner, EditorEvent::TotpAlgorithm(code));
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_digits_edited(move |value| editor_event(&inner, EditorEvent::TotpDigits(value)));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_period_edited(move |value| editor_event(&inner, EditorEvent::TotpPeriod(value)));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_steam_toggled(move |on| editor_event(&inner, EditorEvent::TotpSteam(on)));
    }
    {
        let inner = Rc::clone(inner);
        es.on_totp_remove(move || editor_event(&inner, EditorEvent::TotpRemove));
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_tag_input_edited(move |text| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let suggestions =
                with_editor(&inner, |_, editor| editor::tag_suggestions(editor, &text))
                    .unwrap_or_default();
            ui.global::<EditorState>()
                .set_tag_suggestions(strings(&suggestions));
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_tag_add(move |text| {
            editor_event(&inner, EditorEvent::AddTag(&text));
            if let Some(ui) = weak.upgrade() {
                let es = ui.global::<EditorState>();
                es.set_tag_input(SharedString::new());
                es.set_tag_suggestions(strings(&[]));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_tag_remove(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::RemoveTag(at));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_tag_suggested(move |at| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let es = ui.global::<EditorState>();
            let typed = es.get_tag_input();
            let tag = usize::try_from(at).ok().and_then(|at| {
                with_editor(&inner, |_, editor| {
                    editor::tag_suggestions(editor, &typed).get(at).cloned()
                })
                .flatten()
            });
            if let Some(tag) = tag {
                editor_event(&inner, EditorEvent::AddSuggestedTag(&tag));
            }
            es.set_tag_input(SharedString::new());
            es.set_tag_suggestions(strings(&[]));
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_expiry_changed(move |enabled, year, month, day, hour, minute| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let es = ui.global::<EditorState>();
            // turned on for an entry that did not expire: the boxes start from a date of their own
            let had_none =
                with_editor(&inner, |_, editor| editor.expiry.is_none()).unwrap_or(false);
            let typed = [year, month, day, hour, minute];
            let parts = if enabled && had_none {
                editor::default_expiry()
            } else {
                editor::expiry_parts(editor::expiry_from_parts(typed))
            };
            if enabled && parts != typed {
                es.set_exp_year(parts[0]);
                es.set_exp_month(parts[1]);
                es.set_exp_day(parts[2]);
                es.set_exp_hour(parts[3]);
                es.set_exp_minute(parts[4]);
            }
            editor_event(&inner, EditorEvent::Expiry { enabled, parts });
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_icon_picked(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::PickIcon(at));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_icon_add(move || editor_event(&inner, EditorEvent::AddCustomIcon));
    }
    {
        let inner = Rc::clone(inner);
        es.on_icon_delete(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::DeleteCustomIcon(at));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_picker_move(move |text, cursor| {
            let Some(input) = nav::parse_key(&text, false, false, false) else {
                return -1;
            };
            let custom = inner
                .core
                .borrow()
                .state()
                .map_or(0, |state| state.icons.icons.len());
            usize::try_from(cursor)
                .ok()
                .and_then(|cursor| editor::picker_move(input.key, cursor, custom))
                .and_then(|moved| i32::try_from(moved).ok())
                .unwrap_or(-1)
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_field_add(move |name, protected| {
            editor_event(
                &inner,
                EditorEvent::AddField {
                    name: &name,
                    protected,
                },
            );
            if !name.trim().is_empty()
                && let Some(ui) = weak.upgrade()
            {
                ui.global::<EditorState>()
                    .set_new_field_name(SharedString::new());
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_rename(move |at, name| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::RenameField(at, &name));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_value(move |at, value| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::FieldValue(at, &value));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_secret(move |at, value| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::FieldSecret(at, &value));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_protect(move |at, protected| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::FieldProtected(at, protected));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_toggle(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::ToggleField(at));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_url_add(move || editor_event(&inner, EditorEvent::AddOtherUrl));
    }
    {
        let inner = Rc::clone(inner);
        es.on_url_value(move |at, text| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::OtherUrl(at, &text));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_url_remove(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::RemoveOtherUrl(at));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_field_remove(move |at| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::RemoveField(at));
            }
        });
    }
    connect_attachments_and_history(ui, inner);
    connect_generator(ui, inner);
    {
        let inner = Rc::clone(inner);
        es.on_save(move || editor_event(&inner, EditorEvent::Save));
    }
    {
        let inner = Rc::clone(inner);
        es.on_cancel(move || editor_event(&inner, EditorEvent::Cancel));
    }
}

/// Connects the attachments and the history of the editor to the app.
fn connect_attachments_and_history(ui: &WindowUi, inner: &Rc<Inner>) {
    let es = ui.global::<EditorState>();
    // a callback that takes a position of a row and sends the event for it
    macro_rules! at {
        ($on:ident, $event:expr) => {{
            let inner = Rc::clone(inner);
            es.$on(move |at| {
                if let Ok(at) = usize::try_from(at) {
                    editor_event(&inner, $event(at));
                }
            });
        }};
    }
    {
        let inner = Rc::clone(inner);
        es.on_attachment_add(move || editor_event(&inner, EditorEvent::AddAttachment));
    }
    at!(on_attachment_save, EditorEvent::SaveAttachment);
    at!(on_attachment_replace, EditorEvent::ReplaceAttachment);
    at!(on_attachment_remove, EditorEvent::RemoveAttachment);
    {
        let inner = Rc::clone(inner);
        es.on_attachment_rename(move |at, name| {
            if let Ok(at) = usize::try_from(at) {
                editor_event(&inner, EditorEvent::RenameAttachment(at, &name));
            }
        });
    }
    at!(on_version_view, EditorEvent::ViewVersion);
    at!(on_version_restore, EditorEvent::RestoreVersion);
    at!(on_version_delete, EditorEvent::DeleteVersion);
    {
        let inner = Rc::clone(inner);
        es.on_history_clear(move || editor_event(&inner, EditorEvent::ClearHistory));
    }
}

/// Connects the password generator of the editor to the app.
fn connect_generator(ui: &WindowUi, inner: &Rc<Inner>) {
    let es = ui.global::<EditorState>();
    {
        let inner = Rc::clone(inner);
        es.on_gen_toggle(move || editor_event(&inner, EditorEvent::GeneratorToggle));
    }
    {
        let inner = Rc::clone(inner);
        es.on_gen_close(move || editor_event(&inner, EditorEvent::GeneratorClose));
    }
    {
        let inner = Rc::clone(inner);
        es.on_gen_length_edited(move |length| {
            editor_event(&inner, EditorEvent::GeneratorLength(length));
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_gen_option(move |code, on| {
            if let Some(option) = editor::GeneratorOption::from_code(code) {
                editor_event(&inner, EditorEvent::GeneratorOption(option, on));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_gen_regenerate(move || editor_event(&inner, EditorEvent::GeneratorRegenerate));
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        es.on_gen_use(move || {
            let proposed = with_editor(&inner, |_, editor| {
                editor
                    .generator
                    .as_ref()
                    .is_some_and(|panel| panel.has_preview)
            })
            .unwrap_or(false);
            editor_event(&inner, EditorEvent::GeneratorUse);
            // the password box held what was typed or shown before: the entry has a new password
            if proposed && let Some(ui) = weak.upgrade() {
                ui.global::<EditorState>().set_password(SharedString::new());
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        es.on_gen_toggle_preview(move || {
            editor_event(&inner, EditorEvent::GeneratorTogglePreview);
        });
    }
}

/// Connects the unlock screen and the "new database" form to the app.
fn connect_unlock(ui: &WindowUi, inner: &Rc<Inner>) {
    fn send(inner: &Inner, event: UnlockEvent<'_>) {
        inner.actions.send(unlock::action(event));
    }
    macro_rules! forward {
        ($on:ident, ($($arg:ident),*) => $event:expr) => {{
            let inner = Rc::clone(inner);
            ui.$on(move |$($arg),*| send(&inner, $event));
        }};
    }
    forward!(on_unlock_path_edited, (text) => UnlockEvent::PathEdited(&text));
    forward!(on_unlock_key_file_edited, (text) => UnlockEvent::KeyFileEdited(&text));
    forward!(on_unlock_browse_database, () => UnlockEvent::BrowseDatabase);
    forward!(on_unlock_browse_key_file, () => UnlockEvent::BrowseKeyFile);
    forward!(on_unlock_clear_key_file, () => UnlockEvent::ClearKeyFile);
    forward!(on_unlock_submit, (password) => UnlockEvent::Submit(&password));
    forward!(on_unlock_with_system, () => UnlockEvent::UnlockWithSystem);
    forward!(on_start_create, () => UnlockEvent::StartCreate);
    forward!(on_create_path_edited, (text) => UnlockEvent::CreatePathEdited(&text));
    forward!(on_create_browse_path, () => UnlockEvent::CreateBrowsePath);
    forward!(on_create_browse_key_file, () => UnlockEvent::CreateBrowseKeyFile);
    forward!(on_create_submit, (password, confirmation) => UnlockEvent::CreateSubmit(
        &password,
        &confirmation
    ));
    forward!(on_create_cancel, () => UnlockEvent::CreateCancel);
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_create_key_kind_changed(move |kind| {
            if let Some(ui) = weak.upgrade() {
                let path = ui.get_create_key_path();
                send(&inner, UnlockEvent::CreateKeyKind(kind, &path));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        let weak = ui.as_weak();
        ui.on_create_key_path_edited(move |text| {
            if let Some(ui) = weak.upgrade() {
                let kind = ui.get_create_key_kind();
                send(&inner, UnlockEvent::CreateKeyPathEdited(kind, &text));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_create_crypto_edited(move |data| {
            let limits = inner
                .core
                .borrow()
                .state()
                .and_then(|state| state.unlock.as_deref())
                .and_then(|screen| screen.create.as_deref())
                .map(|form| form.crypto_limits);
            if let Some(limits) = limits {
                inner
                    .actions
                    .send(unlock::crypto_action(&crypto_view(&data), &limits));
            }
        });
    }
    {
        let inner = Rc::clone(inner);
        ui.on_field_focus(move |code, focused| {
            let Some(field) = Field::from_code(code) else {
                return;
            };
            if focused {
                inner.typing_in.set(Some(field));
            } else if inner.typing_in.get() == Some(field) {
                inner.typing_in.set(None);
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
}

/// Hides a window that is about to be dropped, and first tells Slint that it is no longer active.
///
/// Slint keeps which modifiers are held in one place for all the windows, and forgets them when a
/// window stops being active. A window dropped at once never gets that far: the `⌘` of the `⌘1`
/// that closed the popup would stay held for good, and every later text box would take what is
/// typed for a shortcut and ignore it.
fn put_away<C: ComponentHandle>(ui: &C) {
    ui.window()
        .dispatch_event(slint::platform::WindowEvent::WindowActiveChanged(false));
    let _ = ui.hide();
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
            let Some(handle) = native_handle(window) else {
                return false;
            };
            shared.window.store(handle, Ordering::Release);
            true
        })
        .unwrap_or(false);
    drop(ui);
    if !done && attempt < 100 {
        slint::Timer::single_shot(Duration::from_millis(10), move || {
            try_finish(weak, icon, shared, attempt + 1);
        });
    }
}

/// The window as the plain number the services of the system take: the `HWND` on Windows, the
/// number of the window on macOS (see [`appkit::window_number`]). `None` when there is none yet.
fn native_handle(window: &slint::winit_030::winit::window::Window) -> Option<isize> {
    match window.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get()),
        #[cfg(target_os = "macos")]
        RawWindowHandle::AppKit(handle) => appkit::window_number(handle.ns_view),
        _ => None,
    }
}

/// Once the native window is there (as in [`try_finish`]), gives a window the user has sized or
/// moved its place (D147, D148): the remembered one, reduced or moved when the screens cannot show
/// it, then maximized if it was. From then on a new size or position is the user's. Without a
/// remembered place the window stays as it opened.
fn place_window(
    weak: slint::Weak<WindowUi>,
    size: Rc<SizeWatch>,
    saved: Option<WindowGeometry>,
    attempt: u32,
) {
    let Some(ui) = weak.upgrade() else {
        return;
    };
    let measured = ui.window().with_winit_window(|window| {
        let scale = window.scale_factor();
        let inner = window.inner_size().to_logical::<f64>(scale);
        let at = window.outer_position().unwrap_or_default();
        let opened = ((inner.width, inner.height), window_position(at, scale));
        let (Some(saved), Some(monitor)) = (saved, window.current_monitor()) else {
            return opened;
        };
        let unit = placement::unit(System::CURRENT, scale);
        let outer = window.outer_size().to_logical::<f64>(scale);
        let wanted = (f64::from(saved.width), f64::from(saved.height));
        let corner = saved.position.unwrap_or(opened.1);
        let screens: Vec<Area> = window
            .available_monitors()
            .map(|monitor| screen_area(&monitor).divided(unit))
            .collect();
        let to = placement::place(
            Area {
                x: f64::from(corner.x) / unit,
                y: f64::from(corner.y) / unit,
                width: wanted.0 + outer.width - inner.width,
                height: wanted.1 + outer.height - inner.height,
            },
            wanted,
            saved.position.is_some(),
            screen_area(&monitor).divided(unit),
            &screens,
            screen_edges(&monitor),
        );
        let position = WindowPosition {
            x: placement::pixel(to.x * unit),
            y: placement::pixel(to.y * unit),
        };
        if position != opened.1 {
            window.set_outer_position(native_position(position));
        }
        if (to.width - inner.width).abs() > 1.0 || (to.height - inner.height).abs() > 1.0 {
            let _ = window.request_inner_size(LogicalSize::new(to.width, to.height));
        }
        ((to.width, to.height), position)
    });
    if let Some((opened, position)) = measured {
        size.placement.borrow_mut().opened(opened, position);
        if saved.is_some_and(|saved| saved.maximized) {
            ui.window().set_maximized(true);
        }
    } else if attempt < 100 {
        drop(ui);
        slint::Timer::single_shot(Duration::from_millis(10), move || {
            place_window(weak, size, saved, attempt + 1);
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

/// Forces the whole window to be painted again (D128/860). After a minimise and a restore the
/// software renderer can paint only the part that changed, because a render that happened while
/// the window was minimised used up its full repaint. Changing `repaint-token` makes the full-size
/// layer at the bottom of the window dirty. Done at once and again a moment later, so that one of
/// the two comes after the window is on screen again.
fn force_full_repaint(ui: &slint::Weak<WindowUi>) {
    fn bump(ui: &slint::Weak<WindowUi>) {
        if let Some(ui) = ui.upgrade() {
            ui.set_repaint_token(ui.get_repaint_token().wrapping_add(1));
        }
    }
    bump(ui);
    let ui = ui.clone();
    slint::Timer::single_shot(Duration::from_millis(100), move || bump(&ui));
}

/// Watches the native events the markup does not expose: the window being minimised, the user
/// being active, and the window coming back to the front. What each means for the app is decided
/// in `signals.rs`.
fn watch_window_events(ui: &WindowUi, inner: &Rc<Inner>, size: &Rc<SizeWatch>) {
    let inner = Rc::clone(inner);
    let watch = Rc::clone(size);
    let signals = RefCell::new(Signals::default());
    let modifiers = Cell::new(Modifiers::default());
    let weak = ui.as_weak();
    ui.window().on_winit_window_event(move |window, event| {
        if let WindowEvent::ModifiersChanged(held) = event {
            // physical keys on every system (see `keys.rs`)
            let held = held.state();
            modifiers.set(Modifiers {
                ctrl: held.control_key(),
                alt: held.alt_key(),
                shift: held.shift_key(),
                logo: held.super_key(),
            });
        }
        // before Slint hands the same key to the markup
        if let WindowEvent::KeyboardInput { event: key, .. } = event {
            let bare = bare_key(key);
            inner.bare_key.set(bare);
            if key.state.is_pressed() && minimizes(System::CURRENT, bare, modifiers.get()) {
                // the same path as the yellow button
                window.with_winit_window(|window| window.set_minimized(true));
                return EventResult::PreventDefault;
            }
        }
        let action = match event {
            WindowEvent::Resized(size) => {
                watch.changed(window);
                let (action, restored) = signals.borrow_mut().resized_from(size.width, size.height);
                if restored {
                    force_full_repaint(&weak);
                }
                if action.is_some() {
                    // minimised: the app may release the window
                    watch.flush();
                }
                action
            }
            WindowEvent::Moved(_) => {
                watch.changed(window);
                None
            }
            WindowEvent::Focused(focused) => signals.borrow().focus_changed(*focused),
            // a key, a click, a scroll or a move of the mouse is activity and nothing else
            WindowEvent::KeyboardInput { .. }
            | WindowEvent::MouseInput { .. }
            | WindowEvent::MouseWheel { .. }
            | WindowEvent::CursorMoved { .. } => signals.borrow_mut().active(Instant::now()),
            _ => None,
        };
        if let Some(action) = action {
            inner.actions.send(action);
        }
        EventResult::Propagate
    });
}

/// The character written on the key, when the modifiers held may have made another of it: on macOS
/// `⌥K` is the character `˚`, and with `⌥` alone that is all Slint says of the key.
#[cfg(target_os = "macos")]
fn bare_key(key: &slint::winit_030::winit::event::KeyEvent) -> Option<char> {
    use slint::winit_030::winit::keyboard::Key;
    use slint::winit_030::winit::platform::modifier_supplement::KeyEventExtModifierSupplement;

    let Key::Character(text) = key.key_without_modifiers() else {
        return None;
    };
    let mut characters = text.chars();
    match (characters.next(), characters.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    }
}

/// On Windows what Slint says of the key is enough.
#[cfg(not(target_os = "macos"))]
fn bare_key(_key: &slint::winit_030::winit::event::KeyEvent) -> Option<char> {
    None
}

#[cfg(test)]
mod tests {
    use aegis_ui_api::{CustomIcon, EntryRow, Revision, RowOrder, RowTable, RowText};

    use super::*;

    struct NoopActions;

    impl ActionSink for NoopActions {
        fn send(&self, _action: Action) {}
    }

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

    fn png_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend(u32::try_from(data.len()).expect("small").to_be_bytes());
        let mut body = Vec::with_capacity(4 + data.len());
        body.extend_from_slice(kind);
        body.extend_from_slice(data);
        out.extend_from_slice(&body);
        out.extend(crc32(&body).to_be_bytes());
    }

    /// Minimal valid `width` × `height` RGBA PNG using an uncompressed zlib block.
    fn solid_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
        let mut row = vec![0u8];
        for _ in 0..width {
            row.extend_from_slice(&rgba);
        }
        let mut raw = Vec::with_capacity(row.len() * height as usize);
        for _ in 0..height {
            raw.extend_from_slice(&row);
        }
        let mut zlib = vec![0x78, 0x01];
        let blocks: Vec<&[u8]> = raw.chunks(65_535).collect();
        for (at, block) in blocks.iter().enumerate() {
            zlib.push(u8::from(at + 1 == blocks.len()));
            let len = u16::try_from(block.len()).expect("block");
            zlib.extend(len.to_le_bytes());
            zlib.extend((!len).to_le_bytes());
            zlib.extend_from_slice(block);
        }
        zlib.extend(adler32(&raw).to_be_bytes());
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend(width.to_be_bytes());
        ihdr.extend(height.to_be_bytes());
        ihdr.extend([8, 6, 0, 0, 0]);
        let mut png = PNG_SIGNATURE.to_vec();
        png_chunk(&mut png, b"IHDR", &ihdr);
        png_chunk(&mut png, b"IDAT", &zlib);
        png_chunk(&mut png, b"IEND", &[]);
        png
    }

    /// Builds just the PNG signature + `IHDR` header for arbitrary `(width, height)`.
    fn png_header_only(width: u32, height: u32) -> Vec<u8> {
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend(width.to_be_bytes());
        ihdr.extend(height.to_be_bytes());
        ihdr.extend([8, 6, 0, 0, 0]);
        let mut png = PNG_SIGNATURE.to_vec();
        png_chunk(&mut png, b"IHDR", &ihdr);
        png
    }

    fn custom_icon(n: u8, png: Vec<u8>) -> CustomIcon {
        CustomIcon {
            id: CustomIconId::from_bytes([n; 16]),
            png: Arc::from(png),
        }
    }

    fn entry_row(n: u8) -> EntryRow {
        EntryRow {
            id: EntryId::from_bytes([n; 16]),
            text: RowText::new(&format!("Entry {n}"), "user", "https://example.test"),
            group_path: Arc::from("Vault"),
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
            icon: None,
            expired: false,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: false,
        }
    }

    fn row_view(revision: u64, count: u8, indices: &[u32]) -> RowView {
        let rev = Revision::new(revision);
        RowView {
            table: RowTable {
                revision: rev,
                rows: (0..count).map(entry_row).collect(),
            },
            order: RowOrder {
                table: rev,
                indices: Arc::from(indices),
            },
        }
    }

    #[test]
    fn images_index_lookup_and_tray_clear() {
        let icon1 = custom_icon(1, solid_png(4, 4, [255, 0, 0, 255]));
        let icon2 = custom_icon(2, solid_png(6, 4, [0, 255, 0, 255]));
        let id1 = icon1.id;
        let id2 = icon2.id;
        let missing = CustomIconId::from_bytes([99; 16]);
        let table = IconTable {
            icons: Arc::from([icon1, icon2]),
        };

        let mut images = Images::default();
        assert!(images.set_table(table.clone()));
        assert_eq!(images.len(), 2);
        assert_eq!(images.index.get(&id1), Some(&0));
        assert_eq!(images.index.get(&id2), Some(&1));
        assert!(images.decoded.is_empty());

        // Setting the exact same table again is a no-op and preserves decoded images.
        let img2 = images.image(id2);
        assert_eq!((img2.size().width, img2.size().height), (6, 4));
        assert_eq!(images.decoded.len(), 1);
        assert!(!images.set_table(table.clone()));
        assert_eq!(images.decoded.len(), 1);

        // Missing icon caches `None` and returns an empty image.
        let empty = images.image(missing);
        assert_eq!((empty.size().width, empty.size().height), (0, 0));
        assert_eq!(images.decoded.get(&missing), Some(&None));

        // UI-01: going to tray clears table, index and decoded bitmaps and shrinks capacity.
        let mut frontend = SlintFrontend::new(Arc::new(NoopActions), Shared::new(), None);
        {
            let mut slot = frontend.inner.images.borrow_mut();
            assert!(slot.set_table(table.clone()));
            let _ = slot.image(id1);
            assert_eq!(slot.len(), 2);
            assert_eq!(slot.decoded.len(), 1);
        }
        frontend.apply(UiUpdate::Release);
        {
            let slot = frontend.inner.images.borrow();
            assert_eq!(slot.len(), 0);
            assert!(slot.index.is_empty());
            assert_eq!(slot.index.capacity(), 0);
            assert!(slot.decoded.is_empty());
            assert_eq!(slot.decoded.capacity(), 0);
        }

        // Repopulating after returning from tray works cleanly.
        {
            let mut slot = frontend.inner.images.borrow_mut();
            assert!(slot.set_table(table));
            let restored = slot.image(id1);
            assert_eq!((restored.size().width, restored.size().height), (4, 4));
        }
    }

    #[test]
    fn custom_images_model_is_lazy_and_empty_when_picker_closed() {
        let icon1 = custom_icon(1, solid_png(4, 4, [10, 20, 30, 255]));
        let icon2 = custom_icon(2, solid_png(8, 8, [40, 50, 60, 255]));
        let icon3 = custom_icon(3, solid_png(2, 2, [70, 80, 90, 255]));
        let id2 = icon2.id;
        let table = IconTable {
            icons: Arc::from([icon1, icon2, icon3]),
        };

        let images = Rc::new(RefCell::new(Images::default()));
        images.borrow_mut().set_table(table);
        let model = CustomImagesModel::new(Rc::clone(&images));

        // While picker is closed: model reports 0 rows and never decodes any PNG.
        assert_eq!(model.row_count(), 0);
        assert!(model.row_data(0).is_none());
        assert!(images.borrow().decoded.is_empty());
        model.refresh();
        assert_eq!(model.resets.get(), 0);

        // Opening the picker exposes the row count without eagerly decoding any PNG.
        model.set_picker_open(true);
        assert_eq!(model.resets.get(), 1);
        assert_eq!(model.row_count(), 3);
        assert!(images.borrow().decoded.is_empty());

        // Querying row 1 decodes ONLY row 1.
        let img = model.row_data(1).expect("row 1");
        assert_eq!((img.size().width, img.size().height), (8, 8));
        assert_eq!(images.borrow().decoded.len(), 1);
        assert!(images.borrow().decoded.contains_key(&id2));

        // Refresh while open notifies listeners; closing hides rows again.
        model.refresh();
        assert_eq!(model.resets.get(), 2);
        model.set_picker_open(false);
        assert_eq!(model.resets.get(), 3);
        assert_eq!(model.row_count(), 0);
        assert!(model.row_data(1).is_none());
    }

    #[test]
    fn png_dimension_cap_rejects_oversized_headers_without_mutating_bytes() {
        let normal = solid_png(16, 16, [1, 2, 3, 255]);
        let huge = png_header_only(4096, 4096);
        let too_wide = png_header_only(2049, 16);
        let too_tall = png_header_only(16, 2049);
        let over_pixels = png_header_only(2048, 2048);
        let zero_dim = png_header_only(0, 32);
        let max_square_ok = png_header_only(1024, 1024);
        let max_rect_ok = png_header_only(2048, 976);

        assert_eq!(png_dimensions(&normal), Some((16, 16)));
        assert!(png_dimensions_allowed(&normal));
        assert!(png_dimensions_allowed(&max_square_ok));
        assert!(png_dimensions_allowed(&max_rect_ok));

        assert_eq!(png_dimensions(&huge), Some((4096, 4096)));
        assert!(!png_dimensions_allowed(&huge));
        assert!(!png_dimensions_allowed(&too_wide));
        assert!(!png_dimensions_allowed(&too_tall));
        assert!(!png_dimensions_allowed(&over_pixels));
        assert!(!png_dimensions_allowed(&zero_dim));
        assert!(!png_dimensions_allowed(b"not a png at all"));
        assert!(!png_dimensions_allowed(&huge[..16]));

        let normal_icon = custom_icon(1, normal);
        let huge_icon = custom_icon(2, huge.clone());
        let normal_id = normal_icon.id;
        let huge_id = huge_icon.id;

        let mut images = Images::default();
        images.set_table(IconTable {
            icons: Arc::from([normal_icon, huge_icon]),
        });

        let ok = images.image(normal_id);
        assert_eq!((ok.size().width, ok.size().height), (16, 16));

        // 4096x4096 is rejected before Slint's decoder runs and cached as `None`.
        let rejected = images.image(huge_id);
        assert_eq!((rejected.size().width, rejected.size().height), (0, 0));
        assert_eq!(images.decoded.get(&huge_id), Some(&None));
        // D87/298: stored PNG bytes remain untouched.
        assert_eq!(&*images.table.icons[1].png, huge.as_slice());
    }

    #[test]
    fn entry_model_replace_skips_reset_when_unchanged() {
        let images = Rc::new(RefCell::new(Images::default()));
        let model = EntryModel::new(images);

        // Initial state is (None, false): replacing with the same does not reset.
        assert!(!model.replace(None, false));
        assert_eq!(model.resets.get(), 0);

        let view = row_view(1, 3, &[0, 1, 2]);
        assert!(model.replace(Some(view.clone()), false));
        assert_eq!(model.resets.get(), 1);

        // Identical (searching, table.revision, table.rows Arc, order.indices Arc): no reset.
        assert!(!model.replace(Some(view.clone()), false));
        assert_eq!(model.resets.get(), 1);

        // Changing `searching` triggers a reset.
        assert!(model.replace(Some(view.clone()), true));
        assert_eq!(model.resets.get(), 2);
        assert!(!model.replace(Some(view.clone()), true));
        assert_eq!(model.resets.get(), 2);

        // A new `order.indices` Arc triggers a reset.
        let mut new_order = view.clone();
        new_order.order.indices = Arc::from([0u32, 1, 2]);
        assert!(model.replace(Some(new_order.clone()), true));
        assert_eq!(model.resets.get(), 3);

        // A new `table.revision` (even reusing the `indices` Arc) triggers a reset.
        let mut new_rev = new_order.clone();
        new_rev.table.revision = Revision::new(2);
        new_rev.order.table = Revision::new(2);
        assert!(model.replace(Some(new_rev.clone()), true));
        assert_eq!(model.resets.get(), 4);

        // A distinct `table.rows` Arc with the same revision also triggers a reset.
        let mut new_table_arc = new_rev.clone();
        new_table_arc.table.rows = (0..3).map(entry_row).collect();
        assert!(model.replace(Some(new_table_arc), true));
        assert_eq!(model.resets.get(), 5);

        // Clearing to None triggers a reset.
        assert!(model.replace(None, true));
        assert_eq!(model.resets.get(), 6);
    }
}
