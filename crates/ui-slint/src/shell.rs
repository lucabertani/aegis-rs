//! The part that touches Slint: the real window, driven by [`Core`](crate::model::Core).
//!
//! Everything here runs on the GUI thread (the one that called [`Gui::run`](crate::Gui::run)).
//! Slint components are not `Send`, so the frontend lives in a thread-local; other threads only
//! reach it through the queue of [`Shared`], drained by `invoke_from_event_loop`.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aegis_ui_api::{Action, ActionSink, AppAction, Frontend, Surface, UiUpdate, UpdateSink};
use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle};

use crate::WindowIcon;
use crate::icons;
use crate::model::{Core, Outcome, View};

#[allow(missing_docs)]
mod generated {
    slint::include_modules!();
}
use generated::{MainWindow as WindowUi, Skin};

/// How often at most the GUI tells the app that the user is active (the contract says about
/// once a second).
const ACTIVITY_INTERVAL: Duration = Duration::from_secs(1);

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

/// The window of this GUI and what it needs to answer the app.
struct WindowState {
    ui: WindowUi,
    /// What the window shows now.
    shown: View,
    /// The surface a close request refers to.
    surface: Rc<Cell<Surface>>,
}

/// The Slint [`Frontend`]: draws what [`Core`] says and forwards what the user does.
pub(crate) struct SlintFrontend {
    core: Core,
    window: Option<WindowState>,
    actions: Arc<dyn ActionSink>,
    shared: Arc<Shared>,
    /// The window icon (the shield); the image is made when a window is built.
    icon: Option<WindowIcon>,
}

impl SlintFrontend {
    fn new(actions: Arc<dyn ActionSink>, shared: Arc<Shared>, icon: Option<WindowIcon>) -> Self {
        Self {
            core: Core::new(),
            window: None,
            actions,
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
        {
            let actions = Arc::clone(&self.actions);
            let surface = Rc::clone(&surface);
            ui.window().on_close_requested(move || {
                actions.send(Action::App(AppAction::CloseRequested(surface.get())));
                // the app decides: go to the tray (a release destroys the window) or quit
                CloseRequestResponse::KeepWindowShown
            });
        }
        {
            let actions = Arc::clone(&self.actions);
            let minimized = Cell::new(false);
            let last_activity: Cell<Option<Instant>> = Cell::new(None);
            ui.window().on_winit_window_event(move |_, event| {
                match event {
                    // a minimised window is reported with an empty size
                    WindowEvent::Resized(size) => {
                        if size.width == 0 || size.height == 0 {
                            if !minimized.replace(true) {
                                actions.send(Action::App(AppAction::MinimizeRequested));
                            }
                        } else {
                            minimized.set(false);
                        }
                    }
                    WindowEvent::KeyboardInput { .. }
                    | WindowEvent::MouseInput { .. }
                    | WindowEvent::MouseWheel { .. }
                    | WindowEvent::CursorMoved { .. } => {
                        let now = Instant::now();
                        let due = last_activity
                            .get()
                            .is_none_or(|last| now.duration_since(last) >= ACTIVITY_INTERVAL);
                        if due {
                            last_activity.set(Some(now));
                            actions.send(Action::App(AppAction::Activity));
                        }
                    }
                    _ => {}
                }
                EventResult::Propagate
            });
        }
        if ui.show().is_err() {
            return;
        }
        finish_native_window(&ui, self.icon.clone(), Arc::clone(&self.shared));
        self.window = Some(WindowState {
            ui,
            shown: view,
            surface,
        });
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
        let outcome = self.core.apply(update);
        self.sync(outcome);
    }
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
