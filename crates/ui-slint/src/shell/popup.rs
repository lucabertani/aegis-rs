//! The quick-search popup window (step 4.7): the part that touches Slint.
//!
//! The popup is a window of its own, without a frame, always on top, not in the taskbar. It exists
//! only while the app's state has a popup: it is built when the state opens one and dropped (hidden
//! and destroyed) when the state closes it or the GUI is released, so it leaves no memory behind
//! (V2). What the keys do is in `quick.rs`, in plain Rust; this file reads them from the native
//! window events and carries the result out.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use aegis_ui_api::{Action, ActionSink, QuickSearch, QuickSearchAction, Snapshot, TextKey};
use slint::winit_030::winit::dpi::PhysicalPosition;
use slint::winit_030::winit::event::{ElementState, WindowEvent};
use slint::winit_030::winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, VecModel};

use super::generated::{QuickHintData, QuickLabels, QuickPopup, Skin};
use super::{EntryModel, SlintFrontend, label};
use crate::quick::{self, KeyInput, KeyResult, PopupChange, PopupKey};

/// A moment in the life of the popup window that [`Gui::set_popup_probe`](crate::Gui) reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopupStage {
    /// The window was built and asked to be shown.
    Built,
    /// The first frame of the window was drawn.
    FirstFrame,
}

/// The function that receives the stages of the popup, with the time they happened.
pub(crate) type Probe = Arc<dyn Fn(PopupStage, Instant) + Send + Sync>;

/// Where the probe is kept; shared with the threads that set it.
#[derive(Default)]
pub(crate) struct ProbeSlot(Mutex<Option<Probe>>);

impl std::fmt::Debug for ProbeSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProbeSlot")
    }
}

impl ProbeSlot {
    pub(crate) fn set(&self, probe: Probe) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(probe);
    }

    fn get(&self) -> Option<Probe> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// The popup window and what it needs between updates.
pub(crate) struct PopupWindow {
    ui: QuickPopup,
    rows: Rc<EntryModel>,
    /// The query the results answer, to tell new results from a refresh.
    query: RefCell<String>,
    token: Cell<i32>,
    /// False once the window is going away: its last focus loss is not the user's.
    alive: Rc<Cell<bool>>,
    keyboard: BorrowedKeyboard,
}

impl Drop for PopupWindow {
    fn drop(&mut self) {
        self.alive.set(false);
        self.keyboard.give_back(&self.ui);
        super::put_away(&self.ui);
    }
}

/// The keyboard a window of Aegis takes from the program in use, to be given back when the window
/// closes. Windows does it by itself; macOS does not (see `appkit.rs`).
pub(super) struct BorrowedKeyboard {
    #[cfg(target_os = "macos")]
    from: Option<super::appkit::PreviousApp>,
    /// Held as long as the window, which must be seen over the program in use.
    #[cfg(target_os = "macos")]
    _off_the_dock: Option<super::appkit::OffTheDock>,
}

impl BorrowedKeyboard {
    /// Remembers who has the keyboard: to be called before the window is made, and to be dropped
    /// after it is hidden.
    #[cfg(target_os = "macos")]
    pub(super) fn remember() -> Self {
        let from = super::appkit::PreviousApp::in_front();
        let off_the_dock = from
            .as_ref()
            .and_then(|_| super::appkit::OffTheDock::if_needed());
        Self {
            from,
            _off_the_dock: off_the_dock,
        }
    }

    /// Nothing to remember.
    #[cfg(not(target_os = "macos"))]
    pub(super) fn remember() -> Self {
        Self {}
    }

    /// Gives the keyboard back, if the window still has it: when the user went elsewhere in the
    /// meantime (which closes the popup) it stays there. To be called before the window is hidden.
    pub(super) fn give_back<C: ComponentHandle>(&self, ui: &C) {
        #[cfg(target_os = "macos")]
        if let Some(previous) = &self.from
            && ui
                .window()
                .with_winit_window(|window| window.has_focus())
                .unwrap_or(false)
        {
            previous.give_keyboard_back();
        }
        #[cfg(not(target_os = "macos"))]
        let _ = ui;
    }
}

impl SlintFrontend {
    /// Brings the popup window in line with the state, after an update that [`PopupChange`] says
    /// touches it.
    pub(super) fn sync_popup(&mut self, change: PopupChange, parent_icons_changed: bool) {
        if !change.any() && !parent_icons_changed {
            return;
        }
        let opened = {
            let core = self.inner.core.borrow();
            core.state()
                .filter(|state| state.quick_search.is_some())
                .is_some()
        };
        if !opened {
            // closed by the app, or the GUI was released
            self.popup = None;
            return;
        }
        if self.popup.is_none() {
            self.build_popup();
        } else {
            self.fill_popup(change.full, parent_icons_changed);
        }
        if change.raise
            && let Some(popup) = &self.popup
        {
            raise_popup(&popup.ui);
        }
    }

    fn build_popup(&mut self) {
        let built_at = Instant::now();
        let keyboard = BorrowedKeyboard::remember();
        let Ok(ui) = QuickPopup::new() else {
            // nothing to draw into; the next update tries again
            return;
        };
        super::set_fonts(&ui.global::<Skin>());
        let rows = Rc::new(EntryModel::new(Rc::clone(&self.inner.images)));
        ui.set_rows(ModelRc::from(Rc::clone(&rows) as Rc<dyn Model<Data = _>>));
        ui.set_hints(ModelRc::new(VecModel::<QuickHintData>::default()));
        if let Some(quick) = self
            .inner
            .core
            .borrow()
            .state()
            .and_then(|s| s.quick_search.as_deref())
        {
            ui.set_query(quick.query.as_str().into());
        }
        let alive = Rc::new(Cell::new(true));
        connect(&ui, &self.inner, &alive, self.shared.popup_probe.get());
        self.popup = Some(PopupWindow {
            ui,
            rows,
            query: RefCell::new(String::new()),
            token: Cell::new(0),
            alive,
            keyboard,
        });
        self.fill_popup(true, false);
        let Some(popup) = &self.popup else {
            return;
        };
        if popup.ui.show().is_err() {
            self.popup = None;
            return;
        }
        finish_native_window(popup.ui.as_weak(), 0);
        if let Some(probe) = self.shared.popup_probe.get() {
            probe(PopupStage::Built, built_at);
        }
    }

    /// Copies the state into the window; `full` also the parts that change rarely (texts, theme,
    /// shortcuts, the target window).
    fn fill_popup(&self, full: bool, parent_icons_changed: bool) {
        let core = self.inner.core.borrow();
        let Some((state, quick)) = core
            .state()
            .and_then(|state| state.quick_search.as_deref().map(|quick| (state, quick)))
        else {
            return;
        };
        let Some(popup) = &self.popup else {
            return;
        };
        let ui = &popup.ui;
        let icons_changed = self
            .inner
            .images
            .borrow_mut()
            .set_table(state.icons.clone())
            || parent_icons_changed;
        if full {
            fill_texts(ui, state, quick);
        }
        let replaced = popup.rows.replace(Some(quick.rows.clone()), true);
        if icons_changed && !replaced {
            popup.rows.redraw();
        }
        ui.set_suggested(i32::try_from(quick.suggested).unwrap_or(i32::MAX));
        ui.set_selected(
            quick::selected_position(quick)
                .and_then(|position| i32::try_from(position).ok())
                .unwrap_or(-1),
        );
        // new results for another text: the list goes back to the top
        if *popup.query.borrow() != quick.query {
            popup.query.replace(quick.query.clone());
            popup.token.set(popup.token.get().wrapping_add(1));
            ui.set_scroll_token(popup.token.get());
        }
    }
}

fn fill_texts(ui: &QuickPopup, state: &Snapshot, quick: &QuickSearch) {
    let catalog = &state.catalog;
    ui.global::<Skin>()
        .set_dark(crate::model::is_dark(state.appearance.theme));
    ui.set_t(QuickLabels {
        placeholder: label(catalog, TextKey::QuickPlaceholder),
        suggested: label(catalog, TextKey::QuickSuggested),
        no_results: label(catalog, TextKey::QuickNoResults),
        locked: label(catalog, TextKey::QuickLocked),
    });
    ui.set_hints(ModelRc::new(VecModel::from(
        quick
            .bindings
            .iter()
            .map(|binding| QuickHintData {
                keys: binding.keys_text.as_str().into(),
                label: binding.label.as_str().into(),
            })
            .collect::<Vec<_>>(),
    )));
    ui.set_target(quick.target_window.clone().unwrap_or_default().into());
    ui.set_locked(quick.locked);
}

/// How many times we poll for the native winit window (which Slint creates on the next turn of the
/// event loop after `show()`), at 10 ms intervals after an immediate first retry.
const MAX_NATIVE_ATTEMPTS: u32 = 100;

/// Delay before the next attempt to touch the native window, or `None` once the budget is spent.
fn native_retry_delay(attempt: u32) -> Option<std::time::Duration> {
    if attempt >= MAX_NATIVE_ATTEMPTS {
        return None;
    }
    Some(if attempt == 0 {
        std::time::Duration::ZERO
    } else {
        std::time::Duration::from_millis(10)
    })
}

/// Shows the window and gives it the keyboard.
///
/// Slint's winit backend creates the native window lazily (on the event loop turn after `show()`),
/// so when a `Raise` arrives right after building a fresh popup, `with_winit_window` is still
/// `None`. Like [`finish_native_window`], this retries until the native window exists and is
/// visible, then calls `focus_window()` so Windows moves keyboard focus out of the previously
/// active application even when a foreground lock is held.
pub(super) fn raise_popup<C: ComponentHandle + 'static>(ui: &C) {
    let _ = ui.show();
    try_raise_popup(ui.as_weak(), 0);
}

fn try_raise_popup<C: ComponentHandle + 'static>(weak: slint::Weak<C>, attempt: u32) {
    let Some(ui) = weak.upgrade() else {
        return;
    };
    let done = ui
        .window()
        .with_winit_window(|window| {
            // `focus_window()` ignores a window that is not visible yet.
            if window.is_visible() == Some(false) {
                return false;
            }
            window.set_minimized(false);
            window.focus_window();
            true
        })
        .unwrap_or(false);
    drop(ui);
    if !done && let Some(delay) = native_retry_delay(attempt) {
        slint::Timer::single_shot(delay, move || {
            try_raise_popup(weak, attempt + 1);
        });
    }
}

/// What needs the native window, which winit creates a moment after `show()`: out of the
/// taskbar, on every Space of macOS, centred on its monitor in the upper part. Tries again every
/// 10 ms for a second.
pub(super) fn finish_native_window<C: ComponentHandle + 'static>(
    weak: slint::Weak<C>,
    attempt: u32,
) {
    let Some(ui) = weak.upgrade() else {
        return;
    };
    let done = ui
        .window()
        .with_winit_window(|window| {
            #[cfg(windows)]
            {
                use slint::winit_030::winit::platform::windows::WindowExtWindows;
                window.set_skip_taskbar(true);
            }
            #[cfg(target_os = "macos")]
            {
                use slint::winit_030::winit::raw_window_handle::{
                    HasWindowHandle, RawWindowHandle,
                };
                if let Ok(handle) = window.window_handle()
                    && let RawWindowHandle::AppKit(handle) = handle.as_raw()
                {
                    super::appkit::appear_on_every_space(handle.ns_view);
                }
            }
            if let Some(monitor) = window.current_monitor() {
                let area = monitor.size();
                let origin = monitor.position();
                let size = window.outer_size();
                let x = origin.x
                    + (i32::try_from(area.width).unwrap_or(0)
                        - i32::try_from(size.width).unwrap_or(0))
                        / 2;
                let y = origin.y + i32::try_from(area.height / 5).unwrap_or(0);
                window.set_outer_position(PhysicalPosition::new(x, y));
            }
        })
        .is_some();
    drop(ui);
    if !done && attempt < 100 {
        slint::Timer::single_shot(std::time::Duration::from_millis(10), move || {
            finish_native_window(weak, attempt + 1);
        });
    }
}

/// The key of a native key event, as far as the popup cares.
fn popup_key(code: PhysicalKey) -> Option<PopupKey> {
    let PhysicalKey::Code(code) = code else {
        return None;
    };
    let digit = |c: char| Some(PopupKey::Digit(c));
    match code {
        KeyCode::Digit0 | KeyCode::Numpad0 => digit('0'),
        KeyCode::Digit1 | KeyCode::Numpad1 => digit('1'),
        KeyCode::Digit2 | KeyCode::Numpad2 => digit('2'),
        KeyCode::Digit3 | KeyCode::Numpad3 => digit('3'),
        KeyCode::Digit4 | KeyCode::Numpad4 => digit('4'),
        KeyCode::Digit5 | KeyCode::Numpad5 => digit('5'),
        KeyCode::Digit6 | KeyCode::Numpad6 => digit('6'),
        KeyCode::Digit7 | KeyCode::Numpad7 => digit('7'),
        KeyCode::Digit8 | KeyCode::Numpad8 => digit('8'),
        KeyCode::Digit9 | KeyCode::Numpad9 => digit('9'),
        KeyCode::ArrowUp => Some(PopupKey::Up),
        KeyCode::ArrowDown => Some(PopupKey::Down),
        KeyCode::PageUp => Some(PopupKey::PageUp),
        KeyCode::PageDown => Some(PopupKey::PageDown),
        KeyCode::Escape => Some(PopupKey::Escape),
        KeyCode::Enter | KeyCode::NumpadEnter => Some(PopupKey::Enter),
        _ => None,
    }
}

/// Connects the window to the app: the text typed, a click on a result or on a shortcut, the
/// native keys, the loss of the focus and the close button.
fn connect(
    ui: &QuickPopup,
    inner: &Rc<super::Inner>,
    alive: &Rc<Cell<bool>>,
    probe: Option<Probe>,
) {
    let actions: Arc<dyn ActionSink> = Arc::clone(&inner.actions);
    ui.on_query_edited({
        let actions = Arc::clone(&actions);
        move |text| {
            actions.send(Action::QuickSearch(QuickSearchAction::Query(
                text.to_string(),
            )));
        }
    });
    ui.on_row_clicked({
        let inner = Rc::clone(inner);
        move |index| {
            let id = usize::try_from(index).ok().and_then(|position| {
                let core = inner.core.borrow();
                let quick = core.state()?.quick_search.as_deref()?;
                quick.rows.row(position).map(|row| row.id)
            });
            if let Some(id) = id {
                inner
                    .actions
                    .send(Action::QuickSearch(QuickSearchAction::Select(id)));
            }
        }
    });
    ui.on_hint_clicked({
        let inner = Rc::clone(inner);
        move |index| {
            let command = usize::try_from(index).ok().and_then(|position| {
                let core = inner.core.borrow();
                let quick = core.state()?.quick_search.as_deref()?;
                if quick.locked || quick.selected.is_none() {
                    return None;
                }
                quick.bindings.get(position).map(|binding| binding.command)
            });
            if let Some(command) = command {
                inner
                    .actions
                    .send(Action::QuickSearch(QuickSearchAction::Run(command)));
            }
        }
    });
    ui.window().on_close_requested({
        let actions = Arc::clone(&actions);
        move || {
            actions.send(Action::QuickSearch(QuickSearchAction::Close));
            CloseRequestResponse::KeepWindowShown
        }
    });
    let modifiers = Cell::new(ModifiersState::empty());
    let had_focus = Cell::new(false);
    let first_frame = Cell::new(probe.is_some());
    let alive = Rc::clone(alive);
    let inner = Rc::clone(inner);
    let ui_weak = ui.as_weak();
    ui.window()
        .on_winit_window_event(move |_, event| match event {
            WindowEvent::ModifiersChanged(state) => {
                modifiers.set(state.state());
                EventResult::Propagate
            }
            WindowEvent::KeyboardInput { event: key, .. } if key.state == ElementState::Pressed => {
                let Some(popup_key) = popup_key(key.physical_key) else {
                    return EventResult::Propagate;
                };
                // physical keys on every system: winit does not swap them as Slint does on macOS
                let held = modifiers.get();
                let input = KeyInput {
                    key: popup_key,
                    ctrl: held.control_key(),
                    shift: held.shift_key(),
                    alt: held.alt_key(),
                    logo: held.super_key(),
                };
                let result = {
                    let core = inner.core.borrow();
                    core.state()
                        .and_then(|state| state.quick_search.as_deref())
                        .map(|quick| quick::on_key(quick, input))
                };
                match result {
                    Some(KeyResult::Send(action)) => {
                        // a key held down repeats the movement keys, never a shortcut or Escape
                        let movement = matches!(
                            popup_key,
                            PopupKey::Up | PopupKey::Down | PopupKey::PageUp | PopupKey::PageDown
                        );
                        if movement || !key.repeat {
                            inner.actions.send(Action::QuickSearch(action));
                        }
                        EventResult::PreventDefault
                    }
                    Some(KeyResult::Nothing) => EventResult::PreventDefault,
                    Some(KeyResult::Pass) | None => EventResult::Propagate,
                }
            }
            // the focus is lost: the popup closes, but only if it ever had it (a popup that Windows
            // did not let take the focus stays, so that it can be seen and closed with a click)
            WindowEvent::Focused(true) => {
                had_focus.set(true);
                if let Some(ui) = ui_weak.upgrade() {
                    ui.invoke_focus_search();
                }
                EventResult::Propagate
            }
            WindowEvent::Focused(false) => {
                if had_focus.get() && alive.get() {
                    inner
                        .actions
                        .send(Action::QuickSearch(QuickSearchAction::Close));
                }
                EventResult::Propagate
            }
            WindowEvent::RedrawRequested => {
                if first_frame.replace(false)
                    && let Some(probe) = probe.clone()
                {
                    // after the frame that is being drawn: the next turn of the event loop
                    slint::Timer::single_shot(std::time::Duration::ZERO, move || {
                        probe(PopupStage::FirstFrame, Instant::now());
                    });
                }
                EventResult::Propagate
            }
            _ => EventResult::Propagate,
        });
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use slint::platform::{Key, Platform, WindowAdapter, WindowEvent as SlintEvent};

    use super::*;

    /// Windows in memory, one for each component: nothing is shown and no key is really pressed.
    struct InMemory;

    impl Platform for InMemory {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer))
        }
    }

    fn opened_popup() -> QuickPopup {
        let ui = QuickPopup::new().expect("popup");
        ui.show().expect("shown");
        ui.window()
            .dispatch_event(SlintEvent::WindowActiveChanged(true));
        ui.invoke_focus_search();
        ui
    }

    fn press(ui: &QuickPopup, text: impl Into<slint::SharedString>) {
        ui.window()
            .dispatch_event(SlintEvent::KeyPressed { text: text.into() });
    }

    /// Found on macOS on 2026-12-19: after the first `⌘1` the search box of every later popup
    /// ignored the text, and `⌘2` typed the password of the first entry of the whole list.
    #[test]
    fn a_popup_closed_with_the_modifier_held_leaves_the_next_one_able_to_take_text() {
        // each test has a thread, and Slint has one platform for each thread
        slint::platform::set_platform(Box::new(InMemory)).expect("first in this thread");
        let first = opened_popup();
        press(&first, "a");
        assert_eq!(first.get_query(), "a");
        // Slint's Control is the main modifier: Command on macOS. It goes up after the popup has
        // closed, in another program, so its release is never seen.
        press(&first, Key::Control);
        super::super::put_away(&first);
        drop(first);

        let second = opened_popup();
        press(&second, "p");
        press(&second, "r");
        assert_eq!(second.get_query(), "pr");
    }

    #[test]
    fn native_retry_delay_retries_immediately_once_then_every_10ms_until_budget() {
        assert_eq!(native_retry_delay(0), Some(Duration::ZERO));
        assert_eq!(native_retry_delay(1), Some(Duration::from_millis(10)));
        assert_eq!(
            native_retry_delay(MAX_NATIVE_ATTEMPTS - 1),
            Some(Duration::from_millis(10))
        );
        assert_eq!(native_retry_delay(MAX_NATIVE_ATTEMPTS), None);
        assert_eq!(native_retry_delay(MAX_NATIVE_ATTEMPTS + 10), None);
    }
}
