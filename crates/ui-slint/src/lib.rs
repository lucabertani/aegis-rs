//! The Slint GUI of Aegis (D33): software renderer, no web view, no `accessibility` (D78).
//!
//! The crate depends only on `aegis-ui-api` and Slint (V8). It draws the state it is sent and
//! forwards what the user does; it holds no logic and no visible string of its own: labels come
//! from the catalogue in the state.
//!
//! # Use
//!
//! The executable owns no Slint type. On the thread that will run the GUI (the main thread):
//!
//! ```text
//! let gui = Gui::new()?;                  // selects winit + software, or fails
//! let updates = gui.update_sink();        // give it to the app
//! let window = gui.window_handle();       // the native handle, for Windows Hello's owner
//! let quit = gui.quit_handle();           // ends the loop from another thread
//! // ... start the app with `updates`, get its ActionSink ...
//! gui.run(actions)?;                      // returns when `quit.quit()` is called
//! ```
//!
//! # What is drawn (steps 4.0 to 4.4a)
//!
//! One window. While no database is unlocked it shows the **unlock screen** or, after "New
//! database", the **new database form** (step 4.3); while one is unlocked it is the **main window**
//! (step 4.2): a bar with
//! the database name and the search box, the group tree, the entry list (virtual: only the rows
//! in view exist, so thousands of entries cost nothing), the detail pane, the notice bar, and the
//! dialogs of the app drawn over the darkened content (D81/277). Every part of the main window
//! can be reached and used with the keyboard; the keys are listed in `nav.rs`. The unlock screen
//! and the form (`unlock.slint`) are keyboard-driven too (keys in `unlock.rs`); the encryption
//! settings of the form are a component of their own (`crypto.slint`, `CryptoForm`) that the
//! database settings window (step 4.10) draws again.
//!
//! The **entry editor** (step 4.4a, `editor.slint` and `editor.rs`) is a screen of the same window,
//! drawn over the panes while the app holds a draft: title, user name, password (a mask until it is
//! revealed; typing replaces it), URL, notes, tags, expiry, icon (the picker shows the 69 standard
//! icons and the custom ones of the database, which are PNG images drawn by Slint's own decoder),
//! and custom fields (add, rename, edit, protect, remove). Every change is an action for the app's
//! draft; the GUI keeps no draft of its own, and a box the user is typing in is not overwritten by
//! the app's copy. Attachments, history and the password generator (4.4b), the one-time password
//! (4.5) and passkeys are in the contract but not drawn yet. The settings, the About screen and the
//! quick-search popup are accepted in the state and not drawn yet (steps 4.6 and 4.7).
//!
//! The look (palette, metrics, fonts), the icons and the base components are in `ui/` (see the
//! gallery: `cargo run --release -p aegis-ui-slint --example gallery`). The main window can be
//! tried with made-up data, with the real GUI and a small fake app:
//! `cargo run --release -p aegis-ui-slint --example main_window_demo`; the unlock screen and the
//! new database form likewise: `cargo run --release -p aegis-ui-slint --example unlock_demo`; and
//! the entry editor, with custom icons drawn as PNG: `cargo run --release -p aegis-ui-slint --example
//! editor_demo -- --editor` (options in the file).
//!
//! Where things are: `model.rs` folds the updates of the app and says what changed, `views.rs`
//! turns the state into what the markup draws, `nav.rs` turns keys and clicks into actions,
//! `unlock.rs` does both for the unlock screen and the form, `editor.rs` for the editor,
//! `signals.rs` is what the window tells the app by itself, `shell.rs` is the only file that
//! touches the Slint window. All but the last are plain Rust and are tested without a window.
//!
//! # The contract (D59)
//!
//! - a [`UiUpdate::Snapshot`] builds the window from nothing, at any time;
//! - [`UiUpdate::Release`] hides and drops the window: Slint then frees the native window, the
//!   software renderer's surface and every model of the component. What stays is the backend
//!   (event loop, font database), which Slint offers no way to drop, and this object;
//! - partial updates with no snapshot are ignored;
//! - revealed values, TOTP codes and raise requests that arrive with no window are discarded;
//! - closing the window sends `AppAction::CloseRequested` and minimising it sends
//!   `AppAction::MinimizeRequested`; the window itself is destroyed only by a release;
//! - the window coming back to the front sends `AppAction::WindowActivated` (the app then checks
//!   the file, D79/262);
//! - a key, a click, a scroll or a move of the mouse sends `AppAction::Activity`, at most once a
//!   second, and nothing else; what the user commanded sends its own action (D80/269);
//! - a revealed value is kept until the app conceals it (a snapshot that is not a rebuild after a
//!   release keeps it, D59); the copy in Slint's own text cannot be wiped (see `ui-api`);
//! - the keyboard stays inside a dialog while it is open, and goes back to the pane that had it
//!   when the dialog closes.

#[cfg(test)]
mod contrast;
mod dbsettings;
mod editor;
#[cfg(any(target_os = "macos", test))]
mod fonts;
pub mod icons;
mod keys;
mod model;
mod nav;
mod passkey;
mod placement;
mod quick;
mod settings;
mod shell;
mod signals;
mod unlock;
mod views;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aegis_ui_api::{ActionSink, UpdateSink};
pub use shell::PopupStage;
use shell::{Shared, Sink};

/// Why the GUI could not start or stopped.
#[derive(Debug)]
pub struct GuiError(String);

impl fmt::Display for GuiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for GuiError {}

/// The image of the window icon (title bar, taskbar, Alt+Tab) as plain data: straight (not
/// premultiplied) RGBA, four bytes per pixel, rows from the top. The executable draws it (the
/// GUI cannot depend on the platform crate) and hands it over with [`Gui::set_window_icon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowIcon {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

impl WindowIcon {
    /// The largest side accepted, in pixels.
    pub const MAX_SIDE: u32 = 256;

    /// Checks the pixels: both sides between 1 and [`MAX_SIDE`](Self::MAX_SIDE), and exactly
    /// `width * height * 4` bytes.
    ///
    /// # Errors
    ///
    /// [`GuiError`] saying what is wrong.
    pub fn from_rgba(width: u32, height: u32, rgba: Vec<u8>) -> Result<Self, GuiError> {
        if !(1..=Self::MAX_SIDE).contains(&width) || !(1..=Self::MAX_SIDE).contains(&height) {
            return Err(GuiError(format!(
                "a window icon is between 1 and {} pixels on each side, not {width} x {height}",
                Self::MAX_SIDE
            )));
        }
        // both sides are at most 256, so the product fits
        let expected = usize::try_from(width * height * 4).unwrap_or(usize::MAX);
        if rgba.len() != expected {
            return Err(GuiError(format!(
                "a {width} x {height} window icon has {expected} bytes, not {}",
                rgba.len()
            )));
        }
        Ok(Self {
            width,
            height,
            rgba,
        })
    }

    /// Width in pixels.
    pub fn width(&self) -> u32 {
        self.width
    }

    /// Height in pixels.
    pub fn height(&self) -> u32 {
        self.height
    }

    /// The pixels: straight RGBA, `width * height * 4` bytes.
    pub(crate) fn rgba(&self) -> &[u8] {
        &self.rgba
    }
}

/// The GUI before its event loop runs. Not `Send`: build it, and run it, on the same thread.
pub struct Gui {
    shared: Arc<Shared>,
    icon: Option<WindowIcon>,
}

impl Gui {
    /// Selects the backend and the renderer: winit and the software renderer, by name. There is
    /// no fallback: an environment that cannot provide them is an error (D33).
    ///
    /// # Errors
    ///
    /// [`GuiError`] when Slint cannot select them.
    pub fn new() -> Result<Self, GuiError> {
        slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select()
            .map_err(|e| GuiError(format!("the Slint backend could not be selected: {e}")))?;
        // without it the icons are empty boxes and the windows still work
        #[cfg(target_os = "macos")]
        fonts::add_icons(&mut slint::fontique_011::shared_collection());
        Ok(Self {
            shared: Shared::new(),
            icon: None,
        })
    }

    /// The icon of the windows (title bar, taskbar, Alt+Tab). Optional; call before
    /// [`run`](Self::run).
    pub fn set_window_icon(&mut self, icon: WindowIcon) {
        self.icon = Some(icon);
    }

    /// Where the app sends its updates. Callable from any thread; the updates are applied on the
    /// GUI thread, in order.
    pub fn update_sink(&self) -> Arc<dyn UpdateSink> {
        Arc::new(Sink(Arc::clone(&self.shared)))
    }

    /// Reports the stages of the quick-search popup (step 4.7) to `probe`, with the instant they
    /// happened: the window built and asked to be shown, and its first frame drawn. A measurement
    /// aid (the demos and the checks of the V4 budget); the app never sets it. Callable from any
    /// thread, before or after [`run`](Self::run) starts.
    pub fn set_popup_probe(
        &self,
        probe: impl Fn(PopupStage, std::time::Instant) + Send + Sync + 'static,
    ) {
        self.shared.set_popup_probe(Arc::new(probe));
    }

    /// The native handle of the main window.
    pub fn window_handle(&self) -> WindowHandle {
        WindowHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// A handle that ends [`run`](Self::run) from any thread.
    pub fn quit_handle(&self) -> QuitHandle {
        QuitHandle {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Runs the event loop until [`QuitHandle::quit`] is called, sending the user's actions to
    /// `actions`. With no window the loop keeps running (the app is in the tray). The windows
    /// are destroyed when it returns.
    ///
    /// # Errors
    ///
    /// [`GuiError`] when the event loop fails.
    pub fn run(self, actions: Arc<dyn ActionSink>) -> Result<(), GuiError> {
        shell::run(&self.shared, actions, self.icon)
            .map_err(|e| GuiError(format!("the event loop failed: {e}")))
    }
}

/// The native handle of the main window, as a plain integer. Cheap to clone; callable from any
/// thread.
#[derive(Debug, Clone)]
pub struct WindowHandle {
    shared: Arc<Shared>,
}

impl WindowHandle {
    /// The handle (an `HWND` on Windows, the number of the window on macOS) of the main window, or
    /// `None` when there is no window
    /// (before the first snapshot, in the tray). A handle read earlier may be stale: whoever uses
    /// it must be ready for a window that is gone.
    pub fn get(&self) -> Option<isize> {
        match self.shared.window.load(Ordering::Acquire) {
            0 => None,
            handle => Some(handle),
        }
    }
}

/// Ends the event loop of a [`Gui`] from any thread.
#[derive(Debug, Clone)]
pub struct QuitHandle {
    shared: Arc<Shared>,
}

impl QuitHandle {
    /// Asks the event loop to end. Safe to call before it starts and more than once.
    pub fn quit(&self) {
        self.shared.quit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_window_icon_needs_the_right_number_of_bytes() {
        assert!(WindowIcon::from_rgba(2, 2, vec![0; 16]).is_ok());
        assert!(WindowIcon::from_rgba(2, 2, vec![0; 15]).is_err());
        assert!(WindowIcon::from_rgba(2, 2, vec![0; 17]).is_err());
    }

    #[test]
    fn a_window_icon_has_a_sane_size() {
        assert!(WindowIcon::from_rgba(0, 4, Vec::new()).is_err());
        assert!(WindowIcon::from_rgba(4, 0, Vec::new()).is_err());
        assert!(WindowIcon::from_rgba(257, 1, vec![0; 257 * 4]).is_err());
        let icon = WindowIcon::from_rgba(256, 256, vec![0; 256 * 256 * 4]).expect("largest");
        assert_eq!((icon.width(), icon.height()), (256, 256));
    }

    /// The `.slint` sources have no runtime test harness (no new crate, D26), so the rules of D90
    /// that live only in them are checked on the text.
    fn component<'a>(source: &'a str, name: &str) -> &'a str {
        let start = source
            .find(&format!("component {name} "))
            .unwrap_or_else(|| panic!("component {name}"));
        let rest = &source[start..];
        let end = rest[1..]
            .find("\ncomponent ")
            .or_else(|| rest[1..].find("\nexport component "))
            .map_or(rest.len(), |n| n + 1);
        &rest[..end]
    }

    /// D136: the tooltip of an icon button is drawn by a layer that is the last thing of the main
    /// window, so no pane drawn after the button can cover it; a window without the layer keeps
    /// the tooltip below the button.
    #[test]
    fn the_tooltips_of_the_main_window_are_drawn_over_everything() {
        let main = include_str!("../ui/main.slint");
        let window = component(main, "MainWindow");
        let layer = window.rfind("TipLayer {").expect("the tooltip layer");
        let dialog = window
            .rfind("if root.prompt-open: ChoiceDialog")
            .expect("the last dialog");
        assert!(
            layer > dialog,
            "the layer comes after every screen and dialog"
        );
        assert!(
            !window[layer..].contains("ChoiceDialog") && !window[layer..].contains("Screen {"),
            "nothing is drawn after the layer"
        );
        let tiplayer = include_str!("../ui/tiplayer.slint");
        assert!(tiplayer.contains("Tips.layer = true;"));
        // the bubble stays inside the window, and goes above the button when there is no room below
        assert!(tiplayer.contains("root.width - self.width - self.margin"));
        assert!(tiplayer.contains("Tips.y - Skin.space-s - self.height"));
        let button = include_str!("../ui/button.slint");
        let icon_button = component(button, "IconButton");
        assert!(icon_button.contains("if root.tip-wanted && !Tips.layer: Tooltip {"));
        assert!(icon_button.contains("Tips.shown = true;"));
    }

    /// D138: the other URLs of the detail pane sit under one label, with a row (and its open and
    /// copy buttons) for each address, and a dialog hides the tooltip layer.
    #[test]
    fn the_other_urls_of_the_detail_share_one_label_and_a_dialog_hides_the_tooltips() {
        let panes = include_str!("../ui/panes.slint");
        let detail = component(panes, "DetailPane");
        let block = detail
            .find("for other[index] in root.detail.other-urls")
            .expect("the rows of the other URLs");
        let header = detail[..block]
            .rfind("text: root.t.other-urls;")
            .expect("the label of the other URLs");
        assert!(block - header < 400, "the label sits above the rows, once");
        assert!(
            !detail[block..block + 700].contains("root.t.url"),
            "no row repeats the URL label"
        );
        assert!(detail.contains("Cmd.open-other-url, index"));
        assert!(detail.contains("Cmd.copy-other-url, index"));
        let main = include_str!("../ui/main.slint");
        assert!(
            component(main, "MainWindow")
                .contains("blocked: root.dialog-open || root.prompt-open;")
        );
        assert!(include_str!("../ui/tiplayer.slint").contains("!root.blocked"));
    }

    /// D136: every row of the entry list takes the column widths of the header, so they cannot
    /// differ from row to row.
    #[test]
    fn the_rows_and_the_header_of_the_entry_list_share_the_column_widths() {
        let panes = include_str!("../ui/panes.slint");
        let entries = component(panes, "EntriesPane");
        assert!(entries.contains("width-title <=> root.col-title;"));
        for property in ["root.col-title", "root.col-username", "root.col-third"] {
            assert!(entries.matches(property).count() >= 2, "{property}");
        }
        assert!(
            !entries.contains("horizontal-stretch: 38;"),
            "no proportional columns"
        );
    }

    #[test]
    fn the_arrows_of_a_number_box_are_out_of_the_tab_order_and_the_keys_still_work() {
        let fields = include_str!("../ui/fields.slint");
        let number = component(fields, "NumberField");
        let buttons = number.matches("IconButton {").count();
        assert_eq!(buttons, 2, "two arrows");
        assert_eq!(number.matches("focusable: false;").count(), buttons);
        // the keys in the box change the value by the step, as the arrows do
        assert!(number.contains("event.text == Key.UpArrow"));
        assert!(number.contains("event.text == Key.DownArrow"));
        // the focus scope of an icon button honours `focusable`
        let button = include_str!("../ui/button.slint");
        let icon_button = component(button, "IconButton");
        assert!(icon_button.contains("enabled: root.enabled && root.focusable;"));
    }

    #[test]
    fn no_hidden_stop_in_the_tab_ring_of_settings_and_the_totp_focus_goes_to_a_control() {
        let settings = include_str!("../ui/settings.slint");
        for name in ["SettingsScreen", "AboutScreen"] {
            let screen = component(settings, name);
            let scope = screen.find("FocusScope {").expect("focus scope");
            let head = &screen[scope..scope + 200];
            assert!(head.contains("focus-on-tab-navigation: false;"), "{name}");
        }
        let editor = include_str!("../ui/editor.slint");
        assert!(!editor.contains("totp-anchor"));
        assert!(editor.contains("totp-code-button.focus();"));
        assert!(editor.contains("totp-input-field.focus();"));
        assert!(editor.contains("totp-input-field := PasswordField"));
        assert!(editor.contains("totp-code-button := Button"));
    }

    #[test]
    fn the_unlock_loader_runs_only_while_busy() {
        let unlock = include_str!("../ui/unlock.slint");
        // every use of the loader and of the button's spinner is under `if root.busy`
        assert_eq!(unlock.matches("BusyLine { }").count(), 2);
        assert_eq!(unlock.matches("if root.busy: BusyLine { }").count(), 2);
        let button = component(include_str!("../ui/button.slint"), "Button");
        assert!(button.contains("if root.busy: VerticalLayout"));
        // the main buttons say what is going on while it lasts
        assert!(unlock.contains("text: root.busy ? root.t.busy : root.t.submit;"));
        assert!(unlock.contains("text: root.busy ? root.t.create-busy : root.t.create-submit;"));
        // the only timers of the screens are in the loader (the spinner has its own, in the button)
        assert_eq!(unlock.matches("Timer {").count(), 1);
    }
    #[test]
    fn a_control_acts_on_the_first_click_and_still_takes_the_focus() {
        // A `FocusScope` that takes the focus on a press accepts the event, so the `TouchArea`
        // below it never sees the click (Slint 1.18, `FocusScope::input_event`): the control
        // needs two clicks. Every scope paired with a touch area that focuses it by hand
        // (`fs.focus()` in `clicked`) therefore opts out of the press focus.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
        let mut pairs = 0;
        for entry in std::fs::read_dir(dir).expect("ui dir") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|e| e != "slint") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read");
            let lines: Vec<&str> = text.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                if line.trim() == "fs := FocusScope {" {
                    pairs += 1;
                    let skipped = lines[i + 1..].iter().find(|l| !l.trim().starts_with("//"));
                    assert_eq!(
                        skipped.map(|l| l.trim()),
                        Some("focus-on-click: false;"),
                        "{}:{}",
                        path.display(),
                        i + 1
                    );
                }
            }
            // every touch area that focuses a scope by hand has that scope to focus
            assert_eq!(
                text.matches("fs.focus();").count() > 0,
                text.contains("fs := FocusScope {"),
                "{}",
                path.display()
            );
        }
        // Button, IconButton, check box, radio, the choice box, the editor and unlock drop-downs
        assert_eq!(pairs, 7);
    }

    #[test]
    fn quick_popup_focuses_search_box_when_unlocked() {
        let quick = include_str!("../ui/quick.slint");
        let popup = component(quick, "QuickPopup");
        assert!(popup.contains("forward-focus: search;"));
        assert!(popup.contains("public function focus-search()"));
        assert!(popup.contains("root.focus-search();"));
        assert!(popup.contains("if !root.locked"));
        assert!(popup.contains("search.focus();"));
    }
}
