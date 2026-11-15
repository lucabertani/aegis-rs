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
//! # What is drawn in step 4.0
//!
//! One window with the background of the theme, the title and one centred line naming the state.
//! Every other part of the state is accepted and not drawn yet; see `model.rs`.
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
//!   `AppAction::MinimizeRequested`; the window itself is destroyed only by a release.

mod model;
mod shell;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use aegis_ui_api::{ActionSink, UpdateSink};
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

/// The GUI before its event loop runs. Not `Send`: build it, and run it, on the same thread.
pub struct Gui {
    shared: Arc<Shared>,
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
        Ok(Self {
            shared: Shared::new(),
        })
    }

    /// Where the app sends its updates. Callable from any thread; the updates are applied on the
    /// GUI thread, in order.
    pub fn update_sink(&self) -> Arc<dyn UpdateSink> {
        Arc::new(Sink(Arc::clone(&self.shared)))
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
        shell::run(&self.shared, actions)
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
    /// The handle (an `HWND` on Windows) of the main window, or `None` when there is no window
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
