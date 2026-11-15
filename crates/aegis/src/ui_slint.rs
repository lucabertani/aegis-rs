//! The Slint GUI behind the executable's [`Ui`] interface: the only file that names it.

use std::sync::Arc;

use aegis_ui_api::{ActionSink, UpdateSink};
use aegis_ui_slint::Gui;

use crate::owner::OwnerWindow;

/// The GUI, before its event loop runs. Built and run on the main thread.
pub struct Ui {
    gui: Gui,
}

impl Ui {
    /// Selects the backend and the renderer.
    ///
    /// # Errors
    ///
    /// The reason, as text, when the GUI cannot start.
    pub fn new() -> Result<Self, String> {
        Gui::new()
            .map(|gui| Self { gui })
            .map_err(|e| e.to_string())
    }

    /// Where the app sends its updates.
    pub fn updates(&self) -> Arc<dyn UpdateSink> {
        self.gui.update_sink()
    }

    /// The main window, for the dialogs that belong to it.
    pub fn owner_window(&self) -> OwnerWindow {
        let handle = self.gui.window_handle();
        Arc::new(move || handle.get())
    }

    /// Something that ends [`run`](Self::run) from any thread.
    pub fn quitter(&self) -> Arc<dyn Fn() + Send + Sync> {
        let handle = self.gui.quit_handle();
        Arc::new(move || handle.quit())
    }

    /// Runs the event loop until the quitter is called.
    ///
    /// # Errors
    ///
    /// The reason, as text, when the event loop fails.
    pub fn run(self, actions: Arc<dyn ActionSink>) -> Result<(), String> {
        self.gui.run(actions).map_err(|e| e.to_string())
    }
}
