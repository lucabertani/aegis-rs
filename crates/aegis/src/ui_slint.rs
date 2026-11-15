//! The Slint GUI behind the executable's [`Ui`] interface: the only file that names it.

use std::sync::Arc;

use aegis_ui_api::{ActionSink, UpdateSink};
use aegis_ui_slint::{Gui, WindowIcon};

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
        let mut gui = Gui::new().map_err(|e| e.to_string())?;
        // the shield is only decoration: a window without it still works
        if let Ok(icon) = window_icon() {
            gui.set_window_icon(icon);
        }
        Ok(Self { gui })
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

/// The side, in pixels, of the window icon handed to the GUI. Windows scales it down for the title
/// bar and the taskbar.
const WINDOW_ICON_SIDE: u32 = 64;

/// The shield of `aegis-platform` (the blue one, drawn by code) as the window icon.
fn window_icon() -> Result<WindowIcon, String> {
    let bgra = aegis_platform::icon::shield_bgra(WINDOW_ICON_SIDE);
    WindowIcon::from_rgba(WINDOW_ICON_SIDE, WINDOW_ICON_SIDE, bgra_to_rgba(&bgra))
        .map_err(|e| e.to_string())
}

/// Turns pixels from `aegis-platform` (blue, green, red, alpha; alpha NOT premultiplied) into the
/// order the GUI takes (red, green, blue, alpha; also not premultiplied): the first and third
/// bytes of every pixel change places. A trailing partial pixel is dropped.
fn bgra_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let (pixels, _partial) = bgra.as_chunks::<4>();
    pixels
        .iter()
        .flat_map(|&[blue, green, red, alpha]| [red, green, blue, alpha])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn red_and_blue_change_places_and_green_and_alpha_stay() {
        assert_eq!(
            bgra_to_rgba(&[1, 2, 3, 4, 10, 20, 30, 40]),
            vec![3, 2, 1, 4, 30, 20, 10, 40]
        );
    }

    #[test]
    fn a_partial_pixel_is_dropped() {
        assert_eq!(bgra_to_rgba(&[1, 2, 3, 4, 9, 9]), vec![3, 2, 1, 4]);
        assert!(bgra_to_rgba(&[]).is_empty());
    }

    #[test]
    fn the_shield_becomes_a_valid_blue_window_icon() {
        let bgra = aegis_platform::icon::shield_bgra(WINDOW_ICON_SIDE);
        let rgba = bgra_to_rgba(&bgra);
        assert_eq!(rgba.len(), bgra.len());
        // the corner is outside the shield: fully transparent; the centre is opaque
        assert_eq!(rgba[3], 0);
        let side = WINDOW_ICON_SIDE as usize;
        let centre = ((side / 2) * side + side / 2) * 4;
        assert_eq!(rgba[centre + 3], 255);
        // in the blue shield the blue channel is above the red one
        assert!(rgba[centre + 2] > rgba[centre]);
        assert!(window_icon().is_ok());
    }
}
