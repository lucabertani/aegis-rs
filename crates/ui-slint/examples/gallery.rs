//! The gallery: every component of the GUI in every state that can be shown without interaction,
//! the whole palette, and all the icons (the GUI's own and the 69 standard KeePass icons), with a
//! switch between the dark and the light theme.
//!
//! It needs no app, no database and no Windows service, and it writes no file. Run:
//!
//! ```text
//! cargo run --release -p aegis-ui-slint --example gallery
//! ```
//!
//! The texts in `ui/gallery.slint` are English demo texts: this is an example, not the library.

#![windows_subsystem = "windows"]
#![allow(missing_docs, reason = "the generated Slint code")]

#[path = "../src/fonts.rs"]
#[allow(
    dead_code,
    reason = "the font of the texts is looked for only on macOS"
)]
mod fonts;

use aegis_ui_slint::icons;
use slint::{ComponentHandle, ModelRc, VecModel};

mod generated {
    #![allow(clippy::all, clippy::pedantic, clippy::nursery, unused, missing_docs)]
    include!(concat!(env!("OUT_DIR"), "/gallery.rs"));
}
use generated::{DemoRow, GalleryWindow, Skin, StdIcon};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // the same selection as the real GUI: winit and the software renderer, by name (D33)
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into())
        .select()?;

    let ui = GalleryWindow::new()?;
    // `--icon-font <family>` overrides the icon font (to see what a missing font looks like, and
    // to measure what the icon font costs)
    let args: Vec<String> = std::env::args().skip(1).collect();
    let chosen = args
        .windows(2)
        .find(|pair| pair[0] == "--icon-font")
        .map(|pair| pair[1].clone());
    // `--system macos` draws the icons of the macOS version, with the font that is in the program
    // there
    let macos = args
        .windows(2)
        .any(|pair| pair[0] == "--system" && pair[1] == "macos");
    let font = chosen.unwrap_or_else(|| {
        if macos && fonts::add_icons(&mut slint::fontique_011::shared_collection()) {
            icons::EMBEDDED_FONT.to_owned()
        } else {
            icons::icon_font().to_owned()
        }
    });
    ui.global::<Skin>().set_icon_font(font.as_str().into());
    ui.set_icon_font_name(font.as_str().into());

    let standard: Vec<StdIcon> = (0..=68_u8)
        .map(|number| StdIcon {
            number: i32::from(number),
            name: icons::standard_name(number).into(),
            glyph: icons::standard_glyph(number).to_string().into(),
        })
        .collect();
    ui.set_standard_icons(ModelRc::new(VecModel::from(standard)));

    // deterministic demo rows, like the spike's
    let rows: Vec<DemoRow> = (0..2000)
        .map(|i| DemoRow {
            title: format!("Entry {i:04}").into(),
            user: format!("user{i}@example.com").into(),
            url: format!("https://site{}.example.com/login", i % 20).into(),
        })
        .collect();
    ui.set_rows(ModelRc::new(VecModel::from(rows)));

    // for screenshots: `--light` starts in the light theme, `--scroll <pixels>` scrolls down, `--dialog` opens the demo dialog
    if args.iter().any(|a| a == "--light") {
        ui.global::<Skin>().set_dark(false);
    }
    if args.iter().any(|a| a == "--dialog") {
        ui.set_dialog_open(true);
    }
    if let Some(pixels) = args
        .windows(2)
        .find(|pair| pair[0] == "--scroll")
        .and_then(|pair| pair[1].parse::<f32>().ok())
    {
        ui.set_scroll_y(-pixels);
    }

    ui.run()?;
    Ok(())
}
