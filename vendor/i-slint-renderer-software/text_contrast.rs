// Aegis change (D144): not part of upstream Slint 1.18.1. See VENDORED.md.

//! Contrast correction of the glyph coverage, in the spirit of DirectWrite and Skia.
//!
//! The glyphs are rasterised as plain 8-bit coverage and blended in sRGB space without any
//! correction. Light text on a dark background then looks thin and washed out, and dark text on a
//! light background a little soft. Before blending, the coverage goes through a gamma curve
//! (`coverage^(1/g)`) whose strength depends on the luminance of the text colour: `g` goes from
//! [`GAMMA_DARK`] for black text to [`GAMMA_LIGHT`] for text at or above
//! [`LIGHT_LUMINANCE`]. Fully covered and empty pixels do not change, only the edges.

use i_slint_core::Color;

/// Gamma for black text on a light background.
const GAMMA_DARK: f32 = 1.25;
/// Gamma for light text on a dark background.
const GAMMA_LIGHT: f32 = 1.8;
/// The luminance from which the text counts as fully light.
const LIGHT_LUMINANCE: f32 = 0.75;
/// Number of curves between the dark one and the light one.
const STEPS: usize = 8;

fn tables() -> &'static [[u8; 256]; STEPS] {
    static TABLES: std::sync::OnceLock<[[u8; 256]; STEPS]> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut tables = [[0u8; 256]; STEPS];
        for (step, table) in tables.iter_mut().enumerate() {
            let t = step as f32 / (STEPS - 1) as f32;
            let gamma = GAMMA_DARK + (GAMMA_LIGHT - GAMMA_DARK) * t;
            for (coverage, out) in table.iter_mut().enumerate() {
                let c = coverage as f32 / 255.;
                *out = (c.powf(1. / gamma) * 255. + 0.5).clamp(0., 255.) as u8;
            }
        }
        tables
    })
}

fn linear(channel: u8) -> f32 {
    let c = channel as f32 / 255.;
    if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
}

/// The table that corrects the coverage of glyphs drawn in `color`.
pub(crate) fn table_for(color: Color) -> &'static [u8; 256] {
    let luminance = 0.2126 * linear(color.red())
        + 0.7152 * linear(color.green())
        + 0.0722 * linear(color.blue());
    let t = (luminance / LIGHT_LUMINANCE).clamp(0., 1.);
    let step = (t * (STEPS - 1) as f32 + 0.5) as usize;
    &tables()[step.min(STEPS - 1)]
}
