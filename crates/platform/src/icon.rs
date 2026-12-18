//! The provisional tray icon, drawn by our own code (D67/3): a shield on a transparent
//! background, at whatever size the system asks for. No file, no third-party asset; the final
//! icon comes with step 4.1.
//!
//! This is a pure function that produces pixels, so it is tested on every target; only the
//! Windows tray turns the pixels into an icon.

/// Samples per pixel side for anti-aliasing (4 x 4 = 16 samples per pixel).
const SAMPLES: u32 = 4;

use crate::TrayIcon;

/// Colours (B, G, R) of the shield and of its inner field: a darker blue and a light blue.
const BLUE: ([u32; 3], [u32; 3]) = ([0xC8, 0x6B, 0x25], [0xFF, 0xD9, 0x9E]);
/// The same light/dark structure in neutral grey: #6E6E6E and #DCDCDC.
const GREY: ([u32; 3], [u32; 3]) = ([0x6E, 0x6E, 0x6E], [0xDC, 0xDC, 0xDC]);

fn palette(icon: TrayIcon) -> ([u32; 3], [u32; 3]) {
    match icon {
        TrayIcon::Active => BLUE,
        TrayIcon::Inactive => GREY,
    }
}

/// Whether the point (x, y), in the unit square, is inside the shield scaled by `scale` around
/// the centre of the square: a flat top, straight sides down to the shoulders, then sides that
/// close in to a point at the bottom.
fn inside_shield(x: f32, y: f32, scale: f32) -> bool {
    const TOP: f32 = 0.06;
    const SHOULDER: f32 = 0.50;
    const TIP: f32 = 0.96;
    const HALF_WIDTH: f32 = 0.40;
    let x = 0.5 + (x - 0.5) / scale;
    let y = 0.5 + (y - 0.5) / scale;
    if !(TOP..=TIP).contains(&y) {
        return false;
    }
    let half = if y <= SHOULDER {
        HALF_WIDTH
    } else {
        let t = (y - SHOULDER) / (TIP - SHOULDER);
        HALF_WIDTH * (1.0 - t * t)
    };
    (x - 0.5).abs() <= half
}

/// The icon as `size` x `size` pixels, four bytes each in the order blue, green, red, alpha
/// (not premultiplied), rows from the top. Anything outside the shield is fully transparent.
///
/// # Panics
///
/// When `size` is 0 or so large that the buffer would not fit in memory.
pub fn shield_bgra(size: u32) -> Vec<u8> {
    icon_bgra(size, TrayIcon::Active)
}

/// Like [`shield_bgra`] for the icon `icon`: the same shape (the same alpha channel) in the
/// colours of that icon.
///
/// # Panics
///
/// When `size` is 0 or so large that the buffer would not fit in memory.
pub fn icon_bgra(size: u32, icon: TrayIcon) -> Vec<u8> {
    assert!(size > 0, "an icon has at least one pixel");
    let (outer_colour, inner_colour) = palette(icon);
    let side = usize::try_from(size).expect("size fits in usize");
    let mut pixels = Vec::with_capacity(side * side * 4);
    #[allow(
        clippy::cast_precision_loss,
        reason = "sizes are a few dozen pixels, far below 2^24"
    )]
    let scale = (size * SAMPLES) as f32;
    for row in 0..size {
        for column in 0..size {
            let mut outer = 0_u32;
            let mut inner = 0_u32;
            for sample_y in 0..SAMPLES {
                for sample_x in 0..SAMPLES {
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let x = ((column * SAMPLES + sample_x) as f32 + 0.5) / scale;
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let y = ((row * SAMPLES + sample_y) as f32 + 0.5) / scale;
                    if inside_shield(x, y, 0.62) {
                        inner += 1;
                    } else if inside_shield(x, y, 1.0) {
                        outer += 1;
                    }
                }
            }
            let covered = outer + inner;
            if covered == 0 {
                pixels.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            for channel in 0..3 {
                pixels.push(
                    u8::try_from(
                        (outer_colour[channel] * outer + inner_colour[channel] * inner) / covered,
                    )
                    .unwrap_or(u8::MAX),
                );
            }
            pixels.push(u8::try_from(covered * 255 / (SAMPLES * SAMPLES)).unwrap_or(u8::MAX));
        }
    }
    pixels
}

/// The tile of the icon of the application on macOS, in the unit square of the canvas: the grid of
/// Apple's template, a body of 824 pixels in 1024 with corners of radius 185.
const TILE_MARGIN: f32 = 100.0 / 1024.0;
const TILE_RADIUS: f32 = 185.0 / 1024.0;
/// How much of the tile the shield takes.
const TILE_SHIELD: f32 = 0.74;
/// The colours (red, green, blue) of the tile, from its top (#FFFFFF) to its bottom (#DDE5F0).
const TILE_TOP: [f32; 3] = [255.0, 255.0, 255.0];
const TILE_BOTTOM: [f32; 3] = [221.0, 229.0, 240.0];

fn inside_tile(x: f32, y: f32) -> bool {
    let (low, high) = (TILE_MARGIN, 1.0 - TILE_MARGIN);
    if !(low..=high).contains(&x) || !(low..=high).contains(&y) {
        return false;
    }
    let corner_x = x.clamp(low + TILE_RADIUS, high - TILE_RADIUS);
    let corner_y = y.clamp(low + TILE_RADIUS, high - TILE_RADIUS);
    (x - corner_x).powi(2) + (y - corner_y).powi(2) <= TILE_RADIUS * TILE_RADIUS
}

/// The icon of the application on macOS (`Aegis.app`, M4.1 of `PLAN-MACOS.md`): the shield on a
/// light tile with the rounded corners of the icons of macOS, `size` x `size` pixels, four bytes
/// each in the order red, green, blue, alpha (not premultiplied), rows from the top. Outside the
/// tile everything is transparent.
///
/// # Panics
///
/// When `size` is 0 or so large that the buffer would not fit in memory.
pub fn app_icon_rgba(size: u32) -> Vec<u8> {
    assert!(size > 0, "an icon has at least one pixel");
    let rgb =
        |[b, g, r]: [u32; 3]| [r, g, b].map(|c| f32::from(u8::try_from(c).unwrap_or(u8::MAX)));
    let (outer_colour, inner_colour) = (rgb(BLUE.0), rgb(BLUE.1));
    let side = usize::try_from(size).expect("size fits in usize");
    let mut pixels = Vec::with_capacity(side * side * 4);
    #[allow(
        clippy::cast_precision_loss,
        reason = "sizes up to 1024 pixels, far below 2^24"
    )]
    let scale = (size * SAMPLES) as f32;
    let span = 1.0 - 2.0 * TILE_MARGIN;
    for row in 0..size {
        for column in 0..size {
            let mut sum = [0.0_f32; 3];
            let mut covered = 0_u32;
            for sample_y in 0..SAMPLES {
                for sample_x in 0..SAMPLES {
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let x = ((column * SAMPLES + sample_x) as f32 + 0.5) / scale;
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let y = ((row * SAMPLES + sample_y) as f32 + 0.5) / scale;
                    if !inside_tile(x, y) {
                        continue;
                    }
                    let (tile_x, tile_y) = ((x - TILE_MARGIN) / span, (y - TILE_MARGIN) / span);
                    let colour = if inside_shield(tile_x, tile_y, TILE_SHIELD * 0.62) {
                        inner_colour
                    } else if inside_shield(tile_x, tile_y, TILE_SHIELD) {
                        outer_colour
                    } else {
                        std::array::from_fn(|c| {
                            TILE_TOP[c] + (TILE_BOTTOM[c] - TILE_TOP[c]) * tile_y
                        })
                    };
                    for c in 0..3 {
                        sum[c] += colour[c];
                    }
                    covered += 1;
                }
            }
            if covered == 0 {
                pixels.extend_from_slice(&[0, 0, 0, 0]);
                continue;
            }
            #[allow(clippy::cast_precision_loss, reason = "at most 16 samples")]
            let samples = covered as f32;
            for channel in sum {
                #[allow(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "an average of channels in 0..=255, rounded"
                )]
                pixels.push((channel / samples).round().clamp(0.0, 255.0) as u8);
            }
            pixels.push(u8::try_from(covered * 255 / (SAMPLES * SAMPLES)).unwrap_or(u8::MAX));
        }
    }
    pixels
}

/// How much of the shield the hollow of the outline takes, in the icon of the menu bar.
const MENU_BAR_HOLLOW: f32 = 0.70;

/// The icon of the menu bar of macOS (M2.2 of `PLAN-MACOS.md`) as `size` x `size` values of
/// opacity, rows from the top: a template image, which macOS paints in the colour of the menu bar
/// (light or dark). [`TrayIcon::Active`] is the whole shield, [`TrayIcon::Inactive`] its outline:
/// the two differ by shape, as colours are not shown there.
///
/// # Panics
///
/// When `size` is 0 or so large that the buffer would not fit in memory.
pub fn menu_bar_alpha(size: u32, icon: TrayIcon) -> Vec<u8> {
    assert!(size > 0, "an icon has at least one pixel");
    let side = usize::try_from(size).expect("size fits in usize");
    let mut alpha = Vec::with_capacity(side * side);
    #[allow(clippy::cast_precision_loss, reason = "sizes are a few dozen pixels")]
    let scale = (size * SAMPLES) as f32;
    for row in 0..size {
        for column in 0..size {
            let mut covered = 0_u32;
            for sample_y in 0..SAMPLES {
                for sample_x in 0..SAMPLES {
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let x = ((column * SAMPLES + sample_x) as f32 + 0.5) / scale;
                    #[allow(clippy::cast_precision_loss, reason = "see above")]
                    let y = ((row * SAMPLES + sample_y) as f32 + 0.5) / scale;
                    let hollow =
                        matches!(icon, TrayIcon::Inactive) && inside_shield(x, y, MENU_BAR_HOLLOW);
                    if inside_shield(x, y, 1.0) && !hollow {
                        covered += 1;
                    }
                }
            }
            alpha.push(u8::try_from(covered * 255 / (SAMPLES * SAMPLES)).unwrap_or(u8::MAX));
        }
    }
    alpha
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pixel(pixels: &[u8], size: u32, column: u32, row: u32) -> [u8; 4] {
        let at = ((row * size + column) * 4) as usize;
        [pixels[at], pixels[at + 1], pixels[at + 2], pixels[at + 3]]
    }

    #[test]
    fn the_buffer_has_four_bytes_per_pixel_at_every_size() {
        for size in [1, 16, 20, 24, 32, 48, 64] {
            assert_eq!(
                shield_bgra(size).len(),
                (size * size * 4) as usize,
                "{size}"
            );
        }
    }

    #[test]
    fn the_shield_is_drawn_and_is_not_everything() {
        for size in [16, 24, 32, 48] {
            let pixels = shield_bgra(size);
            let opaque = pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|p| p[3] == 255)
                .count();
            let transparent = pixels
                .as_chunks::<4>()
                .0
                .iter()
                .filter(|p| p[3] == 0)
                .count();
            let total = (size * size) as usize;
            assert!(
                opaque > total / 4,
                "size {size}: only {opaque} opaque pixels"
            );
            assert!(
                transparent > total / 8,
                "size {size}: only {transparent} transparent pixels"
            );
        }
    }

    #[test]
    fn the_corners_are_fully_transparent() {
        for size in [16, 32, 48] {
            let pixels = shield_bgra(size);
            let last = size - 1;
            for (column, row) in [(0, 0), (last, 0), (0, last), (last, last)] {
                assert_eq!(
                    pixel(&pixels, size, column, row),
                    [0, 0, 0, 0],
                    "size {size}"
                );
            }
        }
    }

    #[test]
    fn the_centre_is_opaque() {
        for size in [16, 32, 48] {
            let pixels = shield_bgra(size);
            assert_eq!(
                pixel(&pixels, size, size / 2, size / 2)[3],
                255,
                "size {size}"
            );
        }
    }

    #[test]
    fn the_drawing_is_left_right_symmetric() {
        let size = 32;
        let pixels = shield_bgra(size);
        for row in 0..size {
            for column in 0..size / 2 {
                assert_eq!(
                    pixel(&pixels, size, column, row),
                    pixel(&pixels, size, size - 1 - column, row),
                    "row {row}, column {column}"
                );
            }
        }
    }

    #[test]
    fn both_icons_have_the_same_shape_and_different_colours() {
        for size in [16, 24, 32, 48] {
            let blue = icon_bgra(size, TrayIcon::Active);
            let grey = icon_bgra(size, TrayIcon::Inactive);
            assert_eq!(blue, shield_bgra(size), "the blue one is the old drawing");
            assert_ne!(blue, grey);
            for (b, g) in blue.as_chunks::<4>().0.iter().zip(grey.as_chunks::<4>().0) {
                assert_eq!(b[3], g[3], "same alpha, size {size}");
            }
            let opaque = |pixels: &[u8]| pixel(pixels, size, size / 2, size / 2);
            let (b, g) = (opaque(&blue), opaque(&grey));
            assert!(
                b[0].abs_diff(b[2]) > 40,
                "the blue is blue: {b:?} size {size}"
            );
            assert!(g[..3].iter().all(|&c| c.abs_diff(g[0]) <= 2), "{g:?}");
        }
    }

    #[test]
    fn the_grey_icon_is_grey_in_every_pixel_that_is_drawn() {
        let size = 32;
        for p in icon_bgra(size, TrayIcon::Inactive).as_chunks::<4>().0 {
            if p[3] != 0 {
                assert!(p[0] == p[1] && p[1] == p[2], "{p:?}");
            }
        }
    }

    #[test]
    fn the_app_icon_is_a_tile_with_the_shield_and_transparent_corners() {
        for size in [16, 32, 128, 1024] {
            let pixels = app_icon_rgba(size);
            assert_eq!(pixels.len(), (size * size * 4) as usize);
            let at = |column: u32, row: u32| {
                let i = ((row * size + column) * 4) as usize;
                [pixels[i], pixels[i + 1], pixels[i + 2], pixels[i + 3]]
            };
            assert_eq!(at(0, 0)[3], 0, "corner, size {size}");
            assert_eq!(at(size - 1, size - 1)[3], 0, "corner, size {size}");
            let centre = at(size / 2, size / 2);
            assert_eq!(centre[3], 255, "size {size}");
            assert!(centre[2] > centre[0], "blue inside the shield: {centre:?}");
        }
        // the tile, between the shield and the edge: light and opaque
        let size = 1024;
        let pixels = app_icon_rgba(size);
        let i = ((512 * size + 130) * 4) as usize;
        assert_eq!(pixels[i + 3], 255);
        assert!(
            pixels[i..i + 3].iter().all(|c| *c > 200),
            "{:?}",
            &pixels[i..i + 4]
        );
        // the corner of the tile is rounded: transparent just inside its square
        let i = ((105 * size + 105) * 4) as usize;
        assert_eq!(pixels[i + 3], 0);
    }

    #[test]
    fn the_menu_bar_icon_is_the_whole_shield_when_active_and_its_outline_when_not() {
        for size in [16, 18, 32, 36] {
            let active = menu_bar_alpha(size, TrayIcon::Active);
            let inactive = menu_bar_alpha(size, TrayIcon::Inactive);
            assert_eq!(active.len(), (size * size) as usize);
            let centre = ((size / 2) * size + size / 2) as usize;
            assert_eq!(active[centre], 255, "size {size}");
            assert_eq!(inactive[centre], 0, "hollow, size {size}");
            assert_eq!(active[0], 0, "corner, size {size}");
            // the outline is in both, and nothing is drawn that the whole shield does not have
            let ring = active
                .iter()
                .zip(&inactive)
                .filter(|(a, i)| **a == 255 && **i == 255);
            assert!(ring.count() > (size as usize), "size {size}");
            assert!(
                active.iter().zip(&inactive).all(|(a, i)| i <= a),
                "size {size}"
            );
        }
    }

    #[test]
    #[should_panic(expected = "at least one pixel")]
    fn a_size_of_zero_is_refused() {
        let _ = shield_bgra(0);
    }
}
