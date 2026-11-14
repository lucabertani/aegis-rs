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
    #[should_panic(expected = "at least one pixel")]
    fn a_size_of_zero_is_refused() {
        let _ = shield_bgra(0);
    }
}
