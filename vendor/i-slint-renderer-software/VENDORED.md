# Vendored copy of i-slint-renderer-software 1.18.1

Origin: the crate `i-slint-renderer-software` 1.18.1 from crates.io (part of Slint,
https://github.com/slint-ui/slint), copied unchanged except for the changes listed below. The
licence is unchanged (see `LICENSES/`); Aegis uses Slint under the Royalty-free licence.

The root `Cargo.toml` points Slint to this copy with `[patch.crates-io]` and keeps it out of the
workspace (`exclude`), so `cargo fmt` and `cargo clippy` of the workspace do not touch it. When
Slint is updated, copy the new version of the crate and apply the changes again.

## Changes (D144, 2026-12-09)

Contrast correction of the text. Upstream blends the 8-bit coverage of the glyphs in sRGB space
without any correction, which makes light text on a dark background thin and washed out (much
less crisp than the ClearType/DirectWrite text of other Windows applications).

- `text_contrast.rs` (new): gamma tables applied to the glyph coverage, from 1.25 for black text
  to 1.8 for light text, chosen by the luminance of the text colour.
- `lib.rs`: `mod text_contrast;`.
- `draw_functions.rs`, `fetch_blend_pixel`, branch `TexturePixelFormat::AlphaMap` (used only for
  glyphs): the coverage goes through the table before it is multiplied by the alpha.
