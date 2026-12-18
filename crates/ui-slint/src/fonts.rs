//! The fonts of the macOS version: the icon font is in the program (PLAN-MACOS.md, Q9), the font
//! of the texts is the system's and is looked for by name. On Windows both are system fonts with
//! fixed names (`icons.rs`, `Skin.font`) and nothing here is compiled.
//!
//! The example `gallery` has this file too (`--system macos`), to show those icons on Windows.

use std::sync::Arc;

use slint::fontique_011::fontique::{Blob, Collection};

use crate::icons::EMBEDDED_FONT;

/// The icons of `fonts/aegis-icons.ttf`, at the code points of "Segoe Fluent Icons": the tables of
/// `icons.rs` and `ui/icon.slint` hold for both. How it is made: `fonts/build_icon_font.py`.
const ICONS: &[u8] = include_bytes!("../fonts/aegis-icons.ttf");

/// The names the font of the macOS interface (San Francisco) goes by, in the order to try them.
const TEXT_FAMILIES: [&str; 2] = ["System Font", ".SF NS"];

/// Adds the icon font to `fonts`. Returns whether [`EMBEDDED_FONT`] can be used.
pub(crate) fn add_icons(fonts: &mut Collection) -> bool {
    fonts.register_fonts(Blob::new(Arc::new(ICONS)), None);
    fonts.family_by_name(EMBEDDED_FONT).is_some()
}

/// The font of the texts among those `is_known`; empty when there is none of them, which is the
/// default font of Slint.
pub(crate) fn text_family(mut is_known: impl FnMut(&str) -> bool) -> &'static str {
    TEXT_FAMILIES
        .into_iter()
        .find(|family| is_known(family))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use slint::fontique_011::fontique::CollectionOptions;

    use super::*;
    use crate::icons;

    /// Every code point written in the markup of the icons.
    fn markup_glyphs() -> Vec<char> {
        include_str!("../ui/icon.slint")
            .split("\\u{")
            .skip(1)
            .filter_map(|rest| rest.split('}').next())
            .filter_map(|code| u32::from_str_radix(code, 16).ok())
            .filter_map(char::from_u32)
            .collect()
    }

    #[test]
    fn the_icon_font_has_every_icon_of_the_program() {
        let mut fonts = Collection::new(CollectionOptions {
            shared: false,
            system_fonts: false,
        });
        assert!(add_icons(&mut fonts));
        let family = fonts.family_by_name(EMBEDDED_FONT).expect("the family");
        let font = family.default_font().expect("a font");
        let map = font.charmap_index().charmap(ICONS).expect("a charmap");

        let markup = markup_glyphs();
        assert!(markup.len() > 40, "{} found in the markup", markup.len());
        let standard = (0..=68_u8).map(icons::standard_glyph);
        for glyph in standard.chain([icons::FALLBACK_GLYPH]).chain(markup) {
            let found = map.map(glyph);
            assert!(
                found.is_some_and(|id| id != 0),
                "no icon for U+{:04X}",
                u32::from(glyph)
            );
        }
        assert!(map.map('a').is_none_or(|id| id == 0), "only icons");
    }

    #[test]
    fn the_text_font_is_the_first_known_name_of_the_system_font() {
        assert_eq!(text_family(|_| true), "System Font");
        assert_eq!(text_family(|name| name == ".SF NS"), ".SF NS");
        assert_eq!(text_family(|_| false), "");
    }
}
