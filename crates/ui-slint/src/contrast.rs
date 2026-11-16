//! A check of the colours of the theme (D81/275): the edge of a text field at rest has a contrast
//! of at least 3:1 (WCAG 2.x, non-text contrast) in both themes, against every surface a field
//! is on and against its own fill. The colours are read from `ui/skin.slint`, the one place they
//! are written.

const SKIN: &str = include_str!("../ui/skin.slint");

/// The smallest contrast the edge of a field may have.
const MINIMUM: f64 = 3.0;

#[derive(Clone, Copy, Debug)]
enum Theme {
    Dark,
    Light,
}

/// The colour of property `name` in `theme`, as 8-bit channels. The properties of the skin are
/// written `name: dark ? #dark : #light;`, or with a single colour for both themes.
fn colour(name: &str, theme: Theme) -> [u8; 3] {
    let prefix = format!("property <color> {name}:");
    let line = SKIN
        .lines()
        .find(|l| l.contains(&prefix))
        .unwrap_or_else(|| panic!("no property {name} in skin.slint"));
    let value = line.split_once(&prefix).expect("prefix").1;
    let value = value.split(';').next().expect("value").trim();
    let hex = match value.split_once('?') {
        Some((_, choices)) => {
            let (dark, light) = choices.split_once(':').expect("two colours");
            match theme {
                Theme::Dark => dark,
                Theme::Light => light,
            }
        }
        None => value,
    };
    parse_hex(hex.trim())
}

fn parse_hex(text: &str) -> [u8; 3] {
    let digits = text.strip_prefix('#').expect("a # colour");
    assert!(
        digits.len() == 6,
        "{text}: only opaque #rrggbb colours are checked"
    );
    let channel = |i: usize| u8::from_str_radix(&digits[i..i + 2], 16).expect("hex digits");
    [channel(0), channel(2), channel(4)]
}

/// WCAG relative luminance.
fn luminance([r, g, b]: [u8; 3]) -> f64 {
    let linear = |c: u8| {
        let c = f64::from(c) / 255.0;
        if c <= 0.03928 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)
}

/// WCAG contrast ratio, from 1 to 21.
fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

#[test]
fn the_contrast_formula_matches_the_known_extremes() {
    assert!((contrast([0, 0, 0], [255, 255, 255]) - 21.0).abs() < 1e-9);
    assert!((contrast([120, 120, 120], [120, 120, 120]) - 1.0).abs() < 1e-9);
    // #767676 on white is the classic 4.54:1
    assert!((contrast([0x76; 3], [255; 3]) - 4.54).abs() < 0.01);
}

#[test]
fn the_edge_of_a_text_field_has_a_contrast_of_at_least_3_to_1_in_both_themes() {
    // the surfaces a field sits on, and the fills inside it (enabled and disabled)
    let surfaces = ["bg", "panel", "raised", "input-bg", "disabled-bg"];
    for theme in [Theme::Dark, Theme::Light] {
        let edge = colour("field-border", theme);
        for surface in surfaces {
            let ratio = contrast(edge, colour(surface, theme));
            assert!(
                ratio >= MINIMUM,
                "{theme:?}: field-border against {surface} is {ratio:.2}:1"
            );
        }
    }
}

#[test]
fn the_edge_of_a_text_field_is_not_the_focus_or_the_error_colour() {
    for theme in [Theme::Dark, Theme::Light] {
        let edge = colour("field-border", theme);
        assert_ne!(edge, colour("focus-ring", theme), "{theme:?}");
        assert_ne!(edge, colour("danger", theme), "{theme:?}");
    }
}
