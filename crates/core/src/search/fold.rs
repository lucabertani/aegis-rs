//! Text folding for search: lowercase, accents removed, so that "citta" finds "Città".
//!
//! No dependency is used for Unicode normalization; the accent removal is a hand-written table.
//! What it covers:
//!
//! * full Unicode lowercasing (`char::to_lowercase`), so Greek, Cyrillic, etc. match without
//!   regard to case;
//! * the accented letters of Latin-1 Supplement (U+00C0..U+00FF) and Latin Extended-A
//!   (U+0100..U+017F), which cover Western, Central and Northern European languages, folded to
//!   their base letter (`ß` to `ss`, `æ` to `ae`, `œ` to `oe`, `ø` to `o`, `ł` to `l`, ...);
//! * combining marks U+0300..U+036F are dropped, so text already in decomposed form (NFD,
//!   as some systems produce) folds like its precomposed form.
//!
//! Not covered: Latin Extended-B and Additional (Vietnamese precomposed letters, `ǎ`, `ṡ`, ...),
//! and non-Latin scripts beyond lowercasing. Those characters are kept as they are and still
//! match themselves; they just do not match their unaccented counterpart.

/// Base letters for U+0100..=U+017F (lowercase and uppercase alike), one byte per code point.
const LATIN_EXT_A: &[u8; 128] = b"aaaaaa\
cccccccc\
dddd\
eeeeeeeeee\
gggggggg\
hhhh\
iiiiiiiiii\
ii\
jj\
kkk\
llllllllll\
nnnnnnnnn\
oooooo\
oo\
rrrrrr\
ssssssss\
tttttt\
uuuuuuuuuuuu\
ww\
yyy\
zzzzzz\
s";

/// Appends the folded form of `text` to `out`.
pub(crate) fn fold_into(out: &mut String, text: &str) {
    for ch in text.chars() {
        if ch.is_ascii() {
            out.push(ch.to_ascii_lowercase());
            continue;
        }
        for lower in ch.to_lowercase() {
            push_base(out, lower);
        }
    }
}

/// The folded form of `text`.
pub(crate) fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    fold_into(&mut out, text);
    out
}

/// Appends an already lowercased character with its accent removed.
fn push_base(out: &mut String, ch: char) {
    match ch {
        '\u{300}'..='\u{36f}' => {}
        'ß' => out.push_str("ss"),
        'æ' => out.push_str("ae"),
        'œ' => out.push_str("oe"),
        'à'..='å' => out.push('a'),
        'ç' => out.push('c'),
        'ð' => out.push('d'),
        'è'..='ë' => out.push('e'),
        'ì'..='ï' => out.push('i'),
        'ñ' => out.push('n'),
        'ò'..='ö' | 'ø' => out.push('o'),
        'ù'..='ü' => out.push('u'),
        'ý' | 'ÿ' => out.push('y'),
        '\u{100}'..='\u{17f}' => {
            let index = usize::try_from(u32::from(ch) - 0x100).unwrap_or(0);
            out.push(char::from(LATIN_EXT_A[index]));
        }
        other => out.push(other),
    }
}
