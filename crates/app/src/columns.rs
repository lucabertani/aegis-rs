//! Widths of the entry list columns (step 4.20, D136).
//!
//! The app decides the widths; the GUI draws them. Until the user drags a border of the list
//! header the widths are **fitted to the content**: every time the list shows another set of
//! rows (a group, a search, a change of entries) they are computed again from *all* the rows
//! shown, not only the ones in view. Once the user has dragged a border (or double-clicked one
//! to fit that column) the three widths are the user's: they stay as they are, are written to
//! `settings.conf` (`column_title`, `column_username`, `column_third`) and are read at the
//! next start.
//!
//! # How the text is measured
//!
//! The app has no font. A width is *estimated* from the characters: each character class has a
//! width in thousandths of the font size (narrow letters and punctuation, normal letters and
//! digits, capitals, wide letters, full-width East Asian characters), added up and multiplied
//! by the font size of the list (13 px). The estimate is a little generous, so a fitted column
//! rarely elides its longest value; the GUI still elides what does not fit. Only the first
//! [`MAX_CHARS`] characters of a value count (a column never gets wider than [`MAX_AUTO`]
//! anyway). The cost is one pass over the text of the rows shown: no allocation, no font
//! lookup (about a millisecond for 5,000 rows, see the test `fitting_five_thousand_rows_is_fast`).

use aegis_ui_api::{Column, ColumnWidths, EntryRow, RowView};

/// Font size of the list, in logical pixels (`Skin.font-size`).
const FONT_PX: u32 = 13;
/// Space added to the longest value: the elision dots must not appear for a value that fits.
const SLACK_PX: u32 = 10;
/// Narrowest fitted column.
pub(crate) const MIN_AUTO: u16 = 60;
/// Widest fitted column (a very long URL would take the whole window).
pub(crate) const MAX_AUTO: u16 = 420;
/// Characters of a value that are measured.
const MAX_CHARS: usize = 160;

/// Estimated width of `c`, in thousandths of the font size.
fn char_milli_em(c: char) -> u32 {
    match c {
        'i' | 'j' | 'l' | 'I' | '.' | ',' | ':' | ';' | '!' | '|' | '\'' | '`' | ' ' => 300,
        'f' | 't' | 'r' | '(' | ')' | '[' | ']' | '/' | '-' | '"' => 400,
        'm' | 'w' | 'M' | 'W' | '@' | '%' => 900,
        'A'..='Z' => 680,
        c if c.is_ascii() => 560,
        // full-width and East Asian blocks
        c if (c as u32) >= 0x2E80 => 1000,
        _ => 600,
    }
}

/// Estimated width of `text` in logical pixels, rounded up.
pub(crate) fn text_width(text: &str) -> u32 {
    let milli: u32 = text.chars().take(MAX_CHARS).map(char_milli_em).sum();
    (milli * FONT_PX).div_ceil(1000)
}

fn cell_width(row: &EntryRow, column: Column, searching: bool) -> u32 {
    match column {
        Column::Title => text_width(row.title()),
        Column::Username => text_width(row.username()),
        Column::Third => {
            if searching {
                text_width(&row.group_path)
            } else {
                text_width(row.url())
            }
        }
    }
}

fn widest(rows: &RowView, columns: &[Column], searching: bool) -> [u32; 3] {
    let mut widest = [0u32; 3];
    for position in 0..rows.len() {
        let Some(row) = rows.row(position) else {
            continue;
        };
        for column in columns {
            let slot = &mut widest[index(*column)];
            *slot = (*slot).max(cell_width(row, *column, searching));
        }
    }
    widest
}

fn index(column: Column) -> usize {
    match column {
        Column::Title => 0,
        Column::Username => 1,
        Column::Third => 2,
    }
}

fn to_width(content: u32) -> u16 {
    let wanted = content + SLACK_PX;
    u16::try_from(wanted)
        .unwrap_or(u16::MAX)
        .clamp(MIN_AUTO, MAX_AUTO)
}

/// The three widths that fit every row of `rows` (`searching`: the third column is the group).
pub(crate) fn fit(rows: &RowView, searching: bool) -> ColumnWidths {
    let w = widest(
        rows,
        &[Column::Title, Column::Username, Column::Third],
        searching,
    );
    ColumnWidths {
        title: to_width(w[0]),
        username: to_width(w[1]),
        third: to_width(w[2]),
    }
}

/// The width that fits `column` alone.
pub(crate) fn fit_column(rows: &RowView, searching: bool, column: Column) -> u16 {
    to_width(widest(rows, &[column], searching)[index(column)])
}

/// What the list shows: the user's widths when there are any, else the fitted ones.
pub(crate) fn widths(user: Option<ColumnWidths>, rows: &RowView, searching: bool) -> ColumnWidths {
    user.unwrap_or_else(|| fit(rows, searching))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use aegis_ui_api::{EntryId, Revision, RowOrder, RowTable, RowText};

    use super::*;

    fn row(n: u64, title: &str, user: &str, url: &str, group: &str) -> EntryRow {
        EntryRow {
            id: {
                let mut bytes = [0u8; 16];
                bytes[..8].copy_from_slice(&n.to_le_bytes());
                EntryId::from_bytes(bytes)
            },
            text: RowText::new(title, user, url),
            group_path: Arc::from(group),
            icon: None,
            expired: false,
            has_totp: false,
            has_attachments: false,
            in_recycle_bin: false,
        }
    }

    fn view(rows: Vec<EntryRow>) -> RowView {
        let revision = Revision::new(1);
        let indices: Vec<u32> = (0..rows.len() as u32).collect();
        RowView {
            table: RowTable {
                revision,
                rows: rows.into(),
            },
            order: RowOrder {
                table: revision,
                indices: indices.into(),
            },
        }
    }

    #[test]
    fn narrow_text_is_narrower_than_wide_text() {
        assert!(text_width("illi") < text_width("abcd"));
        assert!(text_width("abcd") < text_width("MMMM"));
        assert!(text_width("abcd") < text_width("日本語テ"));
        assert_eq!(text_width(""), 0);
    }

    #[test]
    fn only_the_start_of_a_long_value_is_measured() {
        let long = "a".repeat(10_000);
        assert_eq!(text_width(&long), text_width(&"a".repeat(MAX_CHARS)));
    }

    #[test]
    fn the_widest_row_decides_and_the_bounds_hold() {
        let rows = view(vec![
            row(1, "Bank", "me", "", ""),
            row(
                2,
                "A much longer title for an entry",
                "me@example.com",
                "",
                "",
            ),
            row(3, "x", "", &"u".repeat(500), ""),
        ]);
        let w = fit(&rows, false);
        assert!(w.title > text_width("Bank") as u16);
        assert_eq!(
            w.title,
            to_width(text_width("A much longer title for an entry"))
        );
        assert_eq!(w.third, MAX_AUTO, "a huge URL is capped");
        let empty = fit(&view(Vec::new()), false);
        assert_eq!(
            empty,
            ColumnWidths {
                title: MIN_AUTO,
                username: MIN_AUTO,
                third: MIN_AUTO
            }
        );
    }

    #[test]
    fn the_third_column_follows_search_mode() {
        let rows = view(vec![row(
            1,
            "t",
            "u",
            "x.io",
            "Work/Clients/Very long group path",
        )]);
        let url = fit(&rows, false).third;
        let group = fit(&rows, true).third;
        assert!(group > url);
        assert_eq!(fit_column(&rows, true, Column::Third), group);
    }

    #[test]
    fn user_widths_win_over_the_fitted_ones() {
        let rows = view(vec![row(1, "t", "u", "x.io", "")]);
        let own = ColumnWidths {
            title: 200,
            username: 90,
            third: 70,
        };
        assert_eq!(widths(Some(own), &rows, false), own);
        assert_eq!(widths(None, &rows, false), fit(&rows, false));
    }

    #[test]
    fn fitting_five_thousand_rows_is_fast() {
        let rows = view(
            (0..5000)
                .map(|n| {
                    row(
                        n,
                        &format!("Entry number {n} with a fairly long title"),
                        &format!("user{n}@example.com"),
                        &format!("https://www.example.com/path/{n}/login"),
                        "Work/Clients",
                    )
                })
                .collect(),
        );
        let start = std::time::Instant::now();
        for _ in 0..20 {
            std::hint::black_box(fit(&rows, false));
        }
        let each = start.elapsed() / 20;
        eprintln!("fit of 5000 rows: {each:?}");
        // generous: a debug build is far slower than the release one
        assert!(each < std::time::Duration::from_millis(100), "{each:?}");
    }
}
