//! Widths of the entry list columns (step 4.20, D136; space and group width, step 4.22, D139).
//!
//! The app decides the widths; the GUI draws them. Until the user drags a border of the list
//! header the widths are **fitted to the content**: every time the list shows another set of
//! rows (a group, a search, a change of entries) they are computed again from *all* the rows
//! shown, not only the ones in view. Once the user has dragged a border (or double-clicked one
//! to fit that column) the three widths are the user's: they stay as they are, are written to
//! `settings.conf` (`column_title`, `column_username`, `column_third` for the URL and
//! `column_group` for the group shown by a search) and are read at the next start. The third
//! column has two widths of the user, one for the URL and one for the group (D139/915); a width
//! the user has not set is fitted. "Automatic widths" in the header menu forgets them all.
//!
//! # The room of the list
//!
//! The GUI tells the app how many pixels the three columns have together. The fitted columns
//! never take more than what the user's columns leave: when they would, they get narrower in
//! proportion, down to 40 px each (D139/913). The user's columns stay as they are.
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

/// The widths the user chose (D136, D139/915). A width that is `None` is fitted to the content.
/// The third column has one width for the URL and one for the group of a search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct UserColumns {
    pub title: Option<u16>,
    pub username: Option<u16>,
    pub url: Option<u16>,
    pub group: Option<u16>,
}

impl UserColumns {
    /// The width the user chose for `column` (`searching`: the third is the group).
    pub(crate) fn get(&self, column: Column, searching: bool) -> Option<u16> {
        match column {
            Column::Title => self.title,
            Column::Username => self.username,
            Column::Third if searching => self.group,
            Column::Third => self.url,
        }
    }

    /// The user chose these three widths for the list as it is now (the third is the group
    /// while `searching`). The other width of the third column is left as it was.
    pub(crate) fn set_all(&mut self, widths: ColumnWidths, searching: bool) {
        self.title = Some(widths.title);
        self.username = Some(widths.username);
        if searching {
            self.group = Some(widths.third);
        } else {
            self.url = Some(widths.third);
        }
    }

    fn locked(&self, searching: bool) -> [bool; 3] {
        [
            self.title.is_some(),
            self.username.is_some(),
            self.get(Column::Third, searching).is_some(),
        ]
    }
}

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

/// The width that fits `column` alone, and not more than the room the other two columns leave
/// when the room `space` is known.
pub(crate) fn fit_column(
    rows: &RowView,
    searching: bool,
    column: Column,
    current: ColumnWidths,
    space: Option<u16>,
) -> u16 {
    let fitted = to_width(widest(rows, &[column], searching)[index(column)]);
    let Some(space) = space else {
        return fitted;
    };
    let others = [Column::Title, Column::Username, Column::Third]
        .into_iter()
        .filter(|c| *c != column)
        .map(|c| u32::from(current.get(c)))
        .sum::<u32>();
    let room = u32::from(space).saturating_sub(others);
    let room = u16::try_from(room).unwrap_or(u16::MAX);
    fitted.min(room.max(ColumnWidths::MIN))
}

/// Returns the user's widths directly when all three columns are fixed by the user (`None`
/// otherwise), letting callers skip row-order and natural-width computation completely.
pub(crate) fn all_user(user: UserColumns, searching: bool) -> Option<ColumnWidths> {
    Some(ColumnWidths {
        title: user.get(Column::Title, searching)?,
        username: user.get(Column::Username, searching)?,
        third: user.get(Column::Third, searching)?,
    })
}

/// Combines the user's fixed widths with pre-computed unconstrained natural `fitted` widths and
/// narrows the fitted ones to `space` when known (`O(1)`, zero allocations).
pub(crate) fn widths_from_fitted(
    user: UserColumns,
    fitted: ColumnWidths,
    searching: bool,
    space: Option<u16>,
) -> ColumnWidths {
    let locked = user.locked(searching);
    let own = |column| user.get(column, searching);
    let mixed = ColumnWidths {
        title: own(Column::Title).unwrap_or(fitted.title),
        username: own(Column::Username).unwrap_or(fitted.username),
        third: own(Column::Third).unwrap_or(fitted.third),
    };
    match space {
        Some(space) => mixed.fitted_into(space, locked),
        None => mixed,
    }
}

/// What the list shows: the user's widths where there are any, the fitted ones elsewhere, the
/// fitted ones narrowed to the room `space` when it is known (D139/913).
#[cfg(test)]
pub(crate) fn widths(
    user: UserColumns,
    rows: &RowView,
    searching: bool,
    space: Option<u16>,
) -> ColumnWidths {
    if let Some(fixed) = all_user(user, searching) {
        return fixed;
    }
    widths_from_fitted(user, fit(rows, searching), searching, space)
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
            group: aegis_ui_api::GroupId::from_bytes([0; 16]),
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
        assert_eq!(
            fit_column(&rows, true, Column::Third, ColumnWidths::default(), None),
            group
        );
    }

    #[test]
    fn user_widths_win_over_the_fitted_ones() {
        let rows = view(vec![row(1, "t", "u", "x.io", "Group")]);
        let mut own = UserColumns::default();
        own.set_all(
            ColumnWidths {
                title: 200,
                username: 90,
                third: 70,
            },
            false,
        );
        let shown = widths(own, &rows, false, None);
        assert_eq!((shown.title, shown.username, shown.third), (200, 90, 70));
        // the group has no width of the user's: it is fitted
        let group = widths(own, &rows, true, None);
        assert_eq!((group.title, group.username), (200, 90));
        assert_eq!(group.third, fit(&rows, true).third);
        assert_eq!(
            widths(UserColumns::default(), &rows, false, None),
            fit(&rows, false)
        );
    }

    fn long_rows() -> RowView {
        view(vec![row(
            1,
            &"t".repeat(80),
            &"u".repeat(80),
            &"w".repeat(80),
            &"g".repeat(80),
        )])
    }

    #[test]
    fn fitted_columns_shrink_in_proportion_to_the_room() {
        let rows = long_rows();
        let natural = widths(UserColumns::default(), &rows, false, None);
        assert_eq!(
            natural.title + natural.username + natural.third,
            3 * MAX_AUTO
        );
        let small = widths(UserColumns::default(), &rows, false, Some(300));
        assert!(small.title + small.username + small.third <= 300);
        assert!(small.title >= ColumnWidths::MIN);
        // enough room: no change
        assert_eq!(
            widths(UserColumns::default(), &rows, false, Some(2000)),
            natural
        );
        // no room: the minimum
        let none = widths(UserColumns::default(), &rows, false, Some(20));
        assert_eq!((none.title, none.username, none.third), (40, 40, 40));
    }

    #[test]
    fn user_columns_stay_and_the_fitted_ones_take_what_is_left() {
        let rows = long_rows();
        let mut own = UserColumns {
            title: Some(250),
            ..UserColumns::default()
        };
        let shown = widths(own, &rows, false, Some(400));
        assert_eq!(shown.title, 250, "the user's width is not touched");
        assert!(shown.title + shown.username + shown.third <= 400);
        // all of them the user's: the room does not matter
        own.username = Some(300);
        own.url = Some(300);
        let all = widths(own, &rows, false, Some(100));
        assert_eq!((all.title, all.username, all.third), (250, 300, 300));
    }

    #[test]
    fn fitting_one_column_is_limited_by_the_room_the_others_leave() {
        let rows = long_rows();
        let current = ColumnWidths {
            title: 100,
            username: 100,
            third: 100,
        };
        let alone = fit_column(&rows, false, Column::Third, current, None);
        assert_eq!(alone, MAX_AUTO);
        assert_eq!(
            fit_column(&rows, false, Column::Third, current, Some(1000)),
            alone
        );
        assert_eq!(
            fit_column(&rows, false, Column::Third, current, Some(350)),
            150
        );
        assert_eq!(
            fit_column(&rows, false, Column::Third, current, Some(100)),
            ColumnWidths::MIN
        );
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
