use std::rc::Rc;

use gpui::{
    div, prelude::*, px, rgb, App, Context, Entity, Focusable, IntoElement, ParentElement, Render,
    SharedString, Styled, Subscription, Window,
};
use gpui_component::{
    button::{Button, ButtonVariants},
    h_flex,
    input::{Input, InputEvent, InputState},
    list::ListItem,
    table::{Column, Table, TableDelegate, TableEvent, TableState},
    tree::{tree, TreeItem, TreeState},
    v_flex, Icon, IconName, Sizable, Size,
};

use crate::data::{make_entries, Entry};

pub const BG: u32 = 0x1e1f22;
pub const PANEL: u32 = 0x2b2d30;
pub const BORDER: u32 = 0x3c3f41;
pub const TEXT: u32 = 0xdfe1e5;
pub const TEXT2: u32 = 0x9da0a8;

pub struct EntryDelegate {
    entries: Rc<Vec<Entry>>,
    rows: Vec<usize>,
    columns: Vec<Column>,
}

impl TableDelegate for EntryDelegate {
    fn columns_count(&self, _: &App) -> usize {
        self.columns.len()
    }
    fn rows_count(&self, _: &App) -> usize {
        self.rows.len()
    }
    fn column(&self, ix: usize, _: &App) -> &Column {
        &self.columns[ix]
    }
    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        _: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let e = &self.entries[self.rows[row_ix]];
        match col_ix {
            0 => e.title.clone(),
            1 => e.username.clone(),
            2 => e.url.clone(),
            _ => e.modified.clone(),
        }
    }
}

pub struct AppView {
    entries: Rc<Vec<Entry>>,
    search: Entity<InputState>,
    tree: Entity<TreeState>,
    table: Entity<TableState<EntryDelegate>>,
    password: Entity<InputState>,
    selected: Option<usize>,
    on_first_frame: Option<Box<dyn FnOnce(&mut App)>>,
    _subs: Vec<Subscription>,
}

fn icon(path: &'static str) -> Icon {
    Icon::empty().path(path)
}

impl AppView {
    pub fn new(
        on_first_frame: Box<dyn FnOnce(&mut App)>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let entries = Rc::new(make_entries());

        let search = cx.new(|cx| InputState::new(window, cx).placeholder("Search\u{2026}"));
        let password = cx.new(|cx| InputState::new(window, cx).masked(true));

        let mut roots = Vec::new();
        for r in 0..4 {
            roots.push(
                TreeItem::new(format!("g{r}"), format!("Group {}", r + 1))
                    .expanded(true)
                    .child(TreeItem::new(format!("g{r}a"), format!("Group {}.1", r + 1)))
                    .child(TreeItem::new(format!("g{r}b"), format!("Group {}.2", r + 1))),
            );
        }
        let tree = cx.new(|cx| TreeState::new(cx).items(roots));
        tree.update(cx, |t, cx| t.set_selected_index(Some(1), cx));

        let delegate = EntryDelegate {
            entries: entries.clone(),
            rows: (0..entries.len()).collect(),
            columns: vec![
                Column::new("title", "Title").width(px(210.)),
                Column::new("user", "Username").width(px(170.)),
                Column::new("url", "URL").width(px(190.)),
                Column::new("mod", "Modified").width(px(90.)),
            ],
        };
        let table = cx.new(|cx| {
            TableState::new(delegate, window, cx)
                .col_resizable(false)
                .col_movable(false)
                .sortable(false)
        });

        let mut subs = Vec::new();
        subs.push(cx.subscribe_in(&search, window, |this, _, ev: &InputEvent, window, cx| {
            if matches!(ev, InputEvent::Change) {
                this.apply_filter(window, cx);
            }
        }));
        subs.push(cx.subscribe_in(&table, window, |this, table, ev: &TableEvent, window, cx| {
            if let TableEvent::SelectRow(ix) = ev {
                let e = table.read(cx).delegate().rows.get(*ix).copied();
                this.show_entry(e, window, cx);
            }
        }));

        let mut this = Self {
            entries,
            search,
            tree,
            table,
            password,
            selected: None,
            on_first_frame: Some(on_first_frame),
            _subs: subs,
        };
        this.show_entry(Some(0), window, cx);
        this.table.update(cx, |t, cx| t.set_selected_row(0, cx));
        let fh = this.table.focus_handle(cx);
        window.focus(&fh);
        this
    }

    fn apply_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let q = self.search.read(cx).value().to_lowercase();
        let entries = self.entries.clone();
        let rows: Vec<usize> = (0..entries.len())
            .filter(|&i| q.is_empty() || entries[i].title.to_lowercase().contains(&q))
            .collect();
        let first = rows.first().copied();
        self.table.update(cx, |t, cx| {
            t.delegate_mut().rows = rows;
            t.refresh(cx);
        });
        self.show_entry(first, window, cx);
        cx.notify();
    }

    fn show_entry(&mut self, e: Option<usize>, window: &mut Window, cx: &mut Context<Self>) {
        self.selected = e;
        let pw = e.map(|i| self.entries[i].password.clone()).unwrap_or_default();
        self.password.update(cx, |s, cx| s.set_value(pw, window, cx));
        cx.notify();
    }

    fn field(label: &'static str, value: SharedString) -> impl IntoElement {
        v_flex()
            .gap_1()
            .child(div().text_size(px(12.)).text_color(rgb(TEXT2)).child(label))
            .child(div().text_color(rgb(TEXT)).child(value))
    }
}

impl Render for AppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if let Some(cb) = self.on_first_frame.take() {
            // Runs at the start of the next frame request, i.e. after the first frame was drawn and presented.
            window.on_next_frame(move |_, cx| cb(cx));
            window.request_animation_frame();
        }
        let _ = cx;

        let toolbar = h_flex()
            .h(px(44.))
            .flex_shrink_0()
            .px_2()
            .gap_1()
            .items_center()
            .bg(rgb(PANEL))
            .border_b_1()
            .border_color(rgb(BORDER))
            .child(Button::new("new").icon(icon("icons/plus.svg")).ghost())
            .child(Button::new("edit").icon(icon("icons/pencil.svg")).ghost())
            .child(Button::new("del").icon(icon("icons/trash.svg")).ghost())
            .child(Button::new("copy").icon(icon("icons/copy.svg")).ghost())
            .child(Button::new("lock").icon(icon("icons/lock.svg")).ghost())
            .child(div().flex_1())
            .child(
                div().w(px(280.)).child(
                    Input::new(&self.search)
                        .prefix(Icon::new(IconName::Search).size_4())
                        .cleanable(false),
                ),
            );

        let groups = div()
            .w(px(220.))
            .h_full()
            .flex_shrink_0()
            .bg(rgb(PANEL))
            .border_r_1()
            .border_color(rgb(BORDER))
            .p_1()
            .child(tree(&self.tree, |ix, entry, _sel, _w, _cx| {
                let item = entry.item();
                let chev: gpui::AnyElement = if entry.is_folder() {
                    Icon::empty()
                        .path(if entry.is_expanded() {
                            "icons/chevron-down.svg"
                        } else {
                            "icons/chevron-right.svg"
                        })
                        .size_3()
                        .into_any_element()
                } else {
                    div().w(px(12.)).into_any_element()
                };
                ListItem::new(ix)
                    .pl(px(8. + 16. * entry.depth() as f32))
                    .child(h_flex().gap_2().items_center().child(chev).child(item.label.clone()))
            }));

        let list = div()
            .flex_1()
            .min_w_0()
            .h_full()
            .child(Table::new(&self.table).with_size(Size::XSmall).bordered(false));

        let e = self.selected.map(|i| self.entries[i].clone());
        let (title, user, url, notes) = match &e {
            Some(e) => (e.title.clone(), e.username.clone(), e.url.clone(), e.notes.clone()),
            None => Default::default(),
        };
        let details = v_flex()
            .w(px(340.))
            .h_full()
            .flex_shrink_0()
            .gap_3()
            .p_3()
            .bg(rgb(PANEL))
            .border_l_1()
            .border_color(rgb(BORDER))
            .child(Self::field("Title", title))
            .child(Self::field("Username", user))
            .child(Self::field("URL", url))
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(12.)).text_color(rgb(TEXT2)).child("Password"))
                    .child(Input::new(&self.password).mask_toggle()),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(div().text_size(px(12.)).text_color(rgb(TEXT2)).child("Notes"))
                    .child(
                        div()
                            .p_2()
                            .h(px(120.))
                            .border_1()
                            .border_color(rgb(BORDER))
                            .rounded(px(4.))
                            .bg(rgb(BG))
                            .text_color(rgb(TEXT))
                            .child(notes),
                    ),
            );

        v_flex()
            .size_full()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .text_size(px(13.))
            .child(toolbar)
            .child(h_flex().flex_1().min_h_0().child(groups).child(list).child(details))
    }
}
