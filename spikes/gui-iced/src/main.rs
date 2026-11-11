#![windows_subsystem = "windows"]
mod tray;

use iced::futures::StreamExt;
use iced::theme::Palette;
use iced::widget::{button, column, container, mouse_area, row, scrollable, text, text_input, Space};
use iced::{
    border, event, keyboard, window, Background, Border, Color, Element, Font, Length, Size,
    Subscription, Task, Theme,
};
use std::time::Instant;

const fn rgb(r: u8, g: u8, b: u8) -> Color {
    Color::from_rgb(r as f32 / 255.0, g as f32 / 255.0, b as f32 / 255.0)
}
const BG: Color = rgb(0x1e, 0x1f, 0x22);
const PANEL: Color = rgb(0x2b, 0x2d, 0x30);
const BORDER: Color = rgb(0x3c, 0x3f, 0x41);
const TEXT: Color = rgb(0xdf, 0xe1, 0xe5);
const TEXT2: Color = rgb(0x9d, 0xa0, 0xa8);
const ACCENT: Color = rgb(0x35, 0x74, 0xf0);

const UI_FONT: Font = Font::with_name("Segoe UI");
const ICON_FONT: Font = Font::with_name("Segoe Fluent Icons");
const ROW_H: f32 = 28.0;
const OVERSCAN: usize = 6;
const N: usize = 2000;
const SITES: [&str; 20] = [
    "alpha", "bravo", "cobalt", "delta", "ember", "falcon", "garnet", "harbor", "indigo", "jasper",
    "kestrel", "lumen", "meadow", "nimbus", "onyx", "prism", "quartz", "raven", "solace", "tundra",
];
// (name, depth): 4 roots (depth 0), each followed by 2 children (depth 1)
const GROUPS: [(&str, u8); 12] = [
    ("General", 0),
    ("Email", 1),
    ("Banking", 1),
    ("Work", 0),
    ("Servers", 1),
    ("VPN", 1),
    ("Social", 0),
    ("Forums", 1),
    ("Streaming", 1),
    ("Shopping", 0),
    ("Retail", 1),
    ("Travel", 1),
];

struct Entry {
    title: String,
    title_lc: String,
    user: String,
    url: String,
    modified: String,
    password: String,
}

const NOTES: &str = "This is a fake note used by the GUI spike. It contains two fixed sentences of placeholder text.";

fn make_entries() -> Vec<Entry> {
    (0..N)
        .map(|i| {
            let site = SITES[i % SITES.len()];
            let title = format!("Entry {i:04} — {site}");
            Entry {
                title_lc: title.to_lowercase(),
                title,
                user: format!("user{i}@example.com"),
                url: format!("https://{site}.example.com/login"),
                modified: format!("2026-{:02}-{:02}", 1 + i % 12, 1 + i % 28),
                password: format!("pw-{i}-Zx9!"),
            }
        })
        .collect()
}

struct App {
    entries: Vec<Entry>,
    filtered: Vec<usize>,
    selected: usize, // entry index
    search: String,
    group: usize,
    expanded: [bool; 4],
    show_pw: bool,
    scroll_y: f32,
    viewport_h: f32,
    window: Option<window::Id>,
    in_tray: bool,
    awaiting_frame: bool,
    restore_requested: Option<Instant>,
    startup_ms: u64,
    selftest: bool,
    trim: bool,
}

#[derive(Debug, Clone)]
enum Msg {
    Opened,
    FrameEvent(window::Event),
    Resized(Size),
    CloseRequested,
    Closed,
    TrayClick,
    Search(String),
    Select(usize),
    Group(usize),
    Toggle(usize),
    ShowPw,
    Scrolled(scrollable::Viewport),
    Key(bool), // true = down
    Noop,
    SelfGoTray,
    SelfRestore,
    SelfExit,
}

fn env_on(k: &str) -> bool {
    std::env::var(k).map(|v| v == "1").unwrap_or(false)
}

/// Sends `m` after `ms` milliseconds without blocking the executor.
fn delay(ms: u64, m: Msg) -> Task<Msg> {
    let (tx, rx) = iced::futures::channel::oneshot::channel();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(ms));
        let _ = tx.send(());
    });
    Task::perform(async move { let _ = rx.await; }, move |_| m.clone())
}

fn process_age_ms() -> u64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    unsafe {
        let (mut c, mut e, mut k, mut u) =
            (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
        let _ = GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
        let now = GetSystemTimeAsFileTime();
        let f = |t: FILETIME| ((t.dwHighDateTime as u64) << 32) | t.dwLowDateTime as u64;
        f(now).saturating_sub(f(c)) / 10_000
    }
}

fn trim_working_set() {
    use windows::Win32::System::Memory::{SetProcessWorkingSetSizeEx, SETPROCESSWORKINGSETSIZEEX_FLAGS};
    use windows::Win32::System::Threading::GetCurrentProcess;
    unsafe {
        let _ = SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            usize::MAX,
            usize::MAX,
            SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
        );
    }
}

fn open_window() -> (window::Id, Task<window::Id>) {
    window::open(window::Settings {
        size: Size::new(1200.0, 760.0),
        exit_on_close_request: false,
        ..Default::default()
    })
}

impl App {
    fn boot() -> (App, Task<Msg>) {
        let (id, task) = open_window();
        (
            App {
                entries: make_entries(),
                filtered: (0..N).collect(),
                selected: 0,
                search: String::new(),
                group: 0,
                expanded: [true; 4],
                show_pw: false,
                scroll_y: 0.0,
                viewport_h: 700.0,
                window: Some(id),
                in_tray: false,
                awaiting_frame: true,
                restore_requested: None,
                startup_ms: 0,
                selftest: env_on("AEGIS_SPIKE_SELFTEST"),
                trim: env_on("AEGIS_SPIKE_TRIM"),
            },
            task.map(|_| Msg::Opened),
        )
    }

    fn go_tray(&mut self) -> Task<Msg> {
        if self.in_tray {
            return Task::none();
        }
        let Some(id) = self.window.take() else { return Task::none() };
        self.in_tray = true;
        tray::show();
        window::close(id)
    }

    fn restore(&mut self) -> Task<Msg> {
        if !self.in_tray {
            return Task::none();
        }
        self.in_tray = false;
        self.restore_requested = Some(Instant::now());
        self.awaiting_frame = true;
        self.scroll_y = 0.0;
        tray::hide();
        let (id, t) = open_window();
        self.window = Some(id);
        t.map(|_| Msg::Opened)
    }

    fn ensure_visible(&mut self, pos: usize) -> Task<Msg> {
        let top = pos as f32 * ROW_H;
        let mut y = self.scroll_y;
        if top < y {
            y = top;
        } else if top + ROW_H > y + self.viewport_h {
            y = top + ROW_H - self.viewport_h;
        }
        if (y - self.scroll_y).abs() < 0.5 {
            return Task::none();
        }
        self.scroll_y = y;
        iced::widget::operation::scroll_to(LIST_ID.clone(), scrollable::AbsoluteOffset { x: 0.0, y })
    }

    fn update(&mut self, m: Msg) -> Task<Msg> {
        match m {
            Msg::Opened | Msg::Noop => Task::none(),
            Msg::FrameEvent(window::Event::RedrawRequested(_)) => {
                self.awaiting_frame = false;
                if let Some(t) = self.restore_requested.take() {
                    if self.selftest {
                        self.log(t.elapsed().as_millis());
                        return delay(2000, Msg::SelfExit);
                    }
                } else {
                    self.startup_ms = process_age_ms();
                    if self.selftest {
                        return delay(3000, Msg::SelfGoTray);
                    }
                }
                Task::none()
            }
            Msg::FrameEvent(_) => Task::none(),
            Msg::Resized(s) => {
                // winit reports a 0x0 size when the window is minimized.
                if s.width < 1.0 || s.height < 1.0 {
                    return self.go_tray();
                }
                self.viewport_h = (s.height - 44.0 - ROW_H - 4.0).max(ROW_H);
                Task::none()
            }
            Msg::CloseRequested => iced::exit(),
            Msg::Closed => {
                if self.in_tray && self.trim {
                    std::thread::spawn(|| {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        trim_working_set();
                    });
                }
                if self.in_tray && self.selftest {
                    return delay(10_000, Msg::SelfRestore);
                }
                Task::none()
            }
            Msg::TrayClick => self.restore(),
            Msg::Search(s) => {
                let q = s.to_lowercase();
                self.filtered = (0..N).filter(|&i| self.entries[i].title_lc.contains(&q)).collect();
                self.search = s;
                self.scroll_y = 0.0;
                iced::widget::operation::scroll_to(LIST_ID.clone(), scrollable::AbsoluteOffset { x: 0.0, y: 0.0 })
            }
            Msg::Select(i) => {
                self.selected = i;
                self.show_pw = false;
                Task::none()
            }
            Msg::Group(g) => {
                self.group = g;
                Task::none()
            }
            Msg::Toggle(r) => {
                self.expanded[r] = !self.expanded[r];
                Task::none()
            }
            Msg::ShowPw => {
                self.show_pw = !self.show_pw;
                Task::none()
            }
            Msg::Scrolled(v) => {
                self.scroll_y = v.absolute_offset().y;
                self.viewport_h = v.bounds().height;
                Task::none()
            }
            Msg::Key(down) => {
                if self.filtered.is_empty() {
                    return Task::none();
                }
                let pos = self.filtered.iter().position(|&i| i == self.selected);
                let np = match (pos, down) {
                    (None, _) => 0,
                    (Some(p), true) => (p + 1).min(self.filtered.len() - 1),
                    (Some(p), false) => p.saturating_sub(1),
                };
                self.selected = self.filtered[np];
                self.show_pw = false;
                self.ensure_visible(np)
            }
            Msg::SelfGoTray => self.go_tray(),
            Msg::SelfRestore => self.restore(),
            Msg::SelfExit => iced::exit(),
        }
    }

    fn log(&self, restore_ms: u128) {
        use std::io::Write;
        let line = format!(
            "name=iced variant=iced-tiny-skia trim={} startup_ms={} restore_ms={}\n",
            self.trim as u8, self.startup_ms, restore_ms
        );
        if let Ok(mut f) =
            std::fs::OpenOptions::new().create(true).append(true).open("spike-timings.log")
        {
            let _ = f.write_all(line.as_bytes());
        }
    }

    fn subscription(&self) -> Subscription<Msg> {
        let mut subs = vec![
            Subscription::run(|| tray::click_receiver().map(|_| Msg::TrayClick)),
            window::close_requests().map(|_| Msg::CloseRequested),
            window::close_events().map(|_| Msg::Closed),
            window::resize_events().map(|(_, s)| Msg::Resized(s)),
            event::listen_with(|e, status, _| match e {
                iced::Event::Keyboard(keyboard::Event::KeyPressed {
                    key: keyboard::Key::Named(n),
                    ..
                }) if status == event::Status::Ignored => match n {
                    keyboard::key::Named::ArrowDown => Some(Msg::Key(true)),
                    keyboard::key::Named::ArrowUp => Some(Msg::Key(false)),
                    _ => None,
                },
                _ => None,
            }),
        ];
        // Only while waiting for the first frame; otherwise every redraw would round-trip a message.
        if self.awaiting_frame {
            subs.push(window::frames().map(|t| Msg::FrameEvent(window::Event::RedrawRequested(t))));
        }
        Subscription::batch(subs)
    }

    fn view(&self, _id: window::Id) -> Element<'_, Msg> {
        let toolbar = container(
            row![
                icon_btn('\u{E710}'),
                icon_btn('\u{E70F}'),
                icon_btn('\u{E74D}'),
                icon_btn('\u{E8C8}'),
                icon_btn('\u{E72E}'),
                Space::new().width(Length::Fill),
                text_input("Search…", &self.search)
                    .on_input(Msg::Search)
                    .width(280)
                    .size(13)
                    .padding([5, 8])
                    .style(input_style),
            ]
            .spacing(6)
            .align_y(iced::Alignment::Center),
        )
        .padding([0, 10])
        .height(44)
        .width(Length::Fill)
        .align_y(iced::alignment::Vertical::Center)
        .style(|_| panel(PANEL, 0.0));

        let body = row![self.tree(), self.list(), self.details()].height(Length::Fill);
        container(column![toolbar, body]).style(|_| panel(BG, 0.0)).into()
    }

    fn tree(&self) -> Element<'_, Msg> {
        let mut col = column![].padding(6).spacing(1);
        let mut root = 0usize;
        for (i, (name, depth)) in GROUPS.iter().enumerate() {
            if *depth == 0 {
                root = i / 3;
            } else if !self.expanded[root] {
                continue;
            }
            let sel = self.group == i;
            let arrow: Element<Msg> = if *depth == 0 {
                mouse_area(
                    text(if self.expanded[root] { "\u{E70D}" } else { "\u{E76C}" })
                        .font(ICON_FONT)
                        .size(11)
                        .color(TEXT2)
                        .width(18)
                        .center(),
                )
                .on_press(Msg::Toggle(root))
                .into()
            } else {
                Space::new().width(18).into()
            };
            let label = button(text(*name).size(13).wrapping(text::Wrapping::None))
                .padding([4, 6])
                .width(Length::Fill)
                .on_press(Msg::Group(i))
                .style(move |_, st| flat(sel, st));
            col = col.push(
                row![Space::new().width(if *depth == 0 { 0 } else { 18 }), arrow, label]
                    .align_y(iced::Alignment::Center),
            );
        }
        container(scrollable(col).height(Length::Fill))
            .width(220)
            .height(Length::Fill)
            .style(|_| panel(PANEL, 1.0))
            .into()
    }

    fn list(&self) -> Element<'_, Msg> {
        let h = |s: &'static str| -> Element<'static, Msg> { text(s).size(13).color(TEXT2).into() };
        let header = container(cells(h("Title"), h("Username"), h("URL"), h("Modified")))
            .padding([0, 8])
            .height(ROW_H)
            .width(Length::Fill)
            .align_y(iced::alignment::Vertical::Center)
            .style(|_| panel(PANEL, 1.0));

        // Manual virtualization: only the rows in view (+overscan) become widgets.
        let total = self.filtered.len();
        let first = ((self.scroll_y / ROW_H) as usize).saturating_sub(OVERSCAN).min(total);
        let vis = (self.viewport_h / ROW_H) as usize + 2 * OVERSCAN + 2;
        let last = (first + vis).min(total);
        let mut col = column![Space::new().height(first as f32 * ROW_H)];
        for &ei in &self.filtered[first..last] {
            let e = &self.entries[ei];
            let sel = ei == self.selected;
            let c = |s: &str| -> Element<Msg> {
                text(s.to_owned()).size(13).wrapping(text::Wrapping::None).into()
            };
            col = col.push(
                button(cells(c(&e.title), c(&e.user), c(&e.url), c(&e.modified)))
                    .padding([0, 8])
                    .height(ROW_H)
                    .width(Length::Fill)
                    .on_press(Msg::Select(ei))
                    .style(move |_, st| flat(sel, st)),
            );
        }
        col = col.push(Space::new().height((total - last) as f32 * ROW_H));
        let list = scrollable(col)
            .id(LIST_ID.clone())
            .on_scroll(Msg::Scrolled)
            .width(Length::Fill)
            .height(Length::Fill);
        column![header, list].width(Length::Fill).into()
    }

    fn details(&self) -> Element<'_, Msg> {
        let e = &self.entries[self.selected];
        let label = |s: &'static str| text(s).size(12).color(TEXT2);
        let field = |s: &str| {
            container(text(s.to_owned()).size(13))
                .padding([6, 8])
                .width(Length::Fill)
                .style(|_| field_box())
        };
        let pw = text_input("", &e.password)
            .secure(!self.show_pw)
            .size(13)
            .padding([6, 8])
            .width(Length::Fill)
            .style(input_style);
        let toggle = button(text(if self.show_pw { "Hide" } else { "Show" }).size(13))
            .padding([6, 10])
            .on_press(Msg::ShowPw)
            .style(|_, st| flat(false, st));
        container(
            column![
                text("Details").size(16),
                label("Title"),
                field(&e.title),
                label("Username"),
                field(&e.user),
                label("URL"),
                field(&e.url),
                label("Password"),
                row![pw, toggle].spacing(6),
                label("Notes"),
                container(text(NOTES).size(13))
                    .padding(8)
                    .width(Length::Fill)
                    .height(110)
                    .style(|_| field_box()),
            ]
            .spacing(6)
            .padding(14),
        )
        .width(340)
        .height(Length::Fill)
        .style(|_| panel(PANEL, 1.0))
        .into()
    }
}

static LIST_ID: std::sync::LazyLock<iced::widget::Id> =
    std::sync::LazyLock::new(|| iced::widget::Id::new("list"));

fn cells<'a>(
    a: Element<'a, Msg>,
    b: Element<'a, Msg>,
    c: Element<'a, Msg>,
    d: Element<'a, Msg>,
) -> Element<'a, Msg> {
    let w = |e: Element<'a, Msg>, p: Length| container(e).width(p).clip(true);
    row![
        w(a, Length::FillPortion(5)),
        w(b, Length::FillPortion(4)),
        w(c, Length::FillPortion(5)),
        w(d, Length::Fixed(90.0))
    ]
    .spacing(8)
    .into()
}

fn icon_btn(c: char) -> Element<'static, Msg> {
    button(text(c.to_string()).font(ICON_FONT).size(15).center().width(20).height(20))
        .padding(6)
        .on_press(Msg::Noop)
        .style(|_, st| flat(false, st))
        .into()
}

fn panel(bg: Color, border_w: f32) -> container::Style {
    container::Style {
        background: Some(Background::Color(bg)),
        text_color: Some(TEXT),
        border: Border { color: BORDER, width: border_w, radius: 0.0.into() },
        ..Default::default()
    }
}
fn field_box() -> container::Style {
    container::Style {
        background: Some(Background::Color(BG)),
        text_color: Some(TEXT),
        border: Border { color: BORDER, width: 1.0, radius: 4.0.into() },
        ..Default::default()
    }
}
fn flat(selected: bool, st: button::Status) -> button::Style {
    let hover = matches!(st, button::Status::Hovered | button::Status::Pressed);
    let bg = if selected {
        Some(ACCENT)
    } else if hover {
        Some(BORDER)
    } else {
        None
    };
    button::Style {
        background: bg.map(Background::Color),
        text_color: TEXT,
        border: border::rounded(4),
        ..Default::default()
    }
}
fn input_style(_: &Theme, _: text_input::Status) -> text_input::Style {
    text_input::Style {
        background: Background::Color(BG),
        border: Border { color: BORDER, width: 1.0, radius: 4.0.into() },
        icon: TEXT2,
        placeholder: TEXT2,
        value: TEXT,
        selection: ACCENT,
    }
}

fn main() -> iced::Result {
    tray::start();
    iced::daemon(App::boot, App::update, App::view)
        .title(|_: &App, _| "Aegis spike — iced".to_string())
        .theme(|_: &App, _| {
            Theme::custom(
                "Aegis",
                Palette {
                    background: BG,
                    text: TEXT,
                    primary: ACCENT,
                    success: Color::from_rgb(0.3, 0.7, 0.4),
                    warning: Color::from_rgb(0.9, 0.7, 0.2),
                    danger: Color::from_rgb(0.9, 0.3, 0.3),
                },
            )
        })
        .subscription(App::subscription)
        .default_font(UI_FONT)
        .antialiasing(false)
        .run()
}
