#![windows_subsystem = "windows"]

mod data;
mod sys;
mod ui;

use std::borrow::Cow;
use std::io::Write;
use std::time::{Duration, Instant};

use gpui::{
    div, point, px, rgb, size, AnyWindowHandle, App, AppContext, Application, AssetSource, Bounds,
    Context, Global, Hsla, IntoElement, Render, SharedString, TitlebarOptions, Window,
    WindowBounds, WindowHandle, WindowOptions,
};
use gpui_component::{Root, Theme, ThemeMode};
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

struct Assets;

macro_rules! icons {
    ($($n:literal),*) => {
        fn icon_bytes(path: &str) -> Option<&'static [u8]> {
            match path {
                $(concat!("icons/", $n, ".svg") => Some(include_bytes!(concat!("../assets/icons/", $n, ".svg"))),)*
                _ => None,
            }
        }
    };
}
icons!("plus", "pencil", "trash", "copy", "lock", "chevron-right", "chevron-down", "eye", "eye-off", "search");

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui::Result<Option<Cow<'static, [u8]>>> {
        Ok(icon_bytes(path).map(Cow::Borrowed))
    }
    fn list(&self, _path: &str) -> gpui::Result<Vec<SharedString>> {
        Ok(vec![])
    }
}

struct Blank;
impl Render for Blank {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

#[derive(Default)]
struct Ui {
    main: Option<WindowHandle<Root>>,
    anchor: Option<AnyWindowHandle>,
    trim: bool,
    startup_ms: Option<u128>,
    restore_ms: Option<u128>,
}
impl Global for Ui {}

fn env_on(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

fn hsla(h: u32) -> Hsla {
    rgb(h).into()
}

fn apply_theme(cx: &mut App) {
    Theme::change(ThemeMode::Dark, None, cx);
    let t = Theme::global_mut(cx);
    t.font_family = "Segoe UI".into();
    t.font_size = px(13.);
    t.radius = px(4.);
    t.shadow = false;
    let (bg, panel, border, text, text2, accent) = (
        hsla(ui::BG),
        hsla(ui::PANEL),
        hsla(ui::BORDER),
        hsla(ui::TEXT),
        hsla(ui::TEXT2),
        hsla(0x3574f0),
    );
    let hover = hsla(0x35373b);
    t.background = bg;
    t.foreground = text;
    t.border = border;
    t.input = border;
    t.muted = panel;
    t.muted_foreground = text2;
    t.primary = accent;
    t.primary_hover = accent;
    t.primary_active = accent;
    t.primary_foreground = hsla(0xffffff);
    t.accent = hover;
    t.accent_foreground = text;
    t.ring = accent;
    t.caret = text;
    t.selection = accent.opacity(0.5);
    t.popover = panel;
    t.popover_foreground = text;
    t.secondary = panel;
    t.secondary_hover = hover;
    t.secondary_active = border;
    t.secondary_foreground = text;
    t.list = panel;
    t.list_even = panel;
    t.list_head = panel;
    t.list_hover = hover;
    t.list_active = accent;
    t.list_active_border = accent;
    t.table = bg;
    t.table_even = bg;
    t.table_head = panel;
    t.table_head_foreground = text2;
    t.table_hover = panel;
    t.table_active = accent.opacity(0.4);
    t.table_active_border = accent;
    t.table_row_border = bg;
    t.scrollbar_thumb = hsla(0x6f737a);
    t.scrollbar_thumb_hover = hsla(0x9da0a8);
    t.window_border = border;
}

fn open_main(cx: &mut App, on_first_frame: Box<dyn FnOnce(&mut App)>) {
    let bounds = Bounds::centered(None, size(px(1200.), px(760.)), cx);
    let opts = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        titlebar: Some(TitlebarOptions {
            title: Some("Aegis spike \u{2014} gpui".into()),
            ..Default::default()
        }),
        ..Default::default()
    };
    let h = cx
        .open_window(opts, |window, cx| {
            let view = cx.new(|cx| ui::AppView::new(on_first_frame, window, cx));
            cx.new(|cx| Root::new(view, window, cx))
        })
        .expect("open main window");
    let _ = h.update(cx, |_, window, _| {
        if let Ok(hnd) = HasWindowHandle::window_handle(&*window) {
            if let RawWindowHandle::Win32(w) = hnd.as_raw() {
                sys::hook_minimize(w.hwnd.get());
            }
        }
    });
    cx.global_mut::<Ui>().main = Some(h);
}

/// Tear down the UI: hidden 1x1 anchor window (GPUI 0.2.2 exits when the last window closes),
/// close the main window (drops the component tree / renderer), show the tray icon.
fn go_tray(cx: &mut App) {
    let Some(main) = cx.global_mut::<Ui>().main.take() else { return };
    let opts = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
            point(px(-32000.), px(-32000.)),
            size(px(1.), px(1.)),
        ))),
        titlebar: None,
        focus: false,
        show: false,
        is_movable: false,
        is_resizable: false,
        is_minimizable: false,
        ..Default::default()
    };
    if let Ok(a) = cx.open_window(opts, |_, cx| cx.new(|_| Blank)) {
        cx.global_mut::<Ui>().anchor = Some(a.into());
    }
    let _ = main.update(cx, |_, window, _| window.remove_window());
    sys::tray_show();
    if cx.global::<Ui>().trim {
        cx.spawn(async move |cx| {
            cx.background_executor().timer(Duration::from_millis(500)).await;
            sys::trim_working_set();
        })
        .detach();
    }
}

fn restore(cx: &mut App) {
    if cx.global::<Ui>().main.is_some() {
        return;
    }
    let t0 = Instant::now();
    open_main(
        cx,
        Box::new(move |cx| {
            cx.global_mut::<Ui>().restore_ms = Some(t0.elapsed().as_millis());
        }),
    );
    if let Some(a) = cx.global_mut::<Ui>().anchor.take() {
        let _ = a.update(cx, |_, window, _| window.remove_window());
    }
    sys::tray_hide();
}

fn selftest(cx: &mut App) {
    cx.spawn(async move |cx| {
        let sleep = |ms| cx.background_executor().timer(Duration::from_millis(ms));
        sleep(3000).await;
        let _ = cx.update(|cx| go_tray(cx));
        sleep(10_000).await;
        let _ = cx.update(|cx| restore(cx));
        loop {
            sleep(50).await;
            if cx.update(|cx| cx.global::<Ui>().restore_ms.is_some()).unwrap_or(true) {
                break;
            }
        }
        sleep(2000).await;
        let _ = cx.update(|cx| {
            let u = cx.global::<Ui>();
            let line = format!(
                "name=gpui variant=gpui trim={} startup_ms={} restore_ms={}\n",
                u.trim as u8,
                u.startup_ms.unwrap_or(0),
                u.restore_ms.unwrap_or(0)
            );
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open("spike-timings.log")
            {
                let _ = f.write_all(line.as_bytes());
            }
            cx.quit();
        });
    })
    .detach();
}

fn main() {
    let trim = env_on("AEGIS_SPIKE_TRIM");
    let selftest_on = env_on("AEGIS_SPIKE_SELFTEST");
    Application::new().with_assets(Assets).run(move |cx| {
        gpui_component::init(cx);
        apply_theme(cx);
        cx.set_global(Ui { trim, ..Default::default() });

        let (tx, rx) = async_channel::unbounded();
        sys::init(tx);
        cx.spawn(async move |cx| {
            while let Ok(m) = rx.recv().await {
                let _ = cx.update(|cx| match m {
                    sys::Msg::Minimize => go_tray(cx),
                    sys::Msg::TrayRestore => restore(cx),
                });
            }
        })
        .detach();

        open_main(
            cx,
            Box::new(move |cx| {
                cx.global_mut::<Ui>().startup_ms = Some(sys::process_age_ms());
                if selftest_on {
                    selftest(cx);
                }
            }),
        );
    });
}
