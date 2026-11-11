#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(any(feature = "software", feature = "skia-software", feature = "femtovg")))]
compile_error!("enable exactly one of the features: software, skia-software, femtovg");

use slint::winit_030::winit::event::WindowEvent;
use slint::winit_030::{EventResult, WinitWindowAccessor};
use slint::{
    ComponentHandle, Model, ModelNotify, ModelRc, Rgba8Pixel, SharedPixelBuffer, SharedString,
    Timer, VecModel,
};
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::{Duration, Instant};

slint::include_modules!();

const NAME: &str = "slint";
#[cfg(feature = "software")]
const VARIANT: &str = "software";
#[cfg(all(feature = "skia-software", not(feature = "software")))]
const VARIANT: &str = "skia-software";
#[cfg(all(feature = "femtovg", not(feature = "software"), not(feature = "skia-software")))]
const VARIANT: &str = "femtovg";

#[cfg(feature = "software")]
const RENDERER: &str = "software";
#[cfg(all(feature = "skia-software", not(feature = "software")))]
const RENDERER: &str = "skia-software";
#[cfg(all(feature = "femtovg", not(feature = "software"), not(feature = "skia-software")))]
const RENDERER: &str = "femtovg";

const SITES: [&str; 20] = [
    "alpha", "bravo", "cobalt", "delta", "ember", "fjord", "garnet", "harbor", "ivory", "jasper",
    "krypton", "lumen", "meridian", "nimbus", "onyx", "pylon", "quartz", "raven", "sierra", "tundra",
];
const NOTES: &str = "Fake notes for this entry. They only exist to fill the details panel \
                     with a couple of sentences of fixed text. Nothing here is a real secret.";
const N_ENTRIES: u32 = 2000;

fn title_of(i: u32) -> String {
    format!("Entry {:04} \u{2014} {}", i, SITES[i as usize % SITES.len()])
}

/// Model over the 2,000 fake entries. Only a list of indices is stored; rows are generated on
/// demand, so a search only resets the model and the virtualized ListView re-instantiates
/// the visible rows.
struct EntryModel {
    idx: RefCell<Vec<u32>>,
    notify: ModelNotify,
}

impl EntryModel {
    fn new() -> Self {
        Self { idx: RefCell::new((0..N_ENTRIES).collect()), notify: Default::default() }
    }
    fn set_filter(&self, q: &str) {
        let q = q.to_lowercase();
        *self.idx.borrow_mut() = (0..N_ENTRIES)
            .filter(|&i| q.is_empty() || title_of(i).to_lowercase().contains(&q))
            .collect();
        self.notify.reset();
    }
    fn entry_at(&self, row: usize) -> Option<u32> {
        self.idx.borrow().get(row).copied()
    }
}

impl Model for EntryModel {
    type Data = Row;
    fn row_count(&self) -> usize {
        self.idx.borrow().len()
    }
    fn row_data(&self, row: usize) -> Option<Row> {
        let i = self.entry_at(row)?;
        let site = SITES[i as usize % SITES.len()];
        Some(Row {
            title: title_of(i).into(),
            user: format!("user{i}@example.com").into(),
            url: format!("https://{site}.example.com/login").into(),
            modified: format!("2026-{:02}-{:02}", 1 + i % 12, 1 + i % 28).into(),
        })
    }
    fn model_tracker(&self) -> &dyn slint::ModelTracker {
        &self.notify
    }
}

const ROOTS: [(&str, [&str; 2]); 4] = [
    ("Personal", ["Email", "Social"]),
    ("Work", ["Servers", "Tools"]),
    ("Finance", ["Banks", "Cards"]),
    ("Misc", ["Wifi", "Licenses"]),
];

fn build_nodes(expanded: &[bool; 4]) -> Vec<Node> {
    let mut v = Vec::new();
    for (r, (name, kids)) in ROOTS.iter().enumerate() {
        v.push(Node {
            label: (*name).into(),
            depth: 0,
            expanded: expanded[r],
            has_children: true,
        });
        if expanded[r] {
            for k in kids {
                v.push(Node { label: (*k).into(), depth: 1, expanded: false, has_children: false });
            }
        }
    }
    v
}

// ---------------------------------------------------------------------------------------------
// timing / process helpers
// ---------------------------------------------------------------------------------------------

fn filetime_u64(ft: windows::Win32::Foundation::FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

/// Milliseconds since this process was created (kernel creation time).
fn ms_since_process_start() -> f64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
    let (mut c, mut e, mut k, mut u) =
        (FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default());
    // SAFETY: valid pseudo handle and out pointers.
    unsafe {
        let _ = GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u);
        let now = GetSystemTimeAsFileTime();
        (filetime_u64(now).saturating_sub(filetime_u64(c))) as f64 / 10_000.0
    }
}

fn trim_working_set() {
    use windows::Win32::System::Threading::GetCurrentProcess;
    // SAFETY: plain Win32 call on the current process.
    unsafe {
        let _ = windows::Win32::System::Memory::SetProcessWorkingSetSizeEx(
            GetCurrentProcess(),
            usize::MAX,
            usize::MAX,
            windows::Win32::System::Memory::SETPROCESSWORKINGSETSIZEEX_FLAGS(0),
        );
    }
}

fn env_on(name: &str) -> bool {
    std::env::var(name).is_ok_and(|v| v == "1")
}

// ---------------------------------------------------------------------------------------------
// application state
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct App {
    ui: Option<MainWindow>,
    tray: Option<Tray>,
    startup_ms: Option<f64>,
    restore_ms: Option<f64>,
    restore_requested: Option<Instant>,
}

thread_local! {
    static APP: RefCell<App> = RefCell::new(App::default());
    static FIRST_FRAME_SEEN: Cell<bool> = const { Cell::new(false) };
}

fn tray_icon() -> slint::Image {
    let mut buf = SharedPixelBuffer::<Rgba8Pixel>::new(32, 32);
    let px = buf.make_mut_slice();
    for y in 0..32i32 {
        for x in 0..32i32 {
            let (dx, dy) = (x - 16, y - 16);
            let d2 = dx * dx + dy * dy;
            px[(y * 32 + x) as usize] = if d2 <= 5 * 5 {
                Rgba8Pixel::new(0xdf, 0xe1, 0xe5, 0xff)
            } else if d2 <= 15 * 15 {
                Rgba8Pixel::new(0x35, 0x74, 0xf0, 0xff)
            } else {
                Rgba8Pixel::new(0, 0, 0, 0)
            };
        }
    }
    slint::Image::from_rgba8(buf)
}

fn show_details(ui: &MainWindow, model: &EntryModel, row: usize) {
    match model.entry_at(row) {
        Some(i) => {
            ui.set_d_title(title_of(i).into());
            ui.set_d_user(format!("user{i}@example.com").into());
            ui.set_d_url(format!("https://{}.example.com/login", SITES[i as usize % SITES.len()]).into());
            ui.set_d_pw(format!("pw-{i}-Zx9!").into());
            ui.set_d_notes(NOTES.into());
        }
        None => {
            ui.set_d_title(SharedString::new());
            ui.set_d_user(SharedString::new());
            ui.set_d_url(SharedString::new());
            ui.set_d_pw(SharedString::new());
            ui.set_d_notes(SharedString::new());
        }
    }
}

fn build_ui() -> MainWindow {
    let ui = MainWindow::new().expect("window");
    let model = Rc::new(EntryModel::new());
    let expanded = Rc::new(RefCell::new([true, false, false, false]));
    let nodes = Rc::new(VecModel::from(build_nodes(&expanded.borrow())));

    ui.set_rows(ModelRc::from(model.clone()));
    ui.set_nodes(ModelRc::from(nodes.clone()));
    ui.set_selected(0);
    ui.set_selected_node(1);
    show_details(&ui, &model, 0);

    {
        let weak = ui.as_weak();
        let model = model.clone();
        ui.on_search_changed(move |q| {
            model.set_filter(&q);
            if let Some(ui) = weak.upgrade() {
                ui.set_selected(0);
                show_details(&ui, &model, 0);
            }
        });
    }
    {
        let weak = ui.as_weak();
        let model = model.clone();
        ui.on_select_row(move |row| {
            if let Some(ui) = weak.upgrade() {
                ui.set_selected(row);
                show_details(&ui, &model, row.max(0) as usize);
            }
        });
    }
    {
        let nodes = nodes.clone();
        ui.on_toggle_node(move |i| {
            // map flat index back to root index
            let mut flat = 0usize;
            let mut ex = expanded.borrow_mut();
            for r in 0..4 {
                if flat == i as usize {
                    ex[r] = !ex[r];
                    break;
                }
                flat += 1 + if ex[r] { 2 } else { 0 };
            }
            nodes.set_vec(build_nodes(&ex));
        });
    }

    // First-frame / minimize hooks (winit event filter).
    ui.window().on_winit_window_event(|_, ev| {
        match ev {
            WindowEvent::RedrawRequested => {
                if !FIRST_FRAME_SEEN.with(|f| f.replace(true)) {
                    // Runs after the current event (the draw + present) has been handled.
                    Timer::single_shot(Duration::ZERO, on_first_frame);
                }
            }
            WindowEvent::Resized(s) if s.width == 0 || s.height == 0 => {
                Timer::single_shot(Duration::ZERO, go_to_tray);
            }
            _ => {}
        }
        EventResult::Propagate
    });
    ui
}

fn on_first_frame() {
    let first_start = APP.with(|a| {
        let mut a = a.borrow_mut();
        if a.startup_ms.is_none() {
            a.startup_ms = Some(ms_since_process_start());
            true
        } else {
            if let Some(t) = a.restore_requested.take() {
                a.restore_ms = Some(t.elapsed().as_secs_f64() * 1000.0);
            }
            false
        }
    });
    if first_start && env_on("AEGIS_SPIKE_SELFTEST") {
        Timer::single_shot(Duration::from_secs(3), go_to_tray);
    }
}

fn go_to_tray() {
    let ui = APP.with(|a| {
        let mut a = a.borrow_mut();
        if a.tray.is_some() {
            return None;
        }
        a.ui.take()
    });
    let Some(ui) = ui else { return };
    // Destroy the window (the winit window is released once the adapter is dropped), drop the
    // component tree and the models it holds (the Rc<EntryModel>/VecModel live in the property
    // bindings and callback closures of `ui`).
    let _ = ui.hide();
    drop(ui);
    FIRST_FRAME_SEEN.with(|f| f.set(false));

    let tray = Tray::new().expect("tray");
    tray.set_tray_icon(tray_icon());
    tray.on_activated(|| restore());
    APP.with(|a| a.borrow_mut().tray = Some(tray));

    if env_on("AEGIS_SPIKE_TRIM") {
        // Let the tray registration (delayed init) and the window destruction settle first.
        Timer::single_shot(Duration::from_millis(500), trim_working_set);
    }
    if env_on("AEGIS_SPIKE_SELFTEST") {
        Timer::single_shot(Duration::from_secs(10), restore);
    }
}

fn restore() {
    if APP.with(|a| a.borrow().ui.is_some()) {
        return;
    }
    let t0 = Instant::now();
    let ui = build_ui();
    ui.show().expect("show");
    APP.with(|a| {
        let mut a = a.borrow_mut();
        a.restore_requested = Some(t0);
        a.ui = Some(ui);
    });
    // The tray handle must not be dropped from inside its own callback.
    Timer::single_shot(Duration::from_millis(50), || {
        let tray = APP.with(|a| a.borrow_mut().tray.take());
        drop(tray);
    });
    if env_on("AEGIS_SPIKE_SELFTEST") {
        Timer::single_shot(Duration::from_secs(2), finish_selftest);
    }
}

fn finish_selftest() {
    use std::io::Write;
    let (s, r) = APP.with(|a| {
        let a = a.borrow();
        (a.startup_ms.unwrap_or(-1.0), a.restore_ms.unwrap_or(-1.0))
    });
    let line = format!(
        "name={NAME} variant={VARIANT} trim={} startup_ms={s:.0} restore_ms={r:.0}\n",
        env_on("AEGIS_SPIKE_TRIM") as u8
    );
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open("spike-timings.log") {
        let _ = f.write_all(line.as_bytes());
    }
    let _ = slint::quit_event_loop();
}

fn main() {
    // Explicit selection, no silent fallback: backend and renderer are both named, so the
    // SLINT_BACKEND environment variable is ignored.
    slint::BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name(RENDERER.into())
        .select()
        .expect("backend selection");

    let ui = build_ui();
    ui.show().expect("show");
    APP.with(|a| a.borrow_mut().ui = Some(ui));
    slint::run_event_loop_until_quit().expect("event loop");
}
