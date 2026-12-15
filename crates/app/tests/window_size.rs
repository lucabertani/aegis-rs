//! The size and position of the main window (D147, D148): remembered once the user has changed it, in the settings
//! file, and given to the GUI with every snapshot.

mod common;

use aegis_app::AppConfig;
use aegis_ui_api::{Action, AppAction, WindowGeometry, WindowPosition};
use common::{FakeLocale, FakeSettingsStore, Harness};

fn start(store: &FakeSettingsStore) -> Harness {
    let h = Harness::with_parts(AppConfig::default(), store.clone(), FakeLocale::default());
    h.start();
    h
}

fn window(h: &Harness) -> Option<WindowGeometry> {
    h.snapshot().window
}

fn resize(h: &Harness, width: u16, height: u16, maximized: bool) {
    h.send(Action::App(AppAction::WindowPlaced(geometry(
        width, height, maximized,
    ))));
}

fn geometry(width: u16, height: u16, maximized: bool) -> WindowGeometry {
    WindowGeometry {
        width,
        height,
        position: None,
        maximized,
    }
}

#[test]
fn the_size_is_kept_for_the_next_start() {
    let store = FakeSettingsStore::default();
    let h = start(&store);
    assert_eq!(window(&h), None);
    assert!(store.value("window_width").is_none(), "nothing is saved");
    resize(&h, 1200, 800, false);
    assert_eq!(window(&h), Some(geometry(1200, 800, false)));
    assert_eq!(store.value("window_width").as_deref(), Some("1200"));
    assert_eq!(store.value("window_height").as_deref(), Some("800"));
    assert_eq!(store.value("window_maximized").as_deref(), Some("false"));
    // the same size again writes nothing
    let saves = store.saves();
    resize(&h, 1200, 800, false);
    assert_eq!(store.saves(), saves);
    resize(&h, 1200, 800, true);
    assert_eq!(window(&start(&store)), Some(geometry(1200, 800, true)));
}

#[test]
fn a_size_out_of_the_limits_is_brought_within_them() {
    let h = start(&FakeSettingsStore::default());
    resize(&h, 10, u16::MAX, false);
    assert_eq!(
        window(&h),
        Some(geometry(
            WindowGeometry::WIDTH_MIN,
            WindowGeometry::SIDE_MAX,
            false
        ))
    );
}

#[test]
fn an_invalid_line_in_the_file_is_ignored() {
    for text in [
        "window_width = 759\n",
        "window_height = 439\n",
        "window_width = 16385\n",
        "window_width = x\n",
        "window_maximized = maybe\n",
        "window_x = 31001\n",
        "window_y = 1.5\n",
    ] {
        let h = start(&FakeSettingsStore::with_text(text));
        assert_eq!(window(&h), None, "{text:?}");
    }
    // the line that is missing takes the size of the first opening
    let h = start(&FakeSettingsStore::with_text("window_width = 1300\n"));
    assert_eq!(window(&h), Some(geometry(1300, 620, false)));
}

#[test]
fn the_position_is_kept_too_also_on_a_screen_on_the_left() {
    let store = FakeSettingsStore::default();
    let h = start(&store);
    let placed = WindowGeometry {
        position: Some(WindowPosition { x: -2400, y: 130 }),
        ..geometry(1200, 800, false)
    };
    h.send(Action::App(AppAction::WindowPlaced(placed)));
    assert_eq!(store.value("window_x").as_deref(), Some("-2400"));
    assert_eq!(store.value("window_y").as_deref(), Some("130"));
    assert_eq!(window(&start(&store)), Some(placed));
}
