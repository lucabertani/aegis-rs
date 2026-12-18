//! The size and the position of the main window (D147, D148): what it opens with, and when a new
//! one is the user's and has to be remembered.
//!
//! The native window is read and moved by the shell (`shell.rs`); the decisions are here, in plain
//! Rust, so that they are tested without a window. Sizes are in logical pixels and without the
//! frame, unless said otherwise.

use std::time::Duration;

use aegis_ui_api::{System, WindowGeometry, WindowPosition};

/// How long the size must stay the same before the app is told: a drag of the border is one
/// change, not one for every pixel.
pub(crate) const SETTLE: Duration = Duration::from_millis(500);

/// How many units of the desktop a logical pixel is, on a screen with this `scale`. The places on
/// the desktop are in physical pixels on Windows and in points on macOS, where a point is a logical
/// pixel of every screen, whatever its scale.
pub(crate) fn unit(system: System, scale: f64) -> f64 {
    match system {
        System::Windows => scale,
        System::MacOs => 1.0,
    }
}

/// A coordinate or a side that winit gives in physical pixels, in units of the desktop. On macOS
/// winit has multiplied the points by the `scale` of the window, or of the screen, it speaks of:
/// two screens with different scales can be compared only after this.
pub(crate) fn on_desktop(system: System, physical: f64, scale: f64) -> f64 {
    match system {
        System::Windows => physical,
        System::MacOs => physical / scale,
    }
}

/// What a system keeps for itself at the edges of a screen and of a window: winit gives the whole
/// screen, not the part that is free.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Edges {
    /// Height kept free at the top of the screen.
    top: f64,
    /// Height kept free at the bottom of the screen.
    bottom: f64,
    /// Width kept free on the left of the screen.
    left: f64,
    /// Width kept free on the right of the screen.
    right: f64,
    /// An invisible border around a window (left, right and bottom), that may go over the edge of
    /// the screen.
    border: f64,
}

impl Edges {
    pub(crate) const fn of(system: System) -> Self {
        match system {
            // the taskbar, and the border that a window placed on half of the screen has outside
            System::Windows => Self {
                top: 0.0,
                bottom: 48.0,
                left: 0.0,
                right: 0.0,
                border: 8.0,
            },
            // only for a screen AppKit does not know (the real ones are in `between`): the menu bar
            // of a screen with the camera in it, the tallest, and the Dock at its usual size
            System::MacOs => Self {
                top: 38.0,
                bottom: 80.0,
                left: 0.0,
                right: 0.0,
                border: 0.0,
            },
        }
    }

    /// What is between a `screen` and the part of it that is `free`, as AppKit gives them: in
    /// points, with `y` that grows upwards. Windows have no invisible border there.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn between(screen: Area, free: Area) -> Self {
        Self {
            top: ((screen.y + screen.height) - (free.y + free.height)).max(0.0),
            bottom: (free.y - screen.y).max(0.0),
            left: (free.x - screen.x).max(0.0),
            right: ((screen.x + screen.width) - (free.x + free.width)).max(0.0),
            border: 0.0,
        }
    }
}

/// How far from the corner of its screen a window goes that has no place of its own there.
const INSET: f64 = 48.0;

/// A rectangle on the desktop.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Area {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Area {
    /// The same rectangle in a unit `unit` times as large.
    pub(crate) fn divided(self, unit: f64) -> Self {
        Self {
            x: self.x / unit,
            y: self.y / unit,
            width: self.width / unit,
            height: self.height / unit,
        }
    }
}

/// Where a window that has just opened goes: its size, and the position of its frame.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Fitted {
    pub width: f64,
    pub height: f64,
    pub x: f64,
    pub y: f64,
}

/// Makes a window fit its `screen`: a size too large for it is reduced (not under the smallest
/// window), and a window that would end outside is moved in. `outer` is the window with its frame
/// as the system placed it, `inner` its size without. `None` when it fits already.
pub(crate) fn fit(outer: Area, inner: (f64, f64), screen: Area, edges: Edges) -> Option<Fitted> {
    let frame = (outer.width - inner.0, outer.height - inner.1);
    let left = screen.x + edges.left - edges.border;
    let right = screen.x + screen.width - edges.right + edges.border;
    let top = screen.y + edges.top;
    let bottom = screen.y + screen.height - edges.bottom + edges.border;
    let width = inner
        .0
        .min(right - left - frame.0)
        .max(f64::from(WindowGeometry::WIDTH_MIN).min(inner.0));
    let height = inner
        .1
        .min(bottom - top - frame.1)
        .max(f64::from(WindowGeometry::HEIGHT_MIN).min(inner.1));
    let x = outer.x.min(right - width - frame.0).max(left);
    let y = outer.y.min(bottom - height - frame.1).max(top);
    let fitted = Fitted {
        width,
        height,
        x,
        y,
    };
    let same = |a: f64, b: f64| (a - b).abs() < 1.0;
    let fits =
        same(width, inner.0) && same(height, inner.1) && same(x, outer.x) && same(y, outer.y);
    (!fits).then_some(fitted)
}

/// Where a window with a remembered place opens. With a position of the user's (`positioned`) the
/// window stays exactly there as long as the screens show all of it, also across two of them or
/// under the taskbar or the Dock; on a screen that is gone it goes to the middle of `screen`, the nearest one.
/// Everything else is as in [`fit`].
pub(crate) fn place(
    outer: Area,
    inner: (f64, f64),
    positioned: bool,
    screen: Area,
    screens: &[Area],
    edges: Edges,
) -> Fitted {
    let asked = Fitted {
        width: inner.0,
        height: inner.1,
        x: outer.x,
        y: outer.y,
    };
    if !positioned {
        return fit(outer, inner, screen, edges).unwrap_or(asked);
    }
    let seen = Area {
        x: outer.x + edges.border,
        y: outer.y,
        width: outer.width - 2.0 * edges.border,
        height: outer.height - edges.border,
    };
    let shown: f64 = screens.iter().map(|screen| overlap(seen, *screen)).sum();
    // a pixel of tolerance all around, for the rounding of the scale
    if shown >= seen.width * seen.height - 2.0 * (seen.width + seen.height) {
        return asked;
    }
    let outer = if shown > 0.0 {
        outer
    } else {
        Area {
            x: screen.x
                + edges.left
                + (screen.width - edges.left - edges.right - outer.width) / 2.0,
            y: screen.y
                + edges.top
                + (screen.height - edges.top - edges.bottom - outer.height) / 2.0,
            ..outer
        }
    };
    fit(outer, inner, screen, edges).unwrap_or(Fitted {
        x: outer.x,
        y: outer.y,
        ..asked
    })
}

/// The surface two rectangles have in common.
fn overlap(a: Area, b: Area) -> f64 {
    let width = (a.x + a.width).min(b.x + b.width) - a.x.max(b.x);
    let height = (a.y + a.height).min(b.y + b.height) - a.y.max(b.y);
    width.max(0.0) * height.max(0.0)
}

/// What the native window says of itself.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Seen {
    /// Its size.
    pub size: (f64, f64),
    /// The corner of its frame, in units of the desktop.
    pub position: WindowPosition,
    pub maximized: bool,
    /// The screen it is on, in units of the desktop.
    pub screen: Option<Area>,
    /// The units of the desktop in a logical pixel (see [`unit`]).
    pub unit: f64,
}

/// Tells the changes the user makes from the place the window opened in.
#[derive(Debug, Default)]
pub(crate) struct Placement {
    /// What the app remembers.
    saved: Option<WindowGeometry>,
    /// The size and position the window was given when it opened, then the last ones the user
    /// gave it. `None` while the window is being opened: nothing is the user's yet.
    baseline: Option<((f64, f64), WindowPosition)>,
    /// The last thing seen, not yet told to the app.
    pending: Option<Seen>,
}

impl Placement {
    pub(crate) fn new(saved: Option<WindowGeometry>) -> Self {
        Self {
            saved,
            ..Self::default()
        }
    }

    /// The window is open with this size, here. A size reduced to fit the screen, or a position
    /// changed for it, is not the user's: the remembered one stays.
    pub(crate) fn opened(&mut self, size: (f64, f64), position: WindowPosition) {
        self.baseline = Some((size, position));
        self.pending = None;
    }

    /// The window was resized or moved. Returns whether there is something to settle.
    pub(crate) fn changed(&mut self, seen: Seen) -> bool {
        // a minimised window has no size, and is far outside the desktop
        if self.baseline.is_none()
            || seen.size.0 < 1.0
            || seen.size.1 < 1.0
            || !seen.position.is_valid()
        {
            return false;
        }
        self.pending = Some(seen);
        true
    }

    /// The window has settled: what the app has to remember, when it is something new.
    pub(crate) fn settled(&mut self) -> Option<WindowGeometry> {
        let seen = self.pending.take()?;
        let (size, position) = self.baseline?;
        let mut window = self.saved.unwrap_or_default();
        window.maximized = seen.maximized;
        if seen.maximized {
            // the size and the corner of a maximized window are the screen's, not some to go back
            // to; but it has to open again on the screen it is on
            let back = window.position.unwrap_or(position);
            let back = on_screen(back, &window, &seen);
            window.position = Some(back);
            self.baseline = Some((size, back));
        } else {
            // a difference of a pixel is only the rounding of the scale
            let resized = (seen.size.0 - size.0).abs() > 1.0 || (seen.size.1 - size.1).abs() > 1.0;
            let moved = (seen.position.x - position.x).abs() > 1
                || (seen.position.y - position.y).abs() > 1;
            if resized {
                window.width = side(seen.size.0);
                window.height = side(seen.size.1);
            }
            if resized || moved {
                window.position = Some(seen.position);
                let size = if resized { seen.size } else { size };
                self.baseline = Some((size, seen.position));
            }
        }
        let window = window.clamped();
        if window == self.saved.unwrap_or_default() {
            return None;
        }
        self.saved = Some(window);
        Some(window)
    }
}

/// The position a maximized window goes back to: `back`, or a place near the corner of the screen
/// the window is on when the middle of the window would be on another one (it was maximized there,
/// or taken there with the keyboard).
fn on_screen(back: WindowPosition, window: &WindowGeometry, seen: &Seen) -> WindowPosition {
    let Some(screen) = seen.screen else {
        return back;
    };
    let middle = (
        f64::from(back.x) + f64::from(window.width) * seen.unit / 2.0,
        f64::from(back.y) + f64::from(window.height) * seen.unit / 2.0,
    );
    let inside = (screen.x..screen.x + screen.width).contains(&middle.0)
        && (screen.y..screen.y + screen.height).contains(&middle.1);
    if inside {
        return back;
    }
    WindowPosition {
        x: pixel(screen.x + INSET * seen.unit),
        y: pixel(screen.y + INSET * seen.unit),
    }
}

/// A coordinate as a whole number.
#[expect(
    clippy::cast_possible_truncation,
    reason = "kept within the range of i32 first"
)]
pub(crate) fn pixel(at: f64) -> i32 {
    at.round().clamp(f64::from(i32::MIN), f64::from(i32::MAX)) as i32
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "kept within the range of u16 first"
)]
fn side(pixels: f64) -> u16 {
    pixels.round().clamp(0.0, f64::from(u16::MAX)) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    fn geometry(width: u16, height: u16, maximized: bool) -> WindowGeometry {
        WindowGeometry {
            width,
            height,
            position: Some(HOME),
            maximized,
        }
    }

    const HOME: WindowPosition = WindowPosition { x: 100, y: 100 };

    fn seen(size: (f64, f64), position: WindowPosition, maximized: bool) -> Seen {
        Seen {
            size,
            position,
            maximized,
            screen: Some(SCREEN),
            unit: 1.0,
        }
    }

    fn area(x: f64, y: f64, width: f64, height: f64) -> Area {
        Area {
            x,
            y,
            width,
            height,
        }
    }

    const WINDOWS: Edges = Edges::of(System::Windows);
    const MACOS: Edges = Edges::of(System::MacOs);

    const SCREEN: Area = Area {
        x: 0.0,
        y: 0.0,
        width: 1920.0,
        height: 1080.0,
    };

    #[test]
    fn opening_the_window_is_not_a_change() {
        let mut p = Placement::new(None);
        assert!(
            !p.changed(seen((960.0, 620.0), HOME, false)),
            "still opening"
        );
        p.opened((960.0, 620.0), HOME);
        assert!(p.changed(seen((960.0, 620.0), HOME, false)));
        assert_eq!(p.settled(), None);
        assert_eq!(p.settled(), None, "nothing pending");
    }

    #[test]
    fn a_drag_is_told_once_with_its_last_size() {
        let mut p = Placement::new(None);
        p.opened((960.0, 620.0), HOME);
        for width in [970.0, 1000.0, 1100.4] {
            p.changed(seen((width, 700.0), HOME, false));
        }
        assert_eq!(p.settled(), Some(geometry(1100, 700, false)));
        p.changed(seen((1100.0, 700.0), HOME, false));
        assert_eq!(p.settled(), None, "the same size again");
    }

    #[test]
    fn a_maximized_window_remembers_the_size_to_go_back_to() {
        let mut p = Placement::new(Some(geometry(1100, 700, false)));
        p.opened((1100.0, 700.0), HOME);
        p.changed(seen((1920.0, 1010.0), HOME, true));
        assert_eq!(p.settled(), Some(geometry(1100, 700, true)));
        p.changed(seen((1100.0, 700.0), HOME, false));
        assert_eq!(p.settled(), Some(geometry(1100, 700, false)));
    }

    #[test]
    fn a_resize_and_a_maximize_close_together_keep_the_last_size_settled() {
        let mut p = Placement::new(None);
        p.opened((960.0, 620.0), HOME);
        p.changed(seen((1920.0, 1010.0), HOME, true));
        assert_eq!(p.settled(), Some(geometry(960, 620, true)));
    }

    #[test]
    fn a_size_reduced_for_a_small_screen_does_not_replace_the_remembered_one() {
        let mut p = Placement::new(Some(geometry(1800, 1200, false)));
        p.opened((1280.0, 650.0), HOME);
        p.changed(seen((1280.0, 650.6), HOME, false));
        assert_eq!(p.settled(), None);
        // maximized and back: still the size of the opening
        p.changed(seen((1280.0, 700.0), HOME, true));
        assert_eq!(p.settled(), Some(geometry(1800, 1200, true)));
        p.changed(seen((1280.0, 650.0), HOME, false));
        assert_eq!(p.settled(), Some(geometry(1800, 1200, false)));
        // a drag is the user's
        p.changed(seen((1000.0, 600.0), HOME, false));
        assert_eq!(p.settled(), Some(geometry(1000, 600, false)));
    }

    #[test]
    fn a_minimised_window_changes_nothing_and_keeps_what_is_pending() {
        let mut p = Placement::new(None);
        p.opened((960.0, 620.0), HOME);
        p.changed(seen((1000.0, 640.0), HOME, false));
        assert!(!p.changed(seen((0.0, 0.0), HOME, false)));
        assert_eq!(p.settled(), Some(geometry(1000, 640, false)));
    }

    #[test]
    fn a_window_inside_the_screen_stays_where_it_is() {
        let outer = area(100.0, 100.0, 1016.0, 739.0);
        assert_eq!(fit(outer, (1000.0, 700.0), SCREEN, WINDOWS), None);
        // half of the screen, as Windows places it
        let half = area(-8.0, 0.0, 976.0, 1040.0);
        assert_eq!(fit(half, (960.0, 1001.0), SCREEN, WINDOWS), None);
    }

    #[test]
    fn a_window_that_would_end_outside_is_moved_and_keeps_its_size() {
        let outer = area(1200.0, 500.0, 1016.0, 739.0);
        let f = fit(outer, (1000.0, 700.0), SCREEN, WINDOWS).expect("moved");
        assert_eq!((f.width, f.height), (1000.0, 700.0));
        assert_eq!((f.x, f.y), (1928.0 - 1016.0, 1040.0 - 739.0));
    }

    #[test]
    fn a_window_larger_than_the_screen_is_reduced() {
        // a screen on the left of the main one
        let screen = area(-1366.0, 0.0, 1366.0, 768.0);
        let outer = area(-1300.0, 50.0, 1816.0, 1239.0);
        let f = fit(outer, (1800.0, 1200.0), screen, WINDOWS).expect("reduced");
        assert_eq!((f.width, f.height), (1366.0, 728.0 - 39.0));
        assert_eq!((f.x, f.y), (-1374.0, 0.0));
    }

    #[test]
    fn a_tiny_screen_does_not_go_under_the_smallest_window() {
        let screen = area(0.0, 0.0, 640.0, 400.0);
        let outer = area(0.0, 0.0, 1016.0, 739.0);
        let f = fit(outer, (1000.0, 700.0), screen, WINDOWS).expect("reduced");
        assert_eq!((f.width, f.height), (760.0, 440.0));
        assert_eq!((f.x, f.y), (-8.0, 0.0), "the title bar stays in reach");
    }

    fn at(x: i32, y: i32) -> WindowPosition {
        WindowPosition { x, y }
    }

    #[test]
    fn a_window_that_is_moved_remembers_where() {
        let mut p = Placement::new(None);
        p.opened((960.0, 620.0), HOME);
        p.changed(seen((960.0, 620.0), at(400, 300), false));
        let moved = WindowGeometry {
            position: Some(at(400, 300)),
            ..WindowGeometry::default()
        };
        assert_eq!(p.settled(), Some(moved));
        // minimised: Windows takes it far away
        assert!(!p.changed(seen((960.0, 620.0), at(-32000, -32000), false)));
        // maximized: the corner of the screen is not the user's
        p.changed(seen((1920.0, 1010.0), at(-8, -8), true));
        assert_eq!(
            p.settled(),
            Some(WindowGeometry {
                maximized: true,
                ..moved
            })
        );
    }

    #[test]
    fn moving_a_reduced_window_keeps_the_remembered_size() {
        let mut p = Placement::new(Some(geometry(1800, 1200, false)));
        p.opened((1280.0, 650.0), at(-8, 0));
        p.changed(seen((1280.0, 650.0), at(50, 0), false));
        let window = p.settled().expect("moved");
        assert_eq!((window.width, window.height), (1800, 1200));
        assert_eq!(window.position, Some(at(50, 0)));
    }

    #[test]
    fn a_window_maximized_on_another_screen_opens_again_there() {
        let mut p = Placement::new(Some(geometry(1000, 700, false)));
        p.opened((1000.0, 700.0), HOME);
        let mut there = seen((1600.0, 900.0), at(-1608, -8), true);
        there.screen = Some(area(-1600.0, 0.0, 1600.0, 900.0));
        p.changed(there);
        let window = p.settled().expect("maximized");
        assert_eq!(window.position, Some(at(-1552, 48)));
        assert!(window.maximized);
    }

    #[test]
    fn a_position_the_screens_show_is_kept_exactly() {
        let left = area(-1366.0, 0.0, 1366.0, 1080.0);
        let inner = (1000.0, 700.0);
        // across the two screens
        let across = area(-500.0, 100.0, 1016.0, 739.0);
        let f = place(across, inner, true, SCREEN, &[SCREEN, left], WINDOWS);
        assert_eq!(
            (f.x, f.y, f.width, f.height),
            (-500.0, 100.0, 1000.0, 700.0)
        );
        // partly under the taskbar
        let low = area(300.0, 345.0, 1016.0, 739.0);
        let f = place(low, inner, true, SCREEN, &[SCREEN], WINDOWS);
        assert_eq!((f.x, f.y), (300.0, 345.0));
        // the second screen is gone: what is outside comes in
        let f = place(across, inner, true, SCREEN, &[SCREEN], WINDOWS);
        assert_eq!((f.x, f.y), (-8.0, 100.0));
    }

    #[test]
    fn a_position_on_a_screen_that_is_gone_is_ignored() {
        let gone = area(-3000.0, 100.0, 1016.0, 740.0);
        let f = place(gone, (1000.0, 701.0), true, SCREEN, &[SCREEN], WINDOWS);
        assert_eq!((f.x, f.y), (452.0, 146.0), "the middle of the screen");
        assert_eq!((f.width, f.height), (1000.0, 701.0));
    }

    #[test]
    fn on_macos_a_window_stays_between_the_menu_bar_and_the_dock() {
        // 14 inches, at the default scale; the title bar is the only frame of a window
        let screen = area(0.0, 0.0, 1512.0, 982.0);
        let inner = (1000.0, 700.0);
        let inside = area(200.0, 100.0, 1000.0, 728.0);
        assert_eq!(fit(inside, inner, screen, MACOS), None);
        // no border goes over the edges
        let f = fit(area(-8.0, 0.0, 1000.0, 728.0), inner, screen, MACOS).expect("moved");
        assert_eq!((f.x, f.y), (0.0, 38.0));
        let f = fit(area(900.0, 600.0, 1000.0, 728.0), inner, screen, MACOS).expect("moved");
        assert_eq!((f.x, f.y), (512.0, 902.0 - 728.0));
        // too large: all the free part, title bar included
        let large = area(0.0, 0.0, 1800.0, 1228.0);
        let f = fit(large, (1800.0, 1200.0), screen, MACOS).expect("reduced");
        assert_eq!((f.width, f.height), (1512.0, 902.0 - 38.0 - 28.0));
        assert_eq!((f.x, f.y), (0.0, 38.0));
        // the screen is gone: the middle of the free part
        let gone = area(-3000.0, 100.0, 1000.0, 728.0);
        let f = place(gone, inner, true, screen, &[screen], MACOS);
        assert_eq!((f.x, f.y), (256.0, 38.0 + (902.0 - 38.0 - 728.0) / 2.0));
        // the place of the user stays, also where the Dock is
        let low = area(300.0, 250.0, 1000.0, 728.0);
        let f = place(low, inner, true, screen, &[screen], MACOS);
        assert_eq!((f.x, f.y), (300.0, 250.0));
    }

    #[test]
    fn the_edges_are_what_the_menu_bar_and_the_dock_take() {
        // `y` grows upwards: the Dock at the bottom moves the corner of the free part
        let screen = area(0.0, 0.0, 1512.0, 982.0);
        let edges = Edges::between(screen, area(0.0, 70.0, 1512.0, 879.0));
        assert_eq!((edges.top, edges.bottom), (33.0, 70.0));
        assert_eq!((edges.left, edges.right, edges.border), (0.0, 0.0, 0.0));
        // a screen below and on the left of the main one, with nothing on it
        let other = area(-1920.0, -300.0, 1920.0, 1080.0);
        let edges = Edges::between(other, other);
        assert_eq!((edges.top, edges.bottom), (0.0, 0.0));
        assert_eq!((edges.left, edges.right), (0.0, 0.0));
    }

    #[test]
    fn a_window_stays_out_of_a_dock_on_a_side() {
        let screen = area(0.0, 0.0, 1512.0, 982.0);
        let inner = (1000.0, 700.0);
        let frame = |x: f64| area(x, 100.0, 1000.0, 728.0);
        let on_left = Edges::between(screen, area(64.0, 0.0, 1448.0, 949.0));
        let f = fit(frame(0.0), inner, screen, on_left).expect("moved");
        assert_eq!((f.x, f.y), (64.0, 100.0));
        let on_right = Edges::between(screen, area(0.0, 0.0, 1448.0, 949.0));
        let f = fit(frame(512.0), inner, screen, on_right).expect("moved");
        assert_eq!((f.x, f.y), (448.0, 100.0));
        // in the middle of what is free
        let f = place(frame(-5000.0), inner, true, screen, &[screen], on_left);
        assert!((f.x - (64.0 + 448.0 / 2.0)).abs() < 1e-9, "{}", f.x);
    }

    #[test]
    fn places_on_screens_with_different_scales_are_comparable() {
        // macOS: a Retina screen (1512 x 982 points) and a plain one on its right. winit multiplies
        // each by its own scale; in points they touch
        let right_edge = on_desktop(System::MacOs, 3024.0, 2.0);
        let next_screen = on_desktop(System::MacOs, 1512.0, 1.0);
        assert!((right_edge - next_screen).abs() < 1e-9);
        // Windows: the desktop is in physical pixels, whatever the scale
        assert!((on_desktop(System::Windows, 3024.0, 2.0) - 3024.0).abs() < 1e-9);
        assert!((unit(System::Windows, 1.5) - 1.5).abs() < 1e-9);
        assert!((unit(System::MacOs, 2.0) - 1.0).abs() < 1e-9);
    }
}
