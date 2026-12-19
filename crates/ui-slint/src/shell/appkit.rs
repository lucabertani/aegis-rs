//! What only AppKit can say of the windows and the screens, and the icon in the Dock. All through
//! the safe part of `objc2-app-kit`: no `unsafe` here, as in the rest of the GUI.

use std::cell::Cell;
use std::ffi::c_void;
use std::ptr::NonNull;

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_app_kit::{
    NSApplication, NSApplicationActivationOptions, NSApplicationActivationPolicy,
    NSRunningApplication, NSScreen, NSWindow, NSWindowCollectionBehavior, NSWindowStyleMask,
    NSWorkspace,
};
use objc2_foundation::{NSPoint, NSRect, NSSize};

use crate::placement::{Area, Edges};

/// The number of the window whose content is `view` (the handle winit gives), or `None` while the
/// system has not given it one.
///
/// The number is what the other threads get as the handle of the window, and not a pointer: the
/// platform asks AppKit for the window with that number when it needs it, and a window that is gone
/// is simply not found.
pub(super) fn window_number(view: NonNull<c_void>) -> Option<isize> {
    window_of(view)
        .map(|window| window.windowNumber())
        .filter(|number| *number > 0)
}

/// The window whose content is `view`.
fn window_of(view: NonNull<c_void>) -> Option<Retained<NSWindow>> {
    let main_thread = MainThreadMarker::new()?;
    NSApplication::sharedApplication(main_thread)
        .windows()
        .iter()
        .find(|window| {
            window.contentView().is_some_and(|content| {
                std::ptr::eq(
                    Retained::as_ptr(&content).cast::<c_void>(),
                    view.as_ptr().cast_const(),
                )
            })
        })
}

/// Lets the window whose content is `view` appear on the Space where the user is, whichever it is.
/// It is not one of the windows `⌘`` goes through. Over a program in full screen this is not
/// enough: see [`OffTheDock`].
pub(super) fn appear_on_every_space(view: NonNull<c_void>) {
    if let Some(window) = window_of(view) {
        window.setCollectionBehavior(
            NSWindowCollectionBehavior::CanJoinAllSpaces
                | NSWindowCollectionBehavior::FullScreenAuxiliary
                | NSWindowCollectionBehavior::Transient
                | NSWindowCollectionBehavior::IgnoresCycle,
        );
    }
}

/// The program that had the keyboard before a window of Aegis took it. On macOS a window has the
/// keyboard only if its program is the active one, and closing it does not bring back the program
/// of before: the main window of Aegis would come forward, or nothing at all.
pub(super) struct PreviousApp(Retained<NSRunningApplication>);

impl PreviousApp {
    /// The program in front now; `None` when it is Aegis, which keeps the keyboard by itself.
    pub(super) fn in_front() -> Option<Self> {
        let front = NSWorkspace::sharedWorkspace().frontmostApplication()?;
        (front != NSRunningApplication::currentApplication()).then_some(Self(front))
    }

    /// Makes it the active program again. One that is gone is left alone.
    pub(super) fn give_keyboard_back(&self) {
        let Some(main_thread) = MainThreadMarker::new() else {
            return;
        };
        if self.0.isTerminated() {
            return;
        }
        // without it macOS may refuse: a program is not made active over the one in use unless
        // that one agrees
        NSApplication::sharedApplication(main_thread).yieldActivationToApplication(&self.0);
        self.0
            .activateWithOptions(NSApplicationActivationOptions::empty());
    }
}

thread_local! {
    /// Whether the main window is open, as [`show_in_dock`] was last told. Used on the main thread.
    static WINDOW_OPEN: Cell<bool> = const { Cell::new(false) };
    /// How many [`OffTheDock`] there are.
    static OFF_THE_DOCK: Cell<u32> = const { Cell::new(0) };
}

/// Puts Aegis in the Dock, with its menu bar, while its main window is open, and takes it away
/// when the window is released: then only the icon in the menu bar is left (Q6 of
/// `PLAN-MACOS.md`). Coming back it is made the active program, as a window asked for comes first.
pub(super) fn show_in_dock(window_open: bool) {
    let was_open = WINDOW_OPEN.replace(window_open);
    if let Some(app) = follow_dock_rule()
        && window_open
        && !was_open
    {
        // `activate` would not do: macOS refuses it when the program in front does not agree, as
        // when the window is asked for by a second launch of Aegis (M2.12). winit does the same
        // for a window that is already open.
        #[expect(deprecated, reason = "macOS has no other way to come forward unasked")]
        app.activateIgnoringOtherApps(true);
    }
}

/// Gives the program the place in the Dock it must have now. Returns the program when that changed
/// something.
fn follow_dock_rule() -> Option<Retained<NSApplication>> {
    let app = NSApplication::sharedApplication(MainThreadMarker::new()?);
    let wanted = if WINDOW_OPEN.get() && OFF_THE_DOCK.get() == 0 {
        NSApplicationActivationPolicy::Regular
    } else {
        NSApplicationActivationPolicy::Accessory
    };
    (app.activationPolicy() != wanted && app.setActivationPolicy(wanted)).then_some(app)
}

/// Keeps Aegis out of the Dock, main window or not, until it is dropped. macOS shows the windows
/// of a program of the Dock over another one in full screen only if they are panels, which winit
/// does not make; those of a program that is not in the Dock it does, when they are made while it
/// is out of it. To be dropped once the window is hidden: back in the Dock, macOS goes to the
/// Space of the main window if Aegis is still the active program.
pub(super) struct OffTheDock(());

impl OffTheDock {
    /// Leaves the Dock for a window that is about to be made, if that is needed to see it: not
    /// when the main window is already where the user is, which is then no other program's full
    /// screen. So in everyday use the Dock does not move.
    pub(super) fn if_needed() -> Option<Self> {
        if !WINDOW_OPEN.get() || main_window_is_in_sight() {
            return None;
        }
        OFF_THE_DOCK.set(OFF_THE_DOCK.get() + 1);
        follow_dock_rule();
        Some(Self(()))
    }
}

impl Drop for OffTheDock {
    fn drop(&mut self) {
        OFF_THE_DOCK.set(OFF_THE_DOCK.get().saturating_sub(1));
        follow_dock_rule();
    }
}

/// Whether the main window (the only one with a title bar) is on the Space in front and on the
/// screen with the keyboard, where a new window opens. Another screen has a Space of its own.
fn main_window_is_in_sight() -> bool {
    let Some(main_thread) = MainThreadMarker::new() else {
        return false;
    };
    let here = NSScreen::mainScreen(main_thread).map(|screen| screen.CGDirectDisplayID());
    NSApplication::sharedApplication(main_thread)
        .windows()
        .iter()
        .any(|window| {
            window.styleMask().contains(NSWindowStyleMask::Titled)
                && window.isVisible()
                && window.isOnActiveSpace()
                && window.screen().map(|screen| screen.CGDirectDisplayID()) == here
        })
}

/// What the menu bar and the Dock take of the screen with this identifier (`CGDirectDisplayID`),
/// as they are now.
pub(super) fn screen_edges(display: u32) -> Option<Edges> {
    let main_thread = MainThreadMarker::new()?;
    NSScreen::screens(main_thread)
        .iter()
        .find(|screen| screen.CGDirectDisplayID() == display)
        .map(|screen| Edges::between(area(screen.frame()), area(screen.visibleFrame())))
}

/// How far the frame of a window with a title bar goes above its content, in points: what winit
/// does not count in a position given before the window exists, which is the corner of the content.
pub(super) fn title_bar_height() -> Option<f64> {
    let main_thread = MainThreadMarker::new()?;
    let content = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(100.0, 100.0));
    let style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable;
    let frame = NSWindow::frameRectForContentRect_styleMask(content, style, main_thread);
    Some(frame.size.height - content.size.height)
}

fn area(rect: NSRect) -> Area {
    Area {
        x: rect.origin.x,
        y: rect.origin.y,
        width: rect.size.width,
        height: rect.size.height,
    }
}
