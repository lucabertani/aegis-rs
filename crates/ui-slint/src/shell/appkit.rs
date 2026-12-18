//! What only AppKit can say of the windows and the screens, and the icon in the Dock. All through
//! the safe part of `objc2-app-kit`: no `unsafe` here, as in the rest of the GUI.

use std::ffi::c_void;
use std::ptr::NonNull;

use objc2::MainThreadMarker;
use objc2::rc::Retained;
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSScreen, NSWindow, NSWindowStyleMask,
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
        .map(|window| window.windowNumber())
        .filter(|number| *number > 0)
}

/// Puts Aegis in the Dock, with its menu bar, while its main window is open, and takes it away
/// when the window is released: then only the icon in the menu bar is left (Q6 of
/// `PLAN-MACOS.md`). Coming back it is made the active program, as a window asked for comes first.
pub(super) fn show_in_dock(window_open: bool) {
    let Some(main_thread) = MainThreadMarker::new() else {
        return;
    };
    let app = NSApplication::sharedApplication(main_thread);
    let wanted = if window_open {
        NSApplicationActivationPolicy::Regular
    } else {
        NSApplicationActivationPolicy::Accessory
    };
    if app.activationPolicy() == wanted {
        return;
    }
    if app.setActivationPolicy(wanted) && window_open {
        app.activate();
    }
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
