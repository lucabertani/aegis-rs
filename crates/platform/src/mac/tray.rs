//! The icon in the menu bar with its menu (M2.2 of `PLAN-MACOS.md`): what the tray is on Windows,
//! with the same three items. It stays while the program runs, also with the main window open
//! (Q6 only takes the icon in the Dock away).
//!
//! The icon is a template image: macOS paints it in the colour of the menu bar, in the light and
//! in the dark appearance. The whole shield while a database is unlocked, its outline otherwise.
//! A click opens the menu, as with the other icons of the menu bar.
//!
//! AppKit wants all of this on the main thread: the service, which lives on the app's thread,
//! sends each change there without waiting ([`on_main_thread`]), in order.

use std::cell::RefCell;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Sel};
use objc2::{
    AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel,
};
use objc2_app_kit::{
    NSBitmapImageRep, NSDeviceRGBColorSpace, NSImage, NSMenu, NSMenuItem, NSStatusBar,
    NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObject, NSObjectProtocol, NSSize, NSString};

use super::mainthread::on_main_thread;
use crate::icon::menu_bar_alpha;
use crate::{PlatformError, TrayAction, TrayHandler, TrayIcon, TrayView};

/// The side of the icon in points, as the icons of the system in the menu bar.
const POINTS: u32 = 18;

/// What the menu sends back: the handler of the service.
struct Ivars {
    handler: TrayHandler,
}

define_class!(
    // SAFETY: `NSObject` has no rule for subclasses, and the class has no `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[name = "AegisMenuBarTarget"]
    #[ivars = Ivars]
    struct Target;

    // SAFETY: `NSObjectProtocol` asks nothing.
    unsafe impl NSObjectProtocol for Target {}

    impl Target {
        // SAFETY: an action of a menu item: one object argument, nothing returned.
        #[unsafe(method(openWindow:))]
        fn open_window(&self, _sender: Option<&AnyObject>) {
            (self.ivars().handler)(TrayAction::Open);
        }

        // SAFETY: as above.
        #[unsafe(method(lockDatabase:))]
        fn lock_database(&self, _sender: Option<&AnyObject>) {
            (self.ivars().handler)(TrayAction::Lock);
        }

        // SAFETY: as above.
        #[unsafe(method(quitProgram:))]
        fn quit_program(&self, _sender: Option<&AnyObject>) {
            (self.ivars().handler)(TrayAction::Quit);
        }
    }
);

impl Target {
    fn new(handler: TrayHandler, main_thread: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(main_thread).set_ivars(Ivars { handler });
        // SAFETY: `init` of `NSObject`, on an object just allocated.
        unsafe { msg_send![super(this), init] }
    }
}

/// The icon and its menu, on the main thread.
struct Shown {
    item: Retained<NSStatusItem>,
    open: Retained<NSMenuItem>,
    lock: Retained<NSMenuItem>,
    quit: Retained<NSMenuItem>,
    /// The menu items keep it weakly: it is kept here.
    _target: Retained<Target>,
    /// The last view shown: the same view again changes nothing.
    view: Option<TrayView>,
}

thread_local! {
    /// The icon of the service that lives; only the main thread has one.
    static SHOWN: RefCell<Option<Shown>> = const { RefCell::new(None) };
}

/// The icon in the menu bar and its menu, while it lives.
#[derive(Debug)]
pub struct MacTray(());

impl MacTray {
    /// The icon; what the user does with its menu goes to `handler`, on the main thread. The icon
    /// comes when the event loop runs; this returns at once.
    ///
    /// # Errors
    ///
    /// None for now: the signature is that of the trays of the other systems.
    pub fn new(handler: TrayHandler) -> Result<Self, PlatformError> {
        on_main_thread(move |main_thread| {
            let shown = show(handler, main_thread);
            SHOWN.with(|cell| *cell.borrow_mut() = Some(shown));
        });
        Ok(Self(()))
    }
}

impl crate::Tray for MacTray {
    fn set(&mut self, view: &TrayView) {
        let view = view.clone();
        on_main_thread(move |main_thread| {
            SHOWN.with(|cell| {
                if let Some(shown) = cell.borrow_mut().as_mut() {
                    update(shown, view, main_thread);
                }
            });
        });
    }
}

impl Drop for MacTray {
    /// Takes the icon out of the menu bar.
    fn drop(&mut self) {
        on_main_thread(|main_thread| {
            if let Some(shown) = SHOWN.with(|cell| cell.borrow_mut().take()) {
                NSStatusBar::systemStatusBar().removeStatusItem(&shown.item);
                let _ = main_thread;
            }
        });
    }
}

/// Puts the icon in the menu bar, with its menu; texts and state come with the first view.
fn show(handler: TrayHandler, main_thread: MainThreadMarker) -> Shown {
    let target = Target::new(handler, main_thread);
    let menu = NSMenu::new(main_thread);
    menu.setAutoenablesItems(false);
    let entry = |action: Sel| {
        // SAFETY: the action is one of `Target`, which outlives the item (`Shown` keeps both).
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(main_thread),
                &NSString::new(),
                Some(action),
                &NSString::new(),
            )
        };
        // SAFETY: see above.
        unsafe { item.setTarget(Some(&target)) };
        menu.addItem(&item);
        item
    };
    let open = entry(sel!(openWindow:));
    let lock = entry(sel!(lockDatabase:));
    menu.addItem(&NSMenuItem::separatorItem(main_thread));
    let quit = entry(sel!(quitProgram:));
    let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    item.setMenu(Some(&menu));
    if let Some(button) = item.button(main_thread) {
        button.setImage(Some(&image(TrayIcon::Inactive)));
    }
    Shown {
        item,
        open,
        lock,
        quit,
        _target: target,
        view: None,
    }
}

/// Shows `view` on the icon and in its menu.
fn update(shown: &mut Shown, view: TrayView, main_thread: MainThreadMarker) {
    if shown.view.as_ref() == Some(&view) {
        return;
    }
    if let Some(button) = shown.item.button(main_thread) {
        if shown.view.as_ref().map(|v| v.icon) != Some(view.icon) {
            button.setImage(Some(&image(view.icon)));
        }
        button.setToolTip(Some(&NSString::from_str(&view.tooltip)));
    }
    shown.open.setTitle(&NSString::from_str(&view.open_label));
    shown.lock.setTitle(&NSString::from_str(&view.lock_label));
    shown.lock.setEnabled(view.lock_available);
    shown.quit.setTitle(&NSString::from_str(&view.quit_label));
    shown.view = Some(view);
}

/// The template image of `icon`, at one and two pixels per point.
fn image(icon: TrayIcon) -> Retained<NSImage> {
    let size = NSSize::new(f64::from(POINTS), f64::from(POINTS));
    let image = NSImage::initWithSize(NSImage::alloc(), size);
    for scale in [1, 2] {
        if let Some(representation) = bitmap(POINTS * scale, icon) {
            representation.setSize(size);
            image.addRepresentation(&representation);
        }
    }
    image.setTemplate(true);
    image
}

/// `side` x `side` pixels of black with the opacity of the icon: a template image uses only that.
fn bitmap(side: u32, icon: TrayIcon) -> Option<Retained<NSBitmapImageRep>> {
    let pixels = isize::try_from(side).ok()?;
    // SAFETY: no planes, so AppKit allocates the pixels itself: 8 bits for each of 4 samples,
    // red, green, blue and alpha, interleaved, `4 * side` bytes per row.
    let representation = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            pixels,
            pixels,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            pixels * 4,
            32,
        )
    }?;
    let data = representation.bitmapData();
    if data.is_null() {
        return None;
    }
    let alpha = menu_bar_alpha(side, icon);
    // SAFETY: the buffer AppKit allocated above, `4 * side * side` bytes, written only here.
    let buffer = unsafe { std::slice::from_raw_parts_mut(data, alpha.len() * 4) };
    for (pixel, opacity) in buffer.as_chunks_mut::<4>().0.iter_mut().zip(alpha) {
        // black, premultiplied: the colour is all zero, only the opacity counts
        pixel.copy_from_slice(&[0, 0, 0, opacity]);
    }
    Some(representation)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_image_is_a_template_at_one_and_two_pixels_per_point() {
        for icon in [TrayIcon::Active, TrayIcon::Inactive] {
            let image = image(icon);
            assert!(image.isTemplate());
            let size = image.size();
            assert_eq!((size.width, size.height), (18.0, 18.0));
            let representations = image.representations();
            let widths: Vec<isize> = (0..representations.count())
                .map(|i| representations.objectAtIndex(i).pixelsWide())
                .collect();
            assert_eq!(widths, [18, 36], "{icon:?}");
        }
    }

    #[test]
    fn the_pixels_are_black_with_the_opacity_of_the_drawing() {
        let representation = bitmap(36, TrayIcon::Inactive).expect("a bitmap");
        let data = representation.bitmapData();
        // SAFETY: the 36 x 36 x 4 bytes of the bitmap just made.
        let pixels = unsafe { std::slice::from_raw_parts(data, 36 * 36 * 4) };
        let alpha = menu_bar_alpha(36, TrayIcon::Inactive);
        for (pixel, opacity) in pixels.as_chunks::<4>().0.iter().zip(alpha) {
            assert_eq!(*pixel, [0, 0, 0, opacity]);
        }
    }
}
