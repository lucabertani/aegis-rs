//! The message box of what the program says without a window of its own (M2.7 of
//! `PLAN-MACOS.md`): a start that failed, the outcome of the removal of the registrations.

use objc2::MainThreadMarker;
use objc2_app_kit::{
    NSAlert, NSAlertStyle, NSApplication, NSApplicationActivationPolicy, NSFloatingWindowLevel,
};
use objc2_foundation::NSString;

use super::mainthread::on_main_thread;

/// Shows an error with `title` and `text` and waits for the user to close it. Called away from
/// the main thread, which is the only one that can show it, it does not wait.
pub fn show_error_box(title: &str, text: &str) {
    show(title, text, NSAlertStyle::Critical);
}

/// Like [`show_error_box`], for a result that is not an error.
pub fn show_info_box(title: &str, text: &str) {
    show(title, text, NSAlertStyle::Informational);
}

fn show(title: &str, text: &str, style: NSAlertStyle) {
    if let Some(main_thread) = MainThreadMarker::new() {
        run(title, text, style, main_thread);
    } else {
        let (title, text) = (title.to_owned(), text.to_owned());
        on_main_thread(move |main_thread| run(&title, &text, style, main_thread));
    }
}

/// The alert, in front of the other windows: the program may have none yet.
fn run(title: &str, text: &str, style: NSAlertStyle, main_thread: MainThreadMarker) {
    let app = NSApplication::sharedApplication(main_thread);
    if app.activationPolicy() == NSApplicationActivationPolicy::Prohibited {
        // the executable run outside its bundle: macOS would show no window of it
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    }
    let alert = NSAlert::new(main_thread);
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(text));
    alert.setAlertStyle(style);
    alert.window().setLevel(NSFloatingWindowLevel);
    app.activate();
    // the answer is always "OK": there is nothing to read from it
    alert.runModal();
}
