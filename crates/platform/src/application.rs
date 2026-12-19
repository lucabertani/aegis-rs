//! What the user asks of the whole program from outside its windows. On macOS that is the Dock,
//! the Finder, the menu of the application (`⌘Q`) and the yellow button: `os::ApplicationEvents`
//! listens to them.
//! On Windows the tray and a second launch do the same jobs, so there is nothing to listen to
//! ([`NoApplicationEvents`]).

/// One request to the whole program, as plain data. The executable turns each one into an event of
/// the app; this crate does not know the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ApplicationRequest {
    /// Show the main window: the icon in the Dock was clicked, or the program was opened again
    /// from the Finder while it runs.
    ShowWindow,
    /// Quit, by the same path as "Quit" in the tray: `⌘Q`, "Quit" in the menu of the application
    /// or of the Dock. The system is told no, and the app quits by itself, after asking about
    /// unsaved changes. Not sent when the session ends (log out, restart, shut down).
    Quit,
    /// Put the main window away: the yellow button, `⌘M`, a double click on the title bar. It does
    /// not go in the Dock: Aegis leaves it, and only its icon in the menu bar is left (M2.13 of
    /// `PLAN-MACOS.md`).
    Minimize,
}

/// Receives each [`ApplicationRequest`]. Called on the main thread, inside the event loop of the
/// window, so it must only hand the request over (to the app's mailbox) and return.
pub type ApplicationHandler = Box<dyn Fn(ApplicationRequest) + Send>;

/// The requests of a system that sends none: the handler is never called.
#[cfg(any(not(target_os = "macos"), test))]
#[derive(Debug)]
pub struct NoApplicationEvents(());

#[cfg(any(not(target_os = "macos"), test))]
impl NoApplicationEvents {
    /// Takes `handler` and never calls it.
    pub fn new(handler: ApplicationHandler) -> Self {
        let _ = handler;
        Self(())
    }
}

#[cfg(any(not(target_os = "macos"), test))]
impl Drop for NoApplicationEvents {
    /// Stops listening, as dropping the real ones does: there is nothing to stop here.
    fn drop(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_system_without_requests_takes_the_handler_and_never_calls_it() {
        let _events = NoApplicationEvents::new(Box::new(|_| panic!("never called")));
    }
}
