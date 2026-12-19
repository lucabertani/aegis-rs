//! Drivers of an [`App`]: a thread for the real executable and a synchronous port for tests.
//!
//! [`App`] is a plain state machine that never waits and never starts a thread. Something has to
//! feed it and to call [`App::tick`] and [`App::pump`]; this module has the two ways to do it.
//!
//! - [`Runner`] owns the app on a thread of its own. The GUI sends actions through
//!   [`Runner::actions`] (an [`ActionSink`] that never blocks), the platform layer sends
//!   [`Event`]s through [`Runner::events`], and background jobs of the app (the key derivation)
//!   run on short-lived threads that post their result to the same mailbox
//!   ([`ThreadSpawner`]). The thread sleeps until the next input or until
//!   [`App::next_wakeup`].
//! - [`SyncPort`] runs the app on the **calling** thread. It is the [`ActionSink`] of a test's
//!   fake GUI: an action sent to it is handled before `send` returns, unless it was sent from
//!   inside the handling of another one (the fake GUI answered an update synchronously), in
//!   which case it waits in the queue and is handled right after, in order.
//!
//! Both feed the app the same way: handle an input, tick, repeat until the mailbox is empty, then
//! pump the save queue.

use std::collections::VecDeque;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use aegis_platform::browser::BrowserLink;
use aegis_platform::{
    AutoType, Autostart, Clipboard, FilePicker, GlobalHotkey, KeyProtector, MemoryProtector,
    SafariExtension, SystemLocale, Tray, UrlOpener, UserVerifier,
};
use aegis_ui_api::{Action, ActionSink, UpdateSink};

use crate::app::{App, AppConfig};
use crate::browser::PairingStorage;
use crate::event::Event;
use crate::services::{Clock, Files, Job, Services, SettingsStore, Spawner};

/// One input of the app.
#[derive(Debug)]
enum Input {
    Action(Action),
    Event(Event),
    /// Stop the thread ([`Runner::stop`]).
    Stop,
}

/// Feeds `app` with `input` and then does what is due in time. The queued saves are pumped by
/// the callers once their mailbox has nothing more.
fn feed(app: &mut App, input: Input) {
    match input {
        Input::Action(action) => app.handle(action),
        Input::Event(event) => app.handle_event(event),
        Input::Stop => return,
    }
    app.tick();
}

// ---- the thread -----------------------------------------------------------------------------

/// The platform services a [`Runner`] needs; the runner adds the clock-driven thread spawner.
pub struct PlatformServices {
    /// Time.
    pub clock: Box<dyn Clock>,
    /// The system clipboard.
    pub clipboard: Box<dyn Clipboard>,
    /// Auto-type.
    pub autotype: Box<dyn AutoType>,
    /// Native file dialogs.
    pub picker: Box<dyn FilePicker>,
    /// The default browser.
    pub urls: Box<dyn UrlOpener>,
    /// Attachment, icon and key-file I/O.
    pub files: Box<dyn Files>,
    /// The settings file.
    pub settings: Box<dyn SettingsStore>,
    /// The language of the system.
    pub locale: Box<dyn SystemLocale>,
    /// The tray icon and its menu.
    pub tray: Box<dyn Tray>,
    /// Start with the operating system.
    pub autostart: Box<dyn Autostart>,
    /// The global keyboard shortcut.
    pub hotkey: Box<dyn GlobalHotkey>,
    /// The protection of the key kept for the start already unlocked (key custody).
    pub protector: Box<dyn KeyProtector>,
    /// Windows Hello; its handler must turn each answer into
    /// [`Event::SystemVerification`] sent through [`Runner::events`].
    pub verifier: Box<dyn UserVerifier>,
    /// The in-memory protection of the key kept for Windows Hello.
    pub memory: Box<dyn MemoryProtector>,
    /// The extension for Safari; its handler must send [`Event::SafariExtension`] through
    /// [`Runner::events`].
    pub safari: Box<dyn SafariExtension>,
}

/// The browser link of a running app (step 5.2): the transport, whose events must reach the app as
/// [`Event::Browser`] through [`Runner::events`], and where the approved browsers are kept.
pub struct BrowserParts {
    /// The server side of the link.
    pub link: Box<dyn BrowserLink>,
    /// The file of approved browsers.
    pub storage: Box<dyn PairingStorage>,
}

/// A handle to send [`Event`]s to a running app. Cheap to clone; never blocks.
#[derive(Debug, Clone)]
pub struct EventSender {
    tx: mpsc::Sender<Input>,
}

impl EventSender {
    /// Queues `event` for the app. If the app has stopped, the event is dropped.
    pub fn send(&self, event: Event) {
        // a stopped app has nobody to tell
        let _ = self.tx.send(Input::Event(event));
    }
}

/// The [`ActionSink`] of a running app.
#[derive(Debug, Clone)]
struct MailboxSink {
    tx: mpsc::Sender<Input>,
}

impl ActionSink for MailboxSink {
    fn send(&self, action: Action) {
        // a stopped app has nobody to tell
        let _ = self.tx.send(Input::Action(action));
    }
}

/// Runs a [`Job`] on a thread of its own and posts its event to the app's mailbox.
#[derive(Debug)]
pub struct ThreadSpawner {
    events: EventSender,
}

impl Spawner for ThreadSpawner {
    fn spawn(&mut self, job: Job) {
        let events = self.events.clone();
        thread::spawn(move || events.send(job()));
    }
}

/// An [`App`] running on its own thread. Dropping the runner does not stop the thread; ask the
/// app to quit (`AppAction::Quit`, then [`join`](Self::join)) or call [`stop`](Self::stop).
pub struct Runner {
    tx: mpsc::Sender<Input>,
    thread: JoinHandle<()>,
}

impl Runner {
    /// Starts an app that sends its updates to `ui`.
    pub fn start(config: AppConfig, platform: PlatformServices, ui: Arc<dyn UpdateSink>) -> Self {
        Self::start_with_browser(config, platform, ui, None)
    }

    /// Like [`start`](Self::start), with the browser link attached to the app before it handles
    /// anything.
    pub fn start_with_browser(
        config: AppConfig,
        platform: PlatformServices,
        ui: Arc<dyn UpdateSink>,
        browser: Option<BrowserParts>,
    ) -> Self {
        let (tx, rx) = mpsc::channel::<Input>();
        let spawner = ThreadSpawner {
            events: EventSender { tx: tx.clone() },
        };
        let thread = thread::spawn(move || {
            let services = Services {
                clock: platform.clock,
                clipboard: platform.clipboard,
                autotype: platform.autotype,
                picker: platform.picker,
                urls: platform.urls,
                files: platform.files,
                settings: platform.settings,
                locale: platform.locale,
                tray: platform.tray,
                autostart: platform.autostart,
                hotkey: platform.hotkey,
                protector: platform.protector,
                verifier: platform.verifier,
                memory: platform.memory,
                safari: platform.safari,
                spawner: Box::new(spawner),
            };
            let mut app = App::new(config, services, ui);
            if let Some(browser) = browser {
                app.attach_browser(browser.link, browser.storage);
            }
            let mut stop = false;
            loop {
                let input = match app.next_wakeup() {
                    Some(wait) => match rx.recv_timeout(wait) {
                        Ok(input) => Some(input),
                        Err(RecvTimeoutError::Timeout) => None,
                        Err(RecvTimeoutError::Disconnected) => break,
                    },
                    None => match rx.recv() {
                        Ok(input) => Some(input),
                        Err(_) => break,
                    },
                };
                match input {
                    Some(Input::Stop) => break,
                    Some(input) => {
                        feed(&mut app, input);
                        while let Ok(input) = rx.try_recv() {
                            if matches!(input, Input::Stop) {
                                stop = true;
                                break;
                            }
                            feed(&mut app, input);
                        }
                    }
                    None => app.tick(),
                }
                app.pump();
                if stop || app.should_quit() {
                    break;
                }
            }
        });
        Self { tx, thread }
    }

    /// Where the GUI sends its actions.
    pub fn actions(&self) -> Arc<dyn ActionSink> {
        Arc::new(MailboxSink {
            tx: self.tx.clone(),
        })
    }

    /// Where the platform layer sends its events.
    pub fn events(&self) -> EventSender {
        EventSender {
            tx: self.tx.clone(),
        }
    }

    /// Waits for the app to stop on its own (after it was asked to quit).
    pub fn join(self) {
        drop(self.tx);
        // a panic inside the app is already reported by the thread; nothing to add
        let _ = self.thread.join();
    }

    /// Stops the thread now, whatever the app is doing, and waits for it. Inputs still queued
    /// are dropped. (Dropping every handle is not enough: the app's own job spawner holds one.)
    pub fn stop(self) {
        // the thread may be gone already
        let _ = self.tx.send(Input::Stop);
        self.join();
    }
}

// ---- the synchronous port -------------------------------------------------------------------

/// Runs an [`App`] on the calling thread, for tests (see the [module documentation](self)).
///
/// Building one takes two steps because the app and its GUI need each other: create the port
/// with [`SyncPort::new`], hand it to the fake GUI as its [`ActionSink`], create the app with
/// the GUI's update sink, and [`attach`](Self::attach) the app.
pub struct SyncPort {
    queue: Mutex<VecDeque<Input>>,
    /// The app; `None` before [`attach`](Self::attach).
    app: Mutex<Option<App>>,
    /// Somebody is inside `drain`: inputs sent meanwhile only join the queue.
    draining: Mutex<bool>,
}

impl SyncPort {
    /// A port with no app yet.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(VecDeque::new()),
            app: Mutex::new(None),
            draining: Mutex::new(false),
        })
    }

    /// Puts the app in the port.
    pub fn attach(&self, app: App) {
        *lock(&self.app) = Some(app);
    }

    /// Sends an event to the app and handles it (and what follows) before returning.
    pub fn event(&self, event: Event) {
        lock(&self.queue).push_back(Input::Event(event));
        self.drain();
    }

    /// Lets time pass for the app: ticks, then pumps. Use after moving a fake clock.
    pub fn tick(&self) {
        if !lock(&self.queue).is_empty() {
            self.drain();
        }
        self.with_app(App::tick);
        self.drain();
    }

    /// Reads or changes the app between inputs. Do not call the port from inside `f`, and do not
    /// call this from inside an update sink.
    ///
    /// # Panics
    ///
    /// When no app was attached.
    pub fn with_app<R>(&self, f: impl FnOnce(&mut App) -> R) -> R {
        let mut guard = lock(&self.app);
        f(guard.as_mut().expect("SyncPort has no app: call attach"))
    }

    fn drain(&self) {
        {
            let mut draining = lock(&self.draining);
            if *draining {
                // called from inside the handling of an input: that loop will get to it
                return;
            }
            *draining = true;
        }
        loop {
            let next = lock(&self.queue).pop_front();
            match next {
                Some(input) => self.with_app(|app| feed(app, input)),
                None => {
                    self.with_app(App::pump);
                    if lock(&self.queue).is_empty() {
                        break;
                    }
                }
            }
        }
        *lock(&self.draining) = false;
    }
}

impl ActionSink for SyncPort {
    fn send(&self, action: Action) {
        lock(&self.queue).push_back(Input::Action(action));
        self.drain();
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // a panic in a test must not hide the state from the next assertion
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
