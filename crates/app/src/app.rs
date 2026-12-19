//! The state machine: [`App`] owns every piece of application state and turns [`Action`]s and
//! [`Event`]s into core operations and [`UiUpdate`]s.
//!
//! `App` is plain and synchronous: it never starts a thread and never waits. A caller feeds it
//! with [`handle`](App::handle) (GUI actions), [`handle_event`](App::handle_event) (platform and
//! background results) and [`tick`](App::tick) (time passing), then calls
//! [`pump`](App::pump) when it has nothing else queued, which performs the saves that were
//! requested. Tests do exactly that through `ui-null`; the [`runner`](crate::runner) does it on
//! a thread for the real executable.
//!
//! # States
//!
//! - *Locked / no database*: the unlock screen is the main surface ([`State::NoDatabase`] while
//!   no path is known, [`State::Locked`] once one is).
//! - *Unlocked*: the main window; the vault, search index and row table are in memory.
//! - Each of them is either *shown* or *in the tray*: in the tray the GUI is released
//!   ([`UiUpdate::Release`], V2) and a full snapshot rebuilds it when it is shown again.
//!
//! # Sending updates
//!
//! The app holds no lock of its own while it calls the [`UpdateSink`]: a synchronous GUI may
//! answer from inside `send`, and its action simply queues behind the current one (the runner's
//! mailbox and [`SyncPort`](crate::runner::SyncPort) both work that way).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use aegis_platform::{TrayAction, TrayIcon, TrayView};
use aegis_ui_api::{
    Action, AppAction, Appearance, Catalog, ChoiceRole, DatabaseSettingsAction, DialogId,
    DialogKind, Language, Lifecycle, MainAction, Notice, NoticeKind, Snapshot, StateUpdate,
    Surface, TextKey, Transient, UiUpdate, UpdateSink,
};

use crate::db::{Ctx, Db};
use crate::dbsettings::DbSettingsDraft;
use crate::dialogs::{ChoiceSpec, DialogSpec, Label, Pending};
use crate::editor::Draft;
use crate::event::Event;
use crate::persist::{self, Loaded, Persist};
use crate::quick::Popup;
use crate::save::SaveQueue;
use crate::secrets::{Reveal, TotpWatch};
use crate::services::Services;
use crate::settings::{NOTICE_TIMEOUT_SECONDS, Settings};
use crate::text::{Leaving, Msg, Texts};
use crate::unlock::{PickPurpose, UnlockState};
use crate::watch::{DiskWatch, Origin};

/// What the app is doing, for callers that care (platform, tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// No database path is known yet: the unlock screen asks for one.
    NoDatabase,
    /// A database path is known and it is locked.
    Locked,
    /// A database is unlocked.
    Unlocked,
}

/// A deadline the app is waiting for, as [`App::pending_timers`] reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Timer {
    /// A revealed value is masked again (D58/144).
    RevealMask,
    /// The clipboard is cleared (D17).
    ClipboardClear,
    /// A save that found the file locked is retried.
    SaveRetry,
    /// The database file is checked for a change on disk (step 2.7).
    FilePoll,
    /// A TOTP code the GUI shows is refreshed.
    TotpRefresh,
    /// The status notice is removed (D60/158).
    NoticeExpiry,
    /// The database locks by itself after the time without activity (D11, step 2.6).
    InactivityLock,
    /// The model kept in memory after a browser request is released again (D96/433, step 4.14).
    ParkHold,
    /// The passkey window waited 10 minutes: it closes and the request is refused (D127/851).
    PasskeyTimeout,
}

/// Whether `action` is something the user commanded (a click on a button, a search, a selection,
/// a choice in a dialog…), as opposed to a sign of life of the window: the notice that stays
/// until "the user acts" (D61/176, D79/260) is removed only by the first (D80/269). Not commands:
/// the GUI is ready, the window back in front, plain activity (key, click or scroll that
/// commanded nothing), the keyboard
/// focus moving to another pane, the GUI starting or stopping to watch a TOTP code (the
/// window does that by itself) and the GUI telling the room of the entry list (it does that when
/// the window changes size), and the new size of the window itself (D147).
fn is_command(action: &Action) -> bool {
    !matches!(
        action,
        Action::App(
            AppAction::Ready
                | AppAction::Activity
                | AppAction::WindowActivated
                | AppAction::WindowPlaced(_)
        ) | Action::Main(MainAction::Focus(_) | MainAction::SetColumnSpace(_))
            | Action::WatchTotp(_)
    )
}

/// How long a notice of this kind stays before the app removes it (D60/158). `None`: it stays
/// until replaced or until a lock. Every kind expires after the same time; to make errors and
/// warnings stay (question 166), return `None` for them here.
fn notice_lifetime_ms(kind: NoticeKind) -> Option<u64> {
    let _ = kind;
    Some(NOTICE_TIMEOUT_SECONDS * 1000)
}

/// How the app starts.
#[derive(Debug, Clone)]
pub struct AppConfig {
    /// The values of the settings the settings file does not give (a missing file, a missing or
    /// invalid line). [`Settings::default`] in the real program. The language is the exception:
    /// without a chosen language in the file the language of the system is used, and this one
    /// only when the system does not say (D60/153).
    pub settings: Settings,
    /// The database the unlock screen proposes, when the caller says which (for instance a path
    /// given on the command line). `None`: the database opened last, which the settings file
    /// remembers (D61/170).
    pub initial_database: Option<PathBuf>,
    /// The key file the unlock screen proposes. When this or `initial_database` is set, the pair
    /// is taken from here and the remembered one is ignored.
    pub initial_key_file: Option<PathBuf>,
    /// Application version for the About screen.
    pub version: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            settings: Settings::default(),
            initial_database: None,
            initial_key_file: None,
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// The application logic. See the [module documentation](self).
pub struct App {
    pub(crate) config: AppConfig,
    pub(crate) services: Services,
    pub(crate) ui: Arc<dyn UpdateSink>,
    pub(crate) settings: Settings,
    /// What the settings file keeps besides the settings (step 2.4).
    pub(crate) persist: Persist,
    pub(crate) texts: Texts,
    pub(crate) catalog: Arc<Catalog>,
    pub(crate) changed_settings: Vec<aegis_ui_api::SettingChange>,
    /// A snapshot was sent and not released: the GUI has windows.
    pub(crate) gui_built: bool,
    /// The main surfaces (unlock screen or main window) are wanted; false is the tray.
    pub(crate) shown: bool,
    pub(crate) quit: bool,
    pub(crate) unlock: UnlockState,
    pub(crate) db: Option<Db>,
    /// The open database while it is parked in the tray (model released, see `park`): `db` is
    /// `None` meanwhile and the app counts as unlocked.
    pub(crate) parked: Option<crate::park::Parked>,
    /// Until when (monotonic ms) the model stays in memory after a browser request served while
    /// parked (D96/433, see `park`).
    pub(crate) park_hold_until: Option<u64>,
    /// The tray has already trimmed the working set without parking (D96/431, see `park`).
    pub(crate) tray_trimmed: bool,
    /// Why parking was last refused, so idle ticks do not re-read/re-hash the file in a loop.
    pub(crate) park_refused: crate::park::ParkRefused,
    /// Number of times `db.file.park()` was attempted (for tests and measurements).
    pub(crate) park_attempts: u32,
    /// Pixels the GUI has for the three columns of the entry list together, as it last said
    /// (D139/913); `None` until it has.
    pub(crate) column_space: Option<u16>,
    pub(crate) read_only: bool,
    pub(crate) draft: Option<Draft>,
    pub(crate) popup: Option<Popup>,
    /// The passkey request waiting for the user in the confirmation window (D126).
    pub(crate) passkey: Option<crate::passkey::PendingPasskey>,
    pub(crate) settings_ui: Option<crate::settings_ui::SettingsUi>,
    pub(crate) db_settings: Option<DbSettingsDraft>,
    pub(crate) about: bool,
    pub(crate) dialogs: Vec<DialogSpec>,
    pub(crate) notice: Option<(NoticeKind, Msg)>,
    /// When the notice is removed (monotonic milliseconds); `None` while there is no notice.
    pub(crate) notice_expires_at: Option<u64>,
    /// The notice is the "locked, changes lost" warning of an automatic lock (D61/176): it does
    /// not expire by time. See [`App::notify_sticky`].
    pub(crate) notice_sticky: bool,
    /// The sticky notice was delivered to a window that is on screen; only then does the user's
    /// next action remove it.
    pub(crate) notice_seen: bool,
    /// A warning the user is owed but that no window has shown yet (the lock-screen notices are
    /// unavailable, D79/260). It is raised, as a sticky notice, when the main surfaces are on
    /// screen; until then it waits here, through the tray and through the start.
    pub(crate) owed_warning: Option<Msg>,
    pub(crate) next_token: u64,
    pub(crate) reveals: Vec<Reveal>,
    pub(crate) totp_watch: Vec<TotpWatch>,
    pub(crate) clipboard_clear_at: Option<u64>,
    pub(crate) save: SaveQueue,
    pub(crate) picks: HashMap<u64, PickPurpose>,
    pub(crate) job_ticket: Option<u64>,
    pub(crate) watch: DiskWatch,
    pub(crate) last_activity_ms: u64,
    /// The wall-clock reading (unix seconds) at the last activity, for the case in which the
    /// monotonic clock stopped while the computer slept (see `inactivity`).
    pub(crate) last_activity_unix: i64,
    /// An automatic lock is saving what it can: dialogs are not opened (nobody is there to
    /// answer them and the window must not appear).
    pub(crate) auto_locking: bool,
    /// What the tray was last told it shows: the tray's texts depend on exactly these two
    /// things, so a change of either is the only reason to tell it again (`sync_tray`).
    pub(crate) tray_shown: Option<(State, Language)>,
    /// The ticket of an open from a kept file key (key custody at the start, Windows Hello after
    /// a lock), while it runs (see `custody`).
    pub(crate) key_job: Option<u64>,
    /// Windows Hello: the key kept while locked and the request being asked (see `hello`).
    pub(crate) hello: crate::hello::HelloState,
    /// The browser link, once attached (step 5.2, see the `browser` module).
    pub(crate) browser: Option<crate::browser::Bridge>,
}

impl App {
    /// A new app that sends its updates to `ui`. Nothing is sent until the GUI says it is
    /// ready ([`AppAction::Ready`]).
    ///
    /// The settings come from the settings file ([`Services::settings`]); reading it never
    /// fails the start: a missing, unreadable or damaged file gives the defaults for whatever it
    /// does not say validly (see the `persist` module). Nothing is written until something
    /// changes.
    ///
    /// With the start already unlocked on (key custody, see the `custody` module) and a kept key
    /// for the database proposed at start, that database is opened from it in the background
    /// ([`Services::spawner`]): the app is unlocked once the job's event is handled, with no
    /// prompt. Any failure leaves the ordinary unlock screen, without a message.
    pub fn new(config: AppConfig, services: Services, ui: Arc<dyn UpdateSink>) -> Self {
        let system_language = services
            .locale
            .language_tag()
            .map(|tag| persist::language_from_tag(&tag))
            .unwrap_or(config.settings.values.language);
        let loaded = match services.settings.load() {
            Ok(Some(data)) => persist::parse(&data, config.settings, system_language),
            Ok(None) => Loaded::fresh(config.settings, system_language),
            // a file that cannot be read: the defaults, and it counts as damaged (D63/187)
            Err(_) => Loaded::unreadable(config.settings, system_language),
        };
        let settings = loaded.settings;
        let (initial_database, initial_key_file) =
            if config.initial_database.is_some() || config.initial_key_file.is_some() {
                (
                    config.initial_database.clone(),
                    config.initial_key_file.clone(),
                )
            } else {
                (
                    loaded.last_database.as_ref().map(PathBuf::from),
                    loaded.last_key_file.as_ref().map(PathBuf::from),
                )
            };
        let persist = Persist::new(&loaded);
        let texts = Texts::new(settings.values.language);
        let catalog = Arc::new(texts.catalog());
        let now = services.clock.monotonic_ms();
        let now_unix = services.clock.unix_seconds();
        let unlock = UnlockState::new(initial_database.as_deref(), initial_key_file.as_deref());
        let mut app = Self {
            shown: !settings.values.start_minimized,
            config,
            services,
            ui,
            settings,
            persist,
            texts,
            catalog,
            changed_settings: Vec::new(),
            gui_built: false,
            quit: false,
            unlock,
            db: None,
            parked: None,
            park_hold_until: None,
            tray_trimmed: false,
            park_refused: crate::park::ParkRefused::None,
            park_attempts: 0,
            column_space: None,
            read_only: false,
            draft: None,
            popup: None,
            passkey: None,
            settings_ui: None,
            db_settings: None,
            about: false,
            dialogs: Vec::new(),
            notice: None,
            notice_expires_at: None,
            notice_sticky: false,
            notice_seen: false,
            owed_warning: None,
            next_token: 1,
            reveals: Vec::new(),
            totp_watch: Vec::new(),
            clipboard_clear_at: None,
            save: SaveQueue::default(),
            picks: HashMap::new(),
            job_ticket: None,
            watch: DiskWatch::default(),
            last_activity_ms: now,
            last_activity_unix: now_unix,
            auto_locking: false,
            tray_shown: None,
            key_job: None,
            hello: crate::hello::HelloState::default(),
            browser: None,
        };
        app.sync_tray();
        app.register_shortcut_at_start();
        app.align_autostart_at_start();
        // last: everything the unlock screen proposes is in place
        app.start_from_custody();
        app
    }

    // ---- inspection ----------------------------------------------------------------------

    /// The state of the app.
    pub fn state(&self) -> State {
        if self.is_unlocked() {
            State::Unlocked
        } else if self.unlock.path.is_empty() {
            State::NoDatabase
        } else {
            State::Locked
        }
    }

    /// True when the main surfaces are wanted on screen (false: in the tray).
    pub fn is_shown(&self) -> bool {
        self.shown
    }

    /// True when the GUI has windows (a snapshot was sent and no release since).
    pub fn gui_is_built(&self) -> bool {
        self.gui_built
    }

    /// True once the app has been asked to quit; the runner stops.
    pub fn should_quit(&self) -> bool {
        self.quit
    }

    /// The current settings.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// The setting changes applied since the last call, oldest first, for the platform layer
    /// (autostart, global shortcut). Saving them is the app's own business (`persist`).
    pub fn take_changed_settings(&mut self) -> Vec<aegis_ui_api::SettingChange> {
        std::mem::take(&mut self.changed_settings)
    }

    /// The time of the last user activity (monotonic milliseconds), as the inactivity lock counts
    /// it (see the `inactivity` module).
    pub fn last_activity_ms(&self) -> u64 {
        self.last_activity_ms
    }

    /// How many saves were attempted and how many succeeded, since the start.
    pub fn save_counts(&self) -> (u32, u32) {
        (self.save.attempts, self.save.successes)
    }

    /// True when the database holds changes that are not in its file.
    pub fn has_unsaved_changes(&self) -> bool {
        self.db
            .as_ref()
            .is_some_and(|db| db.file.has_unsaved_changes())
    }

    /// The full state a GUI would draw now. A GUI that has applied every update the app sent
    /// holds exactly this (tests check it after each action).
    pub fn snapshot(&self) -> Snapshot {
        let lifecycle = if self.is_unlocked() {
            Lifecycle::Unlocked
        } else {
            Lifecycle::Locked
        };
        let mut snapshot = Snapshot::new(
            Arc::clone(&self.catalog),
            Appearance {
                theme: self.settings.values.theme,
                language: self.settings.values.language,
            },
            lifecycle,
        );
        snapshot.window = self.persist.window;
        let ctx = Ctx::new(self.texts, &*self.services.clock);
        if let Some(db) = &self.db {
            snapshot.icons = db.icons();
        }
        if self.shown {
            match &self.db {
                None => {
                    let system = self.system_unlock_available();
                    snapshot.unlock = Some(Box::new(self.unlock.screen(&self.texts, system)));
                }
                Some(db) => {
                    snapshot.main = Some(Box::new(db.main_window(
                        &ctx,
                        self.read_only,
                        self.persist.columns,
                        self.column_space,
                        self.persist.groups_width,
                    )));
                    snapshot.editor = self
                        .draft
                        .as_ref()
                        .and_then(|draft| self.editor_view(draft).map(Box::new));
                    snapshot.database_settings = self
                        .db_settings
                        .as_ref()
                        .map(|draft| Box::new(draft.view(&self.texts)));
                }
            }
            snapshot.settings = self.settings_ui.as_ref().map(|ui| {
                Box::new(ui.view(&self.settings, self.approved_browsers_view(), &self.texts))
            });
            snapshot.about = self.about.then(|| Box::new(self.about_view()));
            snapshot.dialogs = self
                .dialogs
                .iter()
                .map(|dialog| dialog.render(&self.texts))
                .collect();
        }
        snapshot.quick_search = self
            .popup
            .as_ref()
            .map(|popup| Box::new(self.popup_view(popup)));
        snapshot.passkey_prompt = self
            .passkey
            .as_ref()
            .map(|pending| Box::new(self.passkey_view(pending)));
        snapshot.notice = self.notice_view();
        snapshot
    }

    pub(crate) fn about_view(&self) -> aegis_ui_api::AboutScreen {
        aegis_ui_api::AboutScreen {
            version: self.config.version.clone(),
            details: vec![self.texts.msg(&Msg::AboutTagline)],
        }
    }

    pub(crate) fn notice_view(&self) -> Option<Notice> {
        self.notice.as_ref().map(|(kind, msg)| Notice {
            kind: *kind,
            text: self.texts.msg(msg),
        })
    }

    // ---- inputs --------------------------------------------------------------------------

    /// Handles one action from the GUI. Saves it asks for are queued: call
    /// [`pump`](Self::pump) when the queue of inputs is empty.
    pub fn handle(&mut self, action: Action) {
        // decided before anything else: an action that makes the app lock first (time already up)
        // must not remove the warning that lock raises, which the user has not seen. Only a real
        // command removes it (D80/269): a mouse move or an idle key is no answer to the warning.
        if is_command(&action) {
            self.dismiss_seen_sticky_notice();
        }
        self.on_action_activity(&action);
        match action {
            Action::App(action) => self.on_app_action(action),
            Action::Unlock(action) => self.on_unlock_action(action),
            Action::Main(action) => self.on_main_action(action),
            Action::Editor(action) => self.on_editor_action(action),
            Action::QuickSearch(action) => self.on_quick_action(action),
            Action::Passkey(action) => self.on_passkey_action(action),
            Action::Settings(action) => self.on_settings_action(action),
            Action::DatabaseSettings(action) => self.on_db_settings_action(action),
            Action::Dialog { dialog, choice } => self.on_dialog_answer(dialog, choice),
            Action::Reveal(target) => self.reveal(target),
            Action::Conceal(target) => self.conceal(target),
            Action::Deliver {
                entry,
                credential,
                delivery,
            } => self.deliver(entry, credential, delivery),
            Action::WatchTotp(owner) => self.watch_totp(owner),
        }
        self.sync_tray();
        self.browser_sync_lock();
    }

    /// Handles something that happened outside the GUI.
    pub fn handle_event(&mut self, event: Event) {
        self.on_event_activity(&event);
        match event {
            Event::ShowMainWindow => self.show_main(),
            Event::HideToTray => self.go_tray(),
            Event::QuitRequested => self.request_leave(Leaving::Quit),
            Event::SessionEventsUnavailable => self.owe_warning(Msg::SessionEventsUnavailable),
            Event::TemporaryCopy => self.owe_warning(Msg::TemporaryCopy),
            Event::IconFontMissing => self.owe_warning(Msg::IconFontMissing),
            Event::ScreenLocked | Event::Suspending | Event::InactivityTimeout => {
                self.lock_automatically();
            }
            Event::UserActivity => {
                self.lock_if_inactive();
                self.note_activity();
            }
            Event::SystemIdle(idle) => {
                self.lock_if_inactive();
                self.note_activity_ago(idle);
            }
            Event::GlobalShortcut {
                active_window_title,
            } => self.toggle_popup(active_window_title),
            Event::Tray(action) => self.on_tray_action(action),
            Event::Picked(picked) => self.on_picked(picked),
            Event::SystemVerification(answer) => self.on_verification(answer),
            Event::CheckFileNow => {
                self.unpark();
                self.check_disk(Origin::User);
            }
            Event::FileMaybeChanged => {
                if self.parked.is_some() {
                    self.poll_parked(aegis_core::vault::Check::Quick);
                } else {
                    self.check_disk(Origin::Hint);
                }
            }
            Event::Browser(event) => self.on_browser_event(event),
            Event::SafariExtension(event) => self.on_safari_extension(event),
            Event::JobDone(done) => self.on_job_done(done),
        }
        self.sync_tray();
        self.browser_sync_lock();
    }

    /// Time has passed: expires revealed values, refreshes TOTP codes being watched, clears the
    /// clipboard, retries a save that found the file locked, locks after the time without
    /// activity. Cheap when nothing is due; call it
    /// whenever [`next_wakeup`](Self::next_wakeup) says, and after any input.
    pub fn tick(&mut self) {
        let now = self.services.clock.monotonic_ms();
        self.lock_if_inactive();
        self.expire_reveals(now);
        self.refresh_totp();
        self.clear_clipboard_if_due(now);
        self.retry_save_if_due(now);
        self.poll_disk_if_due(now);
        self.expire_notice(now);
        self.expire_passkey(now);
        self.sync_tray();
        self.browser_sync_lock();
    }

    /// How long until something needs a [`tick`](Self::tick); `None` when nothing is pending.
    pub fn next_wakeup(&self) -> Option<Duration> {
        self.pending_timers()
            .into_iter()
            .map(|(_, wait)| wait)
            .min()
    }

    /// Every deadline the app is waiting for and how long until it, ordered by [`Timer`].
    /// Tests use it to check exactly which timers are pending; the runner only needs
    /// [`next_wakeup`](Self::next_wakeup).
    pub fn pending_timers(&self) -> Vec<(Timer, Duration)> {
        let now = self.services.clock.monotonic_ms();
        let mut due: std::collections::BTreeMap<Timer, u64> = std::collections::BTreeMap::new();
        let mut consider = |timer: Timer, at: u64| {
            due.entry(timer)
                .and_modify(|d| *d = (*d).min(at))
                .or_insert(at);
        };
        for reveal in &self.reveals {
            consider(Timer::RevealMask, reveal.deadline_ms);
        }
        if let Some(at) = self.clipboard_clear_at {
            consider(Timer::ClipboardClear, at);
        }
        if let Some(at) = self.save.retry_at {
            consider(Timer::SaveRetry, at);
        }
        if self.is_unlocked()
            && let Some(at) = self.watch.next_poll_at
        {
            consider(Timer::FilePoll, at);
        }
        if !self.totp_watch.is_empty() {
            consider(Timer::TotpRefresh, now + 1000);
        }
        if let Some(at) = self.notice_expires_at {
            consider(Timer::NoticeExpiry, at);
        }
        if let Some(at) = self.inactivity_deadline() {
            consider(Timer::InactivityLock, at);
        }
        if let Some(at) = self.park_hold_until {
            consider(Timer::ParkHold, at);
        }
        if let Some(at) = self.passkey_deadline() {
            consider(Timer::PasskeyTimeout, at);
        }
        due.into_iter()
            .map(|(timer, at)| (timer, Duration::from_millis(at.saturating_sub(now))))
            .collect()
    }

    /// Performs the queued work: at most one save of the database, whatever the number of
    /// requests since the last call (D7, D43, D46: the latest state wins), and at most one write
    /// of the settings file.
    pub fn pump(&mut self) {
        self.run_save_queue();
        self.save_settings_if_dirty();
        self.park_if_idle();
    }

    // ---- application actions -------------------------------------------------------------

    fn on_app_action(&mut self, action: AppAction) {
        match action {
            AppAction::Ready => {
                if !self.gui_built && (self.shown || self.popup.is_some() || self.passkey.is_some())
                {
                    self.present();
                }
            }
            // counted with every other action, before it is dispatched (see `handle`)
            AppAction::Activity => {}
            // the window is in front again: quick check now, async full confirmation in background (D79/262)
            AppAction::WindowActivated => self.check_disk_on_activate(),
            AppAction::WindowPlaced(window) => {
                if self.set_user_window(window) {
                    self.push_global(StateUpdate::Window(self.persist.window));
                }
            }
            AppAction::Lock => self.request_leave(Leaving::Lock),
            AppAction::Save => self.explicit_save(),
            AppAction::OpenSettings => {
                if self.settings_ui.is_none() {
                    self.open_settings_window();
                }
            }
            AppAction::OpenDatabaseSettings => self.open_db_settings(),
            AppAction::OpenAbout => {
                if !self.about {
                    self.about = true;
                    let about = Some(Box::new(self.about_view()));
                    self.push(Surface::About, StateUpdate::About(about));
                }
            }
            AppAction::CloseRequested(surface) => self.on_close_requested(surface),
            AppAction::MinimizeRequested => {
                if self.settings.values.minimize_to_tray {
                    self.go_tray();
                }
            }
            AppAction::Quit => self.request_leave(Leaving::Quit),
        }
    }

    fn on_close_requested(&mut self, surface: Surface) {
        match surface {
            Surface::Unlock | Surface::Main => {
                if self.settings.values.close_minimizes {
                    self.go_tray();
                } else {
                    self.request_leave(Leaving::Close);
                }
            }
            Surface::Editor => self.editor_cancel(),
            Surface::QuickSearch => self.close_popup(),
            Surface::PasskeyPrompt => self.on_passkey_action(aegis_ui_api::PasskeyAction::Cancel),
            Surface::Settings => {
                self.settings_ui = None;
                self.services.safari.watch(false);
                self.push_global(StateUpdate::Settings(None));
            }
            Surface::DatabaseSettings => self.close_db_settings(),
            Surface::About => {
                self.about = false;
                self.push_global(StateUpdate::About(None));
            }
        }
    }

    // ---- showing, tray, locking, quitting ------------------------------------------------

    /// Tells the tray what to show when the state of the app or the language changed since the
    /// last time (at the start, after an unlock or a lock, after a language change). Called at
    /// the end of every input, so no path that locks or unlocks has to remember it.
    pub(crate) fn sync_tray(&mut self) {
        let key = (self.state(), self.settings.values.language);
        if self.tray_shown == Some(key) {
            return;
        }
        self.tray_shown = Some(key);
        let (state, _) = key;
        let tooltip = match state {
            State::NoDatabase => Msg::TrayTooltipNoDatabase,
            State::Locked => Msg::TrayTooltipLocked,
            State::Unlocked => Msg::TrayTooltipUnlocked,
        };
        // blue only while a database is unlocked; grey when locked or when there is none
        // (provisional reading of "no database", D73: change the match to change it)
        let icon = match state {
            State::Unlocked => TrayIcon::Active,
            State::Locked | State::NoDatabase => TrayIcon::Inactive,
        };
        let view = TrayView {
            icon,
            tooltip: self.texts.msg(&tooltip),
            open_label: self.texts.msg(&Msg::TrayOpen),
            lock_label: self.texts.msg(&Msg::TrayLock),
            quit_label: self.texts.msg(&Msg::TrayQuit),
            lock_available: state == State::Unlocked,
        };
        self.services.tray.set(&view);
    }

    /// What the user did with the tray icon (D67). Open and a left click show the main window
    /// (or raise it); lock and quit take the paths of the window's own buttons, which ask first
    /// when there is something unsaved (the question brings the window back from the tray).
    fn on_tray_action(&mut self, action: TrayAction) {
        match action {
            TrayAction::Open | TrayAction::Click => self.show_main(),
            // the menu only offers it while unlocked; a late click on a stale menu is ignored
            TrayAction::Lock => {
                if self.is_unlocked() {
                    self.request_leave(Leaving::Lock);
                }
            }
            TrayAction::Quit => self.request_leave(Leaving::Quit),
        }
    }

    /// True when an update for `surface` would be understood by the GUI (the surface is open).
    pub(crate) fn surface_open(&self, surface: Surface) -> bool {
        if !self.gui_built {
            return false;
        }
        match surface {
            Surface::Unlock => self.shown && self.db.is_none(),
            Surface::Main => self.shown && self.db.is_some(),
            Surface::Editor => self.shown && self.db.is_some() && self.draft.is_some(),
            Surface::QuickSearch => self.popup.is_some(),
            Surface::PasskeyPrompt => self.passkey.is_some(),
            Surface::Settings => self.shown && self.settings_ui.is_some(),
            Surface::DatabaseSettings => {
                self.shown && self.db.is_some() && self.db_settings.is_some()
            }
            Surface::About => self.shown && self.about,
        }
    }

    /// Sends a partial update of `surface`, if the GUI has it.
    pub(crate) fn push(&mut self, surface: Surface, update: StateUpdate) {
        if self.surface_open(surface) {
            self.ui.send(UiUpdate::State(update));
        }
    }

    /// Sends several partial updates of `surface` together.
    pub(crate) fn push_all(&mut self, surface: Surface, updates: Vec<StateUpdate>) {
        if self.surface_open(surface) && !updates.is_empty() {
            self.ui.send(UiUpdate::Batch(updates));
        }
    }

    /// Sends a partial update that every snapshot has room for (notice, icons…).
    pub(crate) fn push_global(&mut self, update: StateUpdate) {
        if self.gui_built {
            self.ui.send(UiUpdate::State(update));
        }
    }

    /// Sends the dialog stack.
    pub(crate) fn push_dialogs(&mut self) {
        if self.gui_built && self.shown {
            let dialogs = self
                .dialogs
                .iter()
                .map(|dialog| dialog.render(&self.texts))
                .collect();
            self.ui.send(UiUpdate::State(StateUpdate::Dialogs(dialogs)));
        }
    }

    /// Sends a transient message the GUI acts on.
    pub(crate) fn transient(&self, transient: Transient) {
        if self.gui_built {
            self.ui.send(UiUpdate::Transient(transient));
        }
    }

    /// Sends the whole state again (a resync: revealed values survive, D59).
    pub(crate) fn resync(&mut self) {
        if self.gui_built {
            let snapshot = Box::new(self.snapshot());
            self.ui.send(UiUpdate::Snapshot(snapshot));
            self.note_sticky_delivered();
        }
    }

    /// Builds the GUI from nothing: a snapshot of everything now shown.
    pub(crate) fn present(&mut self) {
        // a window over the database needs it in memory
        self.unpark();
        self.gui_built = true;
        // the snapshot below carries the notice: nothing else to send
        if self.shown
            && let Some(msg) = self.owed_warning.take()
        {
            self.set_sticky_notice(NoticeKind::Warning, msg);
        }
        let snapshot = Box::new(self.snapshot());
        self.ui.send(UiUpdate::Snapshot(snapshot));
        self.note_sticky_delivered();
    }

    /// Destroys the GUI's windows (V2).
    pub(crate) fn release_gui(&mut self) {
        if self.gui_built {
            self.gui_built = false;
            self.ui.send(UiUpdate::Release);
        }
    }

    pub(crate) fn token(&mut self) -> u64 {
        let token = self.next_token;
        self.next_token += 1;
        token
    }

    /// Shows a status message; it goes away by itself (see [`notice_lifetime_ms`]) and a new
    /// one restarts the time.
    pub(crate) fn notify(&mut self, kind: NoticeKind, msg: Msg) {
        self.set_notice(kind, msg);
        let notice = self.notice_view();
        self.push_global(StateUpdate::Notice(notice));
    }

    /// Stores a notice and its expiry without sending anything. A new notice is never sticky.
    pub(crate) fn set_notice(&mut self, kind: NoticeKind, msg: Msg) {
        let now = self.services.clock.monotonic_ms();
        self.notice_expires_at = notice_lifetime_ms(kind).map(|ms| now + ms);
        self.notice = Some((kind, msg));
        self.notice_sticky = false;
        self.notice_seen = false;
    }

    /// Shows the warning of an automatic lock that lost something (D61/176). It has no
    /// expiry: it stays until replaced by another notice, until the user's first action after a
    /// window showed it ([`App::dismiss_seen_sticky_notice`]), or until a lock or an unlock
    /// clears every notice. Raised while the GUI is released (the tray) nothing is sent; the
    /// window shows it when it comes back.
    pub(crate) fn notify_sticky(&mut self, kind: NoticeKind, msg: Msg) {
        self.set_sticky_notice(kind, msg);
        let notice = self.notice_view();
        self.push_global(StateUpdate::Notice(notice));
        self.note_sticky_delivered();
    }

    /// Stores a sticky notice without sending anything.
    pub(crate) fn set_sticky_notice(&mut self, kind: NoticeKind, msg: Msg) {
        self.set_notice(kind, msg);
        self.notice_expires_at = None;
        self.notice_sticky = true;
    }

    /// Something found at the start is wrong. Only one such warning waits for the main window: the
    /// one about security, then the one the user can do something about.
    fn owe_warning(&mut self, msg: Msg) {
        let weight = |msg: &Msg| match msg {
            Msg::SessionEventsUnavailable => 2,
            Msg::TemporaryCopy => 1,
            _ => 0,
        };
        if self
            .owed_warning
            .as_ref()
            .is_none_or(|owed| weight(owed) <= weight(&msg))
        {
            self.owed_warning = Some(msg);
        }
        self.raise_owed_warning();
    }

    /// Raises the warning the user is owed if the main surfaces are on screen now; otherwise it
    /// keeps waiting ([`present`](Self::present) raises it when they come).
    fn raise_owed_warning(&mut self) {
        if self.shown
            && self.gui_built
            && let Some(msg) = self.owed_warning.take()
        {
            self.notify_sticky(NoticeKind::Warning, msg);
        }
    }

    /// A lock or an unlock removes the notice on screen, except what was found at the start (the
    /// system does not deliver the lock-screen notices, the global shortcut is taken): that is
    /// about the program, not about the database, and an unlock at the start (key custody) must
    /// not hide it before it was read. The user's next action after a window showed it removes it
    /// all the same.
    pub(crate) fn clear_notice_on_state_change(&mut self) {
        let is_about_the_program = matches!(
            self.notice,
            Some((
                NoticeKind::Warning,
                Msg::SessionEventsUnavailable | Msg::TemporaryCopy | Msg::IconFontMissing
            ))
        ) || (self.notice_sticky
            && matches!(self.notice, Some((NoticeKind::Error, _))));
        if !is_about_the_program {
            self.clear_notice();
        }
    }

    /// Records that the sticky notice is now on a window the user can see: the GUI is built and
    /// the main surfaces are shown (the quick-search popup alone does not count).
    pub(crate) fn note_sticky_delivered(&mut self) {
        if self.notice_sticky && self.gui_built && self.shown {
            self.notice_seen = true;
        }
    }

    /// The user acts: a sticky notice that a window has shown goes away.
    pub(crate) fn dismiss_seen_sticky_notice(&mut self) {
        if self.notice_sticky && self.notice_seen {
            self.clear_notice();
            self.push_global(StateUpdate::Notice(None));
        }
    }

    /// Removes the notice without sending anything.
    pub(crate) fn clear_notice(&mut self) {
        self.notice = None;
        self.notice_expires_at = None;
        self.notice_sticky = false;
        self.notice_seen = false;
    }

    /// Removes the notice when its time is up. A released GUI is sent nothing (D59): the
    /// next snapshot simply has no notice.
    pub(crate) fn expire_notice(&mut self, now_ms: u64) {
        if self.notice_expires_at.is_some_and(|at| at <= now_ms) {
            self.clear_notice();
            self.push_global(StateUpdate::Notice(None));
        }
    }

    pub(crate) fn show_main(&mut self) {
        if self.quit {
            return;
        }
        self.unpark();
        let surface = if self.db.is_some() {
            Surface::Main
        } else {
            Surface::Unlock
        };
        if self.shown && self.gui_built {
            self.transient(Transient::Raise(surface));
            return;
        }
        self.shown = true;
        if self.gui_built {
            // only the popup was up: build the rest
            self.release_gui();
        }
        self.present();
        self.transient(Transient::Raise(surface));
        self.ask_deferred_disk_question();
    }

    /// Goes to the tray: secrets are hidden, the GUI is released (V2). The editor's draft and
    /// the open database stay in the app.
    pub(crate) fn go_tray(&mut self) {
        if !self.shown {
            return;
        }
        self.shown = false;
        // a window that is gone showed nothing: a sticky notice must be shown again
        self.notice_seen = false;
        self.hide_secrets();
        self.release_gui();
        if self.popup.is_some() || self.passkey.is_some() {
            self.present();
        }
    }

    /// Releases the GUI when nothing is on screen any more: no main surface, no popup, no passkey
    /// window (V2).
    pub(crate) fn release_gui_if_unneeded(&mut self) {
        if !self.shown && self.popup.is_none() && self.passkey.is_none() {
            self.release_gui();
        }
    }

    /// Hides every revealed value and TOTP code and empties the password boxes.
    pub(crate) fn hide_secrets(&mut self) {
        self.stop_totp_watch();
        self.reveals.clear();
        self.transient(Transient::ConcealAll);
        self.transient(Transient::ClearSecretInputs);
    }

    /// Locks because the user asked: with unsaved changes, asks first.
    pub(crate) fn request_leave(&mut self, leaving: Leaving) {
        let draft_dirty = self.draft.as_ref().is_some_and(|d| d.is_dirty())
            || self.db_settings.as_ref().is_some_and(|d| d.is_dirty());
        if self.has_unsaved_changes() || draft_dirty {
            self.open_dialog(
                DialogKind::UnsavedChanges,
                Msg::UnsavedTitle,
                Msg::UnsavedText(leaving),
                None,
                vec![
                    (
                        Label::Msg(Msg::ButtonSaveAnd(leaving)),
                        ChoiceRole::Primary,
                        Pending::Leave {
                            leaving,
                            save: true,
                        },
                    ),
                    (
                        Label::Msg(Msg::ButtonDiscardAnd(leaving)),
                        ChoiceRole::Destructive,
                        Pending::Leave {
                            leaving,
                            save: false,
                        },
                    ),
                    (
                        Label::Key(aegis_ui_api::TextKey::Cancel),
                        ChoiceRole::Cancel,
                        Pending::Nothing,
                    ),
                ],
                Some(0),
                Some(2),
            );
        } else {
            self.leave(leaving);
        }
    }

    pub(crate) fn leave(&mut self, leaving: Leaving) {
        match leaving {
            Leaving::Lock => self.do_lock(),
            Leaving::Close | Leaving::Quit => self.do_quit(),
        }
    }

    /// Locks without asking: the one path of the inactivity timeout, the screen lock and the
    /// suspend. What the user was editing is applied first and the changes that are not saved
    /// are saved, one attempt that never overwrites a file changed by others (D60/151, D61/174,
    /// D61/177); then the lock happens anyway. A draft that does not validate (or that cannot be
    /// applied) is discarded, and so is anything the save could not write: a sticky warning
    /// says so (D61/176). No dialog is opened and no window comes up, also in the tray (D59).
    pub(crate) fn lock_automatically(&mut self) {
        if self.db.is_none() && self.parked.is_some() {
            // parked in the tray: nothing unsaved, nothing open; the bytes and the key go
            self.do_lock();
            return;
        }
        if self.db.is_none() {
            // an open from a kept key still running (key custody at the start, Windows Hello),
            // or a Windows Hello request being asked, is abandoned: its late answer never unlocks
            self.cancel_key_open();
            return;
        }
        let mut lost = false;
        self.auto_locking = true;
        if self.read_only {
            // nothing can be written: what the drafts hold is lost with the rest
            lost = self.draft.as_ref().is_some_and(|d| d.is_dirty())
                || self.db_settings.as_ref().is_some_and(|d| d.is_dirty());
        } else {
            lost |= self.apply_dirty_drafts_for_lock();
        }
        if self.has_unsaved_changes() {
            if self.read_only {
                lost = true;
            } else {
                self.save.overwrite = false;
                self.save_now();
                if self.db.is_none() {
                    // a pending "save and lock/quit" was carried out by that save
                    self.auto_locking = false;
                    return;
                }
                lost |= self.has_unsaved_changes();
            }
        }
        self.auto_locking = false;
        self.do_lock();
        if lost {
            self.notify_sticky(NoticeKind::Warning, Msg::LockedUnsaved);
        }
    }

    /// Applies the entry editor's draft as the user's own "save" would, and the
    /// database-settings draft as "Apply" would, except for its master-key and encryption part,
    /// which is never applied by itself and is discarded (D62/183). True when something the user
    /// entered is not kept: a draft that could not be applied, or a discarded sensitive part.
    fn apply_dirty_drafts_for_lock(&mut self) -> bool {
        let mut lost = false;
        if self.draft.as_ref().is_some_and(|d| d.is_dirty()) && !self.apply_draft_for_leave() {
            lost = true;
        }
        if let Some(draft) = self.db_settings.as_mut() {
            lost |= draft.discard_sensitive();
        }
        if self.db_settings.as_ref().is_some_and(|d| d.is_dirty()) && !self.apply_db_settings() {
            lost = true;
        }
        lost
    }

    /// Wipes everything secret and shows the unlock screen. Every lock of the user and of the
    /// system goes through here (the lock button and the tray's, after "save and lock", the
    /// inactivity time, the screen lock, the suspend): while the setting allows it the file key
    /// is kept for Windows Hello first (D76/246, see `hello`).
    pub(crate) fn do_lock(&mut self) {
        self.lock_keeping(true);
    }

    /// [`do_lock`](Self::do_lock); `keep_for_hello` false when the key in memory is known not to
    /// open the file any more (nothing is kept then, and an older kept key is forgotten).
    pub(crate) fn lock_keeping(&mut self, keep_for_hello: bool) {
        // a request still being asked never unlocks after a lock
        self.cancel_key_open();
        if keep_for_hello {
            self.keep_key_for_hello();
        } else {
            self.forget_hello_key();
        }
        // parked in the tray: the bytes of the file and the protected key go (Windows Hello
        // keeps the file key as at any lock)
        self.drop_parked(keep_for_hello);
        self.hide_secrets();
        if self.clipboard_clear_at.take().is_some() {
            self.services.clipboard.clear();
        }
        self.park_hold_until = None;
        self.park_refused = crate::park::ParkRefused::None;
        self.passkey_refuse_on_lock();
        self.draft = None;
        self.db_settings = None;
        self.dialogs.clear();
        self.save = SaveQueue::keep_counts(&self.save);
        self.stop_watching();
        self.picks.clear();
        self.reveals.clear();
        self.clear_notice_on_state_change();
        if let Some(db) = self.db.take() {
            db.file.lock();
        }
        self.read_only = false;
        self.unlock.after_lock();
        if let Some(popup) = self.popup.as_mut() {
            popup.close_results();
        }
        if self.gui_built {
            self.resync();
        }
    }

    pub(crate) fn do_quit(&mut self) {
        // the key kept for Windows Hello exists only in memory: it goes now (D76/246)
        self.cancel_key_open();
        self.forget_hello_key();
        self.hide_secrets();
        if self.clipboard_clear_at.take().is_some() {
            self.services.clipboard.clear();
        }
        self.draft = None;
        self.db_settings = None;
        self.dialogs.clear();
        self.popup = None;
        self.passkey = None;
        self.stop_watching();
        self.park_refused = crate::park::ParkRefused::None;
        self.drop_parked(false);
        if let Some(db) = self.db.take() {
            db.file.lock();
        }
        self.quit = true;
        self.release_gui();
    }

    // ---- dialogs -------------------------------------------------------------------------

    /// Opens a dialog on top of the stack. `choices` are `(label, role, what it does)`.
    #[allow(
        clippy::too_many_arguments,
        reason = "a dialog is described by exactly these parts; a one-use struct would only move them"
    )]
    pub(crate) fn open_dialog(
        &mut self,
        kind: DialogKind,
        title: Msg,
        message: Msg,
        detail: Option<String>,
        choices: Vec<(Label, ChoiceRole, Pending)>,
        default: Option<usize>,
        cancel: Option<usize>,
    ) {
        if self.auto_locking {
            return;
        }
        let id = DialogId::new(self.token());
        let choices = choices
            .into_iter()
            .map(|(label, role, then)| ChoiceSpec {
                id: aegis_ui_api::ChoiceId::new(self.token()),
                label,
                role,
                then,
            })
            .collect();
        self.dialogs.push(DialogSpec {
            id,
            kind,
            title,
            message,
            detail,
            choices,
            default,
            cancel,
        });
        self.push_dialogs();
        if !self.shown {
            // a question for the user: bring the window back
            self.show_main();
        }
    }

    /// Asks before a deletion or a removal (D123): the first choice destroys (danger style) and
    /// is named `button`, the second is Cancel. Enter and Escape mean Cancel, so a stray Enter
    /// never deletes.
    pub(crate) fn ask_removal(&mut self, title: Msg, text: Msg, button: TextKey, then: Pending) {
        self.open_dialog(
            DialogKind::Confirm,
            title,
            text,
            None,
            vec![
                (Label::Key(button), ChoiceRole::Destructive, then),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            Some(1),
            Some(1),
        );
    }

    fn on_dialog_answer(&mut self, dialog: DialogId, choice: aegis_ui_api::ChoiceId) {
        // only the top dialog takes input
        let Some(top) = self.dialogs.last() else {
            return;
        };
        if top.id != dialog {
            return;
        }
        let Some(pending) = top.action_for(choice) else {
            return;
        };
        self.dialogs.pop();
        self.push_dialogs();
        self.run_pending(pending);
    }

    fn run_pending(&mut self, pending: Pending) {
        match pending {
            Pending::Nothing => {}
            Pending::MoveEntry(entry, group) => self.move_entry(entry, group),
            Pending::DeleteEntryToBin(id) => self.delete_entry_to_bin(id),
            Pending::DeleteGroupToBin(id) => self.delete_group_to_bin(id),
            Pending::RemoveField(id) => self.remove_field_confirmed(id),
            Pending::RemoveOtherUrl(id) => self.remove_other_url_confirmed(id),
            Pending::RemoveAttachment(id) => self.remove_attachment_confirmed(id),
            Pending::ReplaceTags(tags) => self.replace_tags_confirmed(tags),
            Pending::RemoveTotp => self.remove_totp_confirmed(),
            Pending::RemoveMasterPassword => {
                self.remove_master_credential_confirmed(DatabaseSettingsAction::RemovePassword);
            }
            Pending::RemoveMasterKeyFile => {
                self.remove_master_credential_confirmed(DatabaseSettingsAction::RemoveKeyFile);
            }
            Pending::DeleteEntryForever(id) => self.delete_entry_forever(id),
            Pending::DeleteGroupForever(id) => self.delete_group_forever(id),
            Pending::EmptyBin => self.empty_bin_confirmed(),
            Pending::DeletePasskey(entry) => self.delete_passkey_confirmed(entry),
            Pending::DeleteVersion(entry, index) => self.delete_version_confirmed(entry, index),
            Pending::RestoreVersion(entry, index) => self.restore_version_confirmed(entry, index),
            Pending::ClearHistory(entry) => self.clear_history_confirmed(entry),
            Pending::DeleteIcon(icon) => self.delete_icon_confirmed(icon),
            Pending::DiscardDraft => self.discard_draft(),
            Pending::Leave { leaving, save } => self.leave_after(leaving, save),
            Pending::OverwriteSave => self.overwrite_save(),
            Pending::ReloadDiscard => self.start_reload(true),
            Pending::RetrySave => self.retry_save_now(),
            Pending::BrowserApproval {
                connection,
                approve,
            } => self.browser_approval(connection, approve),
            Pending::RemoveBrowser(id) => self.remove_browser_confirmed(id),
            Pending::OpenTypingSettings => self.open_typing_settings(),
        }
    }

    fn leave_after(&mut self, leaving: Leaving, save: bool) {
        if !save {
            self.leave(leaving);
            return;
        }
        // save what the editor holds first, then the file; leave when the file is saved
        if self.draft.as_ref().is_some_and(|d| d.is_dirty()) && !self.apply_draft_for_leave() {
            return;
        }
        // the user chose to save: the whole database-settings draft, as their own `Apply`
        if self.db_settings.as_ref().is_some_and(|d| d.is_dirty()) && !self.apply_db_settings() {
            return;
        }
        self.save.then = Some(leaving);
        self.request_save(false);
    }

    /// Saves are requested here; they run at the next [`pump`](Self::pump).
    pub(crate) fn request_save(&mut self, overwrite: bool) {
        self.save.requested = true;
        self.save.overwrite |= overwrite;
        self.watch.full_check_ticket = None;
    }
}
