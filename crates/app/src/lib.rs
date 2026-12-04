//! UI-agnostic application logic: state, commands, save queue (step 2.2).
//!
//! The crate has no GUI framework type and no operating-system code. [`App`] is a plain,
//! synchronous state machine: it is fed [`Action`](aegis_ui_api::Action)s from the GUI, [`Event`]s
//! from the platform and from background jobs, and the passing of time, and it sends
//! [`UiUpdate`](aegis_ui_api::UiUpdate)s through an [`UpdateSink`](aegis_ui_api::UpdateSink).
//! Everything is tested through `ui-null` with fake services.
//!
//! Later steps plug in here: the translations review (2.5). The settings file (2.4) is the
//! `persist` module, the inactivity lock (2.6) lives in `inactivity`, the automatic reload of a
//! changed file (2.7) in `watch`.

mod app;
mod browser;
mod browser_group;
mod columns;
mod convert;
mod crypto;
mod custody;
mod db;
mod dbsettings;
mod dialogs;
mod editor;
mod errors;
mod event;
mod hello;
mod inactivity;
mod main_window;
mod park;
mod passkey;
mod persist;
mod quick;
pub mod runner;
mod save;
mod secrets;
mod services;
mod settings;
mod settings_ui;
mod text;
mod unlock;
mod watch;

pub use app::{App, AppConfig, State, Timer};
pub use browser::{BROWSERS_FILE_NAME, PairingStorage, StdPairingStorage, write_pairings};
pub use browser_group::BROWSER_GROUP_KEY;
pub use event::{Event, JobDone};
pub use services::{
    Clock, Files, Job, KEY_CUSTODY_FILE_NAME, MAX_KEY_CUSTODY_FILE_BYTES, MAX_SETTINGS_FILE_BYTES,
    SETTINGS_BAD_FILE_NAME, SETTINGS_FILE_NAME, Services, SettingsStore, Spawner, StdFiles,
    StdSettingsStore, SystemClock,
};
pub use settings::{
    AUTO_LOCK_MINUTES, CLIPBOARD_CLEAR_SECONDS, NOTICE_TIMEOUT_SECONDS, REVEAL_TIMEOUT_SECONDS,
    SettingRefusal, Settings, default_shortcut,
};
pub use text::{StartupProblem, Texts};
