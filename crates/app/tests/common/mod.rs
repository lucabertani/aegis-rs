//! Shared harness of the integration tests: fake services, a fake GUI (`NullUi`) wired to the
//! app through a `SyncPort`, and fixtures built with the core in a temporary directory.
//!
//! Nothing here touches a real database: every file is created in a directory that is removed
//! when the harness is dropped.

#![allow(dead_code, reason = "each test file uses its own part of the harness")]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use aegis_app::runner::SyncPort;
use aegis_app::{
    App, AppConfig, Clock, Event, Files, Job, JobDone, Services, Settings, SettingsStore, Spawner,
};
use aegis_core::vault::{
    CreateOptions, Credentials, CryptoSettings, EntryFields, EntryId as CoreEntryId, Kdf,
    SaveOptions, Vault, VaultFile,
};
use aegis_platform::{
    AutoType, Autostart, Clipboard, FilePicker, GlobalHotkey, Hotkey, KeyProtector,
    MEMORY_PROTECTION_BLOCK, MemoryProtector, PickRequest, PickTexts, PickToken, Picked,
    PlatformError, PlatformErrorKind, SafariExtension, SecretBytes, SystemLocale, Tray, TrayView,
    UrlOpener, UserVerifier, Verification, VerificationOutcome, VerifierAvailability, VerifyToken,
};
use aegis_ui_api::{Action, EntryId, EntryRow, Snapshot, Surface, System, UiUpdate, UpdateSink};
use aegis_ui_null::NullUi;
use zeroize::Zeroizing;

pub const PASSWORD: &str = "test-master-password";

/// The text the app shows on the system these tests run on: it speaks of the system of the build.
/// (The tests of `aegis_app::text` check the texts of both systems on either one.)
pub const fn per_system(windows: &'static str, macos: &'static str) -> &'static str {
    match System::CURRENT {
        System::Windows => windows,
        System::MacOs => macos,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- a directory removed on drop ------------------------------------------------------------

pub struct TestDir {
    path: PathBuf,
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

impl TestDir {
    pub fn new() -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("aegis-app-test-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&path).expect("create the test directory");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        // a test may have left a file read-only
        if let Ok(entries) = std::fs::read_dir(&self.path) {
            for entry in entries.flatten() {
                if let Ok(meta) = entry.metadata() {
                    let mut permissions = meta.permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    permissions.set_readonly(false);
                    let _ = std::fs::set_permissions(entry.path(), permissions);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ---- fake services --------------------------------------------------------------------------

#[derive(Debug)]
struct ClockState {
    unix_base: i64,
    mono_ms: u64,
    /// The local offset: none (UTC) unless a test sets a zone.
    zone: Option<Zone>,
}

/// A zone with one change of offset, at a given instant (daylight saving time starting).
#[derive(Debug, Clone, Copy)]
struct Zone {
    before: i32,
    after: i32,
    switch_at: i64,
}

/// A clock that only moves when the test moves it.
#[derive(Debug, Clone)]
pub struct FakeClock(Arc<Mutex<ClockState>>);

impl FakeClock {
    pub fn new(unix_seconds: i64) -> Self {
        Self(Arc::new(Mutex::new(ClockState {
            unix_base: unix_seconds,
            mono_ms: 0,
            zone: None,
        })))
    }

    /// Makes the local time `before` seconds ahead of UTC until `switch_at` (unix seconds) and
    /// `after` seconds from then on, like a zone that starts daylight saving time.
    pub fn set_zone(&self, before: i32, after: i32, switch_at: i64) {
        lock(&self.0).zone = Some(Zone {
            before,
            after,
            switch_at,
        });
    }

    pub fn advance_ms(&self, ms: u64) {
        lock(&self.0).mono_ms += ms;
    }

    pub fn advance_secs(&self, seconds: u64) {
        self.advance_ms(seconds * 1000);
    }

    /// Jumps the wall clock (and only it) to `unix_seconds`.
    pub fn set_unix(&self, unix_seconds: i64) {
        let mut state = lock(&self.0);
        state.unix_base = unix_seconds - i64::try_from(state.mono_ms / 1000).unwrap();
    }
}

impl Clock for FakeClock {
    fn unix_seconds(&self) -> i64 {
        let state = lock(&self.0);
        state.unix_base + i64::try_from(state.mono_ms / 1000).unwrap()
    }

    fn monotonic_ms(&self) -> u64 {
        lock(&self.0).mono_ms
    }

    fn utc_offset_seconds_at(&self, unix_seconds: i64) -> i32 {
        match lock(&self.0).zone {
            Some(zone) if unix_seconds >= zone.switch_at => zone.after,
            Some(zone) => zone.before,
            None => 0,
        }
    }
}

#[derive(Debug, Default)]
struct ClipboardState {
    content: Option<(String, bool)>,
    copies: Vec<(String, bool)>,
    clears: usize,
    fail: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FakeClipboard(Arc<Mutex<ClipboardState>>);

impl FakeClipboard {
    /// What is on the clipboard now, and whether it was copied as a secret.
    pub fn content(&self) -> Option<(String, bool)> {
        lock(&self.0).content.clone()
    }

    pub fn text(&self) -> Option<String> {
        self.content().map(|(text, _)| text)
    }

    pub fn copies(&self) -> Vec<(String, bool)> {
        lock(&self.0).copies.clone()
    }

    pub fn clears(&self) -> usize {
        lock(&self.0).clears
    }

    /// The user copies something else.
    pub fn user_copies(&self, text: &str) {
        lock(&self.0).content = Some((text.to_owned(), false));
    }

    pub fn set_failing(&self, fail: bool) {
        lock(&self.0).fail = fail;
    }
}

impl Clipboard for FakeClipboard {
    fn copy(&mut self, text: &str, sensitive: bool) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        if state.fail {
            return Err(PlatformError::failed("clipboard busy"));
        }
        state.content = Some((text.to_owned(), sensitive));
        state.copies.push((text.to_owned(), sensitive));
        Ok(())
    }

    /// Like a real one: only removes what the app put there.
    fn clear(&mut self) {
        let mut state = lock(&self.0);
        state.clears += 1;
        let ours = state
            .copies
            .last()
            .is_some_and(|last| state.content.as_ref() == Some(last));
        if ours {
            state.content = None;
        }
    }
}

#[derive(Default)]
struct AutoTypeState {
    typed: Vec<String>,
    /// Whether the popup was still on screen when each text was typed.
    popup_was_open: Vec<bool>,
    ui: Option<NullUi>,
    /// The kind of error `type_text` gives (nothing is recorded as typed); `None` lets it work.
    fail: Option<PlatformErrorKind>,
    /// How many times the page of the permission was asked for, and whether it does not open.
    settings_asked: usize,
    settings_fail: bool,
}

#[derive(Clone, Default)]
pub struct FakeAutoType(Arc<Mutex<AutoTypeState>>);

impl FakeAutoType {
    pub fn typed(&self) -> Vec<String> {
        lock(&self.0).typed.clone()
    }

    pub fn popup_was_open(&self) -> Vec<bool> {
        lock(&self.0).popup_was_open.clone()
    }

    fn watch(&self, ui: NullUi) {
        lock(&self.0).ui = Some(ui);
    }

    /// How many times the app opened the page of the system's settings with the permission.
    pub fn settings_asked(&self) -> usize {
        lock(&self.0).settings_asked
    }

    /// Makes that page not open.
    pub fn set_settings_failing(&self, failing: bool) {
        lock(&self.0).settings_fail = failing;
    }

    /// Makes `type_text` fail with `kind` (`None`: work again).
    pub fn set_failing(&self, kind: Option<PlatformErrorKind>) {
        lock(&self.0).fail = kind;
    }
}

impl AutoType for FakeAutoType {
    fn type_text(&mut self, text: &str) -> Result<(), PlatformError> {
        let ui = lock(&self.0).ui.clone();
        let open = ui.is_some_and(|ui| ui.is_open(Surface::QuickSearch));
        let mut state = lock(&self.0);
        if let Some(kind) = state.fail {
            return Err(PlatformError {
                kind,
                detail: "technical detail".to_owned(),
            });
        }
        state.typed.push(text.to_owned());
        state.popup_was_open.push(open);
        Ok(())
    }

    fn open_permission_settings(&mut self) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.settings_asked += 1;
        if state.settings_fail {
            return Err(PlatformError::failed("technical detail"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FakeUrls(Arc<Mutex<Vec<String>>>);

impl FakeUrls {
    pub fn opened(&self) -> Vec<String> {
        lock(&self.0).clone()
    }
}

impl UrlOpener for FakeUrls {
    fn open(&mut self, url: &str) -> Result<(), PlatformError> {
        lock(&self.0).push(url.to_owned());
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FakePicker(
    Arc<Mutex<Vec<(PickToken, PickRequest)>>>,
    Arc<Mutex<Vec<(PickRequest, PickTexts)>>>,
);

impl FakePicker {
    /// The requests not answered yet, oldest first.
    pub fn pending(&self) -> Vec<(PickToken, PickRequest)> {
        lock(&self.0).clone()
    }

    /// Takes the oldest pending request.
    pub fn take_oldest(&self) -> Option<(PickToken, PickRequest)> {
        let mut pending = lock(&self.0);
        (!pending.is_empty()).then(|| pending.remove(0))
    }
}

impl FakePicker {
    /// Every request with the texts it came with, in the order asked (answered or not).
    pub fn asked_with_texts(&self) -> Vec<(PickRequest, PickTexts)> {
        lock(&self.1).clone()
    }
}

impl FilePicker for FakePicker {
    fn request(&mut self, token: PickToken, request: PickRequest, texts: PickTexts) {
        lock(&self.1).push((request.clone(), texts));
        lock(&self.0).push((token, request));
    }
}

/// The tray: remembers every view the app gave it.
#[derive(Debug, Clone, Default)]
pub struct FakeTray(Arc<Mutex<Vec<TrayView>>>);

impl FakeTray {
    /// Every view set so far, oldest first.
    pub fn views(&self) -> Vec<TrayView> {
        lock(&self.0).clone()
    }

    /// The view the tray shows now.
    pub fn current(&self) -> TrayView {
        self.views()
            .pop()
            .expect("the app told the tray what to show")
    }

    /// How many times the app told the tray anything.
    pub fn updates(&self) -> usize {
        lock(&self.0).len()
    }
}

impl Tray for FakeTray {
    fn set(&mut self, view: &TrayView) {
        lock(&self.0).push(view.clone());
    }
}

#[derive(Debug, Default)]
struct HotkeyState {
    registered: Option<Hotkey>,
    /// Every `register` call in order, failed ones included.
    calls: Vec<Hotkey>,
    /// Number of `unregister` calls.
    unregisters: usize,
    /// The kind of error `register` gives; `None` lets it work.
    fail: Option<PlatformErrorKind>,
}

/// The global shortcut, in memory. Like the real one, a failed `register` leaves the previous
/// registration where it was.
#[derive(Debug, Clone, Default)]
pub struct FakeHotkey(Arc<Mutex<HotkeyState>>);

impl FakeHotkey {
    /// The combination that is registered now.
    pub fn registered(&self) -> Option<Hotkey> {
        lock(&self.0).registered
    }

    /// The `register` calls the app made, failed ones included.
    pub fn calls(&self) -> Vec<Hotkey> {
        lock(&self.0).calls.clone()
    }

    pub fn unregisters(&self) -> usize {
        lock(&self.0).unregisters
    }

    /// Makes `register` fail with `kind` (`None`: work again).
    pub fn set_failing(&self, kind: Option<PlatformErrorKind>) {
        lock(&self.0).fail = kind;
    }
}

impl GlobalHotkey for FakeHotkey {
    fn register(&mut self, hotkey: Hotkey) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.calls.push(hotkey);
        match state.fail {
            Some(PlatformErrorKind::AlreadyInUse) => {
                Err(PlatformError::already_in_use("taken by SECRET-PROGRAM"))
            }
            Some(PlatformErrorKind::Unavailable) => Err(PlatformError::unavailable("not here")),
            Some(PlatformErrorKind::Failed) => Err(PlatformError::failed("os error 5")),
            Some(
                kind @ (PlatformErrorKind::NoTarget
                | PlatformErrorKind::KeysHeld
                | PlatformErrorKind::TargetElevated
                | PlatformErrorKind::PermissionNeeded),
            ) => Err(PlatformError {
                kind,
                detail: "not a shortcut error".to_owned(),
            }),
            None => {
                state.registered = Some(hotkey);
                Ok(())
            }
        }
    }

    fn unregister(&mut self) {
        let mut state = lock(&self.0);
        state.unregisters += 1;
        state.registered = None;
    }
}

#[derive(Debug, Default)]
struct AutostartState {
    enabled: bool,
    /// `enable` and `disable` calls in order: `true` for enable.
    calls: Vec<bool>,
    fail: bool,
    /// Makes `is_enabled` fail.
    fail_query: bool,
}

/// Start with the system, in memory. Like the real one, a failed call changes nothing.
#[derive(Debug, Clone, Default)]
pub struct FakeAutostart(Arc<Mutex<AutostartState>>);

impl FakeAutostart {
    /// Whether the system would start the program at login.
    pub fn enabled(&self) -> bool {
        lock(&self.0).enabled
    }

    /// What the system holds, set by the test as if something else had changed it.
    pub fn set_enabled(&self, enabled: bool) {
        lock(&self.0).enabled = enabled;
    }

    /// The calls the app made, `true` for enable and `false` for disable.
    pub fn calls(&self) -> Vec<bool> {
        lock(&self.0).calls.clone()
    }

    pub fn set_failing(&self, fail: bool) {
        lock(&self.0).fail = fail;
    }

    /// Makes the question "is it enabled?" fail.
    pub fn set_query_failing(&self, fail: bool) {
        lock(&self.0).fail_query = fail;
    }
}

impl Autostart for FakeAutostart {
    fn enable(&mut self) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.calls.push(true);
        if state.fail {
            return Err(PlatformError::failed("access denied"));
        }
        state.enabled = true;
        Ok(())
    }

    fn disable(&mut self) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.calls.push(false);
        if state.fail {
            return Err(PlatformError::failed("access denied"));
        }
        state.enabled = false;
        Ok(())
    }

    fn is_enabled(&self) -> Result<bool, PlatformError> {
        let state = lock(&self.0);
        if state.fail_query {
            return Err(PlatformError::failed("registry unreadable"));
        }
        Ok(state.enabled)
    }
}

/// Files in memory, for attachments and icons.
#[derive(Debug, Clone, Default)]
pub struct FakeFiles(Arc<Mutex<HashMap<PathBuf, Vec<u8>>>>);

impl FakeFiles {
    pub fn put(&self, path: &str, data: &[u8]) {
        lock(&self.0).insert(PathBuf::from(path), data.to_vec());
    }

    pub fn get(&self, path: &str) -> Option<Vec<u8>> {
        lock(&self.0).get(Path::new(path)).cloned()
    }
}

impl Files for FakeFiles {
    fn read(&self, path: &Path, max_len: u64) -> io::Result<Zeroizing<Vec<u8>>> {
        let files = lock(&self.0);
        let data = files
            .get(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))?;
        if data.len() as u64 > max_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
        }
        Ok(Zeroizing::new(data.clone()))
    }

    fn write(&self, path: &Path, data: &[u8]) -> io::Result<()> {
        lock(&self.0).insert(path.to_path_buf(), data.to_vec());
        Ok(())
    }
}

#[derive(Debug, Default)]
struct StoreState {
    content: Option<Vec<u8>>,
    fail_save: bool,
    fail_load: bool,
    saves: usize,
    attempts: usize,
    bad: Option<Vec<u8>>,
    fail_keep: bool,
    keeps: usize,
    /// what the file held when the `.bad` copy was made, to check it came before the save
    saves_at_keep: Option<usize>,
    /// the key custody file
    custody: Option<Vec<u8>>,
    custody_saves: usize,
    custody_removes: usize,
    fail_custody_save: bool,
    fail_custody_remove: bool,
}

/// The settings file in memory. Clones share the file, so a second app can be started on what
/// the first one wrote.
#[derive(Debug, Clone, Default)]
pub struct FakeSettingsStore(Arc<Mutex<StoreState>>);

impl FakeSettingsStore {
    /// A store that already holds `text`.
    pub fn with_text(text: &str) -> Self {
        let store = Self::default();
        store.set_bytes(text.as_bytes());
        store
    }

    pub fn set_bytes(&self, data: &[u8]) {
        lock(&self.0).content = Some(data.to_vec());
    }

    pub fn bytes(&self) -> Option<Vec<u8>> {
        lock(&self.0).content.clone()
    }

    pub fn text(&self) -> Option<String> {
        self.bytes()
            .map(|b| String::from_utf8(b).expect("the settings file is UTF-8"))
    }

    pub fn exists(&self) -> bool {
        lock(&self.0).content.is_some()
    }

    /// Writes that succeeded.
    pub fn saves(&self) -> usize {
        lock(&self.0).saves
    }

    /// Writes tried, failed ones included.
    pub fn attempts(&self) -> usize {
        lock(&self.0).attempts
    }

    pub fn set_failing(&self, fail: bool) {
        lock(&self.0).fail_save = fail;
    }

    /// The `.bad` copy, when one was made.
    pub fn bad_bytes(&self) -> Option<Vec<u8>> {
        lock(&self.0).bad.clone()
    }

    pub fn set_bad(&self, data: &[u8]) {
        lock(&self.0).bad = Some(data.to_vec());
    }

    /// Copies requested, failed ones included.
    pub fn keeps(&self) -> usize {
        lock(&self.0).keeps
    }

    /// Successful saves that had happened when the last copy was requested.
    pub fn saves_at_keep(&self) -> Option<usize> {
        lock(&self.0).saves_at_keep
    }

    pub fn set_failing_keep(&self, fail: bool) {
        lock(&self.0).fail_keep = fail;
    }

    pub fn set_unreadable(&self, fail: bool) {
        lock(&self.0).fail_load = fail;
    }

    /// The key custody file, when there is one.
    pub fn custody(&self) -> Option<Vec<u8>> {
        lock(&self.0).custody.clone()
    }

    /// Puts `data` in the key custody file, as if an earlier run (or something else) wrote it.
    pub fn set_custody(&self, data: Option<&[u8]>) {
        lock(&self.0).custody = data.map(<[u8]>::to_vec);
    }

    /// Successful writes of the key custody file.
    pub fn custody_saves(&self) -> usize {
        lock(&self.0).custody_saves
    }

    /// Calls to delete the key custody file, failed ones included.
    pub fn custody_removes(&self) -> usize {
        lock(&self.0).custody_removes
    }

    pub fn set_failing_custody_save(&self, fail: bool) {
        lock(&self.0).fail_custody_save = fail;
    }

    pub fn set_failing_custody_remove(&self, fail: bool) {
        lock(&self.0).fail_custody_remove = fail;
    }

    /// The value of `key` in the file, as written (after ` = `).
    pub fn value(&self, key: &str) -> Option<String> {
        let prefix = format!("{key} = ");
        self.text()?
            .lines()
            .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
    }
}

impl SettingsStore for FakeSettingsStore {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        let state = lock(&self.0);
        if state.fail_load {
            return Err(io::Error::other("cannot read"));
        }
        Ok(state.content.clone())
    }

    fn save(&self, data: &[u8]) -> io::Result<()> {
        let mut state = lock(&self.0);
        state.attempts += 1;
        if state.fail_save {
            // like the real store: the old content stays
            return Err(io::Error::other("disk full"));
        }
        state.saves += 1;
        state.content = Some(data.to_vec());
        Ok(())
    }

    fn keep_damaged(&self) -> io::Result<()> {
        let mut state = lock(&self.0);
        state.keeps += 1;
        state.saves_at_keep = Some(state.saves);
        if state.fail_keep {
            return Err(io::Error::other("cannot copy"));
        }
        if let Some(content) = state.content.clone() {
            state.bad = Some(content);
        }
        Ok(())
    }

    fn load_custody(&self) -> io::Result<Option<Vec<u8>>> {
        let state = lock(&self.0);
        if state.fail_load {
            return Err(io::Error::other("cannot read"));
        }
        Ok(state.custody.clone())
    }

    fn save_custody(&self, data: &[u8]) -> io::Result<()> {
        let mut state = lock(&self.0);
        if state.fail_custody_save {
            // like the real store: the old content stays
            return Err(io::Error::other("disk full"));
        }
        state.custody_saves += 1;
        state.custody = Some(data.to_vec());
        Ok(())
    }

    fn remove_custody(&self) -> io::Result<()> {
        let mut state = lock(&self.0);
        state.custody_removes += 1;
        if state.fail_custody_remove {
            return Err(io::Error::other("access denied"));
        }
        state.custody = None;
        Ok(())
    }
}

/// The first bytes of a blob of [`FakeKeyProtector`].
pub const FAKE_BLOB_PREFIX: &[u8] = b"FAKE-PROTECTED:";

#[derive(Debug, Default)]
struct ProtectorState {
    fail_protect: bool,
    fail_unprotect: bool,
    protects: usize,
    unprotects: usize,
}

/// Stands in for DPAPI: a reversible transformation (prefix, bytes reversed and XORed), so the
/// blob never holds the secret as it is; each kind of call can be made to fail. Clones share the
/// state, so a second app (a restart) unprotects what the first protected.
#[derive(Debug, Clone, Default)]
pub struct FakeKeyProtector(Arc<Mutex<ProtectorState>>);

impl FakeKeyProtector {
    pub fn set_failing_protect(&self, fail: bool) {
        lock(&self.0).fail_protect = fail;
    }

    pub fn set_failing_unprotect(&self, fail: bool) {
        lock(&self.0).fail_unprotect = fail;
    }

    pub fn protects(&self) -> usize {
        lock(&self.0).protects
    }

    pub fn unprotects(&self) -> usize {
        lock(&self.0).unprotects
    }

    /// What `protect` would give for `secret` (to build custody files in tests).
    pub fn blob_of(secret: &[u8]) -> Vec<u8> {
        let mut blob = FAKE_BLOB_PREFIX.to_vec();
        blob.extend(secret.iter().rev().map(|b| b ^ 0xA5));
        blob
    }
}

impl KeyProtector for FakeKeyProtector {
    fn protect(&mut self, secret: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let mut state = lock(&self.0);
        state.protects += 1;
        if state.fail_protect || secret.is_empty() {
            return Err(PlatformError::failed("protection refused"));
        }
        Ok(Self::blob_of(secret))
    }

    fn unprotect(&mut self, blob: &[u8]) -> Result<SecretBytes, PlatformError> {
        let mut state = lock(&self.0);
        state.unprotects += 1;
        if state.fail_unprotect {
            return Err(PlatformError::failed("another account"));
        }
        let body = blob
            .strip_prefix(FAKE_BLOB_PREFIX)
            .filter(|body| !body.is_empty())
            .ok_or_else(|| PlatformError::failed("not a blob of ours"))?;
        Ok(SecretBytes::new(
            body.iter().rev().map(|b| b ^ 0xA5).collect(),
        ))
    }
}

#[derive(Debug)]
struct VerifierState {
    availability: VerifierAvailability,
    availability_queries: usize,
    /// Requests the app made and the fake has not answered yet, oldest first.
    pending: Vec<(VerifyToken, String, Option<isize>)>,
    /// Every request the app made.
    requests: Vec<(VerifyToken, String, Option<isize>)>,
    refuse: bool,
}

impl Default for VerifierState {
    fn default() -> Self {
        Self {
            // not available unless a test says so: the tests of earlier steps see no change
            availability: VerifierAvailability::NotConfigured,
            availability_queries: 0,
            pending: Vec::new(),
            requests: Vec::new(),
            refuse: false,
        }
    }
}

#[derive(Debug, Default)]
struct SafariState {
    included: bool,
    watching: bool,
    opened: usize,
    refuse: bool,
}

/// Stands in for Safari: no extension by default. What it says is an
/// [`Event::SafariExtension`] sent by the test.
#[derive(Debug, Clone, Default)]
pub struct FakeSafari(Arc<Mutex<SafariState>>);

impl FakeSafari {
    pub fn set_included(&self, included: bool) {
        lock(&self.0).included = included;
    }

    pub fn set_refusing(&self, refuse: bool) {
        lock(&self.0).refuse = refuse;
    }

    /// Whether the app wants to know of the changes.
    pub fn watching(&self) -> bool {
        lock(&self.0).watching
    }

    /// How many times the app opened Safari's settings.
    pub fn settings_opened(&self) -> usize {
        lock(&self.0).opened
    }
}

impl SafariExtension for FakeSafari {
    fn is_included(&self) -> bool {
        lock(&self.0).included
    }

    fn watch(&mut self, on: bool) {
        lock(&self.0).watching = on;
    }

    fn open_settings(&mut self) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        if state.refuse {
            return Err(PlatformError::unavailable("technical detail"));
        }
        state.opened += 1;
        Ok(())
    }
}

/// Stands in for Windows Hello: never shows anything. The availability is what the test says
/// (not configured by default); a request is recorded, refused while another is pending (as the
/// real one), and answered when the test says so, through the same path the executable uses for
/// the real one: an [`Event::SystemVerification`] (see [`Harness::answer_verification`]).
#[derive(Debug, Clone, Default)]
pub struct FakeVerifier(Arc<Mutex<VerifierState>>);

impl FakeVerifier {
    pub fn set_availability(&self, availability: VerifierAvailability) {
        lock(&self.0).availability = availability;
    }

    pub fn set_refusing(&self, refuse: bool) {
        lock(&self.0).refuse = refuse;
    }

    pub fn availability_queries(&self) -> usize {
        lock(&self.0).availability_queries
    }

    /// Every request made, oldest first: token, message, window.
    pub fn requests(&self) -> Vec<(VerifyToken, String, Option<isize>)> {
        lock(&self.0).requests.clone()
    }

    pub fn pending(&self) -> usize {
        lock(&self.0).pending.len()
    }

    /// Takes the oldest request not answered yet (the prompt "closes").
    pub fn take_oldest(&self) -> Option<VerifyToken> {
        let mut state = lock(&self.0);
        if state.pending.is_empty() {
            None
        } else {
            Some(state.pending.remove(0).0)
        }
    }
}

impl UserVerifier for FakeVerifier {
    fn availability(&mut self) -> VerifierAvailability {
        let mut state = lock(&self.0);
        state.availability_queries += 1;
        state.availability
    }

    fn request(
        &mut self,
        token: VerifyToken,
        message: &str,
        window: Option<isize>,
    ) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        if state.refuse || !state.pending.is_empty() {
            return Err(PlatformError::failed(
                "a verification is already being asked",
            ));
        }
        state.pending.push((token, message.to_owned(), window));
        state.requests.push((token, message.to_owned(), window));
        Ok(())
    }
}

#[derive(Debug, Default)]
struct MemoryState {
    fail_protect: bool,
    fail_unprotect: bool,
    protects: usize,
    unprotects: usize,
    releases: usize,
}

/// Stands in for `CryptProtectMemory`: XOR with a fixed pattern in place (so the protected
/// bytes never equal the key), lengths checked and the buffer wiped on any failure, as the real
/// one does. Each kind of call can be made to fail.
#[derive(Debug, Clone, Default)]
pub struct FakeMemoryProtector(Arc<Mutex<MemoryState>>);

impl FakeMemoryProtector {
    pub fn set_failing_protect(&self, fail: bool) {
        lock(&self.0).fail_protect = fail;
    }

    pub fn set_failing_unprotect(&self, fail: bool) {
        lock(&self.0).fail_unprotect = fail;
    }

    pub fn protects(&self) -> usize {
        lock(&self.0).protects
    }

    pub fn unprotects(&self) -> usize {
        lock(&self.0).unprotects
    }

    /// How many times the memory was given back to the system (option A of D94/370).
    pub fn releases(&self) -> usize {
        lock(&self.0).releases
    }

    fn transform(buffer: &mut [u8], fail: bool) -> Result<(), PlatformError> {
        if fail || buffer.is_empty() || !buffer.len().is_multiple_of(MEMORY_PROTECTION_BLOCK) {
            buffer.fill(0);
            return Err(PlatformError::failed("memory protection refused"));
        }
        for (i, byte) in buffer.iter_mut().enumerate() {
            *byte ^= 0x3C ^ (i as u8).wrapping_mul(29);
        }
        Ok(())
    }
}

impl MemoryProtector for FakeMemoryProtector {
    fn protect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.protects += 1;
        Self::transform(buffer, state.fail_protect)
    }

    fn unprotect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let mut state = lock(&self.0);
        state.unprotects += 1;
        Self::transform(buffer, state.fail_unprotect)
    }

    fn release_unused(&mut self) {
        lock(&self.0).releases += 1;
    }
}

/// The language of the system, as the test says.
#[derive(Debug, Clone, Default)]
pub struct FakeLocale(Option<String>);

impl FakeLocale {
    pub fn tag(tag: &str) -> Self {
        Self(Some(tag.to_owned()))
    }
}

impl SystemLocale for FakeLocale {
    fn language_tag(&self) -> Option<String> {
        self.0.clone()
    }
}

/// Keeps the jobs the app starts until the test runs them.
#[derive(Clone, Default)]
pub struct ManualSpawner(Arc<Mutex<Vec<Job>>>);

impl ManualSpawner {
    pub fn pending(&self) -> usize {
        lock(&self.0).len()
    }

    pub fn take_all(&self) -> Vec<Job> {
        std::mem::take(&mut *lock(&self.0))
    }
}

impl Spawner for ManualSpawner {
    fn spawn(&mut self, job: Job) {
        lock(&self.0).push(job);
    }
}

// ---- a sink that remembers what the app sent ------------------------------------------------

/// Forwards to the fake GUI and keeps the `Debug` text of everything sent, to check that no
/// secret ever travels in an update.
struct LoggingSink {
    ui: NullUi,
    log: Arc<Mutex<String>>,
}

impl UpdateSink for LoggingSink {
    fn send(&self, update: UiUpdate) {
        {
            let mut log = lock(&self.log);
            let _ = writeln!(log, "{update:?}");
        }
        self.ui.update_sink().send(update);
    }
}

// ---- the harness ----------------------------------------------------------------------------

pub struct Harness {
    pub ui: NullUi,
    pub port: Arc<SyncPort>,
    pub clock: FakeClock,
    pub clipboard: FakeClipboard,
    pub autotype: FakeAutoType,
    pub urls: FakeUrls,
    pub picker: FakePicker,
    pub files: FakeFiles,
    pub settings: FakeSettingsStore,
    pub tray: FakeTray,
    pub autostart: FakeAutostart,
    pub hotkey: FakeHotkey,
    pub protector: FakeKeyProtector,
    pub verifier: FakeVerifier,
    pub safari: FakeSafari,
    pub memory: FakeMemoryProtector,
    pub spawner: ManualSpawner,
    pub dir: TestDir,
    log: Arc<Mutex<String>>,
}

impl Harness {
    /// An app with default settings and no database, the GUI not built yet.
    pub fn new() -> Self {
        Self::with_config(AppConfig::default())
    }

    pub fn with_settings(settings: Settings) -> Self {
        Self::with_config(AppConfig {
            settings,
            ..AppConfig::default()
        })
    }

    pub fn with_config(config: AppConfig) -> Self {
        Self::with_parts(config, FakeSettingsStore::default(), FakeLocale::default())
    }

    /// An app that starts from the settings file in `settings` and the system language `locale`.
    pub fn with_parts(config: AppConfig, settings: FakeSettingsStore, locale: FakeLocale) -> Self {
        Self::build(
            config,
            Box::new(settings.clone()),
            settings,
            locale,
            FakeHotkey::default(),
        )
    }

    /// An app whose global shortcut cannot be registered from the start, with `kind` as the reason.
    pub fn with_failing_hotkey(kind: PlatformErrorKind) -> Self {
        Self::with_failing_hotkey_and_locale(kind, "en")
    }

    /// As [`with_failing_hotkey`](Self::with_failing_hotkey), with the system language `tag`.
    pub fn with_failing_hotkey_and_locale(kind: PlatformErrorKind, tag: &str) -> Self {
        let hotkey = FakeHotkey::default();
        hotkey.set_failing(Some(kind));
        let settings = FakeSettingsStore::default();
        Self::build(
            AppConfig::default(),
            Box::new(settings.clone()),
            settings,
            FakeLocale::tag(tag),
            hotkey,
        )
    }

    /// An app that starts with the settings file `settings` while the system's autostart says
    /// `system`: `Some(on)` answers `on`, `None` fails to answer.
    pub fn with_autostart_answer(settings: FakeSettingsStore, system: Option<bool>) -> Self {
        let autostart = FakeAutostart::default();
        match system {
            Some(on) => autostart.set_enabled(on),
            None => autostart.set_query_failing(true),
        }
        Self::build_with(
            AppConfig::default(),
            Box::new(settings.clone()),
            settings,
            FakeLocale::default(),
            FakeHotkey::default(),
            autostart,
        )
    }

    /// An app that starts from the settings file (and key custody file) in `settings`, with the
    /// protector `protector` (pass clones of an earlier harness's to "restart" the program).
    pub fn with_custody(settings: FakeSettingsStore, protector: FakeKeyProtector) -> Self {
        Self::build_full(
            AppConfig::default(),
            Box::new(settings.clone()),
            settings,
            FakeLocale::default(),
            FakeHotkey::default(),
            FakeAutostart::default(),
            protector,
        )
    }

    /// An app whose settings file is `store` (a real one on a temporary folder, for instance);
    /// `self.settings` is then an unused empty fake.
    pub fn with_store(config: AppConfig, store: Box<dyn SettingsStore>) -> Self {
        Self::build(
            config,
            store,
            FakeSettingsStore::default(),
            FakeLocale::default(),
            FakeHotkey::default(),
        )
    }

    fn build(
        config: AppConfig,
        store: Box<dyn SettingsStore>,
        settings: FakeSettingsStore,
        locale: FakeLocale,
        hotkey: FakeHotkey,
    ) -> Self {
        Self::build_with(
            config,
            store,
            settings,
            locale,
            hotkey,
            FakeAutostart::default(),
        )
    }

    fn build_with(
        config: AppConfig,
        store: Box<dyn SettingsStore>,
        settings: FakeSettingsStore,
        locale: FakeLocale,
        hotkey: FakeHotkey,
        autostart: FakeAutostart,
    ) -> Self {
        Self::build_full(
            config,
            store,
            settings,
            locale,
            hotkey,
            autostart,
            FakeKeyProtector::default(),
        )
    }

    fn build_full(
        config: AppConfig,
        store: Box<dyn SettingsStore>,
        settings: FakeSettingsStore,
        locale: FakeLocale,
        hotkey: FakeHotkey,
        autostart: FakeAutostart,
        protector: FakeKeyProtector,
    ) -> Self {
        let port = SyncPort::new();
        let ui = NullUi::connected(port.clone());
        let log = Arc::new(Mutex::new(String::new()));
        let clock = FakeClock::new(1_700_000_000);
        let clipboard = FakeClipboard::default();
        let autotype = FakeAutoType::default();
        let urls = FakeUrls::default();
        let picker = FakePicker::default();
        let files = FakeFiles::default();
        let spawner = ManualSpawner::default();
        let tray = FakeTray::default();
        let verifier = FakeVerifier::default();
        let safari = FakeSafari::default();
        let memory = FakeMemoryProtector::default();
        autotype.watch(ui.clone());
        let services = Services {
            clock: Box::new(clock.clone()),
            clipboard: Box::new(clipboard.clone()),
            autotype: Box::new(autotype.clone()),
            picker: Box::new(picker.clone()),
            urls: Box::new(urls.clone()),
            files: Box::new(files.clone()),
            settings: store,
            locale: Box::new(locale),
            tray: Box::new(tray.clone()),
            autostart: Box::new(autostart.clone()),
            hotkey: Box::new(hotkey.clone()),
            protector: Box::new(protector.clone()),
            verifier: Box::new(verifier.clone()),
            safari: Box::new(safari.clone()),
            memory: Box::new(memory.clone()),
            spawner: Box::new(spawner.clone()),
        };
        let sink = LoggingSink {
            ui: ui.clone(),
            log: Arc::clone(&log),
        };
        let app = App::new(config, services, Arc::new(sink));
        port.attach(app);
        Self {
            ui,
            port,
            clock,
            clipboard,
            autotype,
            urls,
            picker,
            files,
            settings,
            tray,
            autostart,
            hotkey,
            protector,
            verifier,
            safari,
            memory,
            spawner,
            dir: TestDir::new(),
            log,
        }
    }

    /// The GUI says it is built.
    pub fn start(&self) {
        self.ui.ready();
        self.check_sync();
    }

    /// Sends `action` as the GUI and checks that the GUI's picture of the state is the app's.
    pub fn send(&self, action: Action) {
        self.ui.send_action(action);
        self.check_sync();
    }

    /// Runs the jobs the app started (key derivations) and hands their results back.
    pub fn run_jobs(&self) {
        for job in self.spawner.take_all() {
            let event = job();
            self.port.event(event);
        }
        self.check_sync();
    }

    pub fn event(&self, event: Event) {
        self.port.event(event);
        self.check_sync();
    }

    /// Lets `seconds` pass and ticks the app.
    pub fn advance(&self, seconds: u64) {
        self.clock.advance_secs(seconds);
        self.port.tick();
        self.check_sync();
    }

    pub fn advance_ms(&self, ms: u64) {
        self.clock.advance_ms(ms);
        self.port.tick();
        self.check_sync();
    }

    pub fn app<R>(&self, f: impl FnOnce(&mut App) -> R) -> R {
        self.port.with_app(f)
    }

    /// Answers the oldest file-picker request with `path` (`None`: cancelled), as the platform
    /// would, and returns what was asked.
    /// Sends an action that asks a question (D123) and answers it with the destructive choice.
    pub fn send_confirmed(&self, action: Action) {
        self.send(action);
        assert!(
            self.ui
                .answer_top_dialog_with_role(aegis_ui_api::ChoiceRole::Destructive),
            "the action asked nothing"
        );
        self.check_sync();
    }

    pub fn answer_pick(&self, path: Option<&str>) -> PickRequest {
        let (token, request) = self
            .picker
            .take_oldest()
            .expect("a file request is pending");
        self.event(Event::Picked(Picked {
            token,
            path: path.map(PathBuf::from),
        }));
        request
    }

    /// Answers the oldest verification request with `outcome`, as the executable passes on the
    /// answer of the real Windows Hello, and returns its token.
    pub fn answer_verification(&self, outcome: VerificationOutcome) -> VerifyToken {
        let token = self
            .verifier
            .take_oldest()
            .expect("a verification request is pending");
        self.event(Event::SystemVerification(Verification { token, outcome }));
        token
    }

    /// The picture the app would give a GUI built now equals the one the fake GUI holds after
    /// the updates it received. Not checked while the GUI has no windows.
    pub fn check_sync(&self) {
        let (expected, built) = self.app(|app| (app.snapshot(), app.gui_is_built()));
        let actual = self.ui.snapshot();
        if !built {
            assert!(actual.is_none(), "the GUI holds a state after a release");
            return;
        }
        let actual = actual.expect("the GUI has no state although it was built");
        assert_eq!(self.ui.rejected_updates(), 0, "the GUI refused an update");
        let diff = diff(&expected, &actual);
        assert!(
            diff.is_empty(),
            "the GUI is out of sync with the app: {diff:?}"
        );
    }

    /// Everything the app ever sent, as `Debug` text.
    pub fn sent_log(&self) -> String {
        lock(&self.log).clone()
    }

    pub fn snapshot(&self) -> Snapshot {
        self.ui.snapshot().expect("the GUI has a state")
    }

    // ---- common journeys ----

    /// Types the path and password on the unlock screen, submits, and runs the derivation.
    pub fn unlock(&self, path: &Path, password: &str) {
        use aegis_ui_api::{SecretText, UnlockAction};
        self.send(Action::Unlock(UnlockAction::SetDatabasePath(
            path.display().to_string(),
        )));
        self.send(Action::Unlock(UnlockAction::Submit {
            password: Some(SecretText::copy_of(password)),
        }));
        self.run_jobs();
    }

    /// Starts the GUI, unlocks `path` with [`PASSWORD`].
    pub fn open(&self, path: &Path) {
        self.start();
        self.unlock(path, PASSWORD);
        assert_eq!(
            self.ui.lifecycle(),
            Some(aegis_ui_api::Lifecycle::Unlocked),
            "the database did not open"
        );
    }

    pub fn row(&self, title: &str) -> EntryRow {
        self.ui
            .find_main_row(title)
            .unwrap_or_else(|| panic!("no row titled {title:?} in {:?}", self.ui.main_titles()))
    }

    pub fn entry(&self, title: &str) -> EntryId {
        self.row(title).id
    }

    pub fn is_open(&self, surface: Surface) -> bool {
        self.ui.is_open(surface)
    }
}

fn diff(expected: &Snapshot, actual: &Snapshot) -> Vec<&'static str> {
    let mut differing = Vec::new();
    let mut check = |name: &'static str, same: bool| {
        if !same {
            differing.push(name);
        }
    };
    check("catalog", expected.catalog == actual.catalog);
    check("appearance", expected.appearance == actual.appearance);
    check("lifecycle", expected.lifecycle == actual.lifecycle);
    check("icons", expected.icons == actual.icons);
    check("unlock", expected.unlock == actual.unlock);
    check("main", expected.main == actual.main);
    check("editor", expected.editor == actual.editor);
    check("quick_search", expected.quick_search == actual.quick_search);
    check("settings", expected.settings == actual.settings);
    check(
        "database_settings",
        expected.database_settings == actual.database_settings,
    );
    check("about", expected.about == actual.about);
    check("dialogs", expected.dialogs == actual.dialogs);
    check("notice", expected.notice == actual.notice);
    differing
}

// ---- fixtures built with the core -----------------------------------------------------------

/// Encryption settings that derive a key in microseconds.
pub fn fast_crypto() -> CryptoSettings {
    CryptoSettings {
        kdf: Kdf::AesKdf { rounds: 1 },
        ..CryptoSettings::default()
    }
}

/// Creates a database file in `dir` with `password`, lets `build` fill it, and saves it.
pub fn make_db(
    dir: &TestDir,
    file: &str,
    password: &str,
    build: impl FnOnce(&mut Vault),
) -> PathBuf {
    let path = dir.join(file);
    let mut db = VaultFile::create(
        &path,
        "Fixture",
        Credentials::new().with_password(password),
        &fast_crypto(),
        &CreateOptions::new(),
    )
    .expect("create the fixture");
    build(db.vault_mut());
    db.save(SaveOptions::default()).expect("save the fixture");
    path
}

/// The ids of the entries `standard_db` creates.
pub struct Standard {
    pub bank: CoreEntryId,
    pub mail: CoreEntryId,
    pub shop: CoreEntryId,
}

/// `Bank` (user alice, password `bank-secret`, protected field `PIN` = `pin-4821x`, plain field
/// `Account` = `AC-1`, tag `finance`, TOTP of RFC 6238's test key), `Mail account` in the group
/// `Mail` (user bob, password `mail-secret`) and `Shop` (user carol, password `shop-secret`,
/// attachment `note.txt`).
pub fn standard_db(dir: &TestDir, file: &str) -> (PathBuf, Standard) {
    let mut ids = None;
    let path = make_db(dir, file, PASSWORD, |vault| {
        let root = vault.root().id();
        let bank = vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Bank")
                    .username("alice")
                    .password("bank-secret")
                    .url("https://bank.example.com/login")
                    .notes("my notes"),
            )
            .expect("entry");
        vault
            .add_custom_field(bank, "PIN", "pin-4821x", true)
            .expect("field");
        vault
            .add_custom_field(bank, "Account", "AC-1", false)
            .expect("field");
        vault.set_tags(bank, &["finance"]).expect("tags");
        vault
            .set_totp_from_text(bank, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .expect("totp");
        let mail_group = vault.create_group(root, "Mail").expect("group");
        let mail = vault
            .create_entry(
                mail_group,
                &EntryFields::new()
                    .title("Mail account")
                    .username("bob")
                    .password("mail-secret")
                    .url("https://mail.example.net"),
            )
            .expect("entry");
        let shop = vault
            .create_entry(
                root,
                &EntryFields::new()
                    .title("Shop")
                    .username("carol")
                    .password("shop-secret")
                    .url("shop.example.org"),
            )
            .expect("entry");
        vault
            .add_attachment(shop, "note.txt", b"attachment body")
            .expect("attachment");
        ids = Some(Standard { bank, mail, shop });
    });
    (path, ids.expect("built"))
}

/// Opens `path` with the core as another program would, runs `change` and saves.
pub fn change_on_disk(path: &Path, change: impl FnOnce(&mut Vault)) {
    let mut db = VaultFile::open(path, Credentials::new().with_password(PASSWORD)).expect("open");
    change(db.vault_mut());
    db.save(SaveOptions::default()).expect("save");
}

/// Reads `path` with the core, to check what was written.
pub fn read_db(path: &Path) -> VaultFile {
    VaultFile::open(path, Credentials::new().with_password(PASSWORD)).expect("open the result")
}

/// Asserts exactly which deadlines the app is waiting for (see `App::pending_timers`), and
/// that the poll of the database file, when it is one of them, is due within 5 s.
pub fn assert_timers(h: &Harness, expected: &[aegis_app::Timer]) {
    let pending = h.app(|a| a.pending_timers());
    let kinds: Vec<aegis_app::Timer> = pending.iter().map(|(timer, _)| *timer).collect();
    assert_eq!(kinds, expected, "pending timers: {pending:?}");
    for (timer, wait) in &pending {
        if *timer == aegis_app::Timer::FilePoll {
            assert!(wait.as_millis() <= 5000, "{wait:?}");
        }
    }
}

pub fn job_done_debug(done: &JobDone) -> String {
    format!("{done:?}")
}
