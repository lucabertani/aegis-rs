//! The browser link: what the app answers to the extension (step 5.2).
//!
//! The extension talks to the app through `nm-host` and a local pipe (`docs/protocol.md`). The
//! pipe itself is a [`BrowserLink`] of the platform layer, which only moves bytes; here live
//! the connections (one `aegis_ipc::session::ServerSession` each), the approved browsers, and
//! the answer to every request. Everything runs on the app's thread, fed by
//! [`Event::Browser`](crate::Event::Browser), so the link works while the window is in the tray
//! (the GUI is not involved, except for the dialog that approves a browser) and it can be tested
//! with a fake link.
//!
//! # Approved browsers (D24)
//!
//! A browser is approved once, in a dialog that shows its name and the confirmation code (the
//! extension shows the same code). The approval is the pairing key the extension chose, kept
//! with the name and an id the app chose. The list is stored in `browsers.bin` next to the
//! settings file, and the content is protected by the Windows account through
//! [`KeyProtector`](aegis_platform::KeyProtector) (DPAPI), like the key custody file: the
//! pairing keys are secrets. Format, little-endian:
//!
//! | bytes | content |
//! |-------|---------|
//! | 8 | magic `AEGIS-BP` |
//! | 2 | format version, 1 |
//! | 4 | length of the protected list, 1 to [`MAX_BLOB_BYTES`] |
//! | n | the list as the platform protected it |
//!
//! and the list itself: 4 bytes count (at most [`MAX_PAIRINGS`]), then for each browser 16 bytes
//! id, 32 bytes key, 2 bytes length and the name (UTF-8), 2 bytes length and the browser. A file
//! that does not read back (wrong magic or version, a blob the account cannot open, a list out
//! of bounds) counts as an empty list: the browsers are asked again. It is replaced by the next
//! approval.
//!
//! # Requests
//!
//! `status`, `unlock` and `generate_password` (D151: a password from the editor's generator, which
//! needs no database) answer whatever the state, the passkey requests have their own rules
//! (the `passkey` module: the user is asked in a window, D126); every other
//! request gets `locked` while no database is unlocked. `get_credentials`, `get_totp`,
//! `update_password` and `check_password` check again that the entry matches the page URL with
//! the rules of D20 (`Vault::find_entries_for_url`) and answer `url_mismatch` otherwise: the extension is not
//! trusted to have chosen well. Entries in the recycle bin are `not_found`.
//!
//! `get_groups` lists the groups a new entry can go to and the default one; `save_login` puts the
//! entry in the group it names when that group exists and is not in the recycle bin, otherwise in
//! the default group (step 6.20, D137, the `browser_group` module). `update_password` never moves
//! an entry.
//!
//! The "Save" and "Update" of the browser's bar also write the file (D149), when the database had no
//! other change waiting: what the user did in Aegis is saved only by them. With other changes the
//! entry waits with them, as before; with the automatic save on, everything is saved as always.

use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

use aegis_core::pwgen;
use aegis_core::urlmatch::{Quality, SiteUrl};
use aegis_core::vault::{self as core, EntryFields, Timestamp, TotpError};
use aegis_ipc::ErrorCode;
use aegis_ipc::crypto::{PAIRING_ID_LEN, PairingId, PairingKey, secrets_equal};
use aegis_ipc::frame::{self, FrameDecoder};
use aegis_ipc::message::{
    EntryId as WireEntryId, Event as WireEvent, GroupId as WireGroupId, GroupInfo, Login,
    MatchQuality,
};
use aegis_ipc::message::{Request, Response, Secret};
use aegis_ipc::session::{AssociationRequest, PairingStore, ServerAction, ServerSession};
use aegis_platform::browser::{BrowserLink, BrowserLinkEvent, ConnectionId};
use aegis_ui_api::{ApprovedBrowser, ChoiceRole, DialogKind, NoticeKind, TextKey};
use zeroize::Zeroizing;

use crate::App;
use crate::browser_group;
use crate::dialogs::{Label, Pending};
use crate::services::write_atomic;
use crate::text::{BrowserMsg, Msg};

/// Name of the file of approved browsers, inside the settings folder.
pub const BROWSERS_FILE_NAME: &str = "browsers.bin";
/// The first bytes of that file.
const MAGIC: &[u8; 8] = b"AEGIS-BP";
/// The version this code writes (reads both v1 and v2).
const VERSION: u16 = 2;
/// The previous format version, still read on load for existing pairings.
const VERSION_V1: u16 = 1;
/// Largest protected list accepted.
pub(crate) const MAX_BLOB_BYTES: usize = 64 * 1024;
/// Most approved browsers.
pub(crate) const MAX_PAIRINGS: usize = 64;
/// Most connections kept at once; when more arrive the oldest one that has not opened a session
/// is closed.
const MAX_CONNECTIONS: usize = 16;
/// Most logins in one answer (the answer is also cut to fit the size limit of the protocol).
const MAX_LOGINS: usize = 100;
/// Most groups in a `groups` answer (also cut to fit the size limit; the default stays).
const MAX_GROUPS: usize = 1000;

/// Where the approved browsers are kept: the bytes of `browsers.bin`.
pub trait PairingStorage: Send {
    /// The content of the file, or `None` when there is none.
    ///
    /// # Errors
    ///
    /// The I/O error, or `InvalidData` for a file larger than the limit.
    fn load(&self) -> io::Result<Option<Vec<u8>>>;

    /// Replaces the file with `data`, atomically.
    ///
    /// # Errors
    ///
    /// The I/O error; the previous file is then untouched.
    fn save(&self, data: &[u8]) -> io::Result<()>;
}

/// [`PairingStorage`] on the standard library's file system, in the settings folder.
#[derive(Debug, Clone)]
pub struct StdPairingStorage {
    dir: PathBuf,
}

impl StdPairingStorage {
    /// A storage whose file is `dir/browsers.bin`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }
}

impl PairingStorage for StdPairingStorage {
    fn load(&self) -> io::Result<Option<Vec<u8>>> {
        use std::io::Read;
        let file = match std::fs::File::open(self.dir.join(BROWSERS_FILE_NAME)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let limit = (MAX_BLOB_BYTES + 64) as u64;
        let mut data = Vec::new();
        file.take(limit + 1).read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the browsers file is too large",
            ));
        }
        Ok(Some(data))
    }

    fn save(&self, data: &[u8]) -> io::Result<()> {
        write_atomic(&self.dir, BROWSERS_FILE_NAME, data)
    }
}

/// Writes a list of approved browsers (id, key, name, browser) as the app does after an approval:
/// for tools and tests that need a browser approved without the dialog (the example
/// `browser_client`). False when the list is out of bounds or cannot be protected or stored.
pub fn write_pairings(
    storage: &dyn PairingStorage,
    protector: &mut dyn aegis_platform::KeyProtector,
    browsers: &[(PairingId, PairingKey, String, String)],
) -> bool {
    let list: Vec<Pairing> = browsers
        .iter()
        .map(|(id, key, name, browser)| Pairing {
            id: *id,
            key: key.clone(),
            name: name.clone(),
            browser: browser.clone(),
            browser_version: String::new(),
            added_at: None,
        })
        .collect();
    let Some(plain) = encode_list(&list) else {
        return false;
    };
    let Ok(blob) = protector.protect(&plain) else {
        return false;
    };
    encode_file(&blob).is_some_and(|file| storage.save(&file).is_ok())
}

/// An approved browser.
#[derive(Clone)]
pub(crate) struct Pairing {
    id: PairingId,
    key: PairingKey,
    name: String,
    browser: String,
    browser_version: String,
    added_at: Option<i64>,
}

fn put_text(out: &mut Vec<u8>, text: &str) -> Option<()> {
    out.extend_from_slice(&u16::try_from(text.len()).ok()?.to_le_bytes());
    out.extend_from_slice(text.as_bytes());
    Some(())
}

/// The plain list (before the platform protects it), format v2.
fn encode_list(pairings: &[Pairing]) -> Option<Zeroizing<Vec<u8>>> {
    if pairings.len() > MAX_PAIRINGS {
        return None;
    }
    let mut out = Zeroizing::new(Vec::new());
    out.extend_from_slice(&u32::try_from(pairings.len()).ok()?.to_le_bytes());
    for pairing in pairings {
        out.extend_from_slice(&pairing.id.0);
        out.extend_from_slice(pairing.key.as_bytes());
        put_text(&mut out, &pairing.name)?;
        put_text(&mut out, &pairing.browser)?;
        put_text(&mut out, &pairing.browser_version)?;
        match pairing.added_at {
            Some(ts) => {
                out.push(1);
                out.extend_from_slice(&ts.to_le_bytes());
            }
            None => out.push(0),
        }
    }
    Some(out)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<usize> {
        Some(usize::from(u16::from_le_bytes(
            self.take(2)?.try_into().ok()?,
        )))
    }

    fn u32(&mut self) -> Option<usize> {
        usize::try_from(u32::from_le_bytes(self.take(4)?.try_into().ok()?)).ok()
    }

    fn text(&mut self) -> Option<String> {
        let len = self.u16()?;
        String::from_utf8(self.take(len)?.to_vec()).ok()
    }

    fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

fn decode_list(bytes: &[u8], version: u16) -> Option<Vec<Pairing>> {
    let mut reader = Reader(bytes);
    let count = reader.u32()?;
    if count > MAX_PAIRINGS {
        return None;
    }
    let mut pairings = Vec::with_capacity(count);
    for _ in 0..count {
        let id: [u8; PAIRING_ID_LEN] = reader.take(PAIRING_ID_LEN)?.try_into().ok()?;
        let key: [u8; 32] = reader.take(32)?.try_into().ok()?;
        let name = reader.text()?;
        let browser = reader.text()?;
        let (browser_version, added_at) = if version >= VERSION {
            let browser_version = reader.text()?;
            let has_added_at = *reader.take(1)?.first()?;
            let added_at = match has_added_at {
                0 => None,
                1 => Some(reader.i64()?),
                _ => return None,
            };
            (browser_version, added_at)
        } else {
            (String::new(), None)
        };
        pairings.push(Pairing {
            id: PairingId(id),
            key: PairingKey::from_bytes(key),
            name,
            browser,
            browser_version,
            added_at,
        });
    }
    reader.0.is_empty().then_some(pairings)
}

/// The file around the protected list.
fn encode_file(blob: &[u8]) -> Option<Vec<u8>> {
    if blob.is_empty() || blob.len() > MAX_BLOB_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(MAGIC.len() + 2 + 4 + blob.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&u32::try_from(blob.len()).ok()?.to_le_bytes());
    out.extend_from_slice(blob);
    Some(out)
}

/// The format version and protected list inside a file, or `None` for anything disallowed.
fn decode_file(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let mut reader = Reader(bytes);
    if reader.take(MAGIC.len())? != MAGIC {
        return None;
    }
    let version = u16::try_from(reader.u16()?).ok()?;
    if version != VERSION && version != VERSION_V1 {
        return None;
    }
    let len = reader.u32()?;
    if len == 0 || len > MAX_BLOB_BYTES {
        return None;
    }
    let blob = reader.take(len)?;
    reader.0.is_empty().then_some((version, blob))
}

struct Known<'a>(&'a [Pairing]);

impl PairingStore for Known<'_> {
    fn key(&self, id: &PairingId) -> Option<PairingKey> {
        self.0
            .iter()
            .find(|pairing| pairing.id.0 == id.0)
            .map(|pairing| pairing.key.clone())
    }
}

/// One connection of a client.
pub(crate) struct Connection {
    session: ServerSession,
    decoder: FrameDecoder,
    /// Order of arrival, to find the oldest.
    arrived: u64,
}

/// The state of the link inside the app.
pub(crate) struct Bridge {
    link: Box<dyn BrowserLink>,
    storage: Box<dyn PairingStorage>,
    pairings: Vec<Pairing>,
    pub(crate) connections: HashMap<ConnectionId, Connection>,
    arrivals: u64,
    /// The connection whose approval dialog is open (one at a time).
    asking: Option<ConnectionId>,
    /// What the clients were last told about the lock: `Some(true)` locked. `None` before the
    /// first look.
    told_locked: Option<bool>,
}

/// The frame (4-byte length and payload) for the link.
fn framed(payload: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let head = frame::header(payload.len())?;
    let mut out = Zeroizing::new(Vec::with_capacity(head.len() + payload.len()));
    out.extend_from_slice(&head);
    out.extend_from_slice(payload);
    Some(out)
}

impl Bridge {
    fn send(&mut self, id: ConnectionId, payload: &[u8]) {
        if let Some(bytes) = framed(payload) {
            self.link.send(id, &bytes);
        }
    }

    /// Ends the connection after `last` (an `error` envelope) has been written.
    fn end(&mut self, id: ConnectionId, last: Option<&[u8]>) {
        if let Some(payload) = last {
            self.send(id, payload);
        }
        self.link.close(id);
        self.connections.remove(&id);
        if self.asking == Some(id) {
            self.asking = None;
        }
    }

    /// Sends `event` to every open session.
    fn broadcast(&mut self, event: WireEvent) {
        let mut frames = Vec::new();
        for (id, connection) in &mut self.connections {
            if connection.session.is_open()
                && let Ok(frame) = connection.session.event(event)
            {
                frames.push((*id, frame));
            }
        }
        for (id, frame) in frames {
            self.send(id, &frame);
        }
    }
}

fn wire_quality(quality: Quality) -> MatchQuality {
    match quality {
        Quality::SameDomain => MatchQuality::SameDomain,
        Quality::SameHost => MatchQuality::SameHost,
        Quality::SameHostAndPath => MatchQuality::SameHostAndPath,
    }
}

/// The host of a page URL, for the title of a new entry (`https://user@a.example:8080/x` gives
/// `a.example`). The URL has been accepted by [`SiteUrl::parse`] already.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority.rsplit('@').next().unwrap_or(authority);
    let host = host.rsplit_once(':').map_or(host, |(h, port)| {
        if port.bytes().all(|b| b.is_ascii_digit()) {
            h
        } else {
            host
        }
    });
    host.to_owned()
}

/// `generate_password` (D151): a password from the generator of the entry editor, with its
/// starting options (20 characters, every class), so the browser and the editor propose the same
/// kind of password. Nothing is kept: the extension fills it in the page, and the bar proposes to
/// save it after the form is sent, like a password typed by hand.
fn browser_generate() -> Response {
    match pwgen::generate(&pwgen::Options::default()) {
        Ok(password) => Response::Generated {
            password: Secret::new(password.as_str().to_owned()),
        },
        Err(_) => Response::Error(ErrorCode::Internal),
    }
}

/// The URL written in an entry saved from the browser (D108/613): `scheme://host[:port]/path`,
/// without user information, query or fragment, which may carry one-time tokens or credentials
/// (`?token=…`, `#access_token=…`, `https://user:pw@host/`) and serve nothing: the path is kept only
/// to rank the matches (D50). The URL has been accepted by [`SiteUrl::parse`] already, and is read
/// the same way: spaces and tabs at the ends dropped, `\` ending the host like `/` and read as `/`
/// in the path, everything up to the last `@` of the authority being user information.
fn stored_url(url: &str) -> String {
    let url = url.trim_matches(|c: char| c == ' ' || c == '\t');
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    // an empty port (`host:`) is the default one: not written
    let host_port = host_port.strip_suffix(':').unwrap_or(host_port);
    let path_end = tail.find(['?', '#']).unwrap_or(tail.len());
    let path = tail[..path_end].replace('\\', "/");
    let path = if path.is_empty() { "/" } else { &path };
    format!("{scheme}://{host_port}{path}")
}

/// Cuts a `groups` answer to `len` groups, keeping the default group in it.
fn cut_groups(groups: &mut Vec<GroupInfo>, default: WireGroupId, len: usize) {
    let item = groups.iter().find(|g| g.group == default).cloned();
    groups.truncate(len);
    if let Some(item) = item
        && !groups.iter().any(|g| g.group == default)
        && let Some(last) = groups.last_mut()
    {
        *last = item;
    }
}

impl App {
    /// Connects the browser link (step 5.2): from now on the events of `link` (sent to the app
    /// as [`Event::Browser`](crate::Event::Browser)) are served, and the browsers approved
    /// before are read from `storage`. Call it once, right after [`App::new`].
    pub fn attach_browser(&mut self, link: Box<dyn BrowserLink>, storage: Box<dyn PairingStorage>) {
        let pairings = self.load_pairings(&*storage);
        self.browser = Some(Bridge {
            link,
            storage,
            pairings,
            connections: HashMap::new(),
            arrivals: 0,
            asking: None,
            told_locked: None,
        });
        self.browser_sync_lock();
    }

    /// The approved browsers as `(name, browser)`, oldest first.
    pub fn approved_browsers(&self) -> Vec<(String, String)> {
        self.browser.as_ref().map_or_else(Vec::new, |bridge| {
            bridge
                .pairings
                .iter()
                .map(|p| (p.name.clone(), p.browser.clone()))
                .collect()
        })
    }

    /// How many clients are connected now.
    pub fn browser_connections(&self) -> usize {
        self.browser
            .as_ref()
            .map_or(0, |bridge| bridge.connections.len())
    }

    /// The approved browsers formatted for the settings window, ordered by date added (oldest
    /// first, with legacy entries without a recorded date at the top).
    pub(crate) fn approved_browsers_view(&self) -> Vec<ApprovedBrowser> {
        let Some(bridge) = self.browser.as_ref() else {
            return Vec::new();
        };
        let mut ordered: Vec<&Pairing> = bridge.pairings.iter().collect();
        ordered.sort_by_key(|p| p.added_at);
        ordered
            .into_iter()
            .map(|p| {
                let name = if p.name.is_empty() {
                    p.browser.clone()
                } else {
                    p.name.clone()
                };
                let version = if p.browser_version.is_empty() {
                    "—".to_owned()
                } else {
                    p.browser_version.clone()
                };
                let added_at = match p.added_at {
                    Some(ts) => {
                        let offset = self.services.clock.utc_offset_seconds_at(ts);
                        let civil = crate::convert::civil_from_timestamp(
                            Timestamp::from_unix_seconds(ts),
                            offset,
                        );
                        self.texts.date_time(civil)
                    }
                    None => "—".to_owned(),
                };
                ApprovedBrowser {
                    id: p.id.to_hex(),
                    name,
                    version,
                    added_at,
                }
            })
            .collect()
    }

    /// Asks confirmation before removing an approved browser (D123).
    pub(crate) fn ask_remove_browser(&mut self, id_hex: &str) {
        let Some(id) = PairingId::from_hex(id_hex) else {
            return;
        };
        let Some(name) = self.browser.as_ref().and_then(|bridge| {
            bridge.pairings.iter().find(|p| p.id.0 == id.0).map(|p| {
                if p.name.is_empty() {
                    p.browser.clone()
                } else {
                    p.name.clone()
                }
            })
        }) else {
            return;
        };
        self.open_dialog(
            DialogKind::Confirm,
            Msg::Browser(BrowserMsg::RemoveBrowserTitle),
            Msg::Browser(BrowserMsg::RemoveBrowserText { name }),
            None,
            vec![
                (
                    Label::Msg(Msg::Browser(BrowserMsg::RemoveBrowserButton)),
                    ChoiceRole::Destructive,
                    Pending::RemoveBrowser(id),
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::Nothing,
                ),
            ],
            None,
            Some(1),
        );
    }

    /// Removes an approved browser after confirmation, closes any active session for it, and
    /// persists the updated list.
    pub(crate) fn remove_browser_confirmed(&mut self, id: PairingId) {
        let Some(mut bridge) = self.browser.take() else {
            return;
        };
        let before = bridge.pairings.len();
        bridge.pairings.retain(|p| p.id.0 != id.0);
        let removed = bridge.pairings.len() != before;
        if removed {
            let active: Vec<ConnectionId> = bridge
                .connections
                .iter()
                .filter_map(|(conn_id, conn)| {
                    (conn.session.pairing_id().map(|p| p.0) == Some(id.0)).then_some(*conn_id)
                })
                .collect();
            for conn_id in active {
                bridge.end(conn_id, None);
                self.passkey_connection_closed(conn_id);
            }
            if !self.store_pairings(&bridge) {
                self.notify(
                    NoticeKind::Warning,
                    Msg::Browser(BrowserMsg::RemovalNotSaved),
                );
            }
        }
        self.browser = Some(bridge);
        if removed && self.settings_ui.is_some() {
            self.push_settings();
        }
    }

    fn load_pairings(&mut self, storage: &dyn PairingStorage) -> Vec<Pairing> {
        let Ok(Some(bytes)) = storage.load() else {
            return Vec::new();
        };
        let Some((version, blob)) = decode_file(&bytes) else {
            return Vec::new();
        };
        let Ok(plain) = self.services.protector.unprotect(blob) else {
            return Vec::new();
        };
        decode_list(plain.expose(), version).unwrap_or_default()
    }

    /// Writes the list of approved browsers; false when it could not be done.
    fn store_pairings(&mut self, bridge: &Bridge) -> bool {
        let Some(plain) = encode_list(&bridge.pairings) else {
            return false;
        };
        let Ok(blob) = self.services.protector.protect(&plain) else {
            return false;
        };
        let Some(file) = encode_file(&blob) else {
            return false;
        };
        bridge.storage.save(&file).is_ok()
    }

    /// Tells the clients when the database was locked or unlocked since the last look. Called at
    /// the end of every input, like the tray's update, so no path that locks or unlocks has to
    /// remember it.
    pub(crate) fn browser_sync_lock(&mut self) {
        let locked = !self.is_unlocked();
        let Some(bridge) = self.browser.as_mut() else {
            return;
        };
        let previous = bridge.told_locked.replace(locked);
        if previous.is_some_and(|was| was != locked) {
            bridge.broadcast(if locked {
                WireEvent::Locked
            } else {
                WireEvent::Unlocked
            });
        }
    }

    /// Something happened on the link.
    pub(crate) fn on_browser_event(&mut self, event: BrowserLinkEvent) {
        let Some(mut bridge) = self.browser.take() else {
            return;
        };
        let mut pairings_changed = false;
        match event {
            BrowserLinkEvent::Connected(id) => self.browser_connected(&mut bridge, id),
            BrowserLinkEvent::Data(id, bytes) => {
                pairings_changed = self.browser_data(&mut bridge, id, &bytes);
            }
            BrowserLinkEvent::Closed(id) => {
                bridge.connections.remove(&id);
                self.passkey_connection_closed(id);
                if bridge.asking == Some(id) {
                    bridge.asking = None;
                    self.close_approval_dialog(id);
                }
            }
        }
        self.browser = Some(bridge);
        if pairings_changed && self.settings_ui.is_some() {
            self.push_settings();
        }
    }

    fn browser_connected(&mut self, bridge: &mut Bridge, id: ConnectionId) {
        while bridge.connections.len() >= MAX_CONNECTIONS {
            // make room: the oldest connection that never opened a session
            let oldest = bridge
                .connections
                .iter()
                .filter(|(_, c)| !c.session.is_open())
                .min_by_key(|(_, c)| c.arrived)
                .map(|(id, _)| *id);
            let Some(oldest) = oldest else {
                bridge.link.close(id);
                return;
            };
            bridge.end(oldest, None);
            if bridge.asking.is_none() {
                self.close_approval_dialog(oldest);
            }
        }
        let Ok(session) = ServerSession::new(&self.config.version) else {
            bridge.link.close(id);
            return;
        };
        bridge.arrivals += 1;
        bridge.connections.insert(
            id,
            Connection {
                session,
                decoder: FrameDecoder::new(),
                arrived: bridge.arrivals,
            },
        );
    }

    fn browser_data(&mut self, bridge: &mut Bridge, id: ConnectionId, bytes: &[u8]) -> bool {
        let mut pairings_changed = false;
        let Some(connection) = bridge.connections.get_mut(&id) else {
            return false;
        };
        if connection.decoder.push(bytes).is_err() {
            bridge.end(id, None);
            return false;
        }
        loop {
            let Some(connection) = bridge.connections.get_mut(&id) else {
                return pairings_changed;
            };
            let frame = match connection.decoder.next_frame() {
                Ok(Some(frame)) => frame,
                Ok(None) => return pairings_changed,
                Err(_) => {
                    bridge.end(id, None);
                    return pairings_changed;
                }
            };
            let was_open = connection.session.is_open();
            let action = connection.session.handle(&frame, &Known(&bridge.pairings));
            let opened_now = !was_open && connection.session.is_open();
            let opened_info = opened_now
                .then(|| {
                    connection
                        .session
                        .pairing_id()
                        .map(|pid| (pid, connection.session.browser_version().to_owned()))
                })
                .flatten();
            drop(frame);
            if let Some((pid, version)) = opened_info
                && !version.is_empty()
                && let Some(pairing) = bridge.pairings.iter_mut().find(|p| p.id.0 == pid.0)
                && pairing.browser_version != version
            {
                pairing.browser_version = version;
                let _ = self.store_pairings(bridge);
                pairings_changed = true;
            }
            match action {
                ServerAction::Send(out) => bridge.send(id, &out),
                ServerAction::Close(out) => {
                    bridge.end(id, Some(&out));
                    return pairings_changed;
                }
                ServerAction::Ended(_) => {
                    bridge.end(id, None);
                    return pairings_changed;
                }
                ServerAction::AskUser(request) => self.ask_approval(bridge, id, &request),
                ServerAction::Request {
                    id: request_id,
                    request,
                } => {
                    let response = match request {
                        // D126: the user is asked; the answer may come much later
                        Request::PasskeyCreate(_) | Request::PasskeyGet(_) => {
                            self.passkey_request(id, request_id, request)
                        }
                        request => Some(self.browser_answer(request)),
                    };
                    if let Some(response) = response {
                        self.browser_respond(bridge, id, request_id, response);
                    }
                }
            }
        }
    }

    /// Sends `response` to a request that waited for the user (D126), if its connection is still
    /// there.
    pub(crate) fn browser_send(&mut self, id: ConnectionId, request_id: u64, response: Response) {
        let Some(mut bridge) = self.browser.take() else {
            return;
        };
        self.browser_respond(&mut bridge, id, request_id, response);
        self.browser = Some(bridge);
    }

    /// Seals and sends `response`; a list too long for the protocol is cut until it fits.
    pub(crate) fn browser_respond(
        &mut self,
        bridge: &mut Bridge,
        id: ConnectionId,
        request_id: u64,
        mut response: Response,
    ) {
        loop {
            let Some(connection) = bridge.connections.get_mut(&id) else {
                return;
            };
            match connection.session.respond(request_id, &response) {
                Ok(frame) => {
                    bridge.send(id, &frame);
                    return;
                }
                Err(aegis_ipc::Error::Protocol(ErrorCode::TooLarge, _)) => match &mut response {
                    Response::Logins(logins) if logins.len() > 1 => {
                        logins.truncate(logins.len() / 2);
                    }
                    Response::Groups { groups, default } if groups.len() > 1 => {
                        let half = groups.len() / 2;
                        cut_groups(groups, *default, half);
                    }
                    _ => response = Response::Error(ErrorCode::TooLarge),
                },
                Err(_) => {
                    bridge.end(id, None);
                    return;
                }
            }
        }
    }

    // ---- approving a browser --------------------------------------------------------------

    fn ask_approval(
        &mut self,
        bridge: &mut Bridge,
        id: ConnectionId,
        request: &AssociationRequest,
    ) {
        let denied = |bridge: &mut Bridge| {
            let Some(connection) = bridge.connections.get_mut(&id) else {
                return;
            };
            let frame = connection.session.deny();
            bridge.end(id, Some(&frame));
        };
        // one question at a time, and the list has a limit
        if bridge.asking.is_some() || bridge.pairings.len() >= MAX_PAIRINGS {
            denied(bridge);
            return;
        }
        let before = self.dialogs.len();
        self.open_dialog(
            DialogKind::BrowserAssociation {
                browser: request.browser.clone(),
            },
            Msg::Browser(BrowserMsg::AssociateTitle),
            Msg::Browser(BrowserMsg::AssociateText {
                browser: request.browser.clone(),
                name: request.name.clone(),
                code: request.code.clone(),
            }),
            None,
            vec![
                (
                    Label::Msg(Msg::Browser(BrowserMsg::AssociateButton)),
                    ChoiceRole::Primary,
                    Pending::BrowserApproval {
                        connection: id,
                        approve: true,
                    },
                ),
                (
                    Label::Key(TextKey::Cancel),
                    ChoiceRole::Cancel,
                    Pending::BrowserApproval {
                        connection: id,
                        approve: false,
                    },
                ),
            ],
            // Enter does nothing: approving takes a deliberate click
            None,
            Some(1),
        );
        if self.dialogs.len() == before {
            // nobody can answer now (an automatic lock is under way)
            denied(bridge);
        } else {
            bridge.asking = Some(id);
        }
    }

    /// The user answered the approval dialog.
    pub(crate) fn browser_approval(&mut self, id: ConnectionId, approve: bool) {
        let Some(mut bridge) = self.browser.take() else {
            return;
        };
        let mut approved = false;
        if bridge.asking == Some(id) {
            bridge.asking = None;
            approved = self.finish_approval(&mut bridge, id, approve);
        }
        self.browser = Some(bridge);
        if approved && self.settings_ui.is_some() {
            self.push_settings();
        }
    }

    fn finish_approval(&mut self, bridge: &mut Bridge, id: ConnectionId, approve: bool) -> bool {
        let Some(connection) = bridge.connections.get_mut(&id) else {
            return false;
        };
        if !approve {
            let frame = connection.session.deny();
            bridge.end(id, Some(&frame));
            return false;
        }
        match connection.session.approve() {
            Ok((new, frame)) => {
                bridge.pairings.push(Pairing {
                    id: new.id,
                    key: new.key,
                    name: new.name,
                    browser: new.browser,
                    browser_version: new.browser_version,
                    added_at: Some(self.services.clock.unix_seconds()),
                });
                bridge.send(id, &frame);
                if !self.store_pairings(bridge) {
                    self.notify(
                        NoticeKind::Warning,
                        Msg::Browser(BrowserMsg::PairingNotSaved),
                    );
                }
                true
            }
            Err(_) => {
                bridge.end(id, None);
                false
            }
        }
    }

    /// The client went away while the dialog was open: the question is void.
    fn close_approval_dialog(&mut self, id: ConnectionId) {
        let before = self.dialogs.len();
        self.dialogs.retain(|dialog| {
            !dialog
                .choices
                .iter()
                .any(|c| matches!(c.then, Pending::BrowserApproval { connection, .. } if connection == id))
        });
        if self.dialogs.len() != before {
            self.push_dialogs();
        }
    }

    // ---- requests --------------------------------------------------------------------------

    /// A request of the browser needs the database: parked in the tray, it is opened again; the
    /// model then stays for 30 s after the last request, before it is parked again (D96/433,
    /// step 4.14; the passkeys too since step 7.6). True when the model is held now.
    pub(crate) fn browser_wake(&mut self) -> bool {
        if self.parked.is_some() {
            self.unpark();
            if self.db.is_none() {
                return false;
            }
        } else if self.park_hold_until.is_none() {
            return false;
        }
        let now = self.services.clock.monotonic_ms();
        self.park_hold_until = Some(now + crate::park::BROWSER_HOLD_MS);
        true
    }

    fn browser_answer(&mut self, request: Request) -> Response {
        let needs_database = !matches!(
            request,
            Request::Status | Request::Unlock | Request::GeneratePassword
        );
        if needs_database {
            self.browser_wake();
        }
        match request {
            Request::Status => Response::Status {
                locked: !self.is_unlocked(),
            },
            Request::Unlock => {
                if !self.is_unlocked() {
                    // D23: the app shows its own unlock prompt
                    self.show_main();
                }
                Response::UnlockShown
            }
            // answered by `passkey_request` (D126); never reaches here
            Request::PasskeyCreate(_) | Request::PasskeyGet(_) => {
                Response::Error(ErrorCode::UnknownType)
            }
            // D151: the database is not needed, so a locked one does not stop it
            Request::GeneratePassword => browser_generate(),
            _ if self.db.is_none() => Response::Error(ErrorCode::Locked),
            Request::GetLogins { url } => self.browser_logins(&url),
            Request::GetCredentials { url, entry } => self.browser_credentials(&url, &entry),
            Request::GetTotp { url, entry } => self.browser_totp(&url, &entry),
            Request::GetGroups => self.browser_groups(),
            Request::SaveLogin {
                url,
                title,
                username,
                password,
                group,
            } => self.browser_save_login(&url, title.as_deref(), &username, &password, group),
            Request::UpdatePassword {
                url,
                entry,
                password,
            } => self.browser_update_password(&url, &entry, &password),
            Request::CheckPassword {
                url,
                entry,
                password,
            } => self.browser_check_password(&url, &entry, &password),
        }
    }

    fn browser_logins(&self, url: &str) -> Response {
        let Some(db) = self.db.as_ref() else {
            return Response::Error(ErrorCode::Locked);
        };
        let vault = db.vault();
        let logins = vault
            .find_entries_for_url(url)
            .into_iter()
            .filter_map(|found| {
                let entry = vault.entry(found.entry)?;
                Some(Login {
                    entry: WireEntryId(*found.entry.as_bytes()),
                    title: entry.title().to_owned(),
                    username: entry.username().to_owned(),
                    quality: wire_quality(found.quality),
                    has_totp: entry.has_totp(),
                })
            })
            .take(MAX_LOGINS)
            .collect();
        Response::Logins(logins)
    }

    /// The entry of a request, if it exists and matches the page (D20).
    fn browser_entry(&self, url: &str, entry: &WireEntryId) -> Result<core::EntryId, ErrorCode> {
        let db = self.db.as_ref().ok_or(ErrorCode::Locked)?;
        let vault = db.vault();
        let id = core::EntryId::from_bytes(entry.0);
        match vault.entry(id) {
            None => return Err(ErrorCode::NotFound),
            Some(found) if found.in_recycle_bin() => return Err(ErrorCode::NotFound),
            Some(_) => {}
        }
        if vault
            .find_entries_for_url(url)
            .iter()
            .any(|found| found.entry == id)
        {
            Ok(id)
        } else {
            Err(ErrorCode::UrlMismatch)
        }
    }

    fn browser_credentials(&self, url: &str, entry: &WireEntryId) -> Response {
        let id = match self.browser_entry(url, entry) {
            Ok(id) => id,
            Err(code) => return Response::Error(code),
        };
        let Some(view) = self.db.as_ref().and_then(|db| db.vault().entry(id)) else {
            return Response::Error(ErrorCode::NotFound);
        };
        let now = Timestamp::from_unix_seconds(self.services.clock.unix_seconds());
        Response::Credentials {
            entry: *entry,
            username: Secret::new(view.username().to_owned()),
            password: Secret::new(
                view.password()
                    .map_or_else(String::new, |p| p.as_str().to_owned()),
            ),
            totp: view
                .totp_code_at(now)
                .ok()
                .map(|code| Secret::new(code.code.clone())),
        }
    }

    /// `check_password` (D102/531): the app compares, and answers only yes or no. The saved
    /// password is a wiped-on-drop copy that never goes into the answer.
    fn browser_check_password(
        &self,
        url: &str,
        entry: &WireEntryId,
        password: &Secret,
    ) -> Response {
        let id = match self.browser_entry(url, entry) {
            Ok(id) => id,
            Err(code) => return Response::Error(code),
        };
        let Some(view) = self.db.as_ref().and_then(|db| db.vault().entry(id)) else {
            return Response::Error(ErrorCode::NotFound);
        };
        let saved = view.password();
        let saved = saved.as_ref().map_or("", |p| p.as_str());
        Response::PasswordChecked {
            entry: *entry,
            same: secrets_equal(saved.as_bytes(), password.expose().as_bytes()),
        }
    }

    fn browser_totp(&self, url: &str, entry: &WireEntryId) -> Response {
        let id = match self.browser_entry(url, entry) {
            Ok(id) => id,
            Err(code) => return Response::Error(code),
        };
        let Some(view) = self.db.as_ref().and_then(|db| db.vault().entry(id)) else {
            return Response::Error(ErrorCode::NotFound);
        };
        let now = Timestamp::from_unix_seconds(self.services.clock.unix_seconds());
        match view.totp_code_at(now) {
            Ok(code) => Response::Totp {
                expires_in: code.seconds_remaining,
                code: Secret::new(code.code.clone()),
            },
            Err(TotpError::NotSet | TotpError::Invalid(_)) => Response::Error(ErrorCode::NoTotp),
            Err(_) => Response::Error(ErrorCode::Internal),
        }
    }

    /// `get_groups` (step 6.20, D137): the groups a new entry can go to, root first, without the
    /// recycle bin, and the default one.
    fn browser_groups(&self) -> Response {
        let Some(db) = self.db.as_ref() else {
            return Response::Error(ErrorCode::Locked);
        };
        let vault = db.vault();
        let default = browser_group::default_group(vault);
        let mut groups: Vec<GroupInfo> = browser_group::choices(vault, &db.root_label())
            .into_iter()
            .map(|choice| GroupInfo {
                group: WireGroupId(*choice.id.as_bytes()),
                path: choice.label,
            })
            .collect();
        let default = WireGroupId(*default.as_bytes());
        if groups.len() > MAX_GROUPS {
            cut_groups(&mut groups, default, MAX_GROUPS);
        }
        Response::Groups { groups, default }
    }

    fn browser_save_login(
        &mut self,
        url: &str,
        title: Option<&str>,
        username: &str,
        password: &Secret,
        group: Option<WireGroupId>,
    ) -> Response {
        if self.read_only {
            return Response::Error(ErrorCode::Internal);
        }
        if SiteUrl::parse(url).is_none() {
            return Response::Error(ErrorCode::Malformed);
        }
        let url = stored_url(url);
        let host = host_of(&url);
        let title = title.filter(|t| !t.trim().is_empty()).unwrap_or(&host);
        let others_waiting = self.has_unsaved_changes();
        let Some(db) = self.db.as_mut() else {
            return Response::Error(ErrorCode::Locked);
        };
        let vault = db.vault_mut();
        // the group the extension names, when it can take the entry; otherwise the default one
        let target = browser_group::target_group(
            vault,
            group.map(|group| core::GroupId::from_bytes(group.0)),
        );
        let fields = EntryFields::new()
            .title(title)
            .username(username)
            .password(password.expose())
            .url(&url);
        match vault.create_entry(target, &fields) {
            Ok(id) => {
                self.after_mutation();
                self.save_for_the_bar(others_waiting);
                Response::Saved {
                    entry: WireEntryId(*id.as_bytes()),
                }
            }
            Err(_) => Response::Error(ErrorCode::Internal),
        }
    }

    /// D149: the bar's choice is written to the file too, unless other changes were already waiting
    /// for the user's own save. The save runs from the queue, with the usual checks (a file changed
    /// elsewhere is not overwritten without asking) and the usual messages.
    fn save_for_the_bar(&mut self, others_waiting: bool) {
        if !others_waiting {
            self.request_save(false);
        }
    }

    fn browser_update_password(
        &mut self,
        url: &str,
        entry: &WireEntryId,
        password: &Secret,
    ) -> Response {
        if self.read_only {
            return Response::Error(ErrorCode::Internal);
        }
        let id = match self.browser_entry(url, entry) {
            Ok(id) => id,
            Err(code) => return Response::Error(code),
        };
        let others_waiting = self.has_unsaved_changes();
        let Some(db) = self.db.as_mut() else {
            return Response::Error(ErrorCode::Locked);
        };
        match db
            .vault_mut()
            .update_entry(id, &EntryFields::new().password(password.expose()))
        {
            Ok(changed) => {
                if changed {
                    self.after_mutation();
                    self.save_for_the_bar(others_waiting);
                }
                Response::Saved { entry: *entry }
            }
            Err(_) => Response::Error(ErrorCode::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairing(seed: u8, name: &str) -> Pairing {
        Pairing {
            id: PairingId([seed; PAIRING_ID_LEN]),
            key: PairingKey::from_bytes([seed.wrapping_add(1); 32]),
            name: name.to_owned(),
            browser: "firefox".to_owned(),
            browser_version: "136.0".to_owned(),
            added_at: Some(1_700_000_000 + i64::from(seed)),
        }
    }

    #[test]
    fn the_list_round_trips() {
        let mut second = pairing(2, "Edge \u{e8}");
        second.browser_version = String::new();
        second.added_at = None;
        let list = vec![pairing(1, "Firefox"), second];
        let bytes = encode_list(&list).unwrap();
        let back = decode_list(&bytes, VERSION).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].browser_version, "136.0");
        assert_eq!(back[0].added_at, Some(1_700_000_001));
        assert_eq!(back[1].name, "Edge \u{e8}");
        assert_eq!(back[1].browser_version, "");
        assert_eq!(back[1].added_at, None);
        assert_eq!(back[0].id.0, [1; PAIRING_ID_LEN]);
        assert_eq!(back[0].key.as_bytes(), &[2u8; 32]);
        assert!(
            decode_list(&encode_list(&[]).unwrap(), VERSION)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_v1_list_still_decodes_with_empty_version_and_no_date() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&[9u8; PAIRING_ID_LEN]);
        raw.extend_from_slice(&[7u8; 32]);
        put_text(&mut raw, "Firefox").unwrap();
        put_text(&mut raw, "firefox").unwrap();
        let back = decode_list(&raw, VERSION_V1).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "Firefox");
        assert_eq!(back[0].browser, "firefox");
        assert_eq!(back[0].browser_version, "");
        assert_eq!(back[0].added_at, None);
    }

    #[test]
    fn a_damaged_list_is_refused_never_a_panic() {
        let good = encode_list(&[pairing(1, "Firefox")]).unwrap();
        for cut in 0..good.len() {
            assert!(decode_list(&good[..cut], VERSION).is_none(), "cut at {cut}");
        }
        let mut extra = good.to_vec();
        extra.push(0);
        assert!(decode_list(&extra, VERSION).is_none());
        // a count over the limit
        let mut many = vec![0u8; 4];
        many.copy_from_slice(&u32::try_from(MAX_PAIRINGS + 1).unwrap().to_le_bytes());
        assert!(decode_list(&many, VERSION).is_none());
        // a name that is not UTF-8
        let mut bad = good.to_vec();
        let name_at = 4 + PAIRING_ID_LEN + 32 + 2;
        bad[name_at] = 0xff;
        assert!(decode_list(&bad, VERSION).is_none());
    }

    #[test]
    fn the_file_round_trips_and_refuses_anything_else() {
        let file = encode_file(b"protected").unwrap();
        assert_eq!(decode_file(&file), Some((VERSION, &b"protected"[..])));
        let mut v1 = file.clone();
        v1[8..10].copy_from_slice(&VERSION_V1.to_le_bytes());
        assert_eq!(decode_file(&v1), Some((VERSION_V1, &b"protected"[..])));
        assert!(encode_file(b"").is_none());
        assert!(encode_file(&vec![0; MAX_BLOB_BYTES + 1]).is_none());
        for cut in 0..file.len() {
            assert!(decode_file(&file[..cut]).is_none(), "cut at {cut}");
        }
        let mut wrong = file.clone();
        wrong[0] = b'X';
        assert!(decode_file(&wrong).is_none());
        let mut version = file.clone();
        version[8] = 99;
        assert!(decode_file(&version).is_none());
        let mut extra = file;
        extra.push(0);
        assert!(decode_file(&extra).is_none());
    }

    #[test]
    fn the_title_of_a_new_entry_is_the_host() {
        assert_eq!(
            host_of("https://www.example.com/login?x=1"),
            "www.example.com"
        );
        assert_eq!(host_of("http://user:pw@a.example:8080/x"), "a.example");
        assert_eq!(host_of("https://a.example#top"), "a.example");
        assert_eq!(host_of("https://[::1]:8443/"), "[::1]");
    }

    #[test]
    fn a_saved_url_keeps_scheme_host_port_and_path_only() {
        let cases = [
            (
                "https://www.example.com/login?next=/home&token=abc#frag",
                "https://www.example.com/login",
            ),
            (
                "https://example.com/cb#access_token=xyz",
                "https://example.com/cb",
            ),
            (
                "https://user:pw@a.example:8443/sign-in",
                "https://a.example:8443/sign-in",
            ),
            (
                "https://example.com@evil.example/x",
                "https://evil.example/x",
            ),
            ("https://a.example", "https://a.example/"),
            ("https://a.example?x=1", "https://a.example/"),
            ("https://a.example#top", "https://a.example/"),
            ("http://a.example:/p", "http://a.example/p"),
            ("https://a.example\\p\\q?x", "https://a.example/p/q"),
            ("https://[::1]:8443/x?y", "https://[::1]:8443/x"),
            ("  https://a.example/p  ", "https://a.example/p"),
            ("https://a.example/p/;v=1", "https://a.example/p/;v=1"),
        ];
        for (input, want) in cases {
            assert!(SiteUrl::parse(input).is_some(), "{input} is a page URL");
            let got = stored_url(input);
            assert_eq!(got, want, "{input}");
            // what is stored is still a URL of the same site
            assert!(SiteUrl::parse(&got).is_some(), "{got} parses");
        }
    }
}
