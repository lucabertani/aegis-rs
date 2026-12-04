//! The passkey requests of the browser (step 7.4; D122 and D124 revise D25, D126 revises D122).
//!
//! `passkey_create` and `passkey_get` (`docs/protocol.md` §5.2) are confirmed by the user in a
//! **small window of the app** (D126, `PasskeyPrompt` of the contract): it names the site and the
//! account, it is on top of the browser and out of the reach of the web page, and Enter confirms,
//! Escape or the close button cancel. No Windows Hello: the user verification is the unlock of the
//! database with the master password, which has happened by the time a request can be served (as
//! in 1Password and Bitwarden), so the user-verified flag of the authenticator data is always
//! set (D124).
//!
//! # The way of a request
//!
//! 1. The request arrives while a database is unlocked. A database parked in the tray is opened
//!    again first, from the parked state as for every other request of the browser (step 7.6,
//!    D113/681), and then held in memory as by D96/433.
//! 2. What cannot work fails at once with its code, **before** anybody is asked
//!    (`aegis_ipc::authenticator`: origin, relying party, algorithms, `exclude`, no passkey), a
//!    locked database answers `locked` (the extension may send `unlock`), a read-only database
//!    cannot hold a new passkey (`internal`, as for `save_login`). A second request while the
//!    window is open answers `busy`.
//! 3. Otherwise the window opens and the request waits (the connection stays open; nothing else
//!    of the app waits). With several passkeys of the site the window lists the accounts and the
//!    one selected signs (`Approval::entry`). For a creation the window offers the groups the new
//!    entry can go to, with the database's default group for the browser selected (step 6.20,
//!    D137, the `browser_group` module); at the confirmation the group is checked again and, when
//!    it is gone or in the recycle bin, the default group takes the entry.
//! 4. Confirm: the passkey is made or the assertion signed. For a creation the database is
//!    **saved before the answer** (a passkey the site knows and the user does not have is the
//!    worst outcome): when the save does not happen the new entry is removed again and the
//!    answer is `internal`. Cancel: `not_allowed`, which the extension turns into a
//!    `NotAllowedError` of the page without falling back on the browser's authenticator.
//! 5. The window also ends, with no answer, when the connection of the request is gone (the page
//!    timed out or was aborted, the extension closes the connection: nobody is waiting) and, with
//!    the answer `not_allowed`, when the database is locked.
//!
//! The window has a timeout of its own, 10 minutes ([`PASSKEY_TIMEOUT_MS`], the longest wait the
//! extension allows a page, D127/851): at the deadline it closes like the other closings (the 30 s
//! of D96/433 start again and the GUI is released when unneeded) and the request is answered
//! `not_allowed` on its connection. The deadline is a [`Timer::PasskeyTimeout`](crate::Timer) of the app's
//! clock, served by `tick`/`next_wakeup`. It does not cancel when it loses the focus (D126,
//! D127/850): it is always on top, a notice that steals the focus must not cancel what the user
//! is looking at, and Windows may refuse to give the focus to a window the user did not open.
//! While it is open the database stays in memory; when it closes the 30 s of D96/433 start again.

use aegis_core::vault::GroupId;
use aegis_ipc::ErrorCode;
use aegis_ipc::authenticator::{self, Approval, Candidate};
use aegis_ipc::message::{EntryId as WireEntryId, Request, Response};
use aegis_platform::browser::ConnectionId;
use aegis_ui_api::{
    PasskeyAction, PasskeyOperation, PasskeyPrompt, StateUpdate, Surface, Transient,
};

use crate::App;
use crate::browser_group::{self, GroupChoice};
use crate::text::{BrowserMsg, Msg};

/// A passkey request waiting for the user (D126).
pub(crate) struct PendingPasskey {
    /// The connection to answer on, and the number of the request.
    connection: ConnectionId,
    request_id: u64,
    request: Request,
    operation: PasskeyOperation,
    /// The site named in the window.
    site: String,
    /// For a creation, the user name; for a use, nothing (the candidates have theirs).
    user: String,
    /// The passkeys that can answer a use.
    candidates: Vec<Candidate>,
    selected: usize,
    /// For a creation, the groups the new entry can go to, and the one selected.
    groups: Vec<GroupChoice>,
    group: usize,
    /// When the window gives up (monotonic ms of the app's clock).
    deadline_ms: u64,
}

/// How long the window waits for the user: 10 minutes, as `MAX_TIMEOUT_MS` of the extension
/// (`extension/src/passkeys.ts`; D127/851).
pub(crate) const PASSKEY_TIMEOUT_MS: u64 = 600_000;

/// The user is verified by the unlock of the database (D124).
const APPROVAL: Approval = Approval {
    user_verified: true,
    entry: None,
    group: None,
};

impl App {
    /// True while the passkey window is open (a request is waiting for the user).
    pub fn passkey_prompt_open(&self) -> bool {
        self.passkey.is_some()
    }

    /// A `passkey_create` or `passkey_get` arrived on `connection`. Returns the answer when it
    /// is known now (an error, `busy`); `None` when the window was opened and the answer comes
    /// with the user's choice ([`App::on_passkey_action`]).
    pub(crate) fn passkey_request(
        &mut self,
        connection: ConnectionId,
        request_id: u64,
        request: Request,
    ) -> Option<Response> {
        if self.passkey.is_some() {
            return Some(Response::Error(ErrorCode::Busy));
        }
        self.browser_wake();
        let read_only = self.read_only;
        let Some(db) = self.db.as_ref() else {
            return Some(Response::Error(ErrorCode::Locked));
        };
        let vault = db.vault();
        let mut groups = Vec::new();
        let mut group = 0;
        let (operation, site, user, candidates) = match &request {
            Request::PasskeyCreate(create) => {
                if read_only {
                    return Some(Response::Error(ErrorCode::Internal));
                }
                if let Err(code) = authenticator::check_create(vault, create, &APPROVAL) {
                    return Some(Response::Error(code));
                }
                let site = match authenticator::relying_party(&create.url, create.rp_id.as_deref())
                {
                    Ok(site) => site,
                    Err(code) => return Some(Response::Error(code)),
                };
                groups = browser_group::choices(vault, &db.root_label());
                let default = browser_group::default_group(vault);
                group = groups
                    .iter()
                    .position(|choice| choice.id == default)
                    .unwrap_or(0);
                (
                    PasskeyOperation::Create,
                    site,
                    create.user_name.clone(),
                    Vec::new(),
                )
            }
            Request::PasskeyGet(get) => {
                let candidates = match authenticator::candidates(vault, get) {
                    Ok(found) => found,
                    Err(code) => return Some(Response::Error(code)),
                };
                let site = match authenticator::relying_party(&get.url, get.rp_id.as_deref()) {
                    Ok(site) => site,
                    Err(code) => return Some(Response::Error(code)),
                };
                (PasskeyOperation::Use, site, String::new(), candidates)
            }
            _ => return Some(Response::Error(ErrorCode::UnknownType)),
        };
        self.passkey = Some(PendingPasskey {
            connection,
            request_id,
            request,
            operation,
            site,
            user,
            candidates,
            selected: 0,
            groups,
            group,
            deadline_ms: self.services.clock.monotonic_ms() + PASSKEY_TIMEOUT_MS,
        });
        self.open_passkey_window();
        None
    }

    /// What the passkey window shows.
    pub(crate) fn passkey_view(&self, pending: &PendingPasskey) -> PasskeyPrompt {
        let texts = &self.texts;
        let user_text = |user: &str| {
            if user.is_empty() {
                texts.msg(&Msg::Browser(BrowserMsg::PasskeyNoUser))
            } else {
                user.to_owned()
            }
        };
        let site = pending.site.clone();
        let (message, confirm, accounts) = match pending.operation {
            PasskeyOperation::Create => (
                BrowserMsg::PasskeyCreateQuestion {
                    site: site.clone(),
                    user: user_text(&pending.user),
                },
                BrowserMsg::PasskeySaveButton,
                Vec::new(),
            ),
            PasskeyOperation::Use if pending.candidates.len() > 1 => (
                BrowserMsg::PasskeyChooseQuestion { site: site.clone() },
                BrowserMsg::PasskeyUseButton,
                pending
                    .candidates
                    .iter()
                    .map(|candidate| user_text(&candidate.username))
                    .collect(),
            ),
            PasskeyOperation::Use => (
                BrowserMsg::PasskeyUseQuestion {
                    site: site.clone(),
                    user: user_text(
                        pending
                            .candidates
                            .first()
                            .map_or("", |candidate| candidate.username.as_str()),
                    ),
                },
                BrowserMsg::PasskeyUseButton,
                Vec::new(),
            ),
        };
        PasskeyPrompt {
            operation: pending.operation,
            message: texts.msg(&Msg::Browser(message)),
            site,
            accounts,
            selected: pending.selected,
            groups: pending
                .groups
                .iter()
                .map(|choice| choice.label.clone())
                .collect(),
            group: pending.group,
            confirm: texts.msg(&Msg::Browser(confirm)),
        }
    }

    /// Shows the window: with the GUI released (the tray) the GUI is built for it alone, as for
    /// the quick-search popup.
    fn open_passkey_window(&mut self) {
        if self.gui_built {
            self.push_passkey_view();
        } else {
            self.present();
        }
        self.transient(Transient::Raise(Surface::PasskeyPrompt));
    }

    fn push_passkey_view(&mut self) {
        let view = self
            .passkey
            .as_ref()
            .map(|pending| Box::new(self.passkey_view(pending)));
        self.push_global(StateUpdate::PasskeyPrompt(view));
    }

    /// The user did something in the passkey window.
    pub(crate) fn on_passkey_action(&mut self, action: PasskeyAction) {
        match action {
            PasskeyAction::Select(position) => {
                let Some(pending) = self.passkey.as_mut() else {
                    return;
                };
                if position < pending.candidates.len() && position != pending.selected {
                    pending.selected = position;
                    self.push_passkey_view();
                }
            }
            PasskeyAction::SelectGroup(position) => {
                let Some(pending) = self.passkey.as_mut() else {
                    return;
                };
                if position < pending.groups.len() && position != pending.group {
                    pending.group = position;
                    self.push_passkey_view();
                }
            }
            PasskeyAction::Confirm => self.passkey_finish(true),
            PasskeyAction::Cancel => self.passkey_finish(false),
        }
    }

    /// The window ends with the user's answer: the passkey is made or used, or the request is
    /// refused with `not_allowed`.
    fn passkey_finish(&mut self, confirmed: bool) {
        let Some(pending) = self.passkey.take() else {
            return;
        };
        let response = if confirmed {
            let entry = pending
                .candidates
                .get(pending.selected)
                .map(|candidate| candidate.entry);
            let group = pending.groups.get(pending.group).map(|choice| choice.id);
            self.passkey_answer(&pending.request, entry, group)
        } else {
            Response::Error(ErrorCode::NotAllowed)
        };
        self.close_passkey_window();
        self.browser_send(pending.connection, pending.request_id, response);
    }

    /// The window is closed because the request is over; the 30 s of the tray start again.
    fn close_passkey_window(&mut self) {
        self.passkey = None;
        self.push_global(StateUpdate::PasskeyPrompt(None));
        let now = self.services.clock.monotonic_ms();
        self.park_hold_until = Some(now + crate::park::BROWSER_HOLD_MS);
        self.release_gui_if_unneeded();
    }

    /// When the window gives up, if it is open.
    pub(crate) fn passkey_deadline(&self) -> Option<u64> {
        self.passkey.as_ref().map(|pending| pending.deadline_ms)
    }

    /// The window waited for too long: it closes and the request is refused with `not_allowed`.
    pub(crate) fn expire_passkey(&mut self, now: u64) {
        if self.passkey_deadline().is_some_and(|at| now >= at) {
            self.passkey_finish(false);
        }
    }

    /// The connection of the waiting request closed: nobody is waiting any more (the page timed
    /// out or was aborted), the window goes and nothing is made.
    pub(crate) fn passkey_connection_closed(&mut self, connection: ConnectionId) {
        if self
            .passkey
            .as_ref()
            .is_some_and(|pending| pending.connection == connection)
        {
            self.close_passkey_window();
        }
    }

    /// The database was locked while the window was open: the request is refused.
    pub(crate) fn passkey_refuse_on_lock(&mut self) {
        let Some(pending) = self.passkey.take() else {
            return;
        };
        // the caller sends the snapshot of the locked state next
        self.park_hold_until = None;
        self.browser_send(
            pending.connection,
            pending.request_id,
            Response::Error(ErrorCode::NotAllowed),
        );
    }

    /// Makes the passkey or signs, with the database as it is now. `entry` is the passkey the
    /// user picked for a use, `group` the group picked for a creation (checked again here: gone
    /// or in the recycle bin, the default group of the database takes the entry).
    fn passkey_answer(
        &mut self,
        request: &Request,
        entry: Option<WireEntryId>,
        group: Option<GroupId>,
    ) -> Response {
        let read_only = self.read_only;
        let Some(db) = self.db.as_mut() else {
            return Response::Error(ErrorCode::Locked);
        };
        let approval = Approval {
            entry,
            group: Some(browser_group::target_group(db.vault(), group)),
            ..APPROVAL
        };
        if !matches!(request, Request::PasskeyCreate(_)) {
            return authenticator::respond(db.vault_mut(), request, &approval);
        }
        if read_only {
            return Response::Error(ErrorCode::Internal);
        }
        let response = authenticator::respond(db.vault_mut(), request, &approval);
        let Response::PasskeyCreated(created) = &response else {
            return response;
        };
        let credential = created.credential_id.clone();
        self.after_mutation();
        // the database is written before the page learns of the passkey
        self.save_now();
        let saved = self
            .db
            .as_ref()
            .is_some_and(|db| !db.file.has_unsaved_changes());
        if saved {
            return response;
        }
        self.remove_passkey_entry(&credential);
        Response::Error(ErrorCode::Internal)
    }

    /// Removes the entry made for `credential` (the save did not happen), for good.
    fn remove_passkey_entry(&mut self, credential: &[u8]) {
        let Some(db) = self.db.as_mut() else {
            return;
        };
        let vault = db.vault_mut();
        let found = vault.entries().find_map(|entry| {
            let info = entry.passkey().ok()?;
            (info.credential_id_bytes().ok()? == credential).then(|| entry.id())
        });
        if let Some(entry) = found {
            // the first delete may only move it to the recycle bin
            for _ in 0..2 {
                if vault.delete_entry(entry).is_err() {
                    break;
                }
            }
        }
        self.after_mutation();
    }
}
