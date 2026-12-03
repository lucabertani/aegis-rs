//! Confirmation of the passkey requests of the browser (step 7.4; D25, D94/402-403).
//!
//! `passkey_create` and `passkey_get` (`docs/protocol.md` §5.2) are answered only after the user
//! was verified by the system (Windows Hello, through [`UserVerifier`](aegis_platform::UserVerifier)):
//! at **every** creation and **every** use, whatever the settings of the unlock (`hello_unlock`
//! only governs the unlock screen). The logic is here; the prompt itself is the platform's, so
//! the tests drive it with a fake verifier.
//!
//! # The way of a request
//!
//! 1. The request arrives while a database is unlocked. A database parked in the tray is opened
//!    again first, from the parked state as for every other request of the browser (step 7.6,
//!    D113/681), and then held in memory as by D96/433 (see below). Before anything is asked, what would fail
//!    anyway fails (`aegis_ipc::authenticator::check_create` / `candidates`: origin, relying
//!    party, algorithms, `exclude`, no passkey): nobody is asked about something that cannot
//!    work.
//! 2. The app asks Windows Hello, naming the site and the account in the prompt, and keeps the
//!    request (no secret: the challenge and the account's names) until the answer. The prompt is
//!    attached to no window of Aegis (the browser is in front, Aegis may be in the tray).
//! 3. The answer arrives as [`Event::SystemVerification`](crate::Event) with the token. Only
//!    `Verified` goes on: the database is checked once more, the passkey is made or the
//!    assertion signed, with the verification flag of the authenticator data set. For a creation
//!    the database is **saved before the answer** (a passkey the site knows and the user does not
//!    have is the worst outcome): when the save does not happen the new entry is removed again
//!    and the answer is `internal`.
//!
//! # In the tray (step 7.6, D113/681)
//!
//! A request that finds the database parked opens it again, as `get_logins` does (no key
//! derivation, the same protected key and bytes), and the model is held for 30 s
//! ([`BROWSER_HOLD_MS`](crate::park::BROWSER_HOLD_MS)); a request while the model is held
//! restarts the 30 s, as every request that uses the database. While Windows Hello is being
//! asked the database is never parked (the prompt may take minutes); when the answer arrives,
//! whatever it is, the 30 s start again, and then the next tick parks again, wiping the model
//! as every park does.
//!
//! # Refusals (all `not_allowed`: the page cannot tell them apart, WebAuthn's rule)
//!
//! Cancelled or failed prompt; Windows Hello not available or not set up (question 680). A
//! locked database answers `locked` (the
//! extension may send `unlock`), another request while one waits answers `busy`, a read-only
//! database cannot hold a new passkey (`internal`, as for `save_login`). When the connection
//! of the request closed before the answer, nothing is made.
//!
//! Nothing of this goes to the GUI: no dialog, no state.

use aegis_ipc::ErrorCode;
use aegis_ipc::authenticator::{self, Approval};
use aegis_ipc::message::{Request, Response};
use aegis_platform::browser::ConnectionId;
use aegis_platform::{Verification, VerificationOutcome, VerifyToken};

use crate::App;
use crate::browser::Bridge;
use crate::text::{BrowserMsg, Msg};

/// The longest piece of a site's text shown in the prompt (a site chooses its name and the
/// account's, so the prompt shows a short, clean version).
const SHOWN_MAX: usize = 60;

/// A passkey request waiting for Windows Hello.
pub(crate) struct PendingPasskey {
    token: VerifyToken,
    pub(crate) connection: ConnectionId,
    request_id: u64,
    request: Request,
    /// The request found the model parked or held (D96/433): the 30 s start again at the answer.
    held: bool,
}

/// Text of a site for the prompt: no control characters, at most [`SHOWN_MAX`] characters.
fn shown(text: &str) -> String {
    let clean: String = text.chars().filter(|c| !c.is_control()).collect();
    let clean = clean.trim();
    if clean.chars().count() > SHOWN_MAX {
        let mut cut: String = clean.chars().take(SHOWN_MAX).collect();
        cut.push('\u{2026}');
        cut
    } else {
        clean.to_owned()
    }
}

impl App {
    /// A `passkey_create` or `passkey_get` arrived: asks Windows Hello, or answers at once with
    /// the reason it cannot.
    pub(crate) fn passkey_request(
        &mut self,
        bridge: &mut Bridge,
        id: ConnectionId,
        request_id: u64,
        request: Request,
    ) {
        if let Err(code) = self.passkey_ask(bridge, id, request_id, request) {
            self.browser_respond(bridge, id, request_id, Response::Error(code));
        }
    }

    fn passkey_ask(
        &mut self,
        bridge: &mut Bridge,
        id: ConnectionId,
        request_id: u64,
        request: Request,
    ) -> Result<(), ErrorCode> {
        if bridge.passkey.is_some() {
            return Err(ErrorCode::Busy);
        }
        // step 7.6 (D113/681): opened again from the tray and held, as for the other requests
        let held = self.browser_wake();
        let Some(db) = self.db.as_ref() else {
            return Err(ErrorCode::Locked);
        };
        // checked as if the user were verified: what only the verification could change is
        // not a reason to fail before asking
        let approval = Approval {
            user_verified: true,
            entry: None,
        };
        let prompt = match &request {
            Request::PasskeyCreate(create) => {
                if self.read_only {
                    return Err(ErrorCode::Internal);
                }
                authenticator::check_create(db.vault(), create, &approval)?;
                BrowserMsg::PasskeyCreatePrompt {
                    site: shown(&authenticator::relying_party(
                        &create.url,
                        create.rp_id.as_deref(),
                    )?),
                    user: shown(&create.user_name),
                }
            }
            Request::PasskeyGet(get) => {
                let found = authenticator::candidates(db.vault(), get)?;
                let first = found.first().ok_or(ErrorCode::NoCredentials)?;
                BrowserMsg::PasskeyUsePrompt {
                    site: shown(&first.rp_id),
                    user: shown(&first.username),
                }
            }
            _ => return Err(ErrorCode::UnknownType),
        };
        // question 680: without Windows Hello nothing confirms the use, so nothing is done
        if !self.services.verifier.availability().is_available() {
            return Err(ErrorCode::NotAllowed);
        }
        let token = self.token();
        let message = self.texts.msg(&Msg::Browser(prompt));
        self.services
            .verifier
            .request(token, &message, None)
            .map_err(|_| ErrorCode::Busy)?;
        bridge.passkey = Some(PendingPasskey {
            token,
            connection: id,
            request_id,
            request,
            held,
        });
        Ok(())
    }

    /// Windows Hello answered: true when the answer was for a passkey request (and is handled).
    pub(crate) fn passkey_verification(&mut self, answer: &Verification) -> bool {
        let Some(mut bridge) = self.browser.take() else {
            return false;
        };
        let pending = bridge
            .passkey
            .take_if(|pending| pending.token == answer.token);
        let mine = pending.is_some();
        if let Some(pending) = pending {
            // nobody waits any more: nothing is made
            if bridge.connections.contains_key(&pending.connection) {
                let response = if answer.outcome == VerificationOutcome::Verified {
                    self.passkey_perform(&pending.request)
                } else {
                    Response::Error(ErrorCode::NotAllowed)
                };
                self.browser_respond(
                    &mut bridge,
                    pending.connection,
                    pending.request_id,
                    response,
                );
            }
            if pending.held && self.db.is_some() {
                // the 30 s of D96/433 count from the answer (step 7.6)
                let now = self.services.clock.monotonic_ms();
                self.park_hold_until = Some(now + crate::park::BROWSER_HOLD_MS);
            }
        }
        self.browser = Some(bridge);
        mine
    }

    /// The user was verified: makes the passkey or signs, with the database as it is now.
    fn passkey_perform(&mut self, request: &Request) -> Response {
        if self.parked.is_some() {
            return Response::Error(ErrorCode::NotAllowed);
        }
        let read_only = self.read_only;
        let Some(db) = self.db.as_mut() else {
            return Response::Error(ErrorCode::Locked);
        };
        let approval = Approval {
            user_verified: true,
            entry: None,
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
