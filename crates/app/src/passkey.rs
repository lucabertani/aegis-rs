//! The passkey requests of the browser (step 7.4; D122 and D124 revise D25).
//!
//! `passkey_create` and `passkey_get` (`docs/protocol.md` §5.2) are answered **at once**, with no
//! Windows Hello and no dialog: the user verification is the unlock of the database with the
//! master password, which has happened by the time a request can be served (as in 1Password and
//! Bitwarden). The user-verified flag of the authenticator data is therefore always set. Windows
//! Hello is left to the unlock screen (`hello_unlock`).
//!
//! # The way of a request
//!
//! 1. The request arrives while a database is unlocked. A database parked in the tray is opened
//!    again first, from the parked state as for every other request of the browser (step 7.6,
//!    D113/681), and then held in memory as by D96/433: the 30 s start again at every request.
//! 2. What cannot work fails with its code (`aegis_ipc::authenticator::respond`: origin, relying
//!    party, algorithms, `exclude`, no passkey), a locked database answers `locked` (the
//!    extension may send `unlock`), a read-only database cannot hold a new passkey (`internal`,
//!    as for `save_login`).
//! 3. Otherwise the passkey is made or the assertion signed. For a creation the database is
//!    **saved before the answer** (a passkey the site knows and the user does not have is the
//!    worst outcome): when the save does not happen the new entry is removed again and the
//!    answer is `internal`.
//!
//! The requests are served one after the other, so `busy` (`docs/protocol.md`) no longer arises
//! from here; the code stays in the protocol.
//!
//! Nothing of this goes to the GUI: no dialog, no state.

use aegis_ipc::ErrorCode;
use aegis_ipc::authenticator::{self, Approval};
use aegis_ipc::message::{Request, Response};

use crate::App;

impl App {
    /// A `passkey_create` or `passkey_get` arrived: makes the passkey or signs, with the database
    /// as it is now (the caller opened it again from the tray, if it was parked).
    pub(crate) fn passkey_answer(&mut self, request: &Request) -> Response {
        let read_only = self.read_only;
        let Some(db) = self.db.as_mut() else {
            return Response::Error(ErrorCode::Locked);
        };
        // D122: the unlock of the database is the verification of the user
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
