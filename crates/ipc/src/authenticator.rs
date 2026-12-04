//! Answers the passkey messages with the vault: the authenticator side of `passkey_create` and
//! `passkey_get` (step 7.2), on top of the WebAuthn authenticator of step 7.1
//! (`aegis_core::passkey`, `Vault::create_passkey_entry`).
//!
//! Pure in the sense that it does no I/O besides the vault in memory and the random number
//! generator: no window, no session, no file. The caller (the app, steps 5.2 and 7.4) is
//! responsible for:
//!
//! - answering `locked` when there is no unlocked vault, before calling here;
//! - **asking the user** (D25) and passing the outcome in [`Approval`]; nothing here asks, and
//!   without a user the flag `user_verified` must be `false` (the authenticator data then does
//!   not claim a verification that did not happen);
//! - **saving the vault** after a successful `passkey_create`, before the response reaches the
//!   page: the credential exists only in memory until then, and a lost write means a passkey the
//!   website knows and the user does not have.
//!
//! What is checked here, always, in this order: the page URL gives a secure origin, the relying
//! party ID fits the origin (WebAuthn: the host or a registrable suffix of it, never a public
//! suffix), the algorithms the page accepts include ES256, user verification when the page
//! requires it, then the credentials in `exclude` / `allow`.

use aegis_core::{
    passkey::{self, AuthenticatorOptions},
    urlmatch::SiteUrl,
    vault::{
        DEFAULT_PASSKEY_TAG, EntryId as VaultEntryId, GroupId as VaultGroupId, NewPasskey,
        PasskeyError, Vault,
    },
};

use crate::ErrorCode;
use crate::message::{EntryId, Request, Response};
use crate::passkey::{
    ES256, PasskeyAsserted, PasskeyCreate, PasskeyCreated, PasskeyGet, UserVerification,
};

/// What the user decided, from the caller.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Approval {
    /// The user was verified (D25: Windows Hello): sets the UV flag of the authenticator data
    /// and satisfies `userVerification: "required"`.
    pub user_verified: bool,
    /// For `passkey_get`: the entry the user picked among [`candidates`]. When `None` the first
    /// candidate in database order is used.
    pub entry: Option<EntryId>,
    /// For `passkey_create`: the group the new entry goes to (step 6.20, D137, chosen by the
    /// user in the caller's window). `None`, a group that does not exist or one in the recycle
    /// bin: the root group.
    pub group: Option<VaultGroupId>,
}

/// A passkey that can answer a `passkey_get`, for the caller's confirmation or choice dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The entry holding the passkey.
    pub entry: EntryId,
    /// The relying party ID.
    pub rp_id: String,
    /// The account's user name.
    pub username: String,
}

/// What a request resolves to once the page's origin and relying party ID are checked.
struct Site {
    origin: String,
    rp_id: String,
}

fn site(url: &str, rp_id: Option<&str>) -> Result<Site, ErrorCode> {
    let page = SiteUrl::parse(url).ok_or(ErrorCode::UrlMismatch)?;
    let origin = page.webauthn_origin().ok_or(ErrorCode::UrlMismatch)?;
    let rp_id = match rp_id {
        Some(id) => id.to_owned(),
        None => page.default_rp_id().ok_or(ErrorCode::UrlMismatch)?,
    };
    if !page.allows_rp_id(&rp_id) {
        return Err(ErrorCode::UrlMismatch);
    }
    Ok(Site { origin, rp_id })
}

/// `clientDataJSON`, as browsers write it (WebAuthn Level 3, "Client data"): the origin has
/// only characters of a host name, so nothing needs escaping.
fn client_data_json(kind: &str, challenge: &[u8], origin: &str, cross_origin: bool) -> Vec<u8> {
    format!(
        "{{\"type\":\"{kind}\",\"challenge\":\"{}\",\"origin\":\"{origin}\",\"crossOrigin\":{cross_origin}}}",
        passkey::base64url_encode(challenge)
    )
    .into_bytes()
}

fn check_verification(wanted: UserVerification, approval: &Approval) -> Result<(), ErrorCode> {
    if wanted == UserVerification::Required && !approval.user_verified {
        return Err(ErrorCode::NotAllowed);
    }
    Ok(())
}

/// An empty list means the WebAuthn default (ES256 and RS256).
fn check_algorithms(accepted: &[i64]) -> Result<(), ErrorCode> {
    if accepted.is_empty() || accepted.contains(&ES256) {
        Ok(())
    } else {
        Err(ErrorCode::NotSupported)
    }
}

fn to_vault_id(id: EntryId) -> VaultEntryId {
    VaultEntryId::from_bytes(id.0)
}

fn from_vault_id(id: VaultEntryId) -> EntryId {
    EntryId(*id.as_bytes())
}

/// The credential IDs the vault holds for `rp_id`, with their entries, in database order.
fn stored(vault: &Vault, rp_id: &str) -> Vec<(VaultEntryId, Vec<u8>)> {
    vault
        .passkey_entries(rp_id)
        .into_iter()
        .filter_map(|id| {
            let info = vault.entry(id)?.passkey().ok()?;
            Some((id, info.credential_id_bytes().ok()?))
        })
        .collect()
}

/// The relying party ID a request for `url` and `rp_id` (as the page gave it, or none) resolves
/// to, after the origin and the ID were checked: what a confirmation dialog should name.
///
/// # Errors
///
/// `url_mismatch`.
pub fn relying_party(url: &str, rp_id: Option<&str>) -> Result<String, ErrorCode> {
    site(url, rp_id).map(|site| site.rp_id)
}

/// Everything `passkey_create` checks before it makes anything: the origin and relying party ID,
/// the algorithms, the verification, and `exclude`. The caller can run it before asking the user,
/// so that nobody is asked about something that will fail.
///
/// # Errors
///
/// `url_mismatch`, `not_supported`, `not_allowed`, `excluded`.
pub fn check_create(
    vault: &Vault,
    request: &PasskeyCreate,
    approval: &Approval,
) -> Result<(), ErrorCode> {
    let site = site(&request.url, request.rp_id.as_deref())?;
    check_algorithms(&request.algorithms)?;
    check_verification(request.user_verification, approval)?;
    let have = stored(vault, &site.rp_id);
    if have.iter().any(|(_, id)| request.exclude.contains(id)) {
        return Err(ErrorCode::Excluded);
    }
    Ok(())
}

/// The passkeys that can answer `request`: those of its relying party, filtered by `allow` when
/// that is not empty, in database order.
///
/// # Errors
///
/// `url_mismatch`; `no_credentials` when there are none.
pub fn candidates(vault: &Vault, request: &PasskeyGet) -> Result<Vec<Candidate>, ErrorCode> {
    let site = site(&request.url, request.rp_id.as_deref())?;
    let found: Vec<Candidate> = stored(vault, &site.rp_id)
        .into_iter()
        .filter(|(_, id)| request.allow.is_empty() || request.allow.contains(id))
        .filter_map(|(entry, _)| {
            let info = vault.entry(entry)?.passkey().ok()?;
            Some(Candidate {
                entry: from_vault_id(entry),
                rp_id: info.relying_party,
                username: info.username,
            })
        })
        .collect();
    if found.is_empty() {
        Err(ErrorCode::NoCredentials)
    } else {
        Ok(found)
    }
}

fn authenticator_options(approval: &Approval, base: AuthenticatorOptions) -> AuthenticatorOptions {
    AuthenticatorOptions {
        user_verified: approval.user_verified,
        ..base
    }
}

/// Registers a new passkey: a key pair, a new entry in [`Approval::group`] or else the root group (title
/// "`<rp name> (Passkey)`", the page's origin as URL, as KeePassXC does), and the response for
/// the page. The vault changes: the caller saves it.
///
/// A second registration for the same account does not replace the first (WebAuthn allows an
/// authenticator to); the new passkey is a separate entry.
///
/// # Errors
///
/// Those of [`check_create`]; `malformed` for a text the file cannot hold; `internal`.
pub fn create(
    vault: &mut Vault,
    request: &PasskeyCreate,
    approval: &Approval,
) -> Result<PasskeyCreated, ErrorCode> {
    check_create(vault, request, approval)?;
    let site = site(&request.url, request.rp_id.as_deref())?;
    let registration = passkey::register(
        &site.rp_id,
        &authenticator_options(approval, AuthenticatorOptions::default()),
    )
    .map_err(|_| ErrorCode::Internal)?;
    let name = if request.rp_name.is_empty() {
        &site.rp_id
    } else {
        &request.rp_name
    };
    let group = approval
        .group
        .filter(|id| {
            vault
                .group(*id)
                .is_some_and(|group| !group.in_recycle_bin())
        })
        .unwrap_or_else(|| vault.root().id());
    vault
        .create_passkey_entry(
            group,
            &format!("{name} (Passkey)"),
            &site.origin,
            &NewPasskey {
                relying_party: &site.rp_id,
                username: &request.user_name,
                credential_id: &registration.credential_id,
                user_handle: &request.user_id,
                key: &registration.key,
            },
            DEFAULT_PASSKEY_TAG,
        )
        .map_err(|error| match error {
            PasskeyError::Edit(_) => ErrorCode::Malformed,
            _ => ErrorCode::Internal,
        })?;
    Ok(PasskeyCreated {
        public_key: registration.key.public_key_spki_der(),
        algorithm: ES256,
        client_data_json: client_data_json(
            "webauthn.create",
            &request.challenge,
            &site.origin,
            request.cross_origin,
        ),
        credential_id: registration.credential_id,
        authenticator_data: registration.authenticator_data,
        attestation_object: registration.attestation_object,
    })
}

/// Signs an assertion with the passkey [`Approval::entry`] names, or the first of
/// [`candidates`]. Does not change the vault (the signature counter is always 0, as KeePassXC).
///
/// # Errors
///
/// `url_mismatch`, `no_credentials`, `not_allowed` (verification required and not performed, or
/// the entry the user picked is not a candidate), `internal`.
pub fn get(
    vault: &Vault,
    request: &PasskeyGet,
    approval: &Approval,
) -> Result<PasskeyAsserted, ErrorCode> {
    let site = site(&request.url, request.rp_id.as_deref())?;
    let found = candidates(vault, request)?;
    check_verification(request.user_verification, approval)?;
    let chosen = match approval.entry {
        None => found.first().map(|c| c.entry),
        Some(entry) => found.iter().find(|c| c.entry == entry).map(|c| c.entry),
    }
    .ok_or(ErrorCode::NotAllowed)?;
    let view = vault
        .entry(to_vault_id(chosen))
        .ok_or(ErrorCode::Internal)?;
    let info = view.passkey().map_err(|_| ErrorCode::Internal)?;
    let key = view.passkey_key().map_err(|_| ErrorCode::Internal)?;
    let client_data = client_data_json(
        "webauthn.get",
        &request.challenge,
        &site.origin,
        request.cross_origin,
    );
    let assertion = passkey::assert(
        &key,
        &site.rp_id,
        &passkey::client_data_hash(&client_data),
        &authenticator_options(approval, info.assertion_options()),
    )
    .map_err(|_| ErrorCode::Internal)?;
    Ok(PasskeyAsserted {
        credential_id: info
            .credential_id_bytes()
            .map_err(|_| ErrorCode::Internal)?,
        client_data_json: client_data,
        authenticator_data: assertion.authenticator_data,
        signature: assertion.signature,
        user_handle: info
            .user_handle
            .and_then(|handle| passkey::base64url_decode(&handle).ok())
            .filter(|handle| !handle.is_empty()),
    })
}

/// The response to a passkey request, ready for `ServerSession::respond`. Any other request
/// gets `unknown_type`: this function only answers the two passkey messages.
pub fn respond(vault: &mut Vault, request: &Request, approval: &Approval) -> Response {
    match request {
        Request::PasskeyCreate(request) => match create(vault, request, approval) {
            Ok(created) => Response::PasskeyCreated(Box::new(created)),
            Err(code) => Response::Error(code),
        },
        Request::PasskeyGet(request) => match get(vault, request, approval) {
            Ok(asserted) => Response::PasskeyAsserted(Box::new(asserted)),
            Err(code) => Response::Error(code),
        },
        _ => Response::Error(ErrorCode::UnknownType),
    }
}
