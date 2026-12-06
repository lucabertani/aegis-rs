//! The passkey messages (step 7.2): `passkey_create` and `passkey_get`, modelled on WebAuthn's
//! `navigator.credentials.create()` and `get()` but reduced to what an authenticator needs.
//!
//! Who builds what:
//!
//! - The **extension** reports the page URL as the browser gives it to the background script
//!   (never a value from the page, like every request) and the options the page passed, as bytes.
//! - The **app** derives the origin from that URL, checks it against the relying party ID, and
//!   builds `clientDataJSON` itself (it is returned in the response, because the page needs the
//!   exact bytes). So what the app signs or attests is what the app verified: a compromised
//!   background script cannot make it sign an origin other than the URL it sent, and the URL is
//!   the one the user's confirmation (step 7.4) shows.
//!
//! On the wire, binary fields are base64 as everywhere else in the protocol (the extension
//! converts from and to the base64url WebAuthn uses); COSE algorithm identifiers are negative
//! numbers, which the protocol's JSON does not have, so they travel as decimal strings
//! (`"-7"`). Unknown fields are ignored.

use crate::encoding::{base64_decode, base64_encode};
use crate::json::Value;
use crate::message::{MAX_FIELD_LEN, text, url};
use crate::{Error, ErrorCode, Result};

/// Longest relying party ID accepted, in bytes (a DNS name).
pub const MAX_RP_ID_LEN: usize = 253;
/// Longest challenge accepted, in bytes (WebAuthn sets no upper bound; providers like Google
/// embed multi-kilobyte signed payloads in the challenge).
pub const MAX_CHALLENGE_LEN: usize = 32 * 1024;
/// Longest user handle (`user.id`), in bytes (WebAuthn: 64).
pub const MAX_USER_ID_LEN: usize = 64;
/// Longest credential ID, in bytes (WebAuthn: 1023).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;
/// Most credential IDs in an `exclude` or `allow` list.
pub const MAX_CREDENTIAL_LIST_LEN: usize = 64;
/// Most algorithms in an `algorithms` list.
pub const MAX_ALGORITHMS: usize = 32;

/// The COSE algorithm of ES256, the only one the app supports (D-351 pending).
pub const ES256: i64 = -7;

/// WebAuthn's `userVerification`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserVerification {
    /// The operation fails unless the user was verified.
    Required,
    /// Verify when possible (the default, as in WebAuthn).
    #[default]
    Preferred,
    /// Do not ask for verification.
    Discouraged,
}

impl UserVerification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Preferred => "preferred",
            Self::Discouraged => "discouraged",
        }
    }

    fn from_wire(s: &str) -> Option<Self> {
        match s {
            "required" => Some(Self::Required),
            "preferred" => Some(Self::Preferred),
            "discouraged" => Some(Self::Discouraged),
            _ => None,
        }
    }
}

/// `passkey_create`: the page asks to register a credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreate {
    /// Page URL; the app derives the origin from it.
    pub url: String,
    /// `rp.id`; when absent the page's host.
    pub rp_id: Option<String>,
    /// `rp.name`, for the title of the new entry.
    pub rp_name: String,
    /// `user.id`, 1 to [`MAX_USER_ID_LEN`] bytes.
    pub user_id: Vec<u8>,
    /// `user.name`.
    pub user_name: String,
    /// The challenge, 1 to [`MAX_CHALLENGE_LEN`] bytes.
    pub challenge: Vec<u8>,
    /// The COSE algorithms the page accepts, from `pubKeyCredParams`. Empty means the WebAuthn
    /// default (ES256 and RS256).
    pub algorithms: Vec<i64>,
    /// `excludeCredentials`: credential IDs the user already has for this account.
    pub exclude: Vec<Vec<u8>>,
    /// `authenticatorSelection.userVerification`.
    pub user_verification: UserVerification,
    /// The request comes from a frame whose origin differs from the top page's: written as
    /// `"crossOrigin":true` in `clientDataJSON`.
    pub cross_origin: bool,
}

/// `passkey_get`: the page asks for an assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyGet {
    /// Page URL; the app derives the origin from it.
    pub url: String,
    /// `rpId`; when absent the page's host.
    pub rp_id: Option<String>,
    /// The challenge, 1 to [`MAX_CHALLENGE_LEN`] bytes.
    pub challenge: Vec<u8>,
    /// `allowCredentials`: acceptable credential IDs; empty means any (discoverable
    /// credentials).
    pub allow: Vec<Vec<u8>>,
    /// `userVerification`.
    pub user_verification: UserVerification,
    /// As in [`PasskeyCreate`].
    pub cross_origin: bool,
}

/// `passkey_created`: what the page needs to build the `PublicKeyCredential`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyCreated {
    /// The new credential ID (`rawId`).
    pub credential_id: Vec<u8>,
    /// The `clientDataJSON` the app built.
    pub client_data_json: Vec<u8>,
    /// The authenticator data (also inside the attestation object).
    pub authenticator_data: Vec<u8>,
    /// The attestation object (CBOR, format `none`).
    pub attestation_object: Vec<u8>,
    /// The public key as DER SubjectPublicKeyInfo (`getPublicKey()`).
    pub public_key: Vec<u8>,
    /// Its COSE algorithm (`getPublicKeyAlgorithm()`).
    pub algorithm: i64,
}

/// `passkey_asserted`: what the page needs to build the assertion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasskeyAsserted {
    /// The credential used (`rawId`).
    pub credential_id: Vec<u8>,
    /// The `clientDataJSON` the app built.
    pub client_data_json: Vec<u8>,
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// The DER ES256 signature.
    pub signature: Vec<u8>,
    /// `user.id` of the registration, when the passkey has it.
    pub user_handle: Option<Vec<u8>>,
}

// ---- reading -------------------------------------------------------------------------------

fn bytes(root: &mut Value, key: &'static str, max: usize) -> Result<Vec<u8>> {
    let s = root
        .get_mut(key)
        .and_then(Value::take_str)
        .ok_or(Error::malformed(key))?;
    decode_bytes(&s, key, max)
}

fn decode_bytes(s: &str, key: &'static str, max: usize) -> Result<Vec<u8>> {
    // the encoded form is longer than the bytes: refuse before decoding
    if s.len() > max.div_ceil(3) * 4 {
        return Err(Error::Protocol(ErrorCode::TooLarge, key));
    }
    let decoded = base64_decode(s).ok_or(Error::malformed(key))?;
    if decoded.len() > max {
        return Err(Error::Protocol(ErrorCode::TooLarge, key));
    }
    if decoded.is_empty() {
        return Err(Error::malformed(key));
    }
    Ok(decoded.to_vec())
}

fn optional_bytes(root: &mut Value, key: &'static str, max: usize) -> Result<Option<Vec<u8>>> {
    if root.get(key).is_none() {
        return Ok(None);
    }
    bytes(root, key, max).map(Some)
}

fn id_list(root: &mut Value, key: &'static str) -> Result<Vec<Vec<u8>>> {
    let Some(value) = root.get_mut(key) else {
        return Ok(Vec::new());
    };
    let items = value.as_array_mut().ok_or(Error::malformed(key))?;
    if items.len() > MAX_CREDENTIAL_LIST_LEN {
        return Err(Error::Protocol(ErrorCode::TooLarge, key));
    }
    items
        .iter_mut()
        .map(|item| {
            let s = item.take_str().ok_or(Error::malformed(key))?;
            decode_bytes(&s, key, MAX_CREDENTIAL_ID_LEN)
        })
        .collect()
}

fn rp_id(root: &mut Value) -> Result<Option<String>> {
    if root.get("rp_id").is_none() {
        return Ok(None);
    }
    let s = text(root, "rp_id", MAX_RP_ID_LEN)?;
    if s.is_empty() || s.chars().any(char::is_control) {
        return Err(Error::malformed("rp_id"));
    }
    Ok(Some(s))
}

fn user_verification(root: &Value) -> Result<UserVerification> {
    match root.get("user_verification") {
        None => Ok(UserVerification::default()),
        Some(v) => v
            .as_str()
            .and_then(UserVerification::from_wire)
            .ok_or(Error::malformed("user_verification")),
    }
}

fn cross_origin(root: &Value) -> Result<bool> {
    match root.get("cross_origin") {
        None => Ok(false),
        Some(v) => v.as_bool().ok_or(Error::malformed("cross_origin")),
    }
}

/// An algorithm identifier: a decimal integer in canonical form.
fn algorithm(s: &str) -> Option<i64> {
    let n: i64 = s.parse().ok()?;
    (n.to_string() == s).then_some(n)
}

fn algorithms(root: &mut Value) -> Result<Vec<i64>> {
    let Some(value) = root.get_mut("algorithms") else {
        return Ok(Vec::new());
    };
    let items = value.as_array_mut().ok_or(Error::malformed("algorithms"))?;
    if items.len() > MAX_ALGORITHMS {
        return Err(Error::Protocol(ErrorCode::TooLarge, "algorithms"));
    }
    items
        .iter()
        .map(|item| {
            item.as_str()
                .and_then(algorithm)
                .ok_or(Error::malformed("algorithms"))
        })
        .collect()
}

fn required_bytes(root: &mut Value, key: &'static str) -> Result<Vec<u8>> {
    bytes(root, key, MAX_FRAME_FIELD)
}

/// A response field can be as large as the frame allows.
const MAX_FRAME_FIELD: usize = 64 * 1024;

// ---- writing -------------------------------------------------------------------------------

fn b64(data: &[u8]) -> Value {
    Value::Str(base64_encode(data))
}

fn b64_list(items: &[Vec<u8>]) -> Value {
    Value::Array(items.iter().map(|item| b64(item)).collect())
}

impl PasskeyCreate {
    pub(crate) fn encode_into(&self, fields: &mut Vec<(String, Value)>) {
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        add("url", Value::str(&self.url));
        if let Some(rp_id) = &self.rp_id {
            add("rp_id", Value::str(rp_id));
        }
        add("rp_name", Value::str(&self.rp_name));
        add("user_id", b64(&self.user_id));
        add("user_name", Value::str(&self.user_name));
        add("challenge", b64(&self.challenge));
        add(
            "algorithms",
            Value::Array(
                self.algorithms
                    .iter()
                    .map(|a| Value::Str(a.to_string()))
                    .collect(),
            ),
        );
        add("exclude", b64_list(&self.exclude));
        add(
            "user_verification",
            Value::str(self.user_verification.as_str()),
        );
        add("cross_origin", Value::Bool(self.cross_origin));
    }

    pub(crate) fn decode(root: &mut Value) -> Result<Self> {
        let user_id = bytes(root, "user_id", MAX_USER_ID_LEN)?;
        let challenge = bytes(root, "challenge", MAX_CHALLENGE_LEN)?;
        Ok(Self {
            url: url(root)?,
            rp_id: rp_id(root)?,
            rp_name: text(root, "rp_name", MAX_FIELD_LEN)?,
            user_id,
            user_name: text(root, "user_name", MAX_FIELD_LEN)?,
            challenge,
            algorithms: algorithms(root)?,
            exclude: id_list(root, "exclude")?,
            user_verification: user_verification(root)?,
            cross_origin: cross_origin(root)?,
        })
    }
}

impl PasskeyGet {
    pub(crate) fn encode_into(&self, fields: &mut Vec<(String, Value)>) {
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        add("url", Value::str(&self.url));
        if let Some(rp_id) = &self.rp_id {
            add("rp_id", Value::str(rp_id));
        }
        add("challenge", b64(&self.challenge));
        add("allow", b64_list(&self.allow));
        add(
            "user_verification",
            Value::str(self.user_verification.as_str()),
        );
        add("cross_origin", Value::Bool(self.cross_origin));
    }

    pub(crate) fn decode(root: &mut Value) -> Result<Self> {
        let challenge = bytes(root, "challenge", MAX_CHALLENGE_LEN)?;
        Ok(Self {
            url: url(root)?,
            rp_id: rp_id(root)?,
            challenge,
            allow: id_list(root, "allow")?,
            user_verification: user_verification(root)?,
            cross_origin: cross_origin(root)?,
        })
    }
}

impl PasskeyCreated {
    pub(crate) fn encode_into(&self, fields: &mut Vec<(String, Value)>) {
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        add("credential_id", b64(&self.credential_id));
        add("client_data_json", b64(&self.client_data_json));
        add("authenticator_data", b64(&self.authenticator_data));
        add("attestation_object", b64(&self.attestation_object));
        add("public_key", b64(&self.public_key));
        add("algorithm", Value::Str(self.algorithm.to_string()));
    }

    pub(crate) fn decode(root: &mut Value) -> Result<Self> {
        Ok(Self {
            credential_id: bytes(root, "credential_id", MAX_CREDENTIAL_ID_LEN)?,
            client_data_json: required_bytes(root, "client_data_json")?,
            authenticator_data: required_bytes(root, "authenticator_data")?,
            attestation_object: required_bytes(root, "attestation_object")?,
            public_key: required_bytes(root, "public_key")?,
            algorithm: root
                .get("algorithm")
                .and_then(Value::as_str)
                .and_then(algorithm)
                .ok_or(Error::malformed("algorithm"))?,
        })
    }
}

impl PasskeyAsserted {
    pub(crate) fn encode_into(&self, fields: &mut Vec<(String, Value)>) {
        let mut add = |k: &str, v: Value| fields.push((k.to_owned(), v));
        add("credential_id", b64(&self.credential_id));
        add("client_data_json", b64(&self.client_data_json));
        add("authenticator_data", b64(&self.authenticator_data));
        add("signature", b64(&self.signature));
        if let Some(handle) = &self.user_handle {
            add("user_handle", b64(handle));
        }
    }

    pub(crate) fn decode(root: &mut Value) -> Result<Self> {
        Ok(Self {
            credential_id: bytes(root, "credential_id", MAX_CREDENTIAL_ID_LEN)?,
            client_data_json: required_bytes(root, "client_data_json")?,
            authenticator_data: required_bytes(root, "authenticator_data")?,
            signature: required_bytes(root, "signature")?,
            user_handle: optional_bytes(root, "user_handle", MAX_USER_ID_LEN)?,
        })
    }
}
