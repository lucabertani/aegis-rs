//! WebAuthn authenticator for passkeys: the cryptography and the byte formats, nothing else.
//!
//! What this module does, from the W3C Web Authentication Level 3 recommendation (sections
//! "Authenticator Data", "Attested Credential Data", "None Attestation Statement Format",
//! "Signature Formats") and RFC 9053 / RFC 8152 for the COSE key:
//!
//! - **Keys**: ES256 only (ECDSA on P-256 with SHA-256, COSE algorithm -7), the algorithm every
//!   relying party accepts. A key is a [`PasskeyKey`]; its scalar is wiped when it is dropped.
//! - **Registration** ([`register`], [`register_with`]): a new key pair and a random credential
//!   ID of [`CREDENTIAL_ID_LEN`] bytes, the authenticator data with the attested credential data
//!   (AAGUID, credential ID, COSE public key) and the attestation object in the "none"
//!   attestation format (no attestation signature).
//! - **Assertion** ([`assert`]): the authenticator data without attested credential data and
//!   the ES256 signature over `authenticatorData || SHA-256(clientDataJSON)`, DER encoded as
//!   WebAuthn requires.
//! - **Storage formats** shared with KeePassXC 2.8.0 (see `vault/passkey.rs` for the entry
//!   fields): the private key as PKCS#8 (RFC 5208, with the RFC 5915 `ECPrivateKey` inside) in
//!   PEM armour ([`PasskeyKey::to_pkcs8_pem`], [`PasskeyKey::from_pkcs8_pem`]); credential IDs
//!   and user handles as base64url without padding ([`base64url_encode`], [`base64url_decode`]).
//!
//! Nothing here touches the operating system beyond the random number generator (`getrandom`,
//! as the rest of the core), and nothing knows about entries, browsers or the user: the client
//! (the browser extension) builds and hashes `clientDataJSON`, the application checks the origin
//! against the relying party ID, asks the user to confirm and stores the result.
//!
//! The signature counter: every function takes the value to write. KeePassXC writes 0 on every
//! registration and assertion and stores no counter in the entry; the WebAuthn recommendation
//! allows an authenticator to always send 0 (relying parties then skip the counter check).

use std::fmt;

use base64::Engine as _;
use p256::{
    SecretKey,
    ecdsa::{Signature, SigningKey, signature::Signer},
    pkcs8::DecodePrivateKey,
};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::secure;

/// The COSE algorithm identifier of ES256 (ECDSA with SHA-256 on P-256).
pub const ES256: i64 = -7;

/// Length of the credential IDs this authenticator creates, as KeePassXC does.
pub const CREDENTIAL_ID_LEN: usize = 32;

/// The longest credential ID the authenticator data can carry (WebAuthn: at most 1023 bytes).
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// The AAGUID written in the attested credential data: all zeros, the value of an authenticator
/// that does not tell its model (allowed with the "none" attestation).
pub const AAGUID: [u8; 16] = [0; 16];

/// Bits of the flags byte of the authenticator data.
pub mod flags {
    /// User present.
    pub const UP: u8 = 0x01;
    /// User verified.
    pub const UV: u8 = 0x04;
    /// Backup eligible: the credential can be synchronised (it lives in a database file).
    pub const BE: u8 = 0x08;
    /// Backup state: the credential is backed up.
    pub const BS: u8 = 0x10;
    /// Attested credential data included (registration only).
    pub const AT: u8 = 0x40;
    /// Extension data included.
    pub const ED: u8 = 0x80;
}

/// The DER of a PKCS#8 P-256 private key (RFC 5208 `PrivateKeyInfo` with the RFC 5915
/// `ECPrivateKey` inside, the layout KeePassXC's library writes and the one of RFC 5915's own
/// example) up to the scalar:
/// `SEQUENCE(135) { INTEGER 0, SEQUENCE { OID id-ecPublicKey, OID prime256v1 },
/// OCTET STRING(109) { SEQUENCE(107) { INTEGER 1, OCTET STRING(32) ...`
const PKCS8_PREFIX: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
/// After the scalar: `[1] { BIT STRING(66) { 0 unused bits, ...` then the uncompressed point.
const PKCS8_MIDDLE: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];
/// The DER of a P-256 SubjectPublicKeyInfo (RFC 5480) up to the uncompressed point:
/// `SEQUENCE(89) { SEQUENCE { OID id-ecPublicKey, OID prime256v1 }, BIT STRING(66) { 0 unused bits`
const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The PEM armour of a PKCS#8 private key (RFC 7468).
const PEM_BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
const PEM_END: &str = "-----END PRIVATE KEY-----";
/// Characters of base64 per PEM line (RFC 7468).
const PEM_LINE: usize = 64;

/// base64url without padding for writing; reading accepts padding too.
const B64URL: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    base64::engine::general_purpose::NO_PAD
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);
/// Standard base64 with padding for the PEM body; reading accepts it without padding too.
const B64STD: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    base64::engine::general_purpose::PAD
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

/// Why a passkey operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The system random number generator failed.
    Random,
    /// The bytes are not a valid P-256 private key (zero, or not below the group order).
    InvalidKey,
    /// The text is not a PEM "PRIVATE KEY" block holding a PKCS#8 P-256 key.
    InvalidPem,
    /// The text is not base64url.
    InvalidBase64,
    /// A credential ID that is empty or longer than [`MAX_CREDENTIAL_ID_LEN`].
    InvalidCredentialId,
    /// A relying party ID that is empty.
    InvalidRpId,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the random number generator failed",
            Self::InvalidKey => "not a valid P-256 private key",
            Self::InvalidPem => "not a PKCS#8 P-256 private key in PEM form",
            Self::InvalidBase64 => "not base64url text",
            Self::InvalidCredentialId => "credential ID empty or longer than 1023 bytes",
            Self::InvalidRpId => "empty relying party ID",
        })
    }
}

impl std::error::Error for Error {}

/// The private key of a passkey (ES256). The scalar is wiped when the value is dropped; `Debug`
/// never shows it.
///
/// The signing key lives on the heap, in one place: a move of a `PasskeyKey` (out of a `Result`,
/// into a [`Registration`], ...) copies only the pointer. Kept by value, every move left a bitwise
/// copy of the whole `SigningKey` (the scalar as `p256` limbs, then the public point) in the
/// frame it was moved out of, which its drop never wipes (step 1.15, `tests/hygiene.rs`: 1 such
/// copy after `lock()` in a release build, 7 in a debug build; none with the box). Building the
/// key, exporting it and signing also run in [`secure::scrubbed`], for the temporaries of
/// `p256`/`ecdsa` (the scalar being parsed and moved into the box, the nonce, its inverse and the
/// RFC 6979 state, which `ecdsa` does not wipe). Defensive: with the box alone the test found
/// none of them either.
pub struct PasskeyKey(Box<SigningKey>);

impl PasskeyKey {
    /// A new random key.
    ///
    /// # Errors
    ///
    /// [`Error::Random`] when the system random number generator fails.
    pub fn generate() -> Result<Self, Error> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        // a random 256-bit value is a valid scalar except with probability about 2^-32
        for _ in 0..16 {
            getrandom::fill(bytes.as_mut_slice()).map_err(|_| Error::Random)?;
            if let Ok(key) = Self::from_scalar(&bytes) {
                return Ok(key);
            }
        }
        Err(Error::Random)
    }

    /// The key with this scalar (32 bytes, big endian), for fixed test vectors and imports.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for zero or a value not below the group order.
    pub fn from_scalar(bytes: &[u8; 32]) -> Result<Self, Error> {
        secure::scrubbed(|| {
            let secret = SecretKey::from_slice(bytes).map_err(|_| Error::InvalidKey)?;
            Ok(Self(Box::new(SigningKey::from(&secret))))
        })
    }

    /// Reads a PKCS#8 DER private key (P-256, with or without the public key inside).
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPem`] when the bytes are not such a key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, Error> {
        secure::scrubbed(|| {
            let secret = SecretKey::from_pkcs8_der(der).map_err(|_| Error::InvalidPem)?;
            Ok(Self(Box::new(SigningKey::from(&secret))))
        })
    }

    /// Reads the PEM text KeePassXC stores (`-----BEGIN PRIVATE KEY-----`, PKCS#8 inside).
    /// Lenient in the layout: any line length, `\n` or `\r\n`, the lines run together, white
    /// space around the block, the padding of the base64 present or not.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPem`].
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, Error> {
        let body = pem
            .trim()
            .strip_prefix(PEM_BEGIN)
            .and_then(|rest| rest.strip_suffix(PEM_END))
            .ok_or(Error::InvalidPem)?;
        let mut compact = Zeroizing::new(Vec::with_capacity(body.len()));
        compact.extend(body.bytes().filter(|b| !b.is_ascii_whitespace()));
        let mut der = Zeroizing::new(vec![0u8; compact.len() / 4 * 3 + 3]);
        let len = B64STD
            .decode_slice(compact.as_slice(), der.as_mut_slice())
            .map_err(|_| Error::InvalidPem)?;
        Self::from_pkcs8_der(der.get(..len).ok_or(Error::InvalidPem)?)
    }

    /// The key as PKCS#8 DER (138 bytes: the algorithm identifier with the P-256 OID, then the
    /// `ECPrivateKey` with the scalar and the public key), in a buffer wiped when dropped.
    pub fn to_pkcs8_der(&self) -> Zeroizing<Vec<u8>> {
        let point = self.public_key_sec1();
        let mut out = Zeroizing::new(Vec::with_capacity(
            PKCS8_PREFIX.len() + 32 + PKCS8_MIDDLE.len() + point.len(),
        ));
        out.extend_from_slice(&PKCS8_PREFIX);
        // `to_bytes` returns the scalar by value: its copies stay in the scrubbed frames
        secure::scrubbed(|| {
            let scalar = Zeroizing::new(self.0.to_bytes());
            out.extend_from_slice(scalar.as_slice());
        });
        out.extend_from_slice(&PKCS8_MIDDLE);
        out.extend_from_slice(&point);
        out
    }

    /// The key as KeePassXC writes it: PKCS#8 DER in PEM armour, lines of 64 characters ended by
    /// `\n`, a final `\n`. The text is in a buffer wiped when dropped.
    pub fn to_pkcs8_pem(&self) -> Zeroizing<String> {
        let der = self.to_pkcs8_der();
        let mut b64 = Zeroizing::new(vec![0u8; der.len().div_ceil(3) * 4]);
        let written = B64STD
            .encode_slice(der.as_slice(), b64.as_mut_slice())
            .unwrap_or(0);
        let body = b64.get(..written).unwrap_or_default();
        let lines = body.len().div_ceil(PEM_LINE);
        let mut pem =
            String::with_capacity(PEM_BEGIN.len() + PEM_END.len() + body.len() + lines + 2);
        pem.push_str(PEM_BEGIN);
        pem.push('\n');
        for line in body.chunks(PEM_LINE) {
            // base64 output is ASCII
            pem.extend(line.iter().map(|&byte| char::from(byte)));
            pem.push('\n');
        }
        pem.push_str(PEM_END);
        pem.push('\n');
        Zeroizing::new(pem)
    }

    /// The public key as an uncompressed SEC1 point: `0x04 || x || y`.
    pub fn public_key_sec1(&self) -> [u8; 65] {
        let point = self.0.verifying_key().to_sec1_point(false);
        let mut out = [0u8; 65];
        if point.as_bytes().len() == out.len() {
            out.copy_from_slice(point.as_bytes());
        }
        out
    }

    /// The public key as a COSE_Key (CBOR map, keys in the canonical CTAP2 order): kty 2 (EC2),
    /// alg -7 (ES256), crv 1 (P-256), x, y. 77 bytes.
    pub fn public_key_cose(&self) -> Vec<u8> {
        let point = self.public_key_sec1();
        let (x, y) = point[1..].split_at(32);
        let mut out = Vec::with_capacity(77);
        // map of 5 pairs: 1 => 2, 3 => -7, -1 => 1, -2 => bstr(32), -3 => bstr(32)
        out.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
        out.extend_from_slice(x);
        out.extend_from_slice(&[0x22, 0x58, 0x20]);
        out.extend_from_slice(y);
        out
    }

    /// The public key as a DER SubjectPublicKeyInfo (what
    /// `AuthenticatorAttestationResponse.getPublicKey()` returns in a browser). 91 bytes.
    pub fn public_key_spki_der(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SPKI_PREFIX.len() + 65);
        out.extend_from_slice(&SPKI_PREFIX);
        out.extend_from_slice(&self.public_key_sec1());
        out
    }

    /// The ES256 signature of `message` (SHA-256, then ECDSA with the deterministic nonce of
    /// RFC 6979), DER encoded (`SEQUENCE { r INTEGER, s INTEGER }`) as WebAuthn wants it.
    pub fn sign_der(&self, message: &[u8]) -> Vec<u8> {
        // `ecdsa` keeps the nonce, its inverse and the HMAC-DRBG state in locals it does not wipe
        secure::scrubbed(|| {
            let signature: Signature = self.0.sign(message);
            signature.to_der().as_bytes().to_vec()
        })
    }
}

impl fmt::Debug for PasskeyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PasskeyKey(<redacted>)")
    }
}

/// What the authenticator data says besides the relying party.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatorOptions {
    /// The user was verified (Windows Hello, decision D25): sets UV. UP is always set.
    pub user_verified: bool,
    /// Sets BE: the credential can be backed up. KeePassXC sets it (the default here).
    pub backup_eligible: bool,
    /// Sets BS: the credential is backed up. KeePassXC sets it (the default here).
    pub backup_state: bool,
    /// The signature counter to write; KeePassXC always writes 0 (the default here).
    pub sign_count: u32,
    /// Authenticator extension outputs, already CBOR encoded (a map); `None` for none. When
    /// present they are appended and ED is set.
    pub extensions: Option<Vec<u8>>,
}

impl Default for AuthenticatorOptions {
    fn default() -> Self {
        Self {
            user_verified: true,
            backup_eligible: true,
            backup_state: true,
            sign_count: 0,
            extensions: None,
        }
    }
}

impl AuthenticatorOptions {
    /// The flags byte, without AT.
    pub fn flags(&self) -> u8 {
        let mut bits = flags::UP;
        if self.user_verified {
            bits |= flags::UV;
        }
        if self.backup_eligible {
            bits |= flags::BE;
        }
        if self.backup_state {
            bits |= flags::BS;
        }
        if self.extensions.is_some() {
            bits |= flags::ED;
        }
        bits
    }
}

/// The result of a registration (`navigator.credentials.create`).
#[derive(Debug)]
pub struct Registration {
    /// The new private key, to store.
    pub key: PasskeyKey,
    /// The new credential ID.
    pub credential_id: Vec<u8>,
    /// The authenticator data with the attested credential data (the bytes inside
    /// [`attestation_object`](Self::attestation_object)).
    pub authenticator_data: Vec<u8>,
    /// The attestation object: CBOR map `{"fmt": "none", "attStmt": {}, "authData": ...}`.
    pub attestation_object: Vec<u8>,
}

/// The result of an assertion (`navigator.credentials.get`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assertion {
    /// The authenticator data (no attested credential data).
    pub authenticator_data: Vec<u8>,
    /// The DER ES256 signature over `authenticator_data || client_data_hash`.
    pub signature: Vec<u8>,
}

/// SHA-256 of the relying party ID (its UTF-8 bytes), the first 32 bytes of the authenticator
/// data.
pub fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

/// SHA-256 of the `clientDataJSON` bytes, the second part of what an assertion signs.
pub fn client_data_hash(client_data_json: &[u8]) -> [u8; 32] {
    Sha256::digest(client_data_json).into()
}

/// The authenticator data: rpIdHash (32) | flags (1) | signCount (4, big endian) | when
/// `attested` is given, the attested credential data (AAGUID (16) | credential ID length (2, big
/// endian) | credential ID | COSE public key) and the AT flag | extensions.
fn authenticator_data(
    rp_id: &str,
    options: &AuthenticatorOptions,
    attested: Option<(&[u8], &[u8])>,
) -> Vec<u8> {
    let extra = attested.map_or(0, |(id, key)| 18 + id.len() + key.len());
    let mut out = Vec::with_capacity(37 + extra);
    out.extend_from_slice(&rp_id_hash(rp_id));
    let mut bits = options.flags();
    if attested.is_some() {
        bits |= flags::AT;
    }
    out.push(bits);
    out.extend_from_slice(&options.sign_count.to_be_bytes());
    if let Some((credential_id, cose_key)) = attested {
        out.extend_from_slice(&AAGUID);
        // checked by the caller: at most 1023
        let len = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(credential_id);
        out.extend_from_slice(cose_key);
    }
    if let Some(extensions) = &options.extensions {
        out.extend_from_slice(extensions);
    }
    out
}

/// Appends the CBOR head of a byte string of `len` bytes (major type 2).
fn cbor_bytes_head(out: &mut Vec<u8>, len: usize) {
    if let Ok(small) = u8::try_from(len) {
        if small < 24 {
            out.push(0x40 | small);
        } else {
            out.extend_from_slice(&[0x58, small]);
        }
    } else if let Ok(medium) = u16::try_from(len) {
        out.push(0x59);
        out.extend_from_slice(&medium.to_be_bytes());
    } else {
        out.push(0x5a);
        out.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes());
    }
}

/// The "none" attestation object around `auth_data` (keys in the canonical CTAP2 order, which is
/// also the order KeePassXC writes).
fn attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(auth_data.len() + 32);
    // map of 3 pairs
    out.push(0xa3);
    // "fmt" => "none"
    out.extend_from_slice(b"\x63fmt\x64none");
    // "attStmt" => {}
    out.extend_from_slice(b"\x67attStmt\xa0");
    // "authData" => bstr
    out.extend_from_slice(b"\x68authData");
    cbor_bytes_head(&mut out, auth_data.len());
    out.extend_from_slice(auth_data);
    out
}

fn check_rp_id(rp_id: &str) -> Result<(), Error> {
    if rp_id.is_empty() {
        Err(Error::InvalidRpId)
    } else {
        Ok(())
    }
}

/// Registers a new credential for `rp_id`: a new key and a random credential ID of
/// [`CREDENTIAL_ID_LEN`] bytes.
///
/// # Errors
///
/// [`Error::Random`]; [`Error::InvalidRpId`].
pub fn register(rp_id: &str, options: &AuthenticatorOptions) -> Result<Registration, Error> {
    check_rp_id(rp_id)?;
    let key = PasskeyKey::generate()?;
    let mut credential_id = vec![0u8; CREDENTIAL_ID_LEN];
    getrandom::fill(&mut credential_id).map_err(|_| Error::Random)?;
    register_with(rp_id, key, credential_id, options)
}

/// [`register`] with the key and the credential ID given (fixed test vectors, imports).
///
/// # Errors
///
/// [`Error::InvalidRpId`]; [`Error::InvalidCredentialId`] for an empty credential ID or one
/// longer than [`MAX_CREDENTIAL_ID_LEN`].
pub fn register_with(
    rp_id: &str,
    key: PasskeyKey,
    credential_id: Vec<u8>,
    options: &AuthenticatorOptions,
) -> Result<Registration, Error> {
    check_rp_id(rp_id)?;
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(Error::InvalidCredentialId);
    }
    let cose = key.public_key_cose();
    let authenticator_data = authenticator_data(rp_id, options, Some((&credential_id, &cose)));
    let attestation_object = attestation_object(&authenticator_data);
    Ok(Registration {
        key,
        credential_id,
        authenticator_data,
        attestation_object,
    })
}

/// Signs an assertion for `rp_id` with `key`: the authenticator data and the signature over it
/// followed by `client_data_hash` (see [`client_data_hash`]).
///
/// # Errors
///
/// [`Error::InvalidRpId`].
pub fn assert(
    key: &PasskeyKey,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    options: &AuthenticatorOptions,
) -> Result<Assertion, Error> {
    check_rp_id(rp_id)?;
    let authenticator_data = authenticator_data(rp_id, options, None);
    let mut signed = Vec::with_capacity(authenticator_data.len() + 32);
    signed.extend_from_slice(&authenticator_data);
    signed.extend_from_slice(client_data_hash);
    let signature = key.sign_der(&signed);
    signed.zeroize();
    Ok(Assertion {
        authenticator_data,
        signature,
    })
}

/// base64url without padding, as KeePassXC stores credential IDs and user handles.
pub fn base64url_encode(bytes: &[u8]) -> String {
    B64URL.encode(bytes)
}

/// Reads base64url, with or without padding (white space around it ignored).
///
/// # Errors
///
/// [`Error::InvalidBase64`].
pub fn base64url_decode(text: &str) -> Result<Vec<u8>, Error> {
    B64URL.decode(text.trim()).map_err(|_| Error::InvalidBase64)
}

#[cfg(test)]
#[path = "passkey_tests.rs"]
pub(crate) mod tests;
