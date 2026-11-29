//! Session cryptography, built only from primitives that the browser's WebCrypto also offers
//! (`AES-CTR`, `HMAC` with SHA-256, `HKDF` with SHA-256), so the extension does it natively.
//!
//! - **Pairing key**: 32 random bytes made by the extension, sent once in the `associate`
//!   envelope and kept by both sides after the user approves the browser in the app (D24).
//! - **Session keys**: HKDF-SHA-256 of the pairing key, salted with a hash of the transcript
//!   (protocol version, both 32-byte nonces, pairing id). Five 32-byte keys: encryption and MAC
//!   for each direction, and one for the two handshake proofs.
//! - **Sealing**: AES-256-CTR, then HMAC-SHA-256 over the sequence number and the ciphertext
//!   (encrypt-then-MAC). The counter block is the 64-bit big-endian sequence number followed by a
//!   64-bit block counter starting at zero, which is WebCrypto's `AES-CTR` with `length: 64`.
//!   A key never sees the same sequence number twice, so a counter block is never reused.

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::encoding::{hex_decode_array, hex_encode};
use crate::{Error, ErrorCode, Result};

/// Length of a key, in bytes.
pub const KEY_LEN: usize = 32;
/// Length of a handshake nonce, in bytes.
pub const NONCE_LEN: usize = 32;
/// Length of an authentication tag (and of a handshake proof), in bytes.
pub const TAG_LEN: usize = 32;
/// Length of a pairing id, in bytes.
pub const PAIRING_ID_LEN: usize = 16;

type HmacSha256 = Hmac<Sha256>;

/// A handshake nonce.
pub type Nonce = [u8; NONCE_LEN];

/// Fills `buf` from the operating system's generator.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}

/// A fresh random nonce.
pub fn random_nonce() -> Result<Nonce> {
    let mut nonce = [0u8; NONCE_LEN];
    random_bytes(&mut nonce)?;
    Ok(nonce)
}

/// The long-term secret shared by the app and one browser. Wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct PairingKey(Zeroizing<[u8; KEY_LEN]>);

impl PairingKey {
    /// A new random key (what the extension does with `crypto.getRandomValues`).
    pub fn generate() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        random_bytes(&mut key[..])?;
        Ok(Self(key))
    }

    /// Wraps existing key bytes (read back from storage).
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The key bytes, for storage.
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for PairingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairingKey(..)")
    }
}

/// Identifies a pairing; chosen by the app when the user approves the browser. Not secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PairingId(pub [u8; PAIRING_ID_LEN]);

impl PairingId {
    /// A new random id.
    pub fn generate() -> Result<Self> {
        let mut id = [0u8; PAIRING_ID_LEN];
        random_bytes(&mut id)?;
        Ok(Self(id))
    }

    /// The wire form: 32 lowercase hex digits.
    pub fn to_hex(&self) -> String {
        hex_encode(&self.0)
    }

    /// Reads the wire form.
    pub fn from_hex(text: &str) -> Option<Self> {
        hex_decode_array(text).map(Self)
    }
}

/// HKDF-SHA-256 (RFC 5869): fills `okm` (at most 255 * 32 bytes) from `ikm`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], okm: &mut [u8]) {
    assert!(okm.len() <= 255 * 32, "HKDF output too long");
    let prk = Zeroizing::new(hmac_sha256(salt, &[ikm]));
    let mut previous = Zeroizing::new([0u8; 32]);
    for (i, chunk) in okm.chunks_mut(32).enumerate() {
        let counter = [i as u8 + 1];
        let prev: &[u8] = if i == 0 { &[] } else { &previous[..] };
        *previous = hmac_sha256(&prk[..], &[prev, info, &counter]);
        chunk.copy_from_slice(&previous[..chunk.len()]);
    }
}

/// HMAC-SHA-256 of the concatenation of `parts`.
pub fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    // HMAC accepts keys of any length, so this cannot fail.
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        unreachable!("HMAC takes keys of any length")
    };
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn hmac_verify(key: &[u8], parts: &[&[u8]], tag: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return false;
    };
    for part in parts {
        mac.update(part);
    }
    // Constant-time comparison.
    mac.verify_slice(tag).is_ok()
}

/// Whether two secrets (a password typed in a page and the saved one, `check_password`) are equal,
/// in time that does not depend on where they differ. Both are reduced to an HMAC-SHA-256 under a
/// fixed key and the two tags are compared in constant time, so secrets of different lengths are
/// compared the same way (only the hashing time follows the lengths, as for any input).
pub fn secrets_equal(a: &[u8], b: &[u8]) -> bool {
    let tag = Zeroizing::new(hmac_sha256(SECRET_COMPARE_KEY, &[a]));
    hmac_verify(SECRET_COMPARE_KEY, &[b], &tag[..])
}

const SECRET_COMPARE_KEY: &[u8] = b"aegis-ipc secret comparison";

/// AES-256 in counter mode, in place. `counter` is the first counter block; its last 8 bytes
/// are incremented as a big-endian integer (WebCrypto's `AES-CTR` with `length: 64`).
pub fn aes256_ctr(key: &[u8; KEY_LEN], counter: [u8; 16], data: &mut [u8]) {
    let cipher = Aes256::new(key.into());
    let prefix: [u8; 8] = counter[..8].try_into().unwrap_or([0; 8]);
    let mut low = u64::from_be_bytes(counter[8..].try_into().unwrap_or([0; 8]));
    let mut block = aes::Block::default();
    for chunk in data.chunks_mut(16) {
        block[..8].copy_from_slice(&prefix);
        block[8..].copy_from_slice(&low.to_be_bytes());
        cipher.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(block.iter()) {
            *d ^= k;
        }
        low = low.wrapping_add(1);
    }
    block.zeroize();
}

/// Which way a sealed message travels; each direction has its own keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the extension to the app.
    ClientToServer,
    /// From the app to the extension.
    ServerToClient,
}

/// SHA-256 of the handshake transcript, the HKDF salt.
pub fn transcript_hash(
    version: u32,
    client_nonce: &Nonce,
    server_nonce: &Nonce,
    id: &PairingId,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"aegis-ipc transcript");
    h.update(version.to_be_bytes());
    h.update(client_nonce);
    h.update(server_nonce);
    h.update(id.0);
    h.finalize().into()
}

/// The keys of one session.
pub struct SessionKeys {
    c2s_enc: Zeroizing<[u8; KEY_LEN]>,
    c2s_mac: Zeroizing<[u8; KEY_LEN]>,
    s2c_enc: Zeroizing<[u8; KEY_LEN]>,
    s2c_mac: Zeroizing<[u8; KEY_LEN]>,
    auth: Zeroizing<[u8; KEY_LEN]>,
}

const PROOF_CLIENT: &[u8] = b"aegis-ipc client proof";
const PROOF_SERVER: &[u8] = b"aegis-ipc server proof";
const SESSION_INFO: &[u8] = b"aegis-ipc session keys";

impl SessionKeys {
    /// Derives the keys of a session.
    pub fn derive(
        key: &PairingKey,
        version: u32,
        client_nonce: &Nonce,
        server_nonce: &Nonce,
        id: &PairingId,
    ) -> Self {
        let salt = transcript_hash(version, client_nonce, server_nonce, id);
        let mut okm = Zeroizing::new([0u8; 5 * KEY_LEN]);
        hkdf_sha256(&salt, key.as_bytes(), SESSION_INFO, &mut okm[..]);
        let take = |i: usize| {
            let mut k = Zeroizing::new([0u8; KEY_LEN]);
            k.copy_from_slice(&okm[i * KEY_LEN..(i + 1) * KEY_LEN]);
            k
        };
        Self {
            c2s_enc: take(0),
            c2s_mac: take(1),
            s2c_enc: take(2),
            s2c_mac: take(3),
            auth: take(4),
        }
    }

    /// The proof the client sends in `open`.
    pub fn client_proof(&self) -> [u8; TAG_LEN] {
        hmac_sha256(&self.auth[..], &[PROOF_CLIENT])
    }

    /// The proof the server sends in `opened`.
    pub fn server_proof(&self) -> [u8; TAG_LEN] {
        hmac_sha256(&self.auth[..], &[PROOF_SERVER])
    }

    /// Checks a proof in constant time.
    pub fn verify_proof(&self, from: Direction, proof: &[u8]) -> bool {
        let label = match from {
            Direction::ClientToServer => PROOF_CLIENT,
            Direction::ServerToClient => PROOF_SERVER,
        };
        hmac_verify(&self.auth[..], &[label], proof)
    }

    fn keys(&self, dir: Direction) -> (&[u8; KEY_LEN], &[u8; KEY_LEN]) {
        match dir {
            Direction::ClientToServer => (&self.c2s_enc, &self.c2s_mac),
            Direction::ServerToClient => (&self.s2c_enc, &self.s2c_mac),
        }
    }

    /// Encrypts and authenticates `plaintext` as message number `seq` of direction `dir`.
    /// Returns ciphertext followed by the tag.
    pub fn seal(&self, dir: Direction, seq: u64, plaintext: &[u8]) -> Vec<u8> {
        let (enc, mac) = self.keys(dir);
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        aes256_ctr(enc, counter_block(seq), &mut out);
        let tag = hmac_sha256(mac, &[&seq.to_be_bytes(), &out]);
        out.extend_from_slice(&tag);
        out
    }

    /// Verifies and decrypts what [`SessionKeys::seal`] produced.
    pub fn open(&self, dir: Direction, seq: u64, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let (enc, mac) = self.keys(dir);
        if sealed.len() < TAG_LEN {
            return Err(Error::Protocol(
                ErrorCode::AuthFailed,
                "sealed data shorter than a tag",
            ));
        }
        let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        if !hmac_verify(mac, &[&seq.to_be_bytes(), ct], tag) {
            return Err(Error::Protocol(
                ErrorCode::AuthFailed,
                "bad authentication tag",
            ));
        }
        let mut plain = Zeroizing::new(ct.to_vec());
        aes256_ctr(enc, counter_block(seq), &mut plain);
        Ok(plain)
    }
}

fn counter_block(seq: u64) -> [u8; 16] {
    let mut block = [0u8; 16];
    block[..8].copy_from_slice(&seq.to_be_bytes());
    block
}

/// The confirmation code shown both by the app's approval dialog and by the extension while an
/// association is pending (`1234 5678`): the user approves only if they match, so a local
/// process cannot get itself approved in the browser's place.
pub fn pairing_code(key: &PairingKey, client_nonce: &Nonce, server_nonce: &Nonce) -> String {
    let mac = hmac_sha256(
        key.as_bytes(),
        &[b"aegis-ipc pairing code", client_nonce, server_nonce],
    );
    let mut first = [0u8; 8];
    first.copy_from_slice(&mac[..8]);
    let n = u64::from_be_bytes(first) % 100_000_000;
    format!("{:04} {:04}", n / 10_000, n % 10_000)
}
