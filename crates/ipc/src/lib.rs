//! Protocol between the app and the browser extension.
//!
//! The full specification (message formats, sequences, threat model) is `docs/protocol.md`;
//! this crate is its reference implementation. It does no I/O of its own beyond the helpers in
//! [`frame`]: the named-pipe server (step 5.2) and `nm-host` (step 5.3) move the bytes, the app
//! decides what to answer.
//!
//! Layers, outermost first:
//!
//! 1. [`frame`]: a 4-byte little-endian length, then the payload (the native-messaging framing,
//!    reused on the pipe). Never more than [`MAX_FRAME_LEN`] bytes.
//! 2. [`wire`]: the payload is a JSON object, the *envelope*: `hello`, `welcome`, `associate`,
//!    `associated`, `open`, `opened`, `sealed`, `error`. Only `sealed` carries application data.
//! 3. [`crypto`]: a `sealed` envelope holds AES-256-CTR ciphertext and an HMAC-SHA-256 tag, with
//!    keys derived from the pairing key approved once in the app (D24) and fresh nonces.
//! 4. [`message`]: the decrypted plaintext is again a JSON object: a [`message::Request`], a
//!    [`message::Response`] or an [`message::Event`].
//!
//! 5. [`passkey`]: the passkey messages, and with the `authenticator` feature
//!    [`authenticator`], the function that answers them with the vault (step 7.2).
//!
//! [`session`] ties them together in two state machines, [`session::ServerSession`] for the app
//! and [`session::ClientSession`], the reference client used by the tests (the real client is the
//! TypeScript extension).

pub mod crypto;
pub mod encoding;
mod error;
pub mod frame;
pub mod json;
pub mod message;
pub mod passkey;
pub mod pipe;
pub mod session;
pub mod wire;

#[cfg(any(feature = "authenticator", test))]
pub mod authenticator;

#[cfg(test)]
mod passkey_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use error::{Error, ErrorCode, Result};

/// Protocol versions this build speaks, oldest first. The handshake picks the highest one that
/// both sides list.
pub const SUPPORTED_VERSIONS: &[u32] = &[1];

/// Largest frame payload accepted or produced, in bytes. It is the browser's own limit for a
/// message from a native host to the extension (1 MB), applied in both directions.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Largest decrypted message, in bytes. Base64 makes the sealed envelope about 4/3 of this, which
/// still fits in [`MAX_FRAME_LEN`].
pub const MAX_PLAINTEXT_LEN: usize = 512 * 1024;
