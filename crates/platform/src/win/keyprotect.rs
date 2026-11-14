//! Key custody's protection: the Windows data protection API (DPAPI), for the current user.
//!
//! - [`protect`](KeyProtector::protect) is `CryptProtectData` and
//!   [`unprotect`](KeyProtector::unprotect) is `CryptUnprotectData`, both with
//!   `CRYPTPROTECT_UI_FORBIDDEN` (the system never shows a prompt; a call that would need one
//!   fails) and **without** `CRYPTPROTECT_LOCAL_MACHINE`: the blob is bound to the current user's
//!   account (its master key, itself protected by the user's logon secret), so another account,
//!   or the same blob copied to another computer, cannot unprotect it.
//! - Every call passes [`KEY_CUSTODY_ENTROPY`] as the "optional entropy". It is a fixed constant
//!   written here, **not a secret**: it only keeps this blob apart from blobs other programs (or
//!   other parts of Aegis, later) protect for the same user, so that one cannot be handed to the
//!   other by mistake. It adds no protection against a program that runs as the user: such a
//!   program can read the constant in this source and call `CryptUnprotectData` itself (the limit
//!   accepted in D74/234).
//! - The memory the system returns (`pbData` of the output blob) is released with `LocalFree` on
//!   every path, by the guard [`SystemBlob`]; when it held the plaintext (unprotect) it is
//!   overwritten with zeros first. The plaintext we hand back is a [`SecretBytes`], wiped when
//!   dropped. The caller's input buffer is the caller's to wipe. What cannot be wiped: copies the
//!   system makes inside its own calls.
//! - An empty, truncated, damaged or foreign blob is an error from the system (or, for an empty
//!   one, from us before the call), never a panic. Error details carry only the system's error
//!   code, never data.

use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::core::PCWSTR;

use super::wipe::wipe;
use crate::{KeyProtector, PlatformError, SecretBytes};

/// The "optional entropy" given to DPAPI for key custody: a fixed, public, application-specific
/// value used for domain separation only (see the module documentation). Changing it makes every
/// stored custody unreadable (the app then asks for the master password once).
pub const KEY_CUSTODY_ENTROPY: &[u8] = b"Aegis key custody (D38, D74) v1";

/// [`KeyProtector`] on DPAPI for the current user. Holds nothing: every call is complete in
/// itself, from any thread.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsKeyProtector {
    _private: (),
}

impl WindowsKeyProtector {
    /// A protector for the current user.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyProtector for WindowsKeyProtector {
    fn protect(&mut self, secret: &[u8]) -> Result<Vec<u8>, PlatformError> {
        protect_with(secret, KEY_CUSTODY_ENTROPY)
    }

    fn unprotect(&mut self, blob: &[u8]) -> Result<SecretBytes, PlatformError> {
        unprotect_with(blob, KEY_CUSTODY_ENTROPY)
    }
}

/// An input blob over `data`, which must outlive every use of the result. The system only reads
/// through `pbData` (the `*mut` is the type of the C structure, nothing writes through it).
fn input_blob(data: &[u8]) -> Result<CRYPT_INTEGER_BLOB, PlatformError> {
    if data.is_empty() {
        return Err(PlatformError::failed("nothing to protect or unprotect"));
    }
    let len = u32::try_from(data.len())
        .map_err(|_| PlatformError::failed("data too large for the data protection API"))?;
    Ok(CRYPT_INTEGER_BLOB {
        cbData: len,
        pbData: data.as_ptr().cast_mut(),
    })
}

/// The output blob of a DPAPI call: memory allocated by the system, released with `LocalFree`
/// when the guard is dropped, after being overwritten with zeros when it holds a secret.
struct SystemBlob {
    blob: CRYPT_INTEGER_BLOB,
    secret: bool,
}

impl SystemBlob {
    /// An empty blob for the system to fill.
    fn empty(secret: bool) -> Self {
        Self {
            blob: CRYPT_INTEGER_BLOB::default(),
            secret,
        }
    }

    /// The bytes the system wrote (empty when it wrote nothing).
    fn bytes(&self) -> &[u8] {
        if self.blob.pbData.is_null() || self.blob.cbData == 0 {
            return &[];
        }
        let len = usize::try_from(self.blob.cbData).unwrap_or(0);
        // SAFETY: after a successful call the system set `pbData` to a block of `cbData` bytes
        // that stays valid until `LocalFree` (in `drop`, which needs `&mut self`, so not while
        // this borrow lives); it is not null (checked above).
        unsafe { std::slice::from_raw_parts(self.blob.pbData, len) }
    }
}

impl Drop for SystemBlob {
    fn drop(&mut self) {
        if self.blob.pbData.is_null() {
            return;
        }
        if self.secret && self.blob.cbData > 0 {
            let len = usize::try_from(self.blob.cbData).unwrap_or(0);
            // SAFETY: as in `bytes`: the block of `cbData` bytes is valid and nothing else
            // refers to it now (we hold `&mut self`); it is freed only below.
            wipe(unsafe { std::slice::from_raw_parts_mut(self.blob.pbData, len) });
        }
        // SAFETY: the block was allocated by the system for this output blob and must be
        // released with `LocalFree`; it is released exactly once (the pointer is cleared). The
        // return value only reports a failure there is nothing to do about.
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.blob.pbData.cast())));
        }
        self.blob.pbData = std::ptr::null_mut();
        self.blob.cbData = 0;
    }
}

fn system_error(what: &str, error: &windows::core::Error) -> PlatformError {
    // only the error code: the message of the system says nothing about the data either, but
    // the code is all a log needs
    PlatformError::failed(format!("{what} failed: {:#010x}", error.code().0))
}

pub(crate) fn protect_with(secret: &[u8], entropy: &[u8]) -> Result<Vec<u8>, PlatformError> {
    let input = input_blob(secret)?;
    let entropy = input_blob(entropy)?;
    let mut output = SystemBlob::empty(false);
    // SAFETY: `input` and `entropy` point to live slices of the stated lengths for the whole
    // call and are only read; no description, no reserved pointer, no prompt structure; the
    // output blob is ours to receive the result, released by the guard.
    let result = unsafe {
        CryptProtectData(
            &input,
            PCWSTR::null(),
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.blob,
        )
    };
    result.map_err(|error| system_error("CryptProtectData", &error))?;
    let bytes = output.bytes();
    if bytes.is_empty() {
        return Err(PlatformError::failed("CryptProtectData returned nothing"));
    }
    // the blob is ciphertext: an ordinary copy
    Ok(bytes.to_vec())
}

pub(crate) fn unprotect_with(blob: &[u8], entropy: &[u8]) -> Result<SecretBytes, PlatformError> {
    let input = input_blob(blob)?;
    let entropy = input_blob(entropy)?;
    let mut output = SystemBlob::empty(true);
    // SAFETY: as in `protect_with`; the description pointer is not asked for (`None`), so the
    // system allocates nothing else for us to free.
    let result = unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.blob,
        )
    };
    result.map_err(|error| system_error("CryptUnprotectData", &error))?;
    let bytes = output.bytes();
    // exactly the final size, so that the copy never grows (a reallocation would leave an
    // unwiped copy behind)
    let mut plain = Vec::with_capacity(bytes.len());
    plain.extend_from_slice(bytes);
    let secret = SecretBytes::new(plain);
    // `output` is wiped and freed here, on this path as on the error paths above
    drop(output);
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef-test-bytes-only";

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn protect_then_unprotect_gives_the_secret_back() {
        let mut protector = WindowsKeyProtector::new();
        let blob = protector.protect(SECRET).unwrap();
        let back = protector.unprotect(&blob).unwrap();
        assert_eq!(back.expose(), SECRET);
    }

    #[test]
    fn the_blob_is_not_the_secret_and_does_not_contain_it() {
        let mut protector = WindowsKeyProtector::new();
        let blob = protector.protect(SECRET).unwrap();
        assert_ne!(blob.as_slice(), SECRET);
        assert!(blob.len() > SECRET.len());
        assert!(!contains(&blob, SECRET));
        // nor any 8-byte piece of it
        for piece in SECRET.chunks(8) {
            assert!(!contains(&blob, piece), "{piece:?}");
        }
        // two protections of the same secret differ (random salt inside the blob)
        let again = protector.protect(SECRET).unwrap();
        assert_ne!(blob, again);
    }

    #[test]
    fn empty_truncated_and_damaged_blobs_are_errors() {
        let mut protector = WindowsKeyProtector::new();
        let blob = protector.protect(SECRET).unwrap();
        assert!(protector.unprotect(&[]).is_err());
        assert!(protector.unprotect(&blob[..blob.len() / 2]).is_err());
        assert!(protector.unprotect(&blob[..blob.len() - 1]).is_err());
        assert!(protector.unprotect(&blob[..1]).is_err());
        for position in [blob.len() / 3, blob.len() / 2, blob.len() - 1] {
            let mut damaged = blob.clone();
            damaged[position] ^= 0x5A;
            assert!(protector.unprotect(&damaged).is_err(), "{position}");
        }
        assert!(protector.unprotect(b"not a DPAPI blob at all").is_err());
        assert!(protector.unprotect(&[0u8; 400]).is_err());
        // the error never carries data
        let error = protector.unprotect(&blob[..blob.len() / 2]).unwrap_err();
        assert!(!error.detail.contains("0123456789"), "{error}");
    }

    #[test]
    fn another_entropy_does_not_open_the_blob() {
        let blob = protect_with(SECRET, KEY_CUSTODY_ENTROPY).unwrap();
        assert!(unprotect_with(&blob, b"another program").is_err());
        assert_eq!(
            unprotect_with(&blob, KEY_CUSTODY_ENTROPY).unwrap().expose(),
            SECRET
        );
    }

    #[test]
    fn an_empty_secret_is_refused() {
        assert!(WindowsKeyProtector::new().protect(&[]).is_err());
    }

    #[test]
    fn the_guard_frees_a_blob_the_system_never_filled() {
        // nothing allocated: dropping must not call LocalFree on a null pointer or panic
        drop(SystemBlob::empty(true));
        drop(SystemBlob::empty(false));
    }

    #[test]
    fn wipe_overwrites_every_byte() {
        let mut buffer = SECRET.to_vec();
        wipe(&mut buffer);
        assert!(buffer.iter().all(|b| *b == 0));
        assert_eq!(buffer.len(), SECRET.len());
    }
}
