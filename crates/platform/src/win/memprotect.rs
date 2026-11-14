//! In-memory protection of a secret: `CryptProtectMemory` / `CryptUnprotectMemory` with
//! `CRYPTPROTECTMEMORY_SAME_PROCESS`.
//!
//! - The system encrypts the buffer **in place** with a key it keeps for the current process
//!   (and the current boot); the protected bytes cannot be unprotected by another process, nor
//!   after the process ends. No prompt, no file, nothing on disk.
//! - The length must be a non-zero multiple of `CRYPTPROTECTMEMORY_BLOCK_SIZE` (16 bytes,
//!   [`MEMORY_PROTECTION_BLOCK`]); a buffer of another length is refused **before** the call.
//! - On every failure (wrong length, the system refuses) the buffer is overwritten with zeros, so
//!   that a half-done or refused operation never leaves plaintext behind; the caller loses the
//!   value, which is the safe side.
//! - What this does not protect against is written in [`MemoryProtector`]: code running in this
//!   process can unprotect as we do.

use windows::Win32::Security::Cryptography::{
    CRYPTPROTECTMEMORY_BLOCK_SIZE, CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
    CryptUnprotectMemory,
};

use super::wipe::wipe;
use crate::{MEMORY_PROTECTION_BLOCK, MemoryProtector, PlatformError};

/// [`MemoryProtector`] on `CryptProtectMemory`, same-process scope. Holds nothing: every call is
/// complete in itself, from any thread of the process.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsMemoryProtector {
    _private: (),
}

impl WindowsMemoryProtector {
    /// A protector for this process.
    pub fn new() -> Self {
        Self::default()
    }
}

/// The length to pass to the system, or an error (after wiping) for a length it would refuse.
fn checked_len(buffer: &mut [u8]) -> Result<u32, PlatformError> {
    let block = usize::try_from(CRYPTPROTECTMEMORY_BLOCK_SIZE).unwrap_or(MEMORY_PROTECTION_BLOCK);
    let len = buffer.len();
    let fits = len > 0 && len.is_multiple_of(block);
    match u32::try_from(len) {
        Ok(len) if fits => Ok(len),
        _ => {
            wipe(buffer);
            Err(PlatformError::failed(format!(
                "a protected buffer must be a non-zero multiple of {block} bytes, not {len}"
            )))
        }
    }
}

impl MemoryProtector for WindowsMemoryProtector {
    fn protect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let len = checked_len(buffer)?;
        // SAFETY: `buffer` is a live, exclusive slice of exactly `len` bytes (checked above) for
        // the whole call; the system reads and writes only those bytes.
        let result = unsafe {
            CryptProtectMemory(
                buffer.as_mut_ptr().cast(),
                len,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        result.map_err(|error| {
            wipe(buffer);
            PlatformError::failed(format!(
                "CryptProtectMemory failed: {:#010x}",
                error.code().0
            ))
        })
    }

    fn unprotect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let len = checked_len(buffer)?;
        // SAFETY: as in `protect`.
        let result = unsafe {
            CryptUnprotectMemory(
                buffer.as_mut_ptr().cast(),
                len,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        result.map_err(|error| {
            wipe(buffer);
            PlatformError::failed(format!(
                "CryptUnprotectMemory failed: {:#010x}",
                error.code().0
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8; 32] = b"0123456789abcdef-test-bytes-only";

    #[test]
    fn the_block_size_is_the_one_of_the_api() {
        assert_eq!(
            usize::try_from(CRYPTPROTECTMEMORY_BLOCK_SIZE).unwrap(),
            MEMORY_PROTECTION_BLOCK
        );
    }

    #[test]
    fn protect_then_unprotect_in_place_gives_the_bytes_back() {
        let mut protector = WindowsMemoryProtector::new();
        let mut buffer = SECRET.to_vec();
        protector.protect(&mut buffer).unwrap();
        assert_eq!(buffer.len(), SECRET.len(), "in place, same length");
        assert_ne!(buffer.as_slice(), SECRET.as_slice());
        // no 8-byte piece of the secret is left in the protected bytes
        for piece in SECRET.chunks(8) {
            assert!(!buffer.windows(8).any(|w| w == piece), "{piece:?}");
        }
        protector.unprotect(&mut buffer).unwrap();
        assert_eq!(buffer.as_slice(), SECRET.as_slice());
    }

    #[test]
    fn a_length_that_is_not_whole_blocks_is_refused_and_wiped() {
        let mut protector = WindowsMemoryProtector::new();
        for len in [1usize, 15, 17, 31, 33] {
            let mut buffer = vec![0xA5u8; len];
            assert!(protector.protect(&mut buffer).is_err(), "{len}");
            assert!(buffer.iter().all(|b| *b == 0), "wiped: {len}");
            let mut buffer = vec![0xA5u8; len];
            assert!(protector.unprotect(&mut buffer).is_err(), "{len}");
            assert!(buffer.iter().all(|b| *b == 0), "wiped: {len}");
        }
        let mut empty: Vec<u8> = Vec::new();
        assert!(protector.protect(&mut empty).is_err());
        let error = protector.protect(&mut [0x5Au8; 17]).unwrap_err();
        assert!(!error.detail.contains("5a") && !error.detail.contains("90"));
    }

    #[test]
    fn sixteen_bytes_work_too() {
        let mut protector = WindowsMemoryProtector::new();
        let mut buffer = SECRET[..16].to_vec();
        protector.protect(&mut buffer).unwrap();
        assert_ne!(buffer.as_slice(), &SECRET[..16]);
        protector.unprotect(&mut buffer).unwrap();
        assert_eq!(buffer.as_slice(), &SECRET[..16]);
    }

    #[test]
    fn wipe_zeroes_a_buffer_in_place() {
        let mut buffer = SECRET.to_vec();
        wipe(&mut buffer);
        assert_eq!(buffer, vec![0u8; 32]);
    }
}
