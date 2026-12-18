//! In-memory protection of a secret: AES-256-CBC with a random key of this process (C4 of
//! `PLAN-MACOS.md`).
//!
//! macOS has nothing like `CryptProtectMemory`, where the key stays in the kernel. Here the key is
//! in the process:
//!
//! - It is made at the first use, with the generator of the system, in a page of its own that is
//!   locked in memory (`mlock`: it never goes to the swap file) and that the system clears when the
//!   process ends (`MADV_ZERO_WIRED_PAGES`). It is never written anywhere and dies with the process.
//! - The cipher is the system's (`CCCrypt`, in the library every program is linked to). The initial
//!   vector is random and the same for the whole process: the same secret protected twice gives the
//!   same bytes, as on Windows.
//!
//! So the protection is **weaker than on Windows**: a copy of the whole memory of the process holds
//! the key too. It keeps the secret from being readable as it is, and out of the swap file; other
//! processes are kept out by the Hardened Runtime of the signed program.
//!
//! - The length must be a non-zero multiple of [`MEMORY_PROTECTION_BLOCK`] (the block of AES).
//! - On every failure the buffer is overwritten with zeros, as the trait asks.
//! - [`MemoryProtector::release_unused`]: `malloc_zone_pressure_relief` on every zone. On macOS
//!   27.3 it gives back nothing of the cache of large blocks, where the blocks freed stay counted
//!   in the footprint: measured 0 bytes back after freeing 230 MB, and 230 MB still counted. The
//!   large blocks of the program skip that cache ([`MacAllocator`](super::MacAllocator)); those of
//!   the system's libraries leave it only with `MallocLargeCache=0` in the environment at start,
//!   which the `Info.plist` of `Aegis.app` sets (PLAN-MACOS, A5).

use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::{Mutex, PoisonError};

use crate::wipe::{Wiped, wipe};
use crate::{MEMORY_PROTECTION_BLOCK, MemoryProtector, PlatformError};

/// `kCCEncrypt` and `kCCDecrypt`.
const ENCRYPT: u32 = 0;
const DECRYPT: u32 = 1;
/// `kCCAlgorithmAES`.
const AES: u32 = 0;
/// No option: CBC, without padding.
const CBC_NO_PADDING: u32 = 0;
/// `kCCSuccess`.
const SUCCESS: i32 = 0;
/// `kCCKeySizeAES256`.
const KEY_LEN: usize = 32;

// in libSystem, which every program on macOS is linked to; not declared by the `libc` crate
unsafe extern "C" {
    /// `CommonCrypto/CommonCryptor.h`
    fn CCCrypt(
        op: u32,
        alg: u32,
        options: u32,
        key: *const c_void,
        key_length: usize,
        iv: *const c_void,
        data_in: *const c_void,
        data_in_length: usize,
        data_out: *mut c_void,
        data_out_available: usize,
        data_out_moved: *mut usize,
    ) -> i32;
    /// `malloc/malloc.h`; a null zone means every zone, a zero goal as much as possible
    fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
}

/// The key of the process and the initial vector, at the start of a page of their own. Never
/// freed: it lives as long as the process.
struct ProcessKey {
    page: NonNull<u8>,
}

// SAFETY: the page belongs to this value alone and is only read after `new`; nothing ties it to
// the thread that made it.
unsafe impl Send for ProcessKey {}

/// Made at the first use. A failure is not kept: the next use tries again.
static PROCESS_KEY: Mutex<Option<ProcessKey>> = Mutex::new(None);

impl ProcessKey {
    const LEN: usize = KEY_LEN + MEMORY_PROTECTION_BLOCK;

    fn new() -> Result<Self, PlatformError> {
        fn last_error(what: &str) -> PlatformError {
            PlatformError::failed(format!("{what}: {}", std::io::Error::last_os_error()))
        }
        // SAFETY: a new private mapping that overlaps nothing; the length is rounded up to a page
        // by the system.
        let page = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                Self::LEN,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if page == libc::MAP_FAILED {
            return Err(last_error("mmap"));
        }
        let Some(bytes) = NonNull::new(page.cast::<u8>()) else {
            return Err(PlatformError::failed("mmap gave no address"));
        };
        // SAFETY: the mapping made above, for its whole length; `LEN` bytes of it are written by the
        // generator. On a failure it is given back and not used again.
        unsafe {
            let refused = if libc::mlock(page, Self::LEN) != 0 {
                Some(last_error("mlock"))
            } else if libc::CCRandomGenerateBytes(page, Self::LEN) != SUCCESS {
                Some(PlatformError::failed("CCRandomGenerateBytes failed"))
            } else {
                None
            };
            if let Some(error) = refused {
                libc::munmap(page, Self::LEN);
                return Err(error);
            }
            // only a further precaution: without it the page is cleared before it is used again
            libc::madvise(page, Self::LEN, libc::MADV_ZERO_WIRED_PAGES);
        }
        Ok(Self { page: bytes })
    }

    /// Encrypts or decrypts `input` into `output`, of the same length (whole blocks).
    fn crypt(&self, operation: u32, input: &[u8], output: &mut [u8]) -> Result<(), PlatformError> {
        let mut written = 0_usize;
        // SAFETY: the key and the vector are the `LEN` bytes filled in by `new`; `input` and
        // `output` are two live slices that do not overlap, each with its own length; `written` is
        // a valid counter.
        let status = unsafe {
            CCCrypt(
                operation,
                AES,
                CBC_NO_PADDING,
                self.page.as_ptr().cast(),
                KEY_LEN,
                self.page.as_ptr().add(KEY_LEN).cast(),
                input.as_ptr().cast(),
                input.len(),
                output.as_mut_ptr().cast(),
                output.len(),
                &raw mut written,
            )
        };
        if status == SUCCESS && written == input.len() {
            Ok(())
        } else {
            Err(PlatformError::failed(format!(
                "CCCrypt failed: {status}, {written} bytes of {}",
                input.len()
            )))
        }
    }
}

/// [`MemoryProtector`] with the key of the process. Holds nothing: every call is complete in
/// itself, from any thread of the process.
#[derive(Debug, Default, Clone, Copy)]
pub struct MacMemoryProtector {
    _private: (),
}

impl MacMemoryProtector {
    /// A protector for this process.
    pub fn new() -> Self {
        Self::default()
    }

    fn in_place(operation: u32, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let result = Self::crypted(operation, buffer);
        if result.is_err() {
            wipe(buffer);
        }
        result
    }

    fn crypted(operation: u32, buffer: &mut [u8]) -> Result<(), PlatformError> {
        let len = buffer.len();
        if len == 0 || !len.is_multiple_of(MEMORY_PROTECTION_BLOCK) {
            return Err(PlatformError::failed(format!(
                "a protected buffer must be a non-zero multiple of {MEMORY_PROTECTION_BLOCK} \
                 bytes, not {len}"
            )));
        }
        // not in place: the header of `CCCrypt` allows it, the one of the calls below it does not
        // for CBC. The copy is wiped: after `unprotect` it holds the secret.
        let mut output = Wiped(vec![0_u8; len]);
        let mut slot = PROCESS_KEY.lock().unwrap_or_else(PoisonError::into_inner);
        let key = match &mut *slot {
            Some(key) => key,
            empty => empty.insert(ProcessKey::new()?),
        };
        key.crypt(operation, buffer, &mut output.0)?;
        buffer.copy_from_slice(&output.0);
        Ok(())
    }
}

impl MemoryProtector for MacMemoryProtector {
    fn protect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        Self::in_place(ENCRYPT, buffer)
    }

    fn unprotect(&mut self, buffer: &mut [u8]) -> Result<(), PlatformError> {
        Self::in_place(DECRYPT, buffer)
    }

    fn release_unused(&mut self) {
        // SAFETY: a null zone and a zero goal are the documented "every zone, as much as possible";
        // only memory nobody has allocated is given back.
        unsafe {
            malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8; 32] = b"0123456789abcdef-test-bytes-only";

    #[test]
    fn protect_then_unprotect_in_place_gives_the_bytes_back() {
        let mut protector = MacMemoryProtector::new();
        let mut buffer = SECRET.to_vec();
        protector.protect(&mut buffer).unwrap();
        assert_eq!(buffer.len(), SECRET.len(), "in place, same length");
        // no 8-byte piece of the secret is left in the protected bytes
        for piece in SECRET.chunks(8) {
            assert!(!buffer.windows(8).any(|w| w == piece), "{piece:?}");
        }
        protector.unprotect(&mut buffer).unwrap();
        assert_eq!(buffer.as_slice(), SECRET.as_slice());
    }

    #[test]
    fn another_protector_and_another_thread_have_the_same_key() {
        let mut buffer = SECRET.to_vec();
        MacMemoryProtector::new().protect(&mut buffer).unwrap();
        let back = std::thread::spawn(move || {
            MacMemoryProtector::new().unprotect(&mut buffer).unwrap();
            buffer
        })
        .join()
        .unwrap();
        assert_eq!(back.as_slice(), SECRET.as_slice());
    }

    #[test]
    fn two_blocks_that_are_the_same_do_not_look_the_same() {
        let mut buffer = vec![0x5A_u8; 32];
        MacMemoryProtector::new().protect(&mut buffer).unwrap();
        assert_ne!(buffer[..16], buffer[16..]);
    }

    #[test]
    fn a_length_that_is_not_whole_blocks_is_refused_and_wiped() {
        let mut protector = MacMemoryProtector::new();
        for len in [1_usize, 15, 17, 31, 33] {
            let mut buffer = vec![0xA5_u8; len];
            assert!(protector.protect(&mut buffer).is_err(), "{len}");
            assert!(buffer.iter().all(|b| *b == 0), "wiped: {len}");
            let mut buffer = vec![0xA5_u8; len];
            assert!(protector.unprotect(&mut buffer).is_err(), "{len}");
            assert!(buffer.iter().all(|b| *b == 0), "wiped: {len}");
        }
        assert!(protector.protect(&mut []).is_err());
    }

    #[test]
    fn the_key_is_random_and_not_all_zeros() {
        let one = ProcessKey::new().unwrap();
        let two = ProcessKey::new().unwrap();
        let zeros = [0_u8; 16];
        let mut outputs = [[0_u8; 16]; 2];
        one.crypt(ENCRYPT, &zeros, &mut outputs[0]).unwrap();
        two.crypt(ENCRYPT, &zeros, &mut outputs[1]).unwrap();
        assert_ne!(outputs[0], outputs[1]);
    }

    #[test]
    fn the_cipher_is_aes_256_cbc() {
        // NIST SP 800-38A, F.2.5 (CBC-AES256.Encrypt), first two blocks
        fn bytes(hex: &str) -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect()
        }
        let key = ProcessKey::new().unwrap();
        let known = bytes(
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4\
             000102030405060708090a0b0c0d0e0f",
        );
        assert_eq!(known.len(), ProcessKey::LEN);
        // SAFETY: the page of `key` is writable for `LEN` bytes and only this test uses it.
        unsafe { std::ptr::copy_nonoverlapping(known.as_ptr(), key.page.as_ptr(), known.len()) };
        let plain = bytes("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        let mut output = [0_u8; 32];
        key.crypt(ENCRYPT, &plain, &mut output).unwrap();
        assert_eq!(
            output.as_slice(),
            bytes("f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d")
        );
        let mut back = [0_u8; 32];
        key.crypt(DECRYPT, &output, &mut back).unwrap();
        assert_eq!(back.as_slice(), plain);
    }

    #[test]
    fn releasing_unused_memory_keeps_what_is_in_use() {
        let mut protector = MacMemoryProtector::new();
        let kept = vec![0x5A_u8; 1 << 20];
        let mut buffer = SECRET.to_vec();
        protector.protect(&mut buffer).unwrap();
        protector.release_unused();
        assert!(kept.iter().all(|b| *b == 0x5A));
        protector.unprotect(&mut buffer).unwrap();
        assert_eq!(buffer.as_slice(), SECRET.as_slice());
    }
}
