//! The ciphers of the system (`CommonCrypto`, in the library every program on macOS is linked to),
//! behind safe functions: shared by the in-memory protection and the key custody.

use std::ffi::c_void;

use crate::PlatformError;

/// `kCCSuccess`.
const SUCCESS: i32 = 0;
/// `kCCAlgorithmAES`.
const AES: u32 = 0;
/// `kCCHmacAlgSHA256`.
const HMAC_SHA256: u32 = 2;

/// `kCCKeySizeAES256`.
pub(super) const KEY_LEN: usize = 32;
/// `kCCBlockSizeAES128`: the block of AES, whatever the key.
pub(super) const BLOCK: usize = 16;
/// `CC_SHA256_DIGEST_LENGTH`.
pub(super) const MAC_LEN: usize = 32;

// not declared by the `libc` crate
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
    /// `CommonCrypto/CommonHMAC.h`
    fn CCHmac(
        algorithm: u32,
        key: *const c_void,
        key_length: usize,
        data: *const c_void,
        data_length: usize,
        mac_out: *mut c_void,
    );
}

/// `kCCEncrypt` and `kCCDecrypt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Operation {
    Encrypt = 0,
    Decrypt = 1,
}

/// What is done with a last block that is not whole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Padding {
    /// The input is made of whole blocks.
    None = 0,
    /// `kCCOptionPKCS7Padding`: the encrypted data is up to one block longer.
    Pkcs7 = 1,
}

/// AES-256-CBC of `input` into `output`; gives back how many bytes of `output` were written.
pub(super) fn aes256_cbc(
    operation: Operation,
    padding: Padding,
    key: &[u8; KEY_LEN],
    iv: &[u8; BLOCK],
    input: &[u8],
    output: &mut [u8],
) -> Result<usize, PlatformError> {
    let mut written = 0_usize;
    // SAFETY: the key and the vector are arrays of the lengths AES-256 asks for; `input` and
    // `output` are two live slices that cannot overlap (one is borrowed exclusively), each passed
    // with its own length; `written` is a valid counter.
    let status = unsafe {
        CCCrypt(
            operation as u32,
            AES,
            padding as u32,
            key.as_ptr().cast(),
            KEY_LEN,
            iv.as_ptr().cast(),
            input.as_ptr().cast(),
            input.len(),
            output.as_mut_ptr().cast(),
            output.len(),
            &raw mut written,
        )
    };
    if status == SUCCESS && written <= output.len() {
        Ok(written)
    } else {
        Err(PlatformError::failed(format!("CCCrypt failed: {status}")))
    }
}

/// HMAC-SHA-256 of `data`.
pub(super) fn hmac_sha256(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; MAC_LEN] {
    let mut mac = [0_u8; MAC_LEN];
    // SAFETY: `key` and `data` are live slices passed with their lengths and only read; `mac` has
    // the length of the digest of SHA-256, which is what is written.
    unsafe {
        CCHmac(
            HMAC_SHA256,
            key.as_ptr().cast(),
            KEY_LEN,
            data.as_ptr().cast(),
            data.len(),
            mac.as_mut_ptr().cast(),
        );
    }
    mac
}

/// Whether the two codes are the same, in a time that does not say where they differ.
pub(super) fn same_mac(a: &[u8; MAC_LEN], b: &[u8]) -> bool {
    if b.len() != MAC_LEN {
        return false;
    }
    let difference = a.iter().zip(b).fold(0_u8, |all, (x, y)| all | (x ^ y));
    std::hint::black_box(difference) == 0
}

/// Fills `buffer` with the generator of the system.
pub(super) fn random(buffer: &mut [u8]) -> Result<(), PlatformError> {
    // SAFETY: a live slice borrowed exclusively, with its length.
    let status = unsafe { libc::CCRandomGenerateBytes(buffer.as_mut_ptr().cast(), buffer.len()) };
    if status == SUCCESS {
        Ok(())
    } else {
        Err(PlatformError::failed("CCRandomGenerateBytes failed"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes_gives_the_result_of_the_standard() {
        // NIST SP 800-38A, F.2.5 (CBC-AES256.Encrypt), first block
        let key: [u8; 32] =
            bytes("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
                .try_into()
                .unwrap();
        let iv: [u8; 16] = bytes("000102030405060708090a0b0c0d0e0f")
            .try_into()
            .unwrap();
        let plain = bytes("6bc1bee22e409f96e93d7e117393172a");
        let mut output = [0_u8; 16];
        let written = aes256_cbc(
            Operation::Encrypt,
            Padding::None,
            &key,
            &iv,
            &plain,
            &mut output,
        )
        .unwrap();
        assert_eq!(written, 16);
        assert_eq!(output.to_vec(), bytes("f58c4c04d6e5f1ba779eabfb5f7bfbd6"));
    }

    #[test]
    fn hmac_gives_the_result_of_the_standard() {
        // RFC 4231, test case 1; the key is padded with zeros, as HMAC itself does
        let mut key = [0_u8; 32];
        key[..20].fill(0x0b);
        assert_eq!(
            hmac_sha256(&key, b"Hi There").to_vec(),
            bytes("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
        );
    }

    #[test]
    fn two_codes_are_the_same_only_when_every_byte_is() {
        let code = hmac_sha256(&[1; 32], b"data");
        assert!(same_mac(&code, &code));
        for at in 0..MAC_LEN {
            let mut other = code;
            other[at] ^= 1;
            assert!(!same_mac(&code, &other), "{at}");
        }
        assert!(!same_mac(&code, &code[..31]));
        assert!(!same_mac(&code, &[]));
    }

    #[test]
    fn the_generator_never_repeats_itself() {
        let (mut a, mut b) = ([0_u8; 32], [0_u8; 32]);
        random(&mut a).unwrap();
        random(&mut b).unwrap();
        assert_ne!(a, b);
        assert_ne!(a, [0; 32]);
    }
}
