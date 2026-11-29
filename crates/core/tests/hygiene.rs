//! Secret hygiene of `aegis_core::vault`, adapted from `vendor/keepass/tests/hygiene.rs`.
//!
//! Builds a database protected by a password **and** a key file, opens it through the public
//! API with credentials built at run time, reads the entry password through the secret
//! accessor, saves it to disk through `VaultFile` (atomic save with verification, which
//! decrypts the new file a second time), then drops/locks everything and scans this process's committed, private,
//! read-write memory (heap and stacks, not the executable image) for copies of the master
//! password, the entry password and the key-file content.
//!
//! Step 1.4 paths: replacing an entry password (the old one moves to the history), clearing the
//! history, deleting one history version, restoring a version, and deleting an entry for good
//! (recycle bin first, then from the bin): each old password must be gone from memory as soon as
//! the vault lets go of it, while the vault is still alive, and nothing may remain after `lock()`.
//!
//! Step 1.5 paths: a protected custom field whose value is replaced, deleted or made unprotected
//! (the replaced and deleted values wait in the entry history until it is cleared, then must be
//! gone from memory while the vault is alive; the plain copy of a field made unprotected on
//! purpose is accepted residue like every unprotected value, and is not looked for after `lock()`).
//!
//! Step 1.6 paths: attachments (4 KiB of bytes around a needle, stored protected): the copy read
//! on request lives only as long as its `SecretBytes`; a replaced or deleted attachment waits in
//! the history until it is cleared, then must be gone from memory while the vault is alive; an
//! attachment of an entry deleted for good must be gone; nothing remains after `lock()`, and the
//! saved file holds none in the clear.
//!
//! Step 1.7 paths: the TOTP of an entry (set from a key, replaced, removed, a legacy seed replaced
//! by a URI): the decoded key lives only in a `TotpConfig` and is gone when it is dropped; the
//! secret text is held by the protected `otp` field; what is replaced or removed waits in the
//! history until it is cleared, then must be gone while the vault is alive; nothing remains after
//! `lock()`, and the saved file holds none in the clear.
//!
//! Step 1.15 paths: passkeys (step 7.1). A key made from a scalar, written as PKCS#8, registered
//! and stored in an entry (the vault keeps it as PEM text in a protected field), read back from the
//! entry and used to sign an assertion, then saved and locked. Looked for: the scalar as big-endian
//! bytes (its encoding in PKCS#8 and `to_repr`), the scalar as the little-endian limbs `p256` keeps
//! it in, its base64 inside the PEM text, and the per-signature secrets of that assertion: the
//! nonce k (RFC 6979, so the same for the same key and message) and its inverse, both byte orders
//! each. The scalar must be gone as soon as the key is dropped (the vault holds only the PEM), the
//! nonce as soon as the signature is returned, everything after `lock()`.
//!
//! Step 1.3 paths: changing the master key of an open vault (the old password and key file must
//! be gone right after the change, the new ones after the save and `lock()`), and creating a
//! new database on disk with `VaultFile::create` (gone after `lock()`).
//!
//! The needles are string literals: their only copies outside the image are the ones the code
//! under test (or this test) makes. The search patterns are stored shifted by +1 so that they
//! never match themselves. Secrets are materialized at run time through `black_box`, as an
//! application gets them from its UI.
//!
//! Must be the only test of this binary (nothing else may allocate while scanning). Windows
//! only. `cargo test -p aegis-core --test hygiene -- --nocapture` prints the table;
//! add `--release` for the optimized build.
//!
//! Known, accepted residue that this test does not look for (see `vendor/keepass/VENDORED.md`):
//! unprotected values (titles, user names, ...) and Argon2's internal blocks.

#![cfg(windows)]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::{ffi::c_void, hint::black_box};

use aegis_core::passkey::{self, AuthenticatorOptions, PasskeyKey};
use aegis_core::totp::TotpConfig;
use aegis_core::vault::{
    Argon2Params, CreateOptions, Credentials, CryptoSettings, DEFAULT_PASSKEY_TAG, EntryFields,
    Kdf, KeyFile, NewPasskey, SaveOptions, Timestamp, Vault, VaultFile,
};
use keepass::{
    config::{DatabaseConfig, KdfConfig},
    db::fields,
};
use p256::{
    ProjectivePoint, Scalar,
    ecdsa::Signature,
    elliptic_curve::{ff::PrimeField, point::AffineCoordinates},
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const ENTRY_PW: &str = "Qx8$wVrT-needle-ENTRYPW-6604";
const MASTER_PW: &str = "Qx8$wVrT-needle-MASTERPW-2297";
/// A "bare" key file (neither XML, 32 bytes nor 64 hex characters): KeePass hashes its content.
const KEY_FILE: &[u8] = b"Qx8$wVrT-needle-KEYFILE-9153-padding-padding-padding";
/// The master password and key file set by the change of credentials (step 1.3).
const NEW_MASTER_PW: &str = "Qx8$wVrT-needle-NEWMASTER-4471";
const NEW_KEY_FILE: &[u8] = b"Qx8$wVrT-needle-NEWKEYFILE-8830-padding-padding-padding";
/// Entry passwords set by the editing operations (step 1.4).
const SECOND_PW: &str = "Qx8$wVrT-needle-SECONDPW-3318";
const THIRD_PW: &str = "Qx8$wVrT-needle-THIRDPW-5920";
/// Values of custom fields set by the editing operations of step 1.5.
const FIELD_OLD: &str = "Qx8$wVrT-needle-FIELDOLD-1182";
const FIELD_NEW: &str = "Qx8$wVrT-needle-FIELDNEW-7741";
const FIELD_DEL: &str = "Qx8$wVrT-needle-FIELDDEL-3095";
const FIELD_UNP: &str = "Qx8$wVrT-needle-FIELDUNP-5528";
/// Needles inside the content of attachments (step 1.6).
const ATT_ONE: &str = "Qx8$wVrT-needle-ATTONE-7012";
const ATT_TWO: &str = "Qx8$wVrT-needle-ATTTWO-1936";
const ATT_THREE: &str = "Qx8$wVrT-needle-ATTTHREE-4851";
/// TOTP secrets of step 1.7: the 20 key bytes, and the same key as the base32 text that sits in
/// the `otpauth://` URI (`KF4D...` is the key `TOTP_KEY_OLD`, `KF4D...MBS` the key `TOTP_KEY_NEW`).
const TOTP_KEY_OLD: &[u8] = b"Qx8$wVrT-TOTPOLD-415";
const TOTP_KEY_NEW: &[u8] = b"Qx8$wVrT-TOTPNEW-902";
const TOTP_TEXT_OLD: &str = "KF4DQJDXKZZFILKUJ5KFAT2MIQWTIMJV";
const TOTP_TEXT_NEW: &str = "KF4DQJDXKZZFILKUJ5KFATSFK4WTSMBS";
/// The scalar of the passkey key of step 1.15: 32 ASCII bytes that are a valid P-256 scalar (below
/// the group order).
const PASSKEY_SCALAR: &[u8; 32] = b"Qx8$wVrT-needle-PASSKEY-SCALAR-1";
/// The relying party and the client data hash of the assertion of step 1.15.
const PASSKEY_RP: &str = "example.com";
const PASSKEY_CLIENT_HASH: [u8; 32] = [0x5a; 32];
/// Number of columns of the table of counts.
const COLUMNS: usize = 25;

#[repr(C)]
#[allow(non_snake_case)]
struct MemoryBasicInformation {
    BaseAddress: *mut c_void,
    AllocationBase: *mut c_void,
    AllocationProtect: u32,
    PartitionId: u16,
    RegionSize: usize,
    State: u32,
    Protect: u32,
    Type: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualQuery(
        address: *const c_void,
        buffer: *mut MemoryBasicInformation,
        length: usize,
    ) -> usize;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
const PAGE_READWRITE: u32 = 0x04;

fn shifted(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.wrapping_add(1)).collect()
}

/// Number of non-overlapping occurrences of the (shifted) pattern in `bytes`.
fn count_in(bytes: &[u8], pattern: &[u8]) -> usize {
    let first = pattern[0].wrapping_sub(1);
    let n = pattern.len();
    let mut total = 0;
    let mut i = 0;
    while i + n <= bytes.len() {
        if bytes[i] == first && (1..n).all(|k| bytes[i + k].wrapping_add(1) == pattern[k]) {
            total += 1;
            i += n;
        } else {
            i += 1;
        }
    }
    total
}

/// Number of non-overlapping occurrences of the (shifted) pattern in private RW memory.
fn count(pattern: &[u8]) -> usize {
    let first = pattern[0].wrapping_sub(1);
    let n = pattern.len();
    let mut total = 0;
    let mut address = 0usize;
    loop {
        // SAFETY: VirtualQuery only writes the struct it is given; a zeroed
        // MEMORY_BASIC_INFORMATION is a valid value.
        let mut mbi: MemoryBasicInformation = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<MemoryBasicInformation>();
        // SAFETY: plain query of this process's address space.
        if unsafe { VirtualQuery(address as *const c_void, &mut mbi, size) } == 0 {
            break;
        }
        let base = mbi.BaseAddress as usize;
        let region = mbi.RegionSize;
        if mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && mbi.Protect == PAGE_READWRITE {
            // SAFETY: the region is committed and readable (PAGE_READWRITE, no guard flag), and
            // nothing else runs while this test scans.
            let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, region) };
            let mut i = 0;
            while i + n <= bytes.len() {
                if bytes[i] == first && (1..n).all(|k| bytes[i + k].wrapping_add(1) == pattern[k]) {
                    total += 1;
                    i += n;
                } else {
                    i += 1;
                }
            }
        }
        address = base + region;
        if address == 0 {
            break;
        }
    }
    total
}

struct Needles {
    entry_pw: Vec<u8>,
    master_pw: Vec<u8>,
    key_file: Vec<u8>,
    new_master_pw: Vec<u8>,
    new_key_file: Vec<u8>,
    second_pw: Vec<u8>,
    third_pw: Vec<u8>,
    field_old: Vec<u8>,
    field_new: Vec<u8>,
    field_del: Vec<u8>,
    field_unp: Vec<u8>,
    att_one: Vec<u8>,
    att_two: Vec<u8>,
    att_three: Vec<u8>,
    totp_key_old: Vec<u8>,
    totp_key_new: Vec<u8>,
    totp_text_old: Vec<u8>,
    totp_text_new: Vec<u8>,
    passkey: PasskeyNeedles,
}

/// The shifted needles of the passkey of step 1.15: the middle 16 bytes (8..24) of each 32-byte
/// value in both byte orders, so that a copy holding the two middle 64-bit limbs is found.
struct PasskeyNeedles {
    scalar: Vec<u8>,
    scalar_limbs: Vec<u8>,
    pem: Vec<u8>,
    nonce: Vec<u8>,
    nonce_limbs: Vec<u8>,
    nonce_inv: Vec<u8>,
    nonce_inv_limbs: Vec<u8>,
    /// The DER signature the assertion of the test must produce (the nonce is that of this one).
    signature: Vec<u8>,
}

/// The middle 16 bytes of a 32-byte big-endian value as they sit in memory in big-endian order
/// and in the little-endian limbs of `p256` (the whole value reversed), shifted.
fn both_orders(big_endian: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut reversed = Zeroizing::new(*big_endian);
    reversed.reverse();
    (shifted(&big_endian[8..24]), shifted(&reversed[8..24]))
}

impl PasskeyNeedles {
    /// Signs the assertion of the test once and derives its nonce from the signature:
    /// k = s^-1 (z + r d), or its negation when the signature was normalized to low S; the one
    /// whose k G has x = r is it. Runs on a thread of its own, whose stack goes away with it, so
    /// the plain values made here do not stay in this thread's dead stack; the heap copies are
    /// wiped.
    fn new() -> Self {
        std::thread::spawn(|| {
            let key = PasskeyKey::from_scalar(black_box(PASSKEY_SCALAR)).unwrap();
            let pem = key.to_pkcs8_pem();
            // the scalar starts at byte 36 of the DER, a multiple of 3: its first 12 bytes are
            // characters 48..64 of the first line of the PEM body
            let pem_needle = shifted(&pem.lines().nth(1).unwrap().as_bytes()[48..64]);
            drop(pem);
            let assertion = passkey::assert(
                &key,
                PASSKEY_RP,
                &PASSKEY_CLIENT_HASH,
                &AuthenticatorOptions::default(),
            )
            .unwrap();
            drop(key);
            let mut message = assertion.authenticator_data.clone();
            message.extend_from_slice(&PASSKEY_CLIENT_HASH);
            let z: [u8; 32] = Sha256::digest(&message).into();
            let z = Option::<Scalar>::from(Scalar::from_repr(z.into())).unwrap();
            let signature = Signature::from_der(&assertion.signature).unwrap();
            let (r, s) = signature.split_scalars();
            let d = Option::<Scalar>::from(Scalar::from_repr((*black_box(PASSKEY_SCALAR)).into()))
                .unwrap();
            let s_inv = Option::<Scalar>::from(s.invert()).unwrap();
            let k = s_inv * (z + *r * d);
            let x_of = |k: &Scalar| (ProjectivePoint::GENERATOR * k).to_affine().x();
            let k = [k, -k]
                .into_iter()
                .find(|k| x_of(k) == r.to_repr())
                .expect("the nonce derived from the signature gives back r");
            let k_inv = Option::<Scalar>::from(k.invert()).unwrap();
            let k_bytes = Zeroizing::new(<[u8; 32]>::from(k.to_repr()));
            let k_inv_bytes = Zeroizing::new(<[u8; 32]>::from(k_inv.to_repr()));
            let (nonce, nonce_limbs) = both_orders(&k_bytes);
            let (nonce_inv, nonce_inv_limbs) = both_orders(&k_inv_bytes);
            // the needles match the values they are made from
            assert_eq!(count_in(&k_bytes[..], &nonce), 1);
            assert_eq!(count_in(&k_inv_bytes[..], &nonce_inv), 1);
            let (scalar, scalar_limbs) = both_orders(PASSKEY_SCALAR);
            Self {
                scalar,
                scalar_limbs,
                pem: pem_needle,
                nonce,
                nonce_limbs,
                nonce_inv,
                nonce_inv_limbs,
                signature: assertion.signature,
            }
        })
        .join()
        .unwrap()
    }
}

/// Columns: entry password, master password, key file, new master password, new key file,
/// second entry password, third entry password, then the custom field values of step 1.5
/// (replaced, its replacement, deleted, made unprotected), then the three attachment contents
/// of step 1.6, then the two TOTP keys as bytes and as base32 text of step 1.7, then the passkey
/// of step 1.15: the scalar (big endian, limbs), its base64 in the PEM, the nonce (big endian,
/// limbs) and the inverse of the nonce (big endian, limbs).
type Counts = [usize; COLUMNS];

impl Needles {
    fn new() -> Self {
        // distinctive tails of the secrets (the shared prefix is common to all three)
        Needles {
            second_pw: shifted(b"SECONDPW-3318"),
            third_pw: shifted(b"THIRDPW-5920"),
            field_old: shifted(b"FIELDOLD-1182"),
            field_new: shifted(b"FIELDNEW-7741"),
            field_del: shifted(b"FIELDDEL-3095"),
            field_unp: shifted(b"FIELDUNP-5528"),
            att_one: shifted(b"ATTONE-7012"),
            att_two: shifted(b"ATTTWO-1936"),
            att_three: shifted(b"ATTTHREE-4851"),
            totp_key_old: shifted(b"TOTPOLD-415"),
            totp_key_new: shifted(b"TOTPNEW-902"),
            totp_text_old: shifted(TOTP_TEXT_OLD.as_bytes()),
            totp_text_new: shifted(TOTP_TEXT_NEW.as_bytes()),
            passkey: PasskeyNeedles::new(),
            entry_pw: shifted(b"ENTRYPW-6604"),
            master_pw: shifted(b"MASTERPW-2297"),
            key_file: shifted(b"KEYFILE-9153-padding-padding-padding"),
            new_master_pw: shifted(b"NEWMASTER-4471"),
            new_key_file: shifted(b"NEWKEYFILE-8830-padding-padding-padding"),
        }
    }

    fn counts_in(&self, bytes: &[u8]) -> Counts {
        [
            count_in(bytes, &self.entry_pw),
            count_in(bytes, &self.master_pw),
            count_in(bytes, &self.key_file),
            count_in(bytes, &self.new_master_pw),
            count_in(bytes, &self.new_key_file),
            count_in(bytes, &self.second_pw),
            count_in(bytes, &self.third_pw),
            count_in(bytes, &self.field_old),
            count_in(bytes, &self.field_new),
            count_in(bytes, &self.field_del),
            count_in(bytes, &self.field_unp),
            count_in(bytes, &self.att_one),
            count_in(bytes, &self.att_two),
            count_in(bytes, &self.att_three),
            count_in(bytes, &self.totp_key_old),
            count_in(bytes, &self.totp_key_new),
            count_in(bytes, &self.totp_text_old),
            count_in(bytes, &self.totp_text_new),
            count_in(bytes, &self.passkey.scalar),
            count_in(bytes, &self.passkey.scalar_limbs),
            count_in(bytes, &self.passkey.pem),
            count_in(bytes, &self.passkey.nonce),
            count_in(bytes, &self.passkey.nonce_limbs),
            count_in(bytes, &self.passkey.nonce_inv),
            count_in(bytes, &self.passkey.nonce_inv_limbs),
        ]
    }

    fn counts(&self) -> Counts {
        [
            count(&self.entry_pw),
            count(&self.master_pw),
            count(&self.key_file),
            count(&self.new_master_pw),
            count(&self.new_key_file),
            count(&self.second_pw),
            count(&self.third_pw),
            count(&self.field_old),
            count(&self.field_new),
            count(&self.field_del),
            count(&self.field_unp),
            count(&self.att_one),
            count(&self.att_two),
            count(&self.att_three),
            count(&self.totp_key_old),
            count(&self.totp_key_new),
            count(&self.totp_text_old),
            count(&self.totp_text_new),
            count(&self.passkey.scalar),
            count(&self.passkey.scalar_limbs),
            count(&self.passkey.pem),
            count(&self.passkey.nonce),
            count(&self.passkey.nonce_limbs),
            count(&self.passkey.nonce_inv),
            count(&self.passkey.nonce_inv_limbs),
        ]
    }
}

/// The credentials as the application would build them: from runtime buffers that are wiped
/// right after.
fn credentials() -> Credentials {
    let password = Zeroizing::new(black_box(MASTER_PW).to_string());
    let key_file = Zeroizing::new(black_box(KEY_FILE).to_vec());
    Credentials::new()
        .with_password(&password)
        .with_key_file(&key_file)
}

/// The test database, written by the vendored backend (AES-KDF with few rounds, so the KDF
/// leaves no large internal buffers behind and the test stays fast).
fn database_file() -> Vec<u8> {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "needle");
        e.set_protected(fields::PASSWORD, black_box(ENTRY_PW).to_string());
    });
    let password = Zeroizing::new(black_box(MASTER_PW).to_string());
    let key_file = Zeroizing::new(black_box(KEY_FILE).to_vec());
    let key = keepass::DatabaseKey::new()
        .with_password(&password)
        .with_keyfile(&mut key_file.as_slice())
        .unwrap();
    let mut file = Vec::new();
    db.save(&mut file, key).unwrap();
    file
}

/// A database with one entry whose TOTP is in the legacy fields (`TOTP Seed`, `TOTP Settings`), as
/// older KeePassXC versions wrote it.
fn legacy_database_file() -> Vec<u8> {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "legacy");
        e.set_protected("TOTP Seed", black_box(TOTP_TEXT_OLD).to_string());
        e.set_unprotected("TOTP Settings", "30;6");
    });
    let password = Zeroizing::new(black_box(MASTER_PW).to_string());
    let key_file = Zeroizing::new(black_box(KEY_FILE).to_vec());
    let key = keepass::DatabaseKey::new()
        .with_password(&password)
        .with_keyfile(&mut key_file.as_slice())
        .unwrap();
    let mut file = Vec::new();
    db.save(&mut file, key).unwrap();
    file
}

/// Writes the test database under `dir` for the edit-and-save stage.
fn path_for_edit(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("edited.kdbx");
    std::fs::write(&path, database_file()).unwrap();
    path
}

/// The content of an attachment: 2 KiB of filler, the needle, 2 KiB of filler, built at run
/// time and wiped when dropped.
fn attachment_content(needle: &str) -> Zeroizing<Vec<u8>> {
    let mut content = Vec::with_capacity(4 * 1024 + needle.len());
    content.extend((0..2048u32).map(|i| (i % 251) as u8));
    content.extend_from_slice(black_box(needle).as_bytes());
    content.extend((0..2048u32).map(|i| (i.wrapping_mul(7) % 241) as u8));
    Zeroizing::new(content)
}

#[test]
fn no_secret_left_in_memory_after_lock() {
    let needles = Needles::new();
    let mut rows: Vec<(&str, Counts)> = Vec::new();
    let mut report = |stage: &'static str| rows.push((stage, needles.counts()));

    report("start");
    let file = database_file();
    report("test database written (backend db dropped)");

    let vault = Vault::open(&file, credentials()).unwrap();
    report("after open (vault alive, holds credentials)");
    let listed = vault
        .entries()
        .map(|e| e.title().len() + e.custom_fields().count())
        .sum::<usize>();
    assert!(listed > 0);
    report("after listing entries (vault alive)");
    let secret = vault.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    report("password read (secret + vault alive)");
    drop(secret);
    report("after drop(secret)");
    vault.lock();
    report("after lock()");

    // a second cycle through the drop path rather than lock()
    let vault = Vault::open(&file, credentials()).unwrap();
    let secret = vault.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    drop(vault);
    drop(secret);
    report("second open, drop(vault) then drop(secret)");

    // a failed open (wrong key file) must not leave the credentials behind either
    let wrong = Credentials::new()
        .with_password(&Zeroizing::new(black_box(MASTER_PW).to_string()))
        .with_key_file(b"wrong key file");
    assert!(Vault::open(&file, wrong).is_err());
    report("after failed open (wrong key file)");
    drop(file);
    report("after drop(file buffer)");

    // open from disk, save to disk (temporary file, read back, decrypted again to verify,
    // renamed over the target), then lock
    let dir = std::env::temp_dir().join(format!("aegis-core-hygiene-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("hygiene.kdbx");
    std::fs::write(&path, database_file()).unwrap();
    report("database file written to disk");
    let mut vault_file = VaultFile::open(&path, credentials()).unwrap();
    report("VaultFile::open (vault alive)");
    let options = SaveOptions::default();
    assert!(options.verify, "verification is on by default");
    vault_file.save(options).unwrap();
    report("after save with verification (vault alive)");
    // the saved file (byte for byte the temporary file, which the save compared) is ciphertext
    let on_disk = std::fs::read(&path).unwrap();
    let in_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("after save, then lock()");
    let names: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["hygiene.kdbx"], "no temporary file left");
    report("after removing the file");

    // step 1.3: change the master key of an open vault, then save and lock
    std::fs::write(&path, database_file()).unwrap();
    let mut vault_file = VaultFile::open(&path, credentials()).unwrap();
    report("1.3: VaultFile::open with the old key (vault alive)");
    let new_password = Zeroizing::new(black_box(NEW_MASTER_PW).to_string());
    vault_file.vault_mut().set_password(&new_password);
    drop(new_password);
    let new_key = KeyFile::from_bytes(&Zeroizing::new(black_box(NEW_KEY_FILE).to_vec()));
    vault_file.vault_mut().set_key_file(new_key);
    report("1.3: after changing password and key file (vault alive)");
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.3: after saving with the new key (vault alive)");
    let on_disk = std::fs::read(&path).unwrap();
    let in_rekeyed_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.3: after the change, save, lock()");
    // the file opens with the new key only
    let new_credentials = || {
        Credentials::new()
            .with_password(&Zeroizing::new(black_box(NEW_MASTER_PW).to_string()))
            .with_key_file(&Zeroizing::new(black_box(NEW_KEY_FILE).to_vec()))
    };
    assert!(Vault::open_path(&path, credentials()).is_err());
    let reopened = Vault::open_path(&path, new_credentials()).unwrap();
    let secret = reopened.entries().next().unwrap().password().unwrap();
    assert_eq!(secret.as_str(), ENTRY_PW);
    drop(secret);
    // removing the password alone also wipes it at once
    let mut reopened = reopened;
    reopened.remove_password().unwrap();
    report("1.3: reopened with the new key, password removed (vault alive)");
    reopened.lock();
    report("1.3: after reopening with the new key, lock()");
    std::fs::remove_file(&path).unwrap();

    // step 1.3: create a new database on disk, then lock
    let light = CryptoSettings {
        kdf: Kdf::Argon2id(Argon2Params {
            iterations: 1,
            memory_bytes: 1024 * 1024,
            parallelism: 1,
            version: Argon2Params::VERSION_13,
        }),
        ..CryptoSettings::default()
    };
    let created = VaultFile::create(
        &path,
        "hygiene",
        new_credentials(),
        &light,
        &CreateOptions::default(),
    )
    .unwrap();
    report("1.3: VaultFile::create (vault alive)");
    created.lock();
    report("1.3: after VaultFile::create, lock()");

    // step 1.4: editing. The vault keeps old passwords only in the history of an entry; every
    // path that lets go of one must wipe it (the values are protected `SecretBox`es).
    let set_password = |vault: &mut Vault, id, text: &str| {
        let text = Zeroizing::new(black_box(text).to_string());
        vault
            .update_entry(id, &EntryFields::new().password(&text))
            .unwrap();
    };
    let mut vault = Vault::open(&database_file(), credentials()).unwrap();
    let entry = vault.entries().next().unwrap().id();
    report("1.4: opened (vault alive)");
    set_password(&mut vault, entry, SECOND_PW);
    assert_eq!(vault.entry(entry).unwrap().history_count(), 1);
    report("1.4: password replaced, old one in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.4: history cleared (vault alive)");
    set_password(&mut vault, entry, THIRD_PW);
    report("1.4: password replaced again, second one in the history (vault alive)");
    vault.delete_history_version(entry, 0).unwrap();
    report("1.4: one history version deleted (vault alive)");
    // restore: the version (second password) is copied over the current one (third password),
    // which goes to the history; clearing that frees the third password
    set_password(&mut vault, entry, SECOND_PW);
    vault.restore_history_version(entry, 0).unwrap();
    report("1.4: version restored (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.4: history cleared after the restore (vault alive)");
    // an entry with a history, deleted for good: into the bin first (everything stays), then out
    set_password(&mut vault, entry, SECOND_PW); // the third one goes to the history
    vault.delete_entry(entry).unwrap();
    report("1.4: entry in the recycle bin (vault alive)");
    vault.delete_entry(entry).unwrap();
    assert!(vault.entry(entry).is_none());
    report("1.4: entry deleted for good (vault alive)");
    let root = vault.root().id();
    let other = vault
        .create_entry(
            root,
            &EntryFields::new().title("limited").password(ENTRY_PW),
        )
        .unwrap();
    set_password(&mut vault, other, SECOND_PW);
    report("1.4: second entry, old password in its history (vault alive)");
    vault.lock();
    report("1.4: after lock()");

    // a save of an edited vault leaves nothing behind either
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let entry = vault_file.vault().entries().next().unwrap().id();
    set_password(vault_file.vault_mut(), entry, SECOND_PW);
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.4: edited and saved through VaultFile (vault alive)");
    vault_file.lock();
    report("1.4: after the edited save, lock()");

    // step 1.5: custom fields. A protected value lives in a box that is wiped when freed; the
    // history keeps the replaced and deleted ones until it is cleared or trimmed.
    let add_field = |vault: &mut Vault, id, name: &str, text: &str| {
        let text = Zeroizing::new(black_box(text).to_string());
        vault.add_custom_field(id, name, &text, true).unwrap();
    };
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let entry = vault_file.vault().entries().next().unwrap().id();
    let vault = vault_file.vault_mut();
    add_field(vault, entry, "Replaced", FIELD_OLD);
    report("1.5: protected custom field added (vault alive)");
    let new = Zeroizing::new(black_box(FIELD_NEW).to_string());
    vault
        .set_custom_field_value(entry, "Replaced", &new)
        .unwrap();
    drop(new);
    report("1.5: value replaced, the old one in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.5: history cleared after the replacement (vault alive)");
    vault.delete_custom_field(entry, "Replaced").unwrap();
    report("1.5: field deleted, its value in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.5: history cleared after the deletion (vault alive)");
    add_field(vault, entry, "Deleted", FIELD_DEL);
    vault.clear_history(entry).unwrap();
    vault.delete_custom_field(entry, "Deleted").unwrap();
    vault.clear_history(entry).unwrap();
    report("1.5: second field added, deleted, history cleared (vault alive)");
    add_field(vault, entry, "Unprotected", FIELD_UNP);
    vault.clear_history(entry).unwrap();
    report("1.5: third field added (vault alive)");
    vault
        .set_custom_field_protected(entry, "Unprotected", false)
        .unwrap();
    report("1.5: third field made unprotected, the protected copy in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.5: history cleared after the field was made unprotected (vault alive)");
    vault_file.save(SaveOptions::default()).unwrap();
    let on_disk = std::fs::read(vault_file.path()).unwrap();
    let in_edited_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.5: after the save, lock()");

    // step 1.6: attachments. Their content is protected in memory; the copy read on request is
    // wiped when dropped; the history keeps replaced and deleted content until it is cleared.
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let entry = vault_file.vault().entries().next().unwrap().id();
    let vault = vault_file.vault_mut();
    let add = |vault: &mut Vault, id, name: &str, needle: &str| {
        let content = attachment_content(needle);
        vault.add_attachment(id, name, &content).unwrap();
    };
    add(vault, entry, "one.bin", ATT_ONE);
    report("1.6: attachment added (vault alive)");
    let copy = vault.read_attachment(entry, "one.bin").unwrap();
    assert_eq!(copy.len(), 4 * 1024 + ATT_ONE.len());
    report("1.6: attachment read on request (copy + vault alive)");
    drop(copy);
    report("1.6: after drop(copy)");
    let content = attachment_content(ATT_TWO);
    assert!(
        vault
            .replace_attachment(entry, "one.bin", &content)
            .unwrap()
    );
    drop(content);
    report("1.6: attachment replaced, the old content in the history (vault alive)");
    // the old content of the history version, read on request
    let old = vault.read_history_attachment(entry, 1, "one.bin").unwrap();
    assert_eq!(old.len(), 4 * 1024 + ATT_ONE.len());
    report("1.6: history attachment read on request (copy + vault alive)");
    drop(old);
    report("1.6: after drop(history copy)");
    vault.clear_history(entry).unwrap();
    report("1.6: history cleared after the replacement (vault alive)");
    vault.delete_attachment(entry, "one.bin").unwrap();
    report("1.6: attachment deleted, its content in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.6: history cleared after the deletion (vault alive)");
    // an attachment of an entry deleted for good (bin first, then out)
    let root = vault.root().id();
    let doomed = vault
        .create_entry(root, &EntryFields::new().title("doomed"))
        .unwrap();
    add(vault, doomed, "three.bin", ATT_THREE);
    report("1.6: attachment of a second entry (vault alive)");
    vault.delete_entry(doomed).unwrap();
    report("1.6: second entry in the recycle bin (vault alive)");
    vault.delete_entry(doomed).unwrap();
    report("1.6: second entry deleted for good (vault alive)");
    add(vault, entry, "again.bin", ATT_ONE);
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.6: saved with an attachment (vault alive)");
    let on_disk = std::fs::read(vault_file.path()).unwrap();
    let in_attached_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.6: after the save, lock()");

    // step 1.7: TOTP. The secret lives in the protected `otp` field (as the text of the URI); the
    // decoded key only in a `TotpConfig`, wiped when it is dropped; what is replaced or removed
    // waits in the history until it is cleared.
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let entry = vault_file.vault().entries().next().unwrap().id();
    let vault = vault_file.vault_mut();
    let config = |key: &'static [u8]| TotpConfig::from_key(black_box(key)).unwrap();
    vault.set_totp(entry, &config(TOTP_KEY_OLD)).unwrap();
    report("1.7: TOTP set (config dropped, vault alive)");
    let read = vault.entry(entry).unwrap().totp().unwrap();
    report("1.7: TOTP read (config + vault alive)");
    drop(read);
    report("1.7: after drop(config)");
    let shown = vault
        .entry(entry)
        .unwrap()
        .totp_code_at(Timestamp::from_unix_seconds(59))
        .unwrap();
    assert_eq!(shown.code.len(), 6);
    report("1.7: code computed (vault alive)");
    vault.set_totp(entry, &config(TOTP_KEY_NEW)).unwrap();
    report("1.7: TOTP replaced, the old one in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.7: history cleared after the replacement (vault alive)");
    vault.remove_totp(entry).unwrap();
    report("1.7: TOTP removed, in the history (vault alive)");
    vault.clear_history(entry).unwrap();
    report("1.7: history cleared after the removal (vault alive)");
    // a TOTP in the legacy fields, replaced by one from a URI. The custom field functions refuse
    // the TOTP names (step 1.12), so the legacy fields come from a file another program made.
    {
        let legacy_path = dir.join("legacy.kdbx");
        std::fs::write(&legacy_path, legacy_database_file()).unwrap();
        let mut legacy_file = VaultFile::open(&legacy_path, credentials()).unwrap();
        let legacy_entry = legacy_file.vault().entries().next().unwrap().id();
        let legacy_vault = legacy_file.vault_mut();
        report("1.7: legacy seed added (vault alive)");
        let mut uri = Zeroizing::new(String::with_capacity(100));
        uri.push_str("otpauth://totp/x?secret=");
        uri.push_str(black_box(TOTP_TEXT_NEW));
        legacy_vault.set_totp_from_text(legacy_entry, &uri).unwrap();
        drop(uri);
        report("1.7: legacy TOTP replaced by a URI, the seed in the history (vault alive)");
        legacy_vault.clear_history(legacy_entry).unwrap();
        report("1.7: history cleared after the legacy replacement (vault alive)");
        legacy_file.lock();
    }
    vault.set_totp(entry, &config(TOTP_KEY_OLD)).unwrap();
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.7: saved with a TOTP (vault alive)");
    let on_disk = std::fs::read(vault_file.path()).unwrap();
    let in_totp_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.7: after the save, lock()");

    // step 1.15: passkeys. The key keeps its scalar (as limbs) until it is dropped; the vault keeps
    // the PEM text in a protected field; the nonce of a signature must not outlive it.
    {
        let key = PasskeyKey::from_scalar(black_box(PASSKEY_SCALAR)).unwrap();
        let der = key.to_pkcs8_der();
        report("1.15: key and its PKCS#8 DER (both alive)");
        drop(der);
        drop(key);
    }
    report("1.15: after drop(key, DER)");
    let mut vault_file = VaultFile::open(&path_for_edit(&dir), credentials()).unwrap();
    let vault = vault_file.vault_mut();
    let root = vault.root().id();
    let registration = passkey::register_with(
        PASSKEY_RP,
        PasskeyKey::from_scalar(black_box(PASSKEY_SCALAR)).unwrap(),
        vec![7; 32],
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    let passkey_entry = vault
        .create_passkey_entry(
            root,
            "Example (Passkey)",
            "https://example.com",
            &NewPasskey {
                relying_party: PASSKEY_RP,
                username: "alice",
                credential_id: &registration.credential_id,
                user_handle: b"alice",
                key: &registration.key,
            },
            DEFAULT_PASSKEY_TAG,
        )
        .unwrap();
    report("1.15: registered and stored (registration + vault alive)");
    drop(registration);
    report("1.15: after drop(registration) (vault alive)");
    {
        let view = vault.entry(passkey_entry).unwrap();
        let key = view.passkey_key().unwrap();
        let info = view.passkey().unwrap();
        let signed = passkey::assert(
            &key,
            &info.relying_party,
            &PASSKEY_CLIENT_HASH,
            &info.assertion_options(),
        )
        .unwrap();
        assert_eq!(
            signed.signature, needles.passkey.signature,
            "the assertion is the one the nonce needles were made from"
        );
        report("1.15: assertion signed with the key of the entry (key + vault alive)");
    }
    report("1.15: after the assertion, key dropped (vault alive)");
    vault_file.save(SaveOptions::default()).unwrap();
    report("1.15: saved with a passkey (vault alive)");
    let on_disk = std::fs::read(vault_file.path()).unwrap();
    let in_passkey_file = needles.counts_in(&on_disk);
    drop(on_disk);
    vault_file.lock();
    report("1.15: after the save, lock()");

    std::fs::remove_dir_all(&dir).unwrap();
    report("1.3: after removing the files");

    let header = [
        "entry password",
        "master password",
        "key file",
        "new master password",
        "new key file",
        "second password",
        "third password",
        "field (replaced)",
        "field (replacement)",
        "field (deleted)",
        "field (unprotected)",
        "attachment (first)",
        "attachment (second)",
        "attachment (third)",
        "TOTP key (old)",
        "TOTP key (new)",
        "TOTP text (old)",
        "TOTP text (new)",
        "passkey scalar",
        "passkey scalar (limbs)",
        "passkey PEM",
        "nonce k",
        "nonce k (limbs)",
        "k^-1",
        "k^-1 (limbs)",
    ];
    println!("| stage | {} |", header.join(" | "));
    println!("|---|{}", "---|".repeat(header.len()));
    let line = |label: &str, c: &Counts| {
        let cells: Vec<String> = c.iter().map(ToString::to_string).collect();
        println!("| {} | {} |", label, cells.join(" | "));
    };
    for (stage, c) in &rows {
        line(stage, c);
    }
    for (label, c) in [
        ("(in the saved file's bytes)", in_file),
        ("(in the re-keyed file's bytes)", in_rekeyed_file),
        ("(in the file saved after step 1.5 edits)", in_edited_file),
        ("(in the file saved with an attachment)", in_attached_file),
        ("(in the file saved with a TOTP)", in_totp_file),
        ("(in the file saved with a passkey)", in_passkey_file),
    ] {
        line(label, &c);
    }
    assert_eq!(
        in_file, [0; COLUMNS],
        "the saved file holds no plaintext secret"
    );
    assert_eq!(
        in_rekeyed_file, [0; COLUMNS],
        "the re-keyed file holds no plaintext secret"
    );
    assert_eq!(
        in_edited_file, [0; COLUMNS],
        "the file saved after the 1.5 edits holds no plaintext secret"
    );
    assert_eq!(
        in_attached_file, [0; COLUMNS],
        "the file saved with an attachment holds no plaintext content"
    );
    assert_eq!(
        in_totp_file, [0; COLUMNS],
        "the file saved with a TOTP holds no plaintext secret"
    );
    assert_eq!(
        in_passkey_file, [0; COLUMNS],
        "the file saved with a passkey holds no plaintext secret"
    );

    let at = |stage: &str| rows.iter().find(|(s, _)| *s == stage).unwrap().1;
    // sanity: the scan does find live secrets
    assert!(
        at("password read (secret + vault alive)")[0] >= 1,
        "scan finds the live entry password"
    );
    assert!(
        at("after open (vault alive, holds credentials)")[1] >= 1,
        "scan finds the held master password"
    );
    assert!(
        at("after open (vault alive, holds credentials)")[2] >= 1,
        "scan finds the held key file"
    );
    assert!(
        at("after save with verification (vault alive)")[1] >= 1,
        "scan finds the credentials held across the save"
    );
    // sanity for the 1.3 stages: the new key is found while it is held
    let changed = at("1.3: after changing password and key file (vault alive)");
    assert!(
        changed[3] >= 1 && changed[4] >= 1,
        "scan finds the new key held by the vault"
    );
    assert!(
        at("1.3: VaultFile::create (vault alive)")[3] >= 1,
        "scan finds the key of the created database"
    );
    // the old key is gone as soon as it is replaced, the new one after lock()
    assert_eq!(
        [changed[1], changed[2]],
        [0, 0],
        "old master password / key file left after the change"
    );
    assert_eq!(
        at("1.3: after saving with the new key (vault alive)")[1..3],
        [0, 0],
        "old key reappeared during the save"
    );
    assert_eq!(
        at("1.3: reopened with the new key, password removed (vault alive)")[3],
        0,
        "removed password left in memory"
    );
    for stage in [
        "1.3: after the change, save, lock()",
        "1.3: after reopening with the new key, lock()",
        "1.3: after VaultFile::create, lock()",
        "1.4: after lock()",
        "1.4: after the edited save, lock()",
    ] {
        assert_eq!(at(stage), [0; COLUMNS], "secrets left in memory: {stage}");
    }
    // step 1.4. Sanity: the scan finds what the vault holds (the old password sits in the
    // history), and a password is gone as soon as the vault lets go of it.
    let replaced = at("1.4: password replaced, old one in the history (vault alive)");
    assert!(
        replaced[0] >= 1,
        "scan finds the old password in the history"
    );
    assert!(replaced[5] >= 1, "scan finds the new password");
    let cleared = at("1.4: history cleared (vault alive)");
    assert_eq!(cleared[0], 0, "cleared history left the old password");
    assert!(cleared[5] >= 1, "the current password is still held");
    let again = at("1.4: password replaced again, second one in the history (vault alive)");
    assert!(again[5] >= 1 && again[6] >= 1);
    let deleted_version = at("1.4: one history version deleted (vault alive)");
    assert_eq!(deleted_version[5], 0, "deleted version left its password");
    assert!(deleted_version[6] >= 1);
    let restored = at("1.4: version restored (vault alive)");
    assert!(
        restored[5] >= 1 && restored[6] >= 2,
        "restore keeps the replaced password in the history, and the restored one twice"
    );
    let cleared_again = at("1.4: history cleared after the restore (vault alive)");
    // the restored content (third password) is the current one; the password it replaced
    // (second) was in the history and is gone with it
    assert_eq!(
        cleared_again[5], 0,
        "history cleared after a restore left a password"
    );
    assert!(
        cleared_again[6] >= 1,
        "the restored password is the current one"
    );
    let in_bin = at("1.4: entry in the recycle bin (vault alive)");
    assert!(
        in_bin[5] >= 1 && in_bin[6] >= 1,
        "a recycled entry is kept with its history"
    );
    let for_good = at("1.4: entry deleted for good (vault alive)");
    assert_eq!(
        [for_good[0], for_good[5], for_good[6]],
        [0, 0, 0],
        "a deleted entry left passwords in memory"
    );
    assert!(
        at("1.4: second entry, old password in its history (vault alive)")[0] >= 1,
        "scan finds the second entry history"
    );
    // the third field of step 1.5 was made unprotected by choice: its plain copies are the accepted
    // residue of unprotected values (column 10), everything else must be gone
    assert_eq!(
        at("1.3: after removing the files")[..10],
        [0; 10],
        "secrets left in memory: 1.3: after removing the files"
    );
    assert_eq!(
        at("1.3: after removing the files")[11..14],
        [0; 3],
        "attachment content left in memory: 1.3: after removing the files"
    );
    assert_eq!(
        at("1.3: after removing the files")[18..],
        [0; 7],
        "passkey secrets left in memory: 1.3: after removing the files"
    );
    // step 1.15: the scalar is wiped as soon as the key is dropped, the nonce as soon as the
    // signature is returned; the vault holds only the PEM, until lock()
    assert_eq!(
        at("start")[18..],
        [0; 7],
        "making the passkey needles left a secret behind"
    );
    let alive = at("1.15: key and its PKCS#8 DER (both alive)");
    assert!(
        alive[18] >= 1 && alive[19] >= 1,
        "scan finds the scalar in the DER and in the key: {:?}",
        &alive[18..]
    );
    assert_eq!(
        at("1.15: after drop(key, DER)")[18..],
        [0; 7],
        "a dropped key or DER left the scalar in memory"
    );
    let registered = at("1.15: registered and stored (registration + vault alive)");
    assert!(
        registered[19] >= 1 && registered[20] >= 1,
        "scan finds the key of the registration and the PEM of the entry"
    );
    assert_eq!(
        registered[18], 0,
        "storing the passkey left the scalar's bytes in memory"
    );
    let stored = at("1.15: after drop(registration) (vault alive)");
    assert!(stored[20] >= 1, "the vault holds the PEM");
    assert_eq!(
        [stored[18], stored[19]],
        [0, 0],
        "the scalar outlived the registration"
    );
    let signing = at("1.15: assertion signed with the key of the entry (key + vault alive)");
    assert!(signing[19] >= 1, "scan finds the key read from the entry");
    assert_eq!(
        [
            signing[18],
            signing[21],
            signing[22],
            signing[23],
            signing[24]
        ],
        [0; 5],
        "signing left the scalar's bytes or the nonce in memory"
    );
    for stage in [
        "1.15: after the assertion, key dropped (vault alive)",
        "1.15: saved with a passkey (vault alive)",
    ] {
        let c = at(stage);
        assert!(c[20] >= 1, "the vault holds the PEM: {stage}");
        assert_eq!(
            [c[18], c[19], c[21], c[22], c[23], c[24]],
            [0; 6],
            "passkey scalar or nonce left in memory: {stage}"
        );
    }
    assert_eq!(
        at("1.15: after the save, lock()")[18..],
        [0; 7],
        "passkey secrets left in memory after lock()"
    );
    // step 1.6: attachment content is wiped as soon as the vault and the caller let go of it
    let added = at("1.6: attachment added (vault alive)");
    assert_eq!(
        added[11], 1,
        "the vault holds exactly one copy of the content"
    );
    let read = at("1.6: attachment read on request (copy + vault alive)");
    assert_eq!(read[11], 2, "the copy read on request is the second one");
    assert_eq!(
        at("1.6: after drop(copy)")[11],
        1,
        "the copy read on request was not wiped"
    );
    let replaced = at("1.6: attachment replaced, the old content in the history (vault alive)");
    assert_eq!(
        [replaced[11], replaced[12]],
        [1, 1],
        "old content in the history, new content current"
    );
    assert_eq!(
        at("1.6: history attachment read on request (copy + vault alive)")[11],
        2
    );
    assert_eq!(
        at("1.6: after drop(history copy)")[11],
        1,
        "the copy of a history attachment was not wiped"
    );
    let cleared = at("1.6: history cleared after the replacement (vault alive)");
    assert_eq!(cleared[11], 0, "replaced content was not wiped");
    assert_eq!(cleared[12], 1, "the current content is still held");
    let deleted = at("1.6: attachment deleted, its content in the history (vault alive)");
    assert_eq!(deleted[12], 1, "deleted content is kept in the history");
    let gone = at("1.6: history cleared after the deletion (vault alive)");
    assert_eq!(gone[12], 0, "deleted content was not wiped");
    assert_eq!(at("1.6: attachment of a second entry (vault alive)")[13], 1);
    assert_eq!(
        at("1.6: second entry in the recycle bin (vault alive)")[13],
        1,
        "a recycled entry keeps its attachment"
    );
    assert_eq!(
        at("1.6: second entry deleted for good (vault alive)")[13],
        0,
        "an entry deleted for good left its attachment in memory"
    );
    assert_eq!(
        at("1.6: saved with an attachment (vault alive)")[11],
        1,
        "the save left no copy of the content besides the vault's"
    );
    assert_eq!(
        at("1.6: after the save, lock()")[11..14],
        [0; 3],
        "attachment content left in memory after lock()"
    );
    // step 1.7: the TOTP secret is wiped as soon as the vault and the caller let go of it
    let set = at("1.7: TOTP set (config dropped, vault alive)");
    assert!(
        set[16] >= 1,
        "scan finds the secret in the field of the vault"
    );
    assert_eq!(set[14], 0, "the decoded key outlived its configuration");
    let read = at("1.7: TOTP read (config + vault alive)");
    assert!(read[14] >= 1, "scan finds the key in a live configuration");
    assert_eq!(
        at("1.7: after drop(config)")[14],
        0,
        "the key of a dropped configuration was not wiped"
    );
    assert_eq!(
        at("1.7: code computed (vault alive)")[14],
        0,
        "computing a code left the key in memory"
    );
    let replaced = at("1.7: TOTP replaced, the old one in the history (vault alive)");
    assert!(
        replaced[16] >= 1 && replaced[17] >= 1,
        "the replaced secret is in the history, its replacement current"
    );
    let cleared = at("1.7: history cleared after the replacement (vault alive)");
    assert_eq!(cleared[16], 0, "a replaced TOTP secret was not wiped");
    assert!(cleared[17] >= 1, "the current secret is still held");
    assert!(
        at("1.7: TOTP removed, in the history (vault alive)")[17] >= 1,
        "a removed TOTP is kept in the history"
    );
    let removed = at("1.7: history cleared after the removal (vault alive)");
    assert_eq!(removed[17], 0, "a removed TOTP secret was not wiped");
    assert!(at("1.7: legacy seed added (vault alive)")[16] >= 1);
    let legacy = at("1.7: legacy TOTP replaced by a URI, the seed in the history (vault alive)");
    assert!(legacy[16] >= 1 && legacy[17] >= 1);
    let legacy_cleared = at("1.7: history cleared after the legacy replacement (vault alive)");
    assert_eq!(
        legacy_cleared[16], 0,
        "a replaced legacy seed was not wiped"
    );
    assert!(legacy_cleared[17] >= 1);
    assert_eq!(
        at("1.7: saved with a TOTP (vault alive)")[14..16],
        [0, 0],
        "the save left a decoded key in memory"
    );
    assert_eq!(
        at("1.7: after the save, lock()")[14..18],
        [0; 4],
        "TOTP secrets left in memory after lock()"
    );
    // step 1.5: the values of custom fields are wiped as soon as the vault lets go of them
    let added = at("1.5: protected custom field added (vault alive)");
    assert!(added[7] >= 1, "scan finds the protected field value");
    let replaced = at("1.5: value replaced, the old one in the history (vault alive)");
    assert!(
        replaced[7] >= 1 && replaced[8] >= 1,
        "the replaced value is in the history, its replacement is current"
    );
    let cleared = at("1.5: history cleared after the replacement (vault alive)");
    assert_eq!(cleared[7], 0, "a replaced field value was not wiped");
    assert!(cleared[8] >= 1, "the current value is still held");
    let deleted = at("1.5: field deleted, its value in the history (vault alive)");
    assert!(
        deleted[8] >= 1,
        "a deleted field's value is kept in the history"
    );
    let gone = at("1.5: history cleared after the deletion (vault alive)");
    assert_eq!(gone[8], 0, "a deleted field's value was not wiped");
    let second = at("1.5: second field added, deleted, history cleared (vault alive)");
    assert_eq!([second[7], second[8], second[9]], [0, 0, 0]);
    assert!(
        at("1.5: third field added (vault alive)")[10] >= 1,
        "scan finds the third field"
    );
    // made unprotected: the plain copy is the one that stays (unprotected values are accepted
    // residue); the protected one, in the history, goes with the history
    let unprotected =
        at("1.5: third field made unprotected, the protected copy in the history (vault alive)");
    assert!(
        unprotected[10] >= 2,
        "plain copy and protected copy in the history"
    );
    let after = at("1.5: history cleared after the field was made unprotected (vault alive)");
    assert!(
        after[10] <= 1,
        "the protected copy of an unprotected field was not wiped: {}",
        after[10]
    );
    let locked = at("1.5: after the save, lock()");
    assert_eq!(
        [
            locked[0], locked[1], locked[2], locked[7], locked[8], locked[9]
        ],
        [0; 6],
        "protected values left in memory after lock()"
    );
    for stage in [
        "after lock()",
        "second open, drop(vault) then drop(secret)",
        "after failed open (wrong key file)",
        "after drop(file buffer)",
        "after save, then lock()",
        "after removing the file",
    ] {
        assert_eq!(at(stage), [0; COLUMNS], "secrets left in memory: {stage}");
    }
}
