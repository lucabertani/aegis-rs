//! Secret hygiene of `aegis_core::vault`, adapted from `vendor/keepass/tests/hygiene.rs`.
//!
//! Builds a database protected by a password **and** a key file, opens it through the public
//! API with credentials built at run time, reads the entry password through the secret
//! accessor, saves it to disk through `VaultFile` (atomic save with verification, which
//! decrypts the new file a second time), then drops/locks everything and scans this process's committed, private,
//! read-write memory (heap and stacks, not the executable image) for copies of the master
//! password, the entry password and the key-file content.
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

use aegis_core::vault::{Credentials, SaveOptions, Vault, VaultFile};
use keepass::{
    config::{DatabaseConfig, KdfConfig},
    db::fields,
};
use zeroize::Zeroizing;

const ENTRY_PW: &str = "Qx8$wVrT-needle-ENTRYPW-6604";
const MASTER_PW: &str = "Qx8$wVrT-needle-MASTERPW-2297";
/// A "bare" key file (neither XML, 32 bytes nor 64 hex characters): KeePass hashes its content.
const KEY_FILE: &[u8] = b"Qx8$wVrT-needle-KEYFILE-9153-padding-padding-padding";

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
}

impl Needles {
    fn new() -> Self {
        // distinctive tails of the secrets (the shared prefix is common to all three)
        Needles {
            entry_pw: shifted(b"ENTRYPW-6604"),
            master_pw: shifted(b"MASTERPW-2297"),
            key_file: shifted(b"KEYFILE-9153-padding-padding-padding"),
        }
    }

    fn counts_in(&self, bytes: &[u8]) -> [usize; 3] {
        [
            count_in(bytes, &self.entry_pw),
            count_in(bytes, &self.master_pw),
            count_in(bytes, &self.key_file),
        ]
    }

    fn counts(&self) -> [usize; 3] {
        [
            count(&self.entry_pw),
            count(&self.master_pw),
            count(&self.key_file),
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

#[test]
fn no_secret_left_in_memory_after_lock() {
    let needles = Needles::new();
    let mut rows: Vec<(&str, [usize; 3])> = Vec::new();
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
    std::fs::remove_dir_all(&dir).unwrap();
    report("after removing the file");

    println!("| stage | entry password | master password | key file |");
    println!("|---|---|---|---|");
    for (stage, c) in &rows {
        println!("| {} | {} | {} | {} |", stage, c[0], c[1], c[2]);
    }
    println!(
        "| (in the saved file's bytes) | {} | {} | {} |",
        in_file[0], in_file[1], in_file[2]
    );
    assert_eq!(in_file, [0; 3], "the saved file holds no plaintext secret");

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
    for stage in [
        "after lock()",
        "second open, drop(vault) then drop(secret)",
        "after failed open (wrong key file)",
        "after drop(file buffer)",
        "after save, then lock()",
        "after removing the file",
    ] {
        assert_eq!(at(stage), [0; 3], "secrets left in memory: {stage}");
    }
}
