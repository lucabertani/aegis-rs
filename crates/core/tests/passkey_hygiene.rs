//! Secret hygiene of passkeys (step 7.1), with the scan of `hygiene.rs`: the private key of a
//! passkey (its scalar, and the same scalar as base64 inside the PEM text KeePassXC stores) must
//! be gone from this process's committed, private, read-write memory once the code that held it
//! lets go of it: a key made from bytes, written as PEM, read back, used to register and to sign;
//! then stored in an entry, read back from it, saved in a file and the vault locked.
//!
//! The scalar is a string literal (its only copies outside the image are the ones the code makes);
//! the search patterns are stored shifted by +1 so that they never match themselves.
//!
//! Must be the only test of this binary. Windows only. `cargo test -p aegis-core --test
//! passkey_hygiene -- --nocapture` prints the counts; add `--release` for the optimized build.

#![cfg(windows)]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing
)]

use std::{ffi::c_void, hint::black_box};

use aegis_core::passkey::{self, AuthenticatorOptions, PasskeyKey, client_data_hash};
use aegis_core::vault::{
    CreateOptions, Credentials, CryptoSettings, DEFAULT_PASSKEY_TAG, EntryFields, Kdf, NewPasskey,
    SaveOptions, VaultFile,
};

/// The scalar of the test key: 32 bytes that are a valid P-256 scalar (ASCII, below the order).
const SCALAR: &[u8; 32] = b"Qx8$wVrT-needle-PASSKEY-SCALAR-1";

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

/// Shifted patterns: the scalar's first 24 bytes, and the 16 characters of base64 that the
/// scalar's first 12 bytes make in the PEM (the scalar starts at byte 36 of the DER, a multiple
/// of 3, so its base64 starts at character 48 of the first line of the body, which has 64).
struct Needles {
    scalar: Vec<u8>,
    pem: Vec<u8>,
}

impl Needles {
    fn new() -> Self {
        let pem_text = {
            let key = PasskeyKey::from_scalar(black_box(SCALAR)).unwrap();
            let pem = key.to_pkcs8_pem();
            // the first line of the body: the scalar's base64 starts at its character 48
            let body: String = pem.lines().nth(1).unwrap().to_owned();
            // shifted at once; the plain copies are wiped (Zeroizing) or never hold the needle
            let mut body = zeroize::Zeroizing::new(body);
            let shifted = shifted(&body.as_bytes()[48..64]);
            body.clear();
            shifted
        };
        Self {
            scalar: shifted(&SCALAR[..24]),
            pem: pem_text,
        }
    }

    fn counts(&self) -> (usize, usize) {
        (count(&self.scalar), count(&self.pem))
    }
}

#[test]
fn passkey_secrets_are_wiped() {
    let needles = Needles::new();
    let mut rows: Vec<(&str, (usize, usize))> = Vec::new();
    let report = |label: &'static str, rows: &mut Vec<(&str, (usize, usize))>| {
        rows.push((label, needles.counts()));
    };
    report("start (after the needles were made)", &mut rows);

    // the authenticator alone: key from bytes, PEM out and back, register, sign
    {
        let key = PasskeyKey::from_scalar(black_box(SCALAR)).unwrap();
        let pem = key.to_pkcs8_pem();
        let back = PasskeyKey::from_pkcs8_pem(&pem).unwrap();
        let registration = passkey::register_with(
            "example.com",
            back,
            vec![1; 32],
            &AuthenticatorOptions::default(),
        )
        .unwrap();
        let hash = client_data_hash(b"{\"type\":\"webauthn.get\"}");
        let signed = passkey::assert(
            &registration.key,
            "example.com",
            &hash,
            &AuthenticatorOptions::default(),
        )
        .unwrap();
        black_box(&signed);
        // a control: a plain copy of the scalar must be found while it lives (the key itself
        // keeps the scalar in another form, so it is not looked for)
        let mut copy = zeroize::Zeroizing::new(vec![0u8; 32]);
        copy.copy_from_slice(black_box(SCALAR));
        black_box(&copy);
        report("authenticator: key, PEM, registration alive", &mut rows);
    }
    report("authenticator: all dropped", &mut rows);

    // the vault: stored in an entry, read back and used, saved, locked
    let dir = std::env::temp_dir().join(format!("aegis-passkey-hygiene-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("passkey.kdbx");
    {
        let settings = CryptoSettings {
            kdf: Kdf::AesKdf { rounds: 1_000 },
            ..CryptoSettings::default()
        };
        let credentials = Credentials::new().with_password(black_box("hygiene-pw"));
        let mut file = VaultFile::create(
            &path,
            "Passkey hygiene",
            credentials,
            &settings,
            &CreateOptions::default(),
        )
        .unwrap();
        let vault = file.vault_mut();
        let root = vault.root().id();
        let entry = vault
            .create_entry(root, &EntryFields::new().title("Site"))
            .unwrap();
        {
            let key = PasskeyKey::from_scalar(black_box(SCALAR)).unwrap();
            vault
                .set_passkey(
                    entry,
                    &NewPasskey {
                        relying_party: "example.com",
                        username: "alice",
                        credential_id: &[7; 32],
                        user_handle: b"alice",
                        key: &key,
                    },
                    DEFAULT_PASSKEY_TAG,
                )
                .unwrap();
        }
        {
            let view = vault.entry(entry).unwrap();
            let key = view.passkey_key().unwrap();
            let info = view.passkey().unwrap();
            let signed = passkey::assert(
                &key,
                &info.relying_party,
                &[0; 32],
                &info.assertion_options(),
            )
            .unwrap();
            black_box(&signed);
        }
        report("vault: stored, read and used (vault alive)", &mut rows);
        file.save(SaveOptions::default()).unwrap();
        report("vault: saved (vault alive)", &mut rows);
        file.lock();
    }
    report("vault: locked", &mut rows);
    let saved = std::fs::read(&path).unwrap();
    let in_file = (
        count_in(&saved, &needles.scalar),
        count_in(&saved, &needles.pem),
    );
    let _ = std::fs::remove_dir_all(&dir);

    println!("{:<50} {:>7} {:>7}", "", "scalar", "PEM");
    for (label, (scalar, pem)) in &rows {
        println!("{label:<50} {scalar:>7} {pem:>7}");
    }
    println!(
        "{:<50} {:>7} {:>7}",
        "(in the saved file)", in_file.0, in_file.1
    );

    let at = |label: &str| rows.iter().find(|(l, _)| *l == label).unwrap().1;
    assert_eq!(at("start (after the needles were made)"), (0, 0));
    // controls: the scan finds what is alive
    let alive = at("authenticator: key, PEM, registration alive");
    assert!(
        alive.0 >= 1 && alive.1 >= 1,
        "the scan does not find live secrets: {alive:?}"
    );
    assert!(
        at("vault: saved (vault alive)").1 >= 1,
        "the PEM of the entry is not found while the vault is alive"
    );
    assert_eq!(
        at("authenticator: all dropped"),
        (0, 0),
        "a passkey key left in memory"
    );
    assert_eq!(
        at("vault: locked"),
        (0, 0),
        "a passkey key left in memory after lock()"
    );
    assert_eq!(in_file, (0, 0), "the saved file holds the key in the clear");
}
