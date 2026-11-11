//! Aegis: secret-hygiene check, adapted from `spikes/kdbx/src/hygiene.rs`.
//!
//! Scans this process's own committed, private, read-write memory (heap and stacks, not the
//! executable image) for copies of known secrets after each stage of a save / open / drop cycle.
//! The needles are string literals, so their only copies outside the image are the ones the
//! crate (or this test) makes; the search patterns are stored shifted by +1 so that they never
//! match themselves. Hash needles (password hash = key element, composite key) are computed on a
//! short-lived thread whose stack is released when it exits.
//!
//! The secrets are built at run time (`black_box`), as an application gets them from its UI: when
//! a key is built straight from a string literal, an optimized build may materialize the constant
//! in the caller's stack frame, which no code in this crate can reach (observed: one copy of the
//! master password in release builds).
//!
//! Must be the only test of this binary (nothing else may allocate while scanning). Windows only.
//! Run with `--nocapture` to see the table; `cargo test --release` measures the optimized build.

#![cfg(all(windows, feature = "save_kdbx4"))]
#![allow(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::ffi::c_void;

use keepass::{
    db::{fields, Value},
    Database, DatabaseKey,
};
use sha2::{Digest, Sha256};

const ENTRY_PW: &str = "Zq7#pLmN-needle-PASS-4491";
const MASTER_PW: &str = "Zq7#pLmN-needle-MASTER-8812";
const ATTACH: &[u8] = b"Zq7#pLmN-needle-ATTACHMENT-5530-padding-padding";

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
extern "system" {
    fn VirtualQuery(address: *const c_void, buffer: *mut MemoryBasicInformation, length: usize) -> usize;
}

const MEM_COMMIT: u32 = 0x1000;
const MEM_PRIVATE: u32 = 0x20000;
const PAGE_READWRITE: u32 = 0x04;

fn shifted(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.wrapping_add(1)).collect()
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
    attachment: Vec<u8>,
    key_element: Vec<u8>,
    composite_key: Vec<u8>,
}

impl Needles {
    fn new() -> Self {
        // the hashes are computed on another thread: its stack (with the hasher state) is freed
        let (key_element, composite_key) = std::thread::spawn(|| {
            let mut element = Sha256::digest(MASTER_PW.as_bytes());
            let mut composite = Sha256::digest(element);
            let out = (shifted(&element), shifted(&composite));
            element.iter_mut().for_each(|b| *b = 0);
            composite.iter_mut().for_each(|b| *b = 0);
            out
        })
        .join()
        .unwrap();
        Needles {
            entry_pw: shifted(b"PASS-4491"),
            master_pw: shifted(b"MASTER-8812"),
            attachment: shifted(b"ATTACHMENT-5530-padding-padding"),
            key_element,
            composite_key,
        }
    }

    fn counts(&self) -> [usize; 5] {
        [
            count(&self.entry_pw),
            count(&self.master_pw),
            count(&self.attachment),
            count(&self.key_element),
            count(&self.composite_key),
        ]
    }
}

fn master_key() -> DatabaseKey {
    // the password as the application would hold it: a runtime buffer, zeroized after use
    let password = zeroize::Zeroizing::new(std::hint::black_box(MASTER_PW).to_string());
    DatabaseKey::new().with_password(&password)
}

#[test]
fn no_secret_left_in_memory_after_drop() {
    let needles = Needles::new();
    let mut rows: Vec<(&str, [usize; 5])> = Vec::new();
    let mut report = |stage: &'static str| rows.push((stage, needles.counts()));

    report("start");
    let mut db = Database::new();
    db.root_mut().add_entry().edit(|e| {
        e.set_unprotected(fields::TITLE, "needle");
        e.set_protected(fields::PASSWORD, std::hint::black_box(ENTRY_PW).to_string());
        e.add_attachment("a.bin", Value::protected(std::hint::black_box(ATTACH).to_vec()));
    });
    report("db built in memory (live db)");
    let mut file = Vec::new();
    db.save(&mut file, master_key()).unwrap();
    report("after save (db alive, key consumed)");
    drop(db);
    report("after drop(db)");
    let db2 = Database::parse(&file, master_key()).unwrap();
    assert_eq!(db2.iter_all_entries().next().unwrap().get(fields::PASSWORD), Some(ENTRY_PW));
    report("after open (db2 alive)");
    drop(db2);
    report("after drop(db2)");
    drop(file);
    report("after drop(file buffer)");

    println!("| stage | entry password | master password | attachment | key element (sha256 pw) | composite key |");
    println!("|---|---|---|---|---|---|");
    for (stage, c) in &rows {
        println!("| {} | {} | {} | {} | {} | {} |", stage, c[0], c[1], c[2], c[3], c[4]);
    }

    let last = rows.last().unwrap().1;
    let after_first_drop = rows[3].1;
    assert_eq!(last, [0; 5], "secrets left in memory after dropping everything");
    assert_eq!(after_first_drop, [0; 5], "secrets left in memory after save + drop(db)");
}
