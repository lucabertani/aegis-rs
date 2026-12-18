//! Memory used by a database that holds attachments (step 1.6). Windows and macOS, all
//! `#[ignore]`.
//!
//! `cargo test -p aegis-core --release --test attachment_memory -- --ignored --nocapture measure`
//!
//! The parent test writes one database per size (0, 1, 20 and 100 MB of attachments of 1 MB
//! each, random so they do not compress, 50 entries, AES-KDF with few rounds) into a temporary
//! directory, then runs this same test binary again as a child process for each file, so that
//! every measurement starts from a fresh process (no heap left over by the previous one). The
//! child opens the file through `VaultFile`, and prints, after each stage:
//!
//! - `alloc`: bytes the process has allocated from the global allocator right now (a counting
//!   allocator wraps `System`); the exact, repeatable number;
//! - `peak`: the largest value of `alloc` since the previous stage;
//! - `pws`: on Windows the private working set (`PrivateWorkingSetSize` of `GetProcessMemoryInfo`), the
//!   metric of the PLAN (Task Manager's "Memory" column); it also depends on what Windows has
//!   trimmed, so it is a confirmation, not the primary number. On macOS the physical footprint
//!   (the "Memory" column of Activity Monitor);
//! - `peakws`: the process's peak working set, or footprint, so far.
//!
//! Stages: `start`, `open` (open + decrypt + parse), `list` (list the attachments of every
//! entry, sizes only), `read-held` (one 1 MB attachment read on request, buffer alive), `read`
//! (the buffer dropped), `save` (atomic save with verification) and `lock`.

#![cfg(any(windows, target_os = "macos"))]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use std::{
    alloc::{GlobalAlloc, Layout, System},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

use aegis_core::vault::{Credentials, SaveOptions, VaultFile};
use keepass::{
    config::{DatabaseConfig, KdfConfig},
    db::{Value, fields},
};

const PASSWORD: &str = "attachment-memory-pw";
const ENTRIES: usize = 50;
const ATTACHMENT_SIZE: usize = 1024 * 1024;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

fn grow(by: usize) {
    let now = CURRENT.fetch_add(by, Ordering::Relaxed) + by;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded unchanged to `System`; the counters are only bookkeeping.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            grow(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            grow(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            grow(new_size);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[cfg(windows)]
mod system {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    #[allow(non_snake_case)]
    struct ProcessMemoryCountersEx2 {
        cb: u32,
        PageFaultCount: u32,
        PeakWorkingSetSize: usize,
        WorkingSetSize: usize,
        QuotaPeakPagedPoolUsage: usize,
        QuotaPagedPoolUsage: usize,
        QuotaPeakNonPagedPoolUsage: usize,
        QuotaNonPagedPoolUsage: usize,
        PagefileUsage: usize,
        PeakPagefileUsage: usize,
        PrivateUsage: usize,
        PrivateWorkingSetSize: u64,
        SharedCommitUsage: u64,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            counters: *mut ProcessMemoryCountersEx2,
            cb: u32,
        ) -> i32;
    }

    /// `(private working set, peak working set)` of this process, in bytes.
    pub fn process_memory() -> (u64, usize) {
        let mut counters = ProcessMemoryCountersEx2 {
            cb: size_of::<ProcessMemoryCountersEx2>() as u32,
            ..Default::default()
        };
        // SAFETY: the structure is the documented layout of PROCESS_MEMORY_COUNTERS_EX2 and `cb`
        // is its size; the call only fills it.
        let ok =
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb) };
        assert_ne!(ok, 0, "GetProcessMemoryInfo failed");
        (counters.PrivateWorkingSetSize, counters.PeakWorkingSetSize)
    }
}

#[cfg(target_os = "macos")]
mod system {
    /// `rusage_info_v4` of `sys/resource.h` without its first 16 bytes, the identifier of the
    /// executable: all the rest are 64-bit numbers.
    #[repr(C)]
    struct Usage {
        uuid: [u8; 16],
        numbers: [u64; NUMBERS],
    }
    const NUMBERS: usize = 35;
    /// `ri_phys_footprint`, the "Memory" column of Activity Monitor.
    const FOOTPRINT: usize = 7;
    /// `ri_lifetime_max_phys_footprint`
    const PEAK_FOOTPRINT: usize = 28;
    /// `RUSAGE_INFO_V4`
    const FLAVOR: i32 = 4;

    unsafe extern "C" {
        fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut Usage) -> i32;
    }

    /// `(physical footprint, its peak)` of this process, in bytes.
    pub fn process_memory() -> (u64, usize) {
        let mut usage = Usage {
            uuid: [0; 16],
            numbers: [0; NUMBERS],
        };
        // SAFETY: the structure has the size and the layout of the flavor asked for; the call only
        // fills it.
        let status = unsafe { proc_pid_rusage(std::process::id() as i32, FLAVOR, &raw mut usage) };
        assert_eq!(status, 0, "proc_pid_rusage failed");
        (
            usage.numbers[FOOTPRINT],
            usage.numbers[PEAK_FOOTPRINT] as usize,
        )
    }
}

use system::process_memory;

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Prints one measurement line and starts a new peak window.
fn report(stage: &str) {
    let (pws, peak_ws) = process_memory();
    let alloc = CURRENT.load(Ordering::Relaxed);
    let peak = PEAK.swap(alloc, Ordering::Relaxed);
    println!(
        "MEM {stage} alloc={:.2} peak={:.2} pws={:.2} peakws={:.2}",
        mib(alloc as u64),
        mib(peak as u64),
        mib(pws),
        mib(peak_ws as u64),
    );
}

/// Pseudo-random bytes that do not compress (xorshift64*).
fn random_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Writes a database with `megabytes` attachments of 1 MB, spread over `ENTRIES` entries.
fn write_database(path: &Path, megabytes: usize) {
    let mut config = DatabaseConfig::default();
    config.kdf_config = KdfConfig::Aes { rounds: 1_000 };
    let mut db = keepass::Database::with_config(config);
    for index in 0..ENTRIES {
        db.root_mut().add_entry().edit(|entry| {
            entry.set_unprotected(fields::TITLE, format!("entry {index}"));
            entry.set_unprotected(fields::USERNAME, format!("user{index}"));
            entry.set_protected(fields::PASSWORD, format!("password-{index}"));
            entry.set_unprotected(
                fields::URL,
                format!("https://site{index}.example.com/login"),
            );
            entry.set_unprotected(fields::NOTES, "a note of some length to look like data");
        });
    }
    let ids: Vec<_> = db.root().entries().map(|entry| entry.id()).collect();
    for number in 0..megabytes {
        let data = random_bytes(number as u64 + 1, ATTACHMENT_SIZE);
        if let Some(mut entry) = db.entry_mut(ids[number % ids.len()]) {
            entry.add_attachment(format!("file{number}.bin"), Value::protected(data));
        }
    }
    let key = keepass::DatabaseKey::new().with_password(PASSWORD);
    let mut out = std::fs::File::create(path).expect("create");
    db.save(&mut out, key).expect("save");
}

/// The child: one stage list for the database named by `AEGIS_ATT_FILE`.
#[test]
#[ignore = "run by `measure`"]
fn child() {
    let Ok(path) = std::env::var("AEGIS_ATT_FILE") else {
        return;
    };
    let copy = PathBuf::from(&path).with_extension("copy.kdbx");
    std::fs::copy(&path, &copy).expect("copy");
    report("start");
    let mut file =
        VaultFile::open(&copy, Credentials::new().with_password(PASSWORD)).expect("open");
    report("open");
    let mut total = 0usize;
    let mut biggest = None;
    for entry in file.vault().entries() {
        for attachment in entry.attachments() {
            total += attachment.size;
            if biggest.is_none() {
                biggest = Some((entry.id(), attachment.name.to_owned()));
            }
        }
    }
    std::hint::black_box(total);
    report("list");
    if let Some((entry, name)) = biggest {
        read_one(&file, entry, &name);
        report("read");
    }
    file.vault_mut().set_description("touch").expect("edit");
    file.save(SaveOptions::default()).expect("save");
    report("save");
    file.lock();
    report("lock");
}

/// Reads one attachment's content through the public API, if there is one; a build without
/// the on-demand API (the "before" numbers) has nothing to read.
fn read_one(file: &VaultFile, entry: aegis_core::vault::EntryId, name: &str) {
    let content = file.vault().read_attachment(entry, name).expect("read");
    std::hint::black_box(content.len());
    report("read-held");
    drop(content);
}

/// Parent: all sizes, then a table.
#[test]
#[ignore = "writes up to 100 MB; run with --release"]
fn measure() {
    let dir = std::env::temp_dir().join(format!("aegis-att-mem-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let exe = std::env::current_exe().expect("exe");
    for megabytes in [0usize, 1, 20, 100] {
        let path = dir.join(format!("att{megabytes}.kdbx"));
        write_database(&path, megabytes);
        let size = std::fs::metadata(&path).expect("stat").len();
        println!("== {megabytes} MB of attachments, file {:.2} MB", mib(size));
        let output = Command::new(&exe)
            .args([
                "--exact",
                "child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("AEGIS_ATT_FILE", &path)
            .output()
            .expect("run child");
        let text = String::from_utf8_lossy(&output.stdout);
        // the harness prints "test child ... " before the first line of the child
        for line in text
            .lines()
            .filter_map(|line| line.find("MEM ").map(|at| &line[at..]))
        {
            println!("{line}");
        }
        assert!(output.status.success(), "child failed: {text}");
        std::fs::remove_file(&path).ok();
        std::fs::remove_file(path.with_extension("copy.kdbx")).ok();
    }
    std::fs::remove_dir_all(&dir).ok();
}
