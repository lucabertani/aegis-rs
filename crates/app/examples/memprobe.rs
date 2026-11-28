//! Where the memory of an open database goes (step 4.8): the heap the core's model takes, what
//! the search index adds, and how much the open needs on the way (peak), with a counting
//! allocator over the system one. Prints one line per phase.
//!
//! `cargo run --release -p aegis-app --example memprobe -- <database> <password>`
//!
//! Only on copies of the databases in `testdata/`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static BLOCKS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded to the system allocator unchanged; the counters only observe.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let live = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(live, Ordering::Relaxed);
            BLOCKS.fetch_add(1, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: same contract as the caller's.
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        BLOCKS.fetch_sub(1, Ordering::Relaxed);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: same contract as the caller's.
        let new = unsafe { System.realloc(ptr, layout, new_size) };
        if !new.is_null() {
            LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
            let live = LIVE.fetch_add(new_size, Ordering::Relaxed) + new_size;
            PEAK.fetch_max(live, Ordering::Relaxed);
        }
        new
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn kib(bytes: usize) -> String {
    format!("{:.1} KiB", bytes as f64 / 1024.0)
}

fn phase(name: &str, base: usize) {
    let live = LIVE.load(Ordering::Relaxed);
    println!(
        "{name:<28} live {:>12}  (+{:>12} from start)  blocks {:>7}  peak so far {:>12}",
        kib(live),
        kib(live.saturating_sub(base)),
        BLOCKS.load(Ordering::Relaxed),
        kib(PEAK.load(Ordering::Relaxed)),
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    use aegis_core::search::SearchIndex;
    use aegis_core::vault::{Credentials, VaultFile};

    let mut args = std::env::args().skip(1);
    let (Some(database), Some(password)) = (args.next(), args.next()) else {
        return Err("usage: memprobe <database> <password>".into());
    };
    let base = LIVE.load(Ordering::Relaxed);
    phase("start", base);
    let file = VaultFile::open(
        std::path::Path::new(&database),
        Credentials::new().with_password(&password),
    )?;
    PEAK.store(LIVE.load(Ordering::Relaxed), Ordering::Relaxed);
    phase("vault open (core model)", base);
    let after_open = LIVE.load(Ordering::Relaxed);

    let vault = file.vault();
    let (mut entries, mut versions, mut attachment_bytes, mut attachments) = (0, 0, 0, 0);
    for entry in vault.entries() {
        entries += 1;
        versions += entry.history_count();
        for a in entry.attachments() {
            attachments += 1;
            attachment_bytes += a.size;
        }
    }
    let icons: usize = vault.custom_icons().map(|i| i.data().len()).sum();
    println!(
        "  entries {entries}, history versions {versions}, attachments of current versions {attachments} ({}), custom icons {}",
        kib(attachment_bytes),
        kib(icons)
    );

    let index = SearchIndex::build(vault);
    phase("search index built", base);
    println!(
        "  index: {} (its own estimate {})",
        kib(LIVE.load(Ordering::Relaxed) - after_open),
        kib(index.memory_bytes())
    );
    drop(index);
    // what the tray keeps (step 4.8): the file's bytes and the parked key, the model goes
    let (parked, key) = file.park().map_err(|refusal| refusal.to_string())?;
    let key_bytes = zeroize::Zeroizing::new(key.expose_bytes().to_vec());
    drop(key);
    drop(file);
    phase("parked (model dropped)", base);
    println!("  file bytes kept: {}", kib(parked.len()));

    // what bringing the database back costs (no key derivation): the vault, then the index
    for round in 0..5 {
        let started = std::time::Instant::now();
        let back = parked.reopen(aegis_core::vault::ParkedKey::from_bytes(&key_bytes))?;
        let opened = started.elapsed();
        let index = SearchIndex::build(back.vault());
        println!(
            "  reopen from the parked key, round {round}: {:.1} ms (+ index {:.1} ms)",
            opened.as_secs_f64() * 1000.0,
            (started.elapsed() - opened).as_secs_f64() * 1000.0
        );
        drop(index);
        drop(back);
    }
    Ok(())
}
