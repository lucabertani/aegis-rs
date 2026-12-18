//! The scan of this process's memory that the hygiene tests share: how many copies of a secret
//! are in the memory the process can write (heap and stacks), and not in the executable image.
//!
//! The pattern is given shifted by +1 ([`shifted`]), so that it never matches itself. Nothing
//! else may run or allocate while it scans: a test that uses it is the only one of its binary.
//!
//! A scan that sees nothing would look like a success: `memory_scan.rs` checks that it finds what
//! is there.

#![allow(dead_code, reason = "each test uses its own part")]

pub fn shifted(s: &[u8]) -> Vec<u8> {
    s.iter().map(|b| b.wrapping_add(1)).collect()
}

/// Number of non-overlapping occurrences of the (shifted) pattern in `bytes`.
pub fn count_in(bytes: &[u8], pattern: &[u8]) -> usize {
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
pub fn count(pattern: &[u8]) -> usize {
    let mut total = 0;
    system::for_each_range(|bytes| total += count_in(bytes, pattern));
    total
}

#[cfg(windows)]
mod system {
    use std::ffi::c_void;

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

    /// Every committed, private, read-write region.
    pub fn for_each_range(mut visit: impl FnMut(&[u8])) {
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
                visit(unsafe { std::slice::from_raw_parts(base as *const u8, region) });
            }
            address = base + region;
            if address == 0 {
                break;
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod system {
    /// `vm_region_submap_info_64` of `mach/vm_region.h`, as the words the call counts (the header
    /// packs it at 4 bytes): only the fields read here have a name.
    const INFO_WORDS: usize = 21;
    const PROTECTION: usize = 0;
    /// `shadow_depth` (2 bytes), `external_pager` (1), `share_mode` (1).
    const SHARE_MODE_WORD: usize = 11;

    const READ_WRITE: i32 = 1 | 2;
    /// `SM_EMPTY`: reserved, never written.
    const EMPTY: u8 = 3;
    /// `VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_PAGED_OUT`: the page has a content, in
    /// memory, compressed or in the swap file.
    const HAS_CONTENT: i32 = 0x1 | 0x10;
    /// `SHARED_REGION_BASE_ARM64` and its end: the libraries of the system, with 50 MB of static
    /// data of theirs. They are images, as the DLLs that the scan of Windows leaves out.
    const LIBRARIES: std::ops::Range<u64> = 0x1_8000_0000..0xf_c000_0000;
    /// How many pages are asked about at a time.
    const PAGES: usize = 2048;

    unsafe extern "C" {
        static mach_task_self_: u32;
        static vm_page_size: usize;
        fn mach_vm_region_recurse(
            task: u32,
            address: *mut u64,
            size: *mut u64,
            depth: *mut u32,
            info: *mut i32,
            count: *mut u32,
        ) -> i32;
        fn mach_vm_page_range_query(
            task: u32,
            address: u64,
            size: u64,
            dispositions: u64,
            count: *mut u64,
        ) -> i32;
    }

    /// Every run of pages with a content in the read-write regions. The allocator reserves
    /// hundreds of megabytes it never touches: reading them would only fill them with zeros.
    /// Allocates nothing.
    pub fn for_each_range(mut visit: impl FnMut(&[u8])) {
        // SAFETY: two values the system sets before the program starts and never changes.
        let (task, page) = unsafe { (mach_task_self_, vm_page_size) };
        let mut address = 0_u64;
        loop {
            let mut size = 0_u64;
            let mut info = [0_i32; INFO_WORDS];
            let mut words = INFO_WORDS as u32;
            // deep enough to enter every submap and get the regions inside
            let mut depth = 64_u32;
            // SAFETY: a question about this process's address space; every pointer is valid, and
            // `words` says how long `info` is.
            let status = unsafe {
                mach_vm_region_recurse(
                    task,
                    &raw mut address,
                    &raw mut size,
                    &raw mut depth,
                    info.as_mut_ptr(),
                    &raw mut words,
                )
            };
            if status != 0 {
                // KERN_INVALID_ADDRESS: nothing after the last region
                break;
            }
            let share_mode = info[SHARE_MODE_WORD].to_ne_bytes()[3];
            if LIBRARIES.contains(&address) {
                address = LIBRARIES.end;
                continue;
            }
            if info[PROTECTION] & READ_WRITE == READ_WRITE && share_mode != EMPTY {
                runs(task, page, address, size, &mut visit);
            }
            address += size;
        }
    }

    fn runs(task: u32, page: usize, start: u64, size: u64, visit: &mut impl FnMut(&[u8])) {
        let step = page as u64;
        let end = start + size;
        let mut at = start;
        let mut run: Option<u64> = None;
        let mut finish = |from: u64, to: u64| {
            // SAFETY: pages of a readable region that have a content; nothing else runs while this
            // test scans, so the region stays.
            visit(unsafe { std::slice::from_raw_parts(from as *const u8, (to - from) as usize) });
        };
        while at < end {
            let mut pages = [0_i32; PAGES];
            let asked = ((end - at) / step).min(PAGES as u64);
            let mut count = asked;
            // SAFETY: `pages` has room for `asked` answers, one for each page of the range.
            let status = unsafe {
                mach_vm_page_range_query(
                    task,
                    at,
                    asked * step,
                    pages.as_mut_ptr() as u64,
                    &raw mut count,
                )
            };
            assert_eq!((status, count), (0, asked), "mach_vm_page_range_query");
            for disposition in &pages[..asked as usize] {
                if disposition & HAS_CONTENT == 0 {
                    if let Some(from) = run.take() {
                        finish(from, at);
                    }
                } else if run.is_none() {
                    run = Some(at);
                }
                at += step;
            }
        }
        if let Some(from) = run {
            finish(from, end);
        }
    }
}
