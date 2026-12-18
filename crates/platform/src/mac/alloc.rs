//! The allocator of the program on macOS: the system's for small blocks, while the large ones (from
//! [`LARGE`] bytes) come straight from the kernel with `mmap` and go back with `munmap`.
//!
//! Why (A5 of `PLAN-MACOS.md`): the allocator of macOS keeps the large blocks it frees in a cache
//! of its own, and counts them in the physical footprint (the "Memory" column of Activity Monitor)
//! until they are used again; `malloc_zone_pressure_relief` does not empty it (measured on macOS
//! 27.3). On a Retina screen the software renderer frees a framebuffer of about 9 MB on every frame,
//! and opening a database frees what the decryption needed: with the cache the window counted
//! 58 MB with nothing open, against 38 MB without. A block given back with `munmap` leaves the
//! footprint at once, and the kernel fills its pages with zeros before anyone uses them again.
//!
//! Which way a block went is told by the size in its [`Layout`], which Rust passes again, the same,
//! when the block is freed or resized: large and aligned to at most [`PAGE`] means `mmap`.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ptr;

/// From this size a block is mapped on its own: the frame buffers, the attachments, the files
/// read whole. The blocks of the model of a database are far smaller.
pub const LARGE: usize = 256 * 1024;

/// The smallest page of macOS (Intel; Apple silicon has 16 KiB): what `mmap` aligns to at least.
const PAGE: usize = 4096;

/// [`GlobalAlloc`] as described in the [module documentation](self).
#[derive(Debug, Clone, Copy, Default)]
pub struct MacAllocator;

fn mapped(size: usize, align: usize) -> bool {
    size >= LARGE && align <= PAGE
}

/// A new mapping of `size` bytes, read and write, private, filled with zeros; null if the kernel
/// has none.
fn map(size: usize) -> *mut u8 {
    // SAFETY: an anonymous mapping at an address the kernel chooses touches no existing memory.
    let address = unsafe {
        libc::mmap(
            ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANON,
            -1,
            0,
        )
    };
    if address == libc::MAP_FAILED {
        ptr::null_mut()
    } else {
        address.cast::<u8>()
    }
}

// SAFETY: every block is either the system allocator's, used only through it, or a mapping of its
// own made by `map` with at least the size asked and page alignment (at least the alignment asked,
// see `mapped`); `dealloc` and `realloc` tell the two apart by the layout, which the caller must
// pass as it was given.
unsafe impl GlobalAlloc for MacAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if mapped(layout.size(), layout.align()) {
            map(layout.size())
        } else {
            // SAFETY: the caller's contract, forwarded.
            unsafe { System.alloc(layout) }
        }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if mapped(layout.size(), layout.align()) {
            // a new mapping is already all zeros
            map(layout.size())
        } else {
            // SAFETY: the caller's contract, forwarded.
            unsafe { System.alloc_zeroed(layout) }
        }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if mapped(layout.size(), layout.align()) {
            // SAFETY: the block is a whole mapping of this size made by `map` (same layout).
            unsafe {
                libc::munmap(block.cast::<libc::c_void>(), layout.size());
            }
        } else {
            // SAFETY: the caller's contract, forwarded.
            unsafe { System.dealloc(block, layout) }
        }
    }

    unsafe fn realloc(&self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let before = mapped(layout.size(), layout.align());
        let after = mapped(new_size, layout.align());
        if !before && !after {
            // SAFETY: the caller's contract, forwarded.
            return unsafe { System.realloc(block, layout, new_size) };
        }
        if before && after && layout.size().div_ceil(PAGE) == new_size.div_ceil(PAGE) {
            // the same pages hold the new size
            return block;
        }
        // SAFETY: the caller guarantees that the new size, rounded to the alignment, does not
        // overflow, and the alignment is the one of a valid layout.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        // SAFETY: a non-zero size (`new_size` is non-zero for realloc).
        let moved = unsafe { self.alloc(new_layout) };
        if !moved.is_null() {
            // SAFETY: both blocks are valid for the smaller of the two sizes and are distinct.
            unsafe {
                ptr::copy_nonoverlapping(block, moved, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
        }
        moved
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every unit test of the crate runs over it, as the program does.
    #[global_allocator]
    static TESTED: MacAllocator = MacAllocator;

    /// Physical footprint of this process, in bytes.
    fn footprint() -> u64 {
        // SAFETY: an all-zero rusage_info_v4 is valid (plain integers).
        let mut usage: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
        // SAFETY: the buffer is the structure of the flavor asked for; the call only fills it.
        let status = unsafe {
            libc::proc_pid_rusage(
                libc::getpid(),
                libc::RUSAGE_INFO_V4,
                (&raw mut usage).cast::<libc::rusage_info_t>(),
            )
        };
        assert_eq!(status, 0);
        usage.ri_phys_footprint
    }

    fn layout(size: usize) -> Layout {
        Layout::from_size_align(size, 8).unwrap()
    }

    /// Whether the system allocator owns the block.
    fn in_malloc(block: *mut u8) -> bool {
        // SAFETY: malloc_size accepts any pointer and answers 0 for one it does not own.
        unsafe { libc::malloc_size(block.cast::<libc::c_void>()) > 0 }
    }

    #[test]
    fn small_blocks_are_the_systems_and_large_ones_are_mapped() {
        let allocator = MacAllocator;
        for (size, system) in [
            (16, true),
            (LARGE - 1, true),
            (LARGE, false),
            (9 << 20, false),
        ] {
            // SAFETY: non-zero sizes; each block is freed with its own layout.
            unsafe {
                let block = allocator.alloc(layout(size));
                assert!(!block.is_null());
                assert_eq!(in_malloc(block), system, "size {size}");
                block.write_bytes(0xA5, size);
                allocator.dealloc(block, layout(size));
            }
        }
    }

    #[test]
    fn a_large_block_freed_leaves_the_footprint() {
        const SIZE: usize = 128 << 20;
        let allocator = MacAllocator;
        let before = footprint();
        // SAFETY: a non-zero size, freed with the same layout.
        unsafe {
            let block = allocator.alloc_zeroed(layout(SIZE));
            assert!(!block.is_null());
            assert!(
                std::slice::from_raw_parts(block, SIZE)
                    .iter()
                    .all(|b| *b == 0)
            );
            block.write_bytes(0x5A, SIZE);
            let held = footprint();
            assert!(held > before + (100 << 20), "held {held}, before {before}");
            allocator.dealloc(block, layout(SIZE));
        }
        let after = footprint();
        // other tests run at the same time: a margin, far from the 128 MB
        assert!(
            after < before + (32 << 20),
            "after {after}, before {before}"
        );
    }

    #[test]
    fn resizing_keeps_the_content_across_the_threshold() {
        let allocator = MacAllocator;
        let sizes = [
            100,
            LARGE / 2,
            LARGE + 1,
            3 * LARGE,
            3 * LARGE + 10,
            1000,
            64,
        ];
        // SAFETY: every resize passes the layout of the block as it is now.
        unsafe {
            let mut block = allocator.alloc(layout(sizes[0]));
            for (i, byte) in std::slice::from_raw_parts_mut(block, sizes[0])
                .iter_mut()
                .enumerate()
            {
                *byte = u8::try_from(i % 251).unwrap();
            }
            let mut size = sizes[0];
            for new_size in &sizes[1..] {
                let grown = allocator.realloc(block, layout(size), *new_size);
                assert!(!grown.is_null());
                let kept = size.min(*new_size);
                let content = std::slice::from_raw_parts(grown, kept);
                assert!(
                    content
                        .iter()
                        .enumerate()
                        .all(|(i, b)| *b == u8::try_from(i % 251).unwrap()),
                    "{size} -> {new_size}"
                );
                // fill what was added, so the next step checks it too
                for (i, byte) in std::slice::from_raw_parts_mut(grown, *new_size)
                    .iter_mut()
                    .enumerate()
                    .skip(kept)
                {
                    *byte = u8::try_from(i % 251).unwrap();
                }
                block = grown;
                size = *new_size;
            }
            allocator.dealloc(block, layout(size));
        }
    }

    #[test]
    fn a_block_aligned_beyond_a_page_is_the_systems() {
        let allocator = MacAllocator;
        let wide = Layout::from_size_align(LARGE * 2, 64 * 1024).unwrap();
        // SAFETY: a non-zero size, freed with the same layout.
        unsafe {
            let block = allocator.alloc(wide);
            assert!(!block.is_null());
            assert_eq!(block as usize % (64 * 1024), 0);
            assert!(in_malloc(block));
            allocator.dealloc(block, wide);
        }
    }

    #[test]
    fn zeroed_blocks_of_every_size_are_zero() {
        let allocator = MacAllocator;
        for round in 0..20 {
            let size = (round + 1) * 50_000;
            // SAFETY: non-zero sizes, freed with their layouts.
            unsafe {
                let block = allocator.alloc_zeroed(layout(size));
                assert!(!block.is_null());
                assert!(
                    std::slice::from_raw_parts(block, size)
                        .iter()
                        .all(|b| *b == 0)
                );
                block.write_bytes(0xFF, size);
                allocator.dealloc(block, layout(size));
            }
        }
    }

    #[test]
    fn collections_grow_and_shrink_over_it() {
        // `Vec` and `String` here use it: it is the global allocator of this test program
        let mut numbers: Vec<u64> = Vec::new();
        for n in 0..200_000_u64 {
            numbers.push(n);
        }
        assert_eq!(numbers.iter().sum::<u64>(), 199_999 * 200_000 / 2);
        numbers.truncate(10);
        numbers.shrink_to_fit();
        assert_eq!(numbers, (0..10).collect::<Vec<_>>());
        let text = "aegis ".repeat(100_000);
        assert_eq!(text.len(), 600_000);
        assert!(text.ends_with("aegis "));
    }
}
