//! The scan of the hygiene tests finds what is in memory: without this, a scan that sees nothing
//! would make them all pass.
//!
//! Must be the only test of this binary (nothing else may allocate while scanning).

#![cfg(any(windows, target_os = "macos"))]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    clippy::print_stdout
)]

use std::hint::black_box;
use std::sync::mpsc;

mod scan;
use scan::{count, shifted};

const NEEDLE: &[u8] = b"Qx8$wVrT-needle-SCANCONTROL-7306";

/// Copies the needle to `at` in `buffer`, straight from the image of the program.
fn put(buffer: &mut [u8], at: usize) {
    buffer[at..at + NEEDLE.len()].copy_from_slice(black_box(NEEDLE));
    black_box(buffer);
}

fn wipe(buffer: &mut [u8], at: usize) {
    buffer[at..at + NEEDLE.len()].fill(0);
    black_box(buffer);
}

#[test]
fn the_scan_finds_a_secret_wherever_it_is() {
    let pattern = shifted(NEEDLE);
    assert_eq!(count(&pattern), 0, "before: not even the image is counted");

    // small and large allocations are in different parts of the heap; the large ones are across
    // pages of every size in use, and far inside a block that is for the rest untouched
    let small_len = NEEDLE.len();
    let places = [
        ("small block", small_len, 0),
        ("medium block", 20_000, 9_000),
        ("across a page of 4 KiB", 1 << 20, 4096 - 7),
        ("across a page of 16 KiB", 1 << 20, 16_384 - 7),
        ("far in a block not yet touched", 256 << 20, 200 << 20),
    ];
    for (what, len, at) in places {
        let mut buffer = vec![0_u8; len];
        put(&mut buffer, at);
        assert_eq!(count(&pattern), 1, "{what}");
        wipe(&mut buffer, at);
        assert_eq!(count(&pattern), 0, "{what}, wiped");
    }

    // several at once, all counted
    let mut many: Vec<Vec<u8>> = (0..50).map(|_| vec![0_u8; small_len]).collect();
    for buffer in &mut many {
        put(buffer, 0);
    }
    assert_eq!(count(&pattern), many.len());
    for buffer in &mut many {
        wipe(buffer, 0);
    }
    assert_eq!(count(&pattern), 0);

    // the stack of a live thread
    let (ready_tx, ready_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        let mut local = [0_u8; 64];
        put(&mut local, 3);
        ready_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        wipe(&mut local, 3);
        ready_tx.send(()).unwrap();
        go_rx.recv().unwrap();
        black_box(&local);
    });
    ready_rx.recv().unwrap();
    assert_eq!(count(&pattern), 1, "the stack of another thread");
    go_tx.send(()).unwrap();
    ready_rx.recv().unwrap();
    assert_eq!(count(&pattern), 0, "the stack, wiped");
    go_tx.send(()).unwrap();
    thread.join().unwrap();
}
