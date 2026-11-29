//! Keeping secrets out of dead stack frames (decision D107/561): the computations with a key
//! ([`crate::totp`]: HMAC; [`crate::passkey`]: building a P-256 key, signing, exporting) run in
//! frames of their own that are overwritten once they have returned.
//!
//! The libraries used for those computations (`hmac`, `p256`/`ecdsa`) copy key material into
//! locals (padded key blocks, scalars, nonces, whole key structs being moved) and wipe only the
//! final owner, if anything. A drop guard in the working function itself would not do: in an
//! optimized build its callees get inlined into its own frame, which a scrub running below it
//! cannot reach. The same remedy as `secure::scrubbed` in `vendor/keepass/src/secure.rs` on the
//! open and save paths (that copy stays where it is: the vendored crate is not changed).
//!
//! Measured with `tests/hygiene.rs`: step 1.14 found the TOTP key in dead stack after a code was
//! computed (release build); for passkeys (step 1.15) the scrub is defensive, the residue found
//! there came from moves of the key by value (see [`crate::passkey::PasskeyKey`]).

use zeroize::Zeroize;

/// Bytes of stack overwritten after the work. The HMAC frames (block-sized key pads, hash states,
/// message schedules) and the P-256 frames (scalar multiplication tables, inversions, the RFC 6979
/// HMAC-DRBG) take a few hundred bytes to a few KiB; 16 KiB is a wide margin and the scrub costs
/// microseconds.
const STACK_SCRUB_BYTES: usize = 16 * 1024;

/// Bytes kept between the caller and the frames of the work (see [`run_below`]).
const FRAME_GAP: usize = 512;

/// Runs `work` in stack frames of its own (never inlined into the caller) and, once it has
/// returned, overwrites the stack area it used, so that key material copied into locals by the
/// work and its callees does not stay in dead stack frames. What `work` returns must not hold a
/// secret by value on the stack (return it in a heap buffer that is wiped when dropped).
pub(crate) fn scrubbed<R>(work: impl FnOnce() -> R) -> R {
    let result = run_below(work);
    scrub_stack();
    result
}

/// Keeps the frames of `work` at least `FRAME_GAP` bytes below the caller, so that the area that
/// `scrub_stack`, called from the same caller, overwrites (it starts a little below the caller,
/// after its own return address and saved registers) covers the topmost bytes of those frames too.
#[inline(never)]
fn run_below<R>(work: impl FnOnce() -> R) -> R {
    let gap = [0u8; FRAME_GAP];
    std::hint::black_box(&gap);
    run_in_own_frame(work)
}

/// A frame of its own for `work`: an optimized build cannot inline it into the caller, whose
/// frame a scrub running below it could not reach.
#[inline(never)]
fn run_in_own_frame<R>(work: impl FnOnce() -> R) -> R {
    work()
}

#[inline(never)]
fn scrub_stack() {
    let mut area = [0u8; STACK_SCRUB_BYTES];
    area.zeroize();
    std::hint::black_box(&area);
}

#[cfg(test)]
mod tests {
    use super::scrubbed;

    #[test]
    fn scrubbed_returns_the_result_of_the_work() {
        assert_eq!(scrubbed(|| 6 * 7), 42);
        let text = scrubbed(|| String::from("kept"));
        assert_eq!(text, "kept");
    }
}
