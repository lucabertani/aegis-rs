//! Aegis addition (not in upstream keepass 0.17.0): helpers that keep secret intermediate
//! buffers out of freed memory on the open and save paths.
//!
//! Two things leave copies of secrets behind in a Rust process even when the final owner is
//! zeroized on drop:
//!
//! * a `Vec`/`String` that grows: the allocator copies the contents into a bigger block and frees
//!   the old one without clearing it. [`reserve`], [`read_to_end`], [`SecretWriter`] and
//!   [`SecretString`] grow by hand, zeroizing the old block first.
//! * stack frames of functions that have returned (hash block buffers, key arrays, moved values).
//!   [`scrubbed`] runs the work in a frame of its own and then overwrites that stack area.

use std::io::{self, Read};
#[cfg(feature = "save_kdbx4")]
use std::{fmt, io::Write};

use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "save_kdbx4")]
use crate::db::Value;

/// Bytes of stack overwritten by [`scrubbed`]. The deepest part of an open/save is the XML
/// (de)serialization; 64 KiB covers it with a wide margin on the 1 MiB main-thread stack of
/// Windows.
const STACK_SCRUB_BYTES: usize = 64 * 1024;

/// Makes room for `additional` more bytes in `buf`. When the capacity has to grow, the contents
/// are copied into a new allocation by hand and the old allocation is zeroized before it is freed.
pub(crate) fn reserve(buf: &mut Zeroizing<Vec<u8>>, additional: usize) {
    let needed = buf.len().saturating_add(additional);
    if needed <= buf.capacity() {
        return;
    }
    let new_capacity = needed.max(buf.capacity().saturating_mul(2)).max(64);
    let mut grown = Vec::with_capacity(new_capacity);
    grown.extend_from_slice(buf);
    let old = std::mem::replace(&mut **buf, grown);
    drop(Zeroizing::new(old));
}

/// Like [`Read::read_to_end`], but the result is zeroized on drop and growing it never leaves a
/// stale copy of the data read so far in freed memory.
pub(crate) fn read_to_end(source: &mut dyn Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::new());
    loop {
        reserve(&mut out, 8 * 1024);
        let len = out.len();
        let capacity = out.capacity();
        // stays within the capacity reserved above, so this never reallocates
        out.resize(capacity, 0);
        let result = match out.get_mut(len..) {
            Some(tail) => source.read(tail),
            None => Ok(0),
        };
        match result {
            Ok(0) => {
                out.truncate(len);
                return Ok(out);
            }
            Ok(n) => out.truncate(len + n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => out.truncate(len),
            Err(e) => {
                out.truncate(len);
                return Err(e);
            }
        }
    }
}

#[cfg(feature = "save_kdbx4")]
/// An `io::Write` sink for secret data: zeroized on drop, grown with [`reserve`].
pub(crate) struct SecretWriter(pub(crate) Zeroizing<Vec<u8>>);

#[cfg(feature = "save_kdbx4")]
impl SecretWriter {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        SecretWriter(Zeroizing::new(Vec::with_capacity(capacity)))
    }
}

#[cfg(feature = "save_kdbx4")]
impl Write for SecretWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        reserve(&mut self.0, data.len());
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "save_kdbx4")]
/// A `fmt::Write` sink for secret text: zeroized on drop, never leaves a stale copy when growing.
pub(crate) struct SecretString(pub(crate) Zeroizing<String>);

#[cfg(feature = "save_kdbx4")]
impl SecretString {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        SecretString(Zeroizing::new(String::with_capacity(capacity)))
    }
}

#[cfg(feature = "save_kdbx4")]
impl fmt::Write for SecretString {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let needed = self.0.len().saturating_add(s.len());
        if needed > self.0.capacity() {
            let new_capacity = needed.max(self.0.capacity().saturating_mul(2));
            let mut grown = String::with_capacity(new_capacity);
            grown.push_str(&self.0);
            let old = std::mem::replace(&mut *self.0, grown);
            drop(Zeroizing::new(old));
        }
        self.0.push_str(s);
        Ok(())
    }
}

/// Turns decrypted bytes into a `String` without leaving a copy behind: valid UTF-8 is moved, not
/// copied; invalid UTF-8 is converted lossily (as upstream did) and the original bytes zeroized.
pub(crate) fn into_string(mut bytes: Zeroizing<Vec<u8>>) -> String {
    match String::from_utf8(std::mem::take(&mut *bytes)) {
        Ok(s) => s,
        Err(e) => {
            let mut raw = e.into_bytes();
            let s = String::from_utf8_lossy(&raw).into_owned();
            raw.zeroize();
            s
        }
    }
}

#[cfg(feature = "save_kdbx4")]
/// Zeroizes the data of an unprotected attachment copy that is about to be dropped (protected
/// values are zeroized by `SecretBox` on drop already).
pub(crate) fn wipe(value: &mut Value<Vec<u8>>) {
    if let Value::Unprotected(data) = value {
        data.zeroize();
    }
}

/// Runs `work` in a stack frame of its own (never inlined into the caller) and, once it has
/// returned, overwrites the stack area it used, so that hash states, key arrays and other
/// temporaries of the open/save paths do not stay in dead stack frames. A drop guard in the
/// working function itself would not do: in an optimized build, callees get inlined into that
/// function's own frame, which a scrub running below it cannot reach.
pub(crate) fn scrubbed<R>(work: impl FnOnce() -> R) -> R {
    let result = run_below(work);
    scrub_stack();
    result
}

/// Keeps the frames of `work` at least `FRAME_GAP` bytes below the caller. `scrub_stack`, called
/// from the same caller, starts its zeroed area a little below the caller (after its own return
/// address and saved registers); the gap makes sure the topmost bytes of the work frames fall
/// inside that area too. (Defensive: no residue was measured there without it.)
#[inline(never)]
fn run_below<R>(work: impl FnOnce() -> R) -> R {
    let gap = [0u8; FRAME_GAP];
    std::hint::black_box(&gap);
    run_in_own_frame(work)
}

const FRAME_GAP: usize = 512;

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
    use super::*;

    #[test]
    fn reserve_keeps_contents() {
        let mut buf = Zeroizing::new(Vec::new());
        for i in 0..10_000u32 {
            reserve(&mut buf, 4);
            buf.extend_from_slice(&i.to_le_bytes());
        }
        assert_eq!(buf.len(), 40_000);
        assert_eq!(buf.get(39_996..), Some(&9_999u32.to_le_bytes()[..]));
    }

    #[test]
    fn read_to_end_matches_std() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let out = read_to_end(&mut data.as_slice()).unwrap_or_default();
        assert_eq!(&*out, &data);
    }

    #[cfg(feature = "save_kdbx4")]
    #[test]
    fn secret_string_grows() {
        use std::fmt::Write as _;
        let mut s = SecretString::with_capacity(1);
        for _ in 0..1000 {
            let _ = s.write_str("abc");
        }
        assert_eq!(s.0.len(), 3000);
    }

    #[test]
    fn into_string_valid_and_lossy() {
        assert_eq!(into_string(Zeroizing::new(b"hello".to_vec())), "hello");
        assert_eq!(into_string(Zeroizing::new(vec![b'a', 0xff])), "a\u{fffd}");
    }
}
