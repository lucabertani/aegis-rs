//! Buffers that hold a secret and are overwritten before they are given back (shared by
//! auto-type and the clipboard).

/// A buffer that is overwritten with zeros when it is dropped, whatever the way out (return,
/// error, panic).
///
/// Best effort: the writes are volatile and followed by a fence so that the compiler does not
/// drop them, but a copy made earlier by the system or by the allocator (a `Vec` that grew, for
/// instance) is outside our reach; that is why buffers are created with their final size.
#[derive(Debug)]
pub(crate) struct Wiped<T: Copy + Default>(pub Vec<T>);

impl<T: Copy + Default> Drop for Wiped<T> {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}

/// Overwrites every element with its default (zero) value.
pub(crate) fn wipe<T: Copy + Default>(buffer: &mut [T]) {
    for slot in buffer.iter_mut() {
        // SAFETY: `slot` is a valid, aligned, exclusive reference to an initialised `T`; the write
        // is volatile only so that the compiler cannot remove it as a dead store.
        unsafe { std::ptr::write_volatile(slot, T::default()) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}
