//! Work for the main thread, sent from any thread without waiting for it (M2.1 of
//! `PLAN-MACOS.md`). AppKit wants its objects on the main thread, which the event loop of the
//! window occupies; the services run on the app's thread. They hand their work to the main queue
//! of libdispatch, which that event loop serves, and go on: nothing waits for the main thread, so
//! nothing can wait for it while it waits for them.

use std::ffi::c_void;
use std::panic::{AssertUnwindSafe, catch_unwind};

use objc2::MainThreadMarker;

/// A queue of libdispatch (`dispatch_queue_t`).
type Queue = *const c_void;

unsafe extern "C" {
    /// The main queue: `dispatch_get_main_queue()` is this symbol in a macro.
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(queue: Queue, context: *mut c_void, work: extern "C" fn(*mut c_void));
}

type Work = Box<dyn FnOnce() + Send>;

/// Runs `work` on the main thread, later, and returns at once. Called on the main thread it also
/// waits for its turn: never inside the caller.
///
/// A panic in `work` is stopped there (its message is printed): it cannot cross into libdispatch,
/// and the program goes on.
pub(crate) fn on_main_thread(work: impl FnOnce(MainThreadMarker) + Send + 'static) {
    // the main queue exists for the whole life of the process
    let main = (&raw const _dispatch_main_q).cast::<c_void>();
    submit(
        main,
        Box::new(move || {
            // the main queue runs only on the main thread
            if let Some(main_thread) = MainThreadMarker::new() {
                work(main_thread);
            }
        }),
    );
}

/// Puts `work` on `queue`.
fn submit(queue: Queue, work: Work) {
    let context = Box::into_raw(Box::new(work)).cast::<c_void>();
    // SAFETY: `queue` is a live queue; `context` is a `Box<Work>` that `run` takes back exactly
    // once, as libdispatch calls the function once with it.
    unsafe { dispatch_async_f(queue, context, run) };
}

extern "C" fn run(context: *mut c_void) {
    // SAFETY: `context` is the pointer `submit` made from a `Box<Work>`, given back once.
    let work = unsafe { Box::from_raw(context.cast::<Work>()) };
    let _ = catch_unwind(AssertUnwindSafe(work));
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const std::ffi::c_char,
            attributes: *const c_void,
        ) -> Queue;
        fn dispatch_release(object: Queue);
    }

    /// A serial queue of its own: the main queue is not served while the tests run.
    struct Serial(Queue);

    impl Serial {
        fn new() -> Self {
            // SAFETY: a label that is a C string, and no attributes (a serial queue).
            Self(unsafe { dispatch_queue_create(c"aegis.test".as_ptr(), std::ptr::null()) })
        }
    }

    impl Drop for Serial {
        fn drop(&mut self) {
            // SAFETY: the queue made by `new`, released once; work already on it keeps it alive.
            unsafe { dispatch_release(self.0) };
        }
    }

    #[test]
    fn work_runs_once_in_order_and_later() {
        let queue = Serial::new();
        let (sender, receiver) = mpsc::channel();
        for i in 0..100 {
            let sender = sender.clone();
            submit(queue.0, Box::new(move || sender.send(i).unwrap()));
        }
        drop(sender);
        let got: Vec<i32> = receiver.iter().collect();
        assert_eq!(got, (0..100).collect::<Vec<_>>());
    }

    #[test]
    fn a_panic_stays_in_its_work() {
        let queue = Serial::new();
        let (sender, receiver) = mpsc::channel();
        submit(queue.0, Box::new(|| panic!("stopped in the work")));
        submit(queue.0, Box::new(move || sender.send(()).unwrap()));
        assert!(receiver.recv_timeout(Duration::from_secs(5)).is_ok());
    }

    #[test]
    fn work_for_the_main_thread_does_not_wait_for_it() {
        // the main queue is not served in the tests: the call must return all the same
        on_main_thread(|_| {});
    }
}
