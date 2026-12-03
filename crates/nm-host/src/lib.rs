//! Native-messaging bridge: browser stdio <-> the app's named pipe.
//!
//! A library since step 8.0 (D115): `aegis.exe` calls [`run_on_stdio`] when a browser starts it
//! for native messaging (see `crates/aegis/src/bridge.rs`), before anything else of the program
//! is set up.
//!
//! Both sides speak the same framing (4-byte little-endian length, then payload; see
//! `aegis_ipc::frame`), so the bridge relays whole frames without looking inside them: the
//! encryption is between the extension and the app and the bridge holds no keys. It only
//! enforces the frame limits, so a hostile length never makes it allocate.
//!
//! When the app is not reachable (not running), every message from the browser is answered with
//! a protocol `error` envelope with code `app_unavailable` and the bridge stays alive; each
//! message tries to open the pipe again. When the browser closes stdin, or the app closes the
//! pipe, the bridge ends.

use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;

use aegis_ipc::ErrorCode;
use aegis_ipc::frame::{self, FrameError};
use aegis_ipc::wire::Envelope;

#[cfg(windows)]
pub mod pipe;

/// Why the bridge ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The browser closed stdin (the normal end).
    BrowserClosed,
    /// The app closed the pipe.
    AppClosed,
    /// A frame from the browser or the app broke the limits, or an I/O error ended the relay.
    /// The browser got an `error` when it could still be written.
    Failed,
}

/// Which side of the relay a thread serves.
#[derive(Clone, Copy)]
enum Dir {
    ToApp,
    ToBrowser,
}

/// Sends the browser one `error` envelope (protocol version 1, the only one there is).
fn tell_browser<O: Write>(output: &Mutex<O>, code: ErrorCode) {
    let bytes = Envelope::Error {
        code,
        versions: Vec::new(),
    }
    .encode(1);
    if let Ok(mut out) = output.lock() {
        let _ = frame::write_frame(&mut *out, &bytes);
    }
}

/// Copies frames from `from` to `to` until the source ends or a frame is invalid.
fn forward<R: Read, W: Write>(from: &mut R, to: &Mutex<W>) -> Result<(), FrameError> {
    loop {
        let Some(payload) = frame::read_frame(from)? else {
            return Ok(());
        };
        let mut out = to
            .lock()
            .map_err(|_| FrameError::Io(io::Error::other("poisoned")))?;
        frame::write_frame(&mut *out, &payload).map_err(FrameError::Io)?;
    }
}

/// Reads the browser's frames until one can be handed to the app. `connect` is tried again
/// for every frame (so an app started after the browser is found by the next message); while
/// it fails, each frame gets an `error app_unavailable` and the bridge waits for the next one.
/// `Err` carries the outcome when the bridge ends before reaching the app.
fn wait_for_app<I, O, R, W>(
    connect: &mut impl FnMut() -> io::Result<(R, W)>,
    input: &mut I,
    output: &Mutex<O>,
) -> Result<(R, W, Vec<u8>), Outcome>
where
    I: Read,
    O: Write,
{
    loop {
        let first = match frame::read_frame(input) {
            Ok(Some(payload)) => payload,
            Ok(None) => return Err(Outcome::BrowserClosed),
            Err(e) => {
                let code = match e {
                    FrameError::BadLength(_) => ErrorCode::TooLarge,
                    _ => ErrorCode::Internal,
                };
                tell_browser(output, code);
                return Err(Outcome::Failed);
            }
        };
        match connect() {
            Ok((read, write)) => return Ok((read, write, first.to_vec())),
            Err(_) => tell_browser(output, ErrorCode::AppUnavailable),
        }
    }
}

/// Runs the bridge until one side ends. Nothing is opened until the browser sends its first
/// frame; then `connect` opens the app's side. If the app is not there the browser gets
/// `error app_unavailable` and the bridge keeps waiting: the next frame tries `connect`
/// again (D94/390). Once connected, frames are relayed both ways until one side ends; the
/// extension reconnects from `hello` after any end. The relay threads are left to die with the
/// process (a read blocked on stdin cannot be interrupted), so the caller exits right after.
pub fn run<I, O, R, W>(
    mut connect: impl FnMut() -> io::Result<(R, W)>,
    mut input: I,
    output: O,
) -> Outcome
where
    I: Read + Send + 'static,
    O: Write + Send + 'static,
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let output = Arc::new(Mutex::new(output));
    let (mut app_read, mut app_write, first) = match wait_for_app(&mut connect, &mut input, &output)
    {
        Ok(found) => found,
        Err(outcome) => return outcome,
    };
    if frame::write_frame(&mut app_write, &first).is_err() {
        tell_browser(&output, ErrorCode::Internal);
        return Outcome::Failed;
    }
    let app_write = Mutex::new(app_write);
    let (done, wait) = mpsc::channel::<(Dir, Result<(), FrameError>)>();

    let tx = done.clone();
    let out = Arc::clone(&output);
    thread::spawn(move || {
        let r = forward(&mut app_read, &out);
        let _ = tx.send((Dir::ToBrowser, r));
    });
    thread::spawn(move || {
        let r = forward(&mut input, &app_write);
        let _ = done.send((Dir::ToApp, r));
    });

    let Ok((dir, result)) = wait.recv() else {
        return Outcome::Failed;
    };
    match (dir, result) {
        (Dir::ToApp, Ok(())) => Outcome::BrowserClosed,
        (Dir::ToBrowser, Ok(())) => Outcome::AppClosed,
        (dir, Err(e)) => {
            // Too long or empty frame: the stream cannot be resynchronised. Truncation, I/O
            // errors: the connection is gone; the message may not get through, which is fine.
            let code = match (&e, dir) {
                (FrameError::BadLength(_), Dir::ToApp) => ErrorCode::TooLarge,
                _ => ErrorCode::Internal,
            };
            tell_browser(&output, code);
            Outcome::Failed
        }
    }
}

/// Runs the bridge on the standard streams of the process, against the pipe at `pipe_path`
/// (what a browser started: its stdin and stdout are the native-messaging channel). Windows only;
/// elsewhere the app has no pipe and the browser gets `app_unavailable`.
pub fn run_on_stdio(pipe_path: &str) -> Outcome {
    #[cfg(windows)]
    let connect = || pipe::connect(pipe_path);
    #[cfg(not(windows))]
    let connect = || -> io::Result<(io::Empty, io::Sink)> {
        let _ = pipe_path;
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
    };
    run(connect, io::stdin(), io::stdout())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;
    use std::time::Duration;

    /// A reader fed through a channel: blocks like stdin until the sender is dropped.
    struct ChanReader {
        rx: Receiver<Vec<u8>>,
        cur: Vec<u8>,
        pos: usize,
    }
    impl Read for ChanReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos == self.cur.len() {
                match self.rx.recv() {
                    Ok(v) => {
                        self.cur = v;
                        self.pos = 0;
                    }
                    Err(_) => return Ok(0),
                }
            }
            let n = buf.len().min(self.cur.len() - self.pos);
            buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }
    fn chan() -> (mpsc::Sender<Vec<u8>>, ChanReader) {
        let (tx, rx) = mpsc::channel();
        (
            tx,
            ChanReader {
                rx,
                cur: Vec::new(),
                pos: 0,
            },
        )
    }

    /// A writer whose content the test can read.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);
    impl Write for Shared {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Shared {
        fn wait_len(&self, n: usize) -> Vec<u8> {
            for _ in 0..500 {
                let v = self.0.lock().unwrap().clone();
                if v.len() >= n {
                    return v;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("timeout");
        }
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut v = frame::header(payload.len()).unwrap().to_vec();
        v.extend_from_slice(payload);
        v
    }

    fn error_frame(code: ErrorCode) -> Vec<u8> {
        framed(
            &Envelope::Error {
                code,
                versions: Vec::new(),
            }
            .encode(1),
        )
    }

    #[test]
    fn round_trip_in_both_directions() {
        let (browser_tx, browser_rx) = chan();
        let (app_tx, app_rx) = chan();
        let to_app = Shared::default();
        let to_browser = Shared::default();
        let (ta, tb) = (to_app.clone(), to_browser.clone());
        let t = thread::spawn(move || run(once(app_rx, ta), browser_rx, tb));
        // The browser opens the exchange (the pipe is opened by its first frame), then the app
        // sends an event, unasked, and later answers: the two directions are independent.
        browser_tx.send(framed(b"request")).unwrap();
        assert_eq!(to_app.wait_len(11), framed(b"request"));
        app_tx.send(framed(b"event")).unwrap();
        assert_eq!(to_browser.wait_len(9), framed(b"event"));
        app_tx.send(framed(b"response")).unwrap();
        assert_eq!(to_browser.wait_len(9 + 12).len(), 21);
        drop(browser_tx);
        assert_eq!(t.join().unwrap(), Outcome::BrowserClosed);
        drop(app_tx);
    }

    #[test]
    fn stdin_closed_ends_cleanly() {
        let (browser_tx, browser_rx) = chan();
        let (_app_tx, app_rx) = chan();
        drop(browser_tx);
        let out = Shared::default();
        let o = run(once(app_rx, Shared::default()), browser_rx, out.clone());
        assert_eq!(o, Outcome::BrowserClosed);
        assert!(out.0.lock().unwrap().is_empty());
    }

    #[test]
    fn app_closing_ends_cleanly() {
        let (browser_tx, browser_rx) = chan();
        browser_tx.send(framed(b"hello")).unwrap();
        let (app_tx, app_rx) = chan();
        drop(app_tx);
        let out = Shared::default();
        let o = run(once(app_rx, Shared::default()), browser_rx, out.clone());
        assert_eq!(o, Outcome::AppClosed);
        assert!(out.0.lock().unwrap().is_empty());
    }

    /// A `connect` that succeeds once with these halves, then fails like a missing pipe.
    fn once<R, W>(r: R, w: W) -> impl FnMut() -> io::Result<(R, W)> {
        let mut slot = Some((r, w));
        move || slot.take().ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// A `connect` that always fails: the app is off.
    fn absent() -> impl FnMut() -> io::Result<(io::Empty, io::Sink)> {
        || Err(io::ErrorKind::NotFound.into())
    }

    #[test]
    fn app_off_answers_every_message_and_stays_alive() {
        let (tx, rx) = chan();
        let out = Shared::default();
        let o = out.clone();
        let t = thread::spawn(move || run(absent(), rx, o));
        let one = error_frame(ErrorCode::AppUnavailable).len();
        for n in 1..=3 {
            tx.send(framed(b"hello")).unwrap();
            let got = out.wait_len(one * n);
            assert_eq!(got.len(), one * n, "one answer per message, no more");
            assert_eq!(got[one * (n - 1)..], error_frame(ErrorCode::AppUnavailable));
        }
        // The browser closing stdin is the normal end, not a failure.
        drop(tx);
        assert_eq!(t.join().unwrap(), Outcome::BrowserClosed);
    }

    #[test]
    fn app_started_later_is_found_by_the_next_message() {
        let (tx, rx) = chan();
        let (app_tx, app_rx) = chan();
        let to_app = Shared::default();
        let out = Shared::default();
        let (ta, o) = (to_app.clone(), out.clone());
        let mut halves = Some((app_rx, ta));
        let (up_tx, up_rx) = mpsc::channel::<()>();
        let connect = move || {
            if up_rx.try_recv().is_ok()
                && let Some(pair) = halves.take()
            {
                return Ok(pair);
            }
            Err(io::Error::from(io::ErrorKind::NotFound))
        };
        let t = thread::spawn(move || run(connect, rx, o));
        tx.send(framed(b"first")).unwrap();
        let err_len = error_frame(ErrorCode::AppUnavailable).len();
        out.wait_len(err_len);
        // The app starts; the next message reaches it, whole, and its answer goes back to the
        // browser.
        up_tx.send(()).unwrap();
        tx.send(framed(b"second")).unwrap();
        assert_eq!(to_app.wait_len(4 + 6), framed(b"second"));
        app_tx.send(framed(b"pong")).unwrap();
        let got = out.wait_len(err_len + 8);
        assert_eq!(got[..err_len], error_frame(ErrorCode::AppUnavailable));
        assert_eq!(got[err_len..], framed(b"pong"));
        drop(tx);
        assert_eq!(t.join().unwrap(), Outcome::BrowserClosed);
        drop(app_tx);
    }

    #[test]
    fn oversized_frame_while_app_is_off_gets_too_large() {
        let (tx, rx) = chan();
        tx.send(u32::MAX.to_le_bytes().to_vec()).unwrap();
        let out = Shared::default();
        assert_eq!(run(absent(), rx, out.clone()), Outcome::Failed);
        assert_eq!(*out.0.lock().unwrap(), error_frame(ErrorCode::TooLarge));
    }

    #[test]
    fn app_unavailable_frame_is_the_one_the_extension_tests_use() {
        // The same bytes as `extension/test/vectors.json` (generated by `ipc`).
        let vectors = include_str!("../../../extension/test/vectors.json");
        let payload = Envelope::Error {
            code: ErrorCode::AppUnavailable,
            versions: Vec::new(),
        }
        .encode(1);
        let escaped = String::from_utf8(payload.to_vec())
            .unwrap()
            .replace('"', "\\\"");
        assert!(vectors.contains(&format!("\"app_unavailable\": \"{escaped}\"")));
    }

    #[test]
    fn oversized_browser_frame_is_refused_unread() {
        let (browser_tx, browser_rx) = chan();
        let (_app_tx, app_rx) = chan();
        // Header announcing 4 GiB - 1; no payload follows.
        browser_tx.send(u32::MAX.to_le_bytes().to_vec()).unwrap();
        let (to_app, out) = (Shared::default(), Shared::default());
        let o = run(once(app_rx, to_app.clone()), browser_rx, out.clone());
        assert_eq!(o, Outcome::Failed);
        assert_eq!(*out.0.lock().unwrap(), error_frame(ErrorCode::TooLarge));
        assert!(to_app.0.lock().unwrap().is_empty());
    }

    #[test]
    fn limit_frame_passes_and_one_more_byte_does_not() {
        let (browser_tx, browser_rx) = chan();
        let (_app_tx, app_rx) = chan();
        let to_app = Shared::default();
        let out = Shared::default();
        let max = vec![7u8; aegis_ipc::MAX_FRAME_LEN];
        browser_tx.send(framed(&max)).unwrap();
        browser_tx
            .send(
                ((aegis_ipc::MAX_FRAME_LEN + 1) as u32)
                    .to_le_bytes()
                    .to_vec(),
            )
            .unwrap();
        let o = run(once(app_rx, to_app.clone()), browser_rx, out.clone());
        assert_eq!(o, Outcome::Failed);
        assert_eq!(to_app.0.lock().unwrap().len(), 4 + aegis_ipc::MAX_FRAME_LEN);
        assert_eq!(*out.0.lock().unwrap(), error_frame(ErrorCode::TooLarge));
    }

    #[test]
    fn oversized_app_frame_ends_with_error() {
        let (browser_tx, browser_rx) = chan();
        browser_tx.send(framed(b"hello")).unwrap();
        let (app_tx, app_rx) = chan();
        app_tx.send(u32::MAX.to_le_bytes().to_vec()).unwrap();
        let out = Shared::default();
        let o = run(once(app_rx, Shared::default()), browser_rx, out.clone());
        assert_eq!(o, Outcome::Failed);
        assert_eq!(*out.0.lock().unwrap(), error_frame(ErrorCode::Internal));
    }
}
