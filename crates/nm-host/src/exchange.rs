//! The bridge for Safari (M5.4 of `PLAN-MACOS.md`): the same frames as [`run`](crate::run), for a
//! browser that has no streams.
//!
//! Safari turns each message of the extension into one request to a component of the app, with one
//! answer. So the component keeps the connections, one for each *port* the extension made up, and
//! these are the requests (`extension/src/safari.ts` is the other side):
//!
//! | Request | What it does | Answer |
//! |---|---|---|
//! | `send <port>`, new line, frame | hands the frame to the app; the first one opens the connection | `ok`, `closed` |
//! | `receive <port>` | waits for the next frame of the app | `frame`, new line, frame; `wait` when there is none yet; `closed` |
//! | `close <port>` | ends the connection | `ok` |
//! | `awake` | nothing: the extension sends it to stay alive | `ok` |
//!
//! As in the other bridge, the frames are not read and their limits are kept, and an app that is
//! not running is told to the extension with `app_unavailable`, at every frame, until it is there.
//!
//! Safari can put the extension away without a word. An extension that is there always has a
//! `receive` open, or is about to ask again: a port where nobody asks any more is closed, so that
//! the app does not keep a connection, or a question to the user, for nobody.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use aegis_ipc::ErrorCode;
use aegis_ipc::frame::{self, FrameError};
use aegis_ipc::wire::Envelope;
use zeroize::Zeroizing;

/// Most ports at the same time: a script of the extension has one, and each profile of Safari has
/// its own script.
const MAX_PORTS: usize = 8;
/// Longest name of a port, in bytes (the extension uses a UUID).
const MAX_NAME: usize = 64;
/// How long the app may take to read a frame.
const WRITE_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a port waits.
#[derive(Debug, Clone, Copy)]
pub struct Patience {
    /// How long a `receive` waits for a frame before it answers `wait`.
    pub receive: Duration,
    /// How long a port lives with no `receive` open.
    pub idle: Duration,
}

impl Default for Patience {
    fn default() -> Self {
        Self {
            receive: Duration::from_secs(30),
            idle: Duration::from_secs(15),
        }
    }
}

type Connect = dyn Fn() -> io::Result<UnixStream> + Send + Sync;

/// What the two sides of a port share.
struct Line {
    /// The frames of the app nobody has taken yet.
    frames: VecDeque<Zeroizing<Vec<u8>>>,
    /// The connection to the app, once there is one.
    app: Option<UnixStream>,
    ended: bool,
    /// How many `receive` are open.
    receiving: usize,
    /// When the extension was last heard.
    heard: Instant,
}

struct Port {
    line: Mutex<Line>,
    changed: Condvar,
    /// The frames go to the app one at a time, also when the extension does not wait.
    sending: Mutex<()>,
}

impl Port {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            line: Mutex::new(Line {
                frames: VecDeque::new(),
                app: None,
                ended: false,
                receiving: 0,
                heard: Instant::now(),
            }),
            changed: Condvar::new(),
            sending: Mutex::new(()),
        })
    }

    fn line(&self) -> MutexGuard<'_, Line> {
        self.line.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues a frame for the extension.
    fn deliver(&self, frame: Zeroizing<Vec<u8>>) {
        self.line().frames.push_back(frame);
        self.changed.notify_all();
    }

    /// Queues an `error` of the bridge itself.
    fn tell(&self, code: ErrorCode) {
        let versions = Vec::new();
        self.deliver(Envelope::Error { code, versions }.encode(1));
    }

    /// Ends the port: what is queued can still be taken.
    fn end(&self) {
        let mut line = self.line();
        line.ended = true;
        if let Some(app) = line.app.take() {
            // wakes the thread that reads from the app, too
            let _ = app.shutdown(Shutdown::Both);
        }
        drop(line);
        self.changed.notify_all();
    }
}

/// The ports of the extension and their connections to the app. See the
/// [module documentation](self).
pub struct Exchange {
    connect: Box<Connect>,
    patience: Patience,
    ports: Arc<Mutex<HashMap<String, Arc<Port>>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Exchange {
    /// An exchange that reaches the app with `connect`.
    pub fn new(
        connect: impl Fn() -> io::Result<UnixStream> + Send + Sync + 'static,
        patience: Patience,
    ) -> Self {
        Self {
            connect: Box::new(connect),
            patience,
            ports: Arc::default(),
        }
    }

    /// The answer to one request of the extension. It may take as long as
    /// [`Patience::receive`], so each request needs a thread of its own.
    pub fn answer(&self, request: &str) -> String {
        let (head, frame) = request.split_once('\n').unwrap_or((request, ""));
        let (word, name) = head.split_once(' ').unwrap_or((head, ""));
        let named = !name.is_empty()
            && name.len() <= MAX_NAME
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        match word {
            "send" if named => self.send(name, frame.as_bytes()),
            "receive" if named => self.receive(name),
            "close" if named => {
                if let Some(port) = lock(&self.ports).remove(name) {
                    port.end();
                }
                "ok".to_owned()
            }
            "awake" => "ok".to_owned(),
            _ => "unknown".to_owned(),
        }
    }

    /// The port `name`, made now if it is new. `None` when there are too many.
    fn port(&self, name: &str) -> Option<Arc<Port>> {
        let mut ports = lock(&self.ports);
        if let Some(port) = ports.get(name) {
            return Some(Arc::clone(port));
        }
        if ports.len() >= MAX_PORTS {
            return None;
        }
        let port = Port::new();
        ports.insert(name.to_owned(), Arc::clone(&port));
        let (watched, ports, name) = (Arc::clone(&port), Arc::clone(&self.ports), name.to_owned());
        let idle = self.patience.idle;
        thread::spawn(move || {
            let mut line = watched.line();
            // one that has ended stays as long: a frame that comes after the end must not open
            // a new connection in the middle of a conversation
            loop {
                let left = idle.saturating_sub(line.heard.elapsed());
                let changed = &watched.changed;
                line = match line.receiving {
                    0 if left.is_zero() => break,
                    0 => {
                        let waited = changed.wait_timeout(line, left);
                        waited.unwrap_or_else(PoisonError::into_inner).0
                    }
                    _ => changed.wait(line).unwrap_or_else(PoisonError::into_inner),
                };
            }
            drop(line);
            watched.end();
            let mut ports = lock(&ports);
            if ports.get(&name).is_some_and(|p| Arc::ptr_eq(p, &watched)) {
                ports.remove(&name);
            }
        });
        Some(port)
    }

    fn send(&self, name: &str, frame: &[u8]) -> String {
        let closed = || "closed".to_owned();
        let Some(port) = self.port(name) else {
            return closed();
        };
        let _turn = lock(&port.sending);
        let app = {
            let mut line = port.line();
            line.heard = Instant::now();
            if line.ended {
                return closed();
            }
            line.app.as_ref().map(UnixStream::try_clone)
        };
        if frame::header(frame.len()).is_none() {
            port.tell(ErrorCode::TooLarge);
            port.end();
            return "ok".to_owned();
        }
        let app = match app {
            Some(app) => app,
            None => match self.open(&port) {
                Ok(app) => Ok(app),
                Err(_) => {
                    port.tell(ErrorCode::AppUnavailable);
                    return "ok".to_owned();
                }
            },
        };
        if app
            .and_then(|mut app| frame::write_frame(&mut app, frame))
            .is_err()
        {
            port.end();
            return closed();
        }
        "ok".to_owned()
    }

    /// Opens the connection of `port` to the app, and reads from it from now on.
    fn open(&self, port: &Arc<Port>) -> io::Result<UnixStream> {
        let app = (self.connect)()?;
        app.set_write_timeout(Some(WRITE_TIMEOUT))?;
        let (mut from_app, kept) = (app.try_clone()?, app.try_clone()?);
        {
            let mut line = port.line();
            if line.ended {
                return Err(io::ErrorKind::NotConnected.into());
            }
            line.app = Some(kept);
        }
        let port = Arc::clone(port);
        thread::spawn(move || {
            loop {
                match frame::read_frame(&mut from_app) {
                    Ok(Some(frame)) => port.deliver(frame),
                    Ok(None) => break,
                    Err(FrameError::BadLength(_)) => {
                        port.tell(ErrorCode::Internal);
                        break;
                    }
                    Err(_) => break,
                }
            }
            port.end();
        });
        Ok(app)
    }

    fn receive(&self, name: &str) -> String {
        let port = lock(&self.ports).get(name).cloned();
        let Some(port) = port else {
            return "closed".to_owned();
        };
        let until = Instant::now() + self.patience.receive;
        let mut line = port.line();
        line.receiving += 1;
        let answer = loop {
            if let Some(frame) = line.frames.pop_front() {
                // the app writes JSON; what is not text is not a frame of ours
                break match std::str::from_utf8(&frame) {
                    Ok(text) => format!("frame\n{text}"),
                    Err(_) => "closed".to_owned(),
                };
            }
            if line.ended {
                break "closed".to_owned();
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break "wait".to_owned();
            }
            line = port
                .changed
                .wait_timeout(line, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        line.receiving -= 1;
        line.heard = Instant::now();
        drop(line);
        // the one that watches the port counts from now
        port.changed.notify_all();
        answer
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver};

    use super::*;

    const LONG: Duration = Duration::from_secs(20);

    /// An exchange with an app that accepts: each connection comes out of the receiver.
    fn with_app(patience: Patience) -> (Arc<Exchange>, Receiver<UnixStream>) {
        let (accepted, app) = mpsc::channel();
        let accepted = Mutex::new(accepted);
        let connect = move || {
            let (ours, theirs) = UnixStream::pair()?;
            theirs.set_read_timeout(Some(LONG))?;
            lock(&accepted).send(theirs).map_err(io::Error::other)?;
            Ok(ours)
        };
        (Arc::new(Exchange::new(connect, patience)), app)
    }

    fn patient() -> Patience {
        Patience {
            receive: LONG,
            idle: LONG,
        }
    }

    fn connection(app: &Receiver<UnixStream>) -> UnixStream {
        app.recv_timeout(LONG).expect("a connection to the app")
    }

    fn read(app: &mut UnixStream) -> Vec<u8> {
        frame::read_frame(app).unwrap().expect("a frame").to_vec()
    }

    /// Whether the other end is closed (and nothing was left to read).
    fn is_over(app: &mut UnixStream) -> bool {
        matches!(app.read(&mut [0; 1]), Ok(0))
    }

    fn error(code: ErrorCode) -> String {
        let versions = Vec::new();
        let bytes = Envelope::Error { code, versions }.encode(1);
        format!("frame\n{}", std::str::from_utf8(&bytes).unwrap())
    }

    #[test]
    fn frames_go_both_ways_whole_and_in_order() {
        let (exchange, app) = with_app(patient());
        assert_eq!(exchange.answer("send p-1\n{\"a\":\"x\\ny\"}"), "ok");
        let mut app = connection(&app);
        assert_eq!(read(&mut app), b"{\"a\":\"x\\ny\"}");
        // a new line of the frame itself is not the one of the request
        assert_eq!(exchange.answer("send p-1\none\ntwo"), "ok");
        assert_eq!(read(&mut app), b"one\ntwo");
        for text in ["first", "second", "third"] {
            frame::write_frame(&mut app, text.as_bytes()).unwrap();
        }
        for text in ["first", "second", "third"] {
            assert_eq!(exchange.answer("receive p-1"), format!("frame\n{text}"));
        }
    }

    #[test]
    fn a_frame_that_comes_later_ends_the_wait() {
        let (exchange, app) = with_app(patient());
        exchange.answer("send p\nhello");
        let mut app = connection(&app);
        let waiting = Arc::clone(&exchange);
        let waiting = thread::spawn(move || waiting.answer("receive p"));
        // the requests of the same port are not held up by the one that waits
        assert_eq!(exchange.answer("send p\nmore"), "ok");
        assert_eq!(
            (read(&mut app), read(&mut app)),
            (b"hello".into(), b"more".into())
        );
        frame::write_frame(&mut app, b"event").unwrap();
        assert_eq!(waiting.join().unwrap(), "frame\nevent");
    }

    #[test]
    fn with_nothing_to_say_the_answer_is_to_ask_again() {
        let receive = Duration::from_millis(20);
        let (exchange, app) = with_app(Patience {
            receive,
            idle: LONG,
        });
        exchange.answer("send p\nhello");
        let mut app = connection(&app);
        assert_eq!(exchange.answer("receive p"), "wait");
        frame::write_frame(&mut app, b"late").unwrap();
        // it may arrive while nobody asks: it is kept
        let answer = (0..1000).map(|_| exchange.answer("receive p"));
        assert_eq!(
            answer.into_iter().find(|a| a != "wait").unwrap(),
            "frame\nlate"
        );
    }

    #[test]
    fn the_app_closing_is_told_after_its_last_frames() {
        let (exchange, app) = with_app(patient());
        exchange.answer("send p\nhello");
        let mut app = connection(&app);
        read(&mut app);
        frame::write_frame(&mut app, b"bye").unwrap();
        drop(app);
        assert_eq!(exchange.answer("receive p"), "frame\nbye");
        assert_eq!(exchange.answer("receive p"), "closed");
        assert_eq!(exchange.answer("send p\nanother"), "closed");
    }

    #[test]
    fn closing_ends_the_connection_and_the_receive_that_waits() {
        let (exchange, app) = with_app(patient());
        exchange.answer("send p\nhello");
        exchange.answer("send q\nhello");
        let (mut p, mut q) = (connection(&app), connection(&app));
        read(&mut p);
        read(&mut q);
        let waiting = Arc::clone(&exchange);
        let waiting = thread::spawn(move || waiting.answer("receive p"));
        assert_eq!(exchange.answer("close p"), "ok");
        assert!(is_over(&mut p));
        assert_eq!(waiting.join().unwrap(), "closed");
        assert_eq!(exchange.answer("receive p"), "closed");
        // the other port is another connection
        frame::write_frame(&mut q, b"still here").unwrap();
        assert_eq!(exchange.answer("receive q"), "frame\nstill here");
        assert_eq!(exchange.answer("close never-opened"), "ok");
    }

    #[test]
    fn an_app_that_is_not_running_is_told_at_every_frame_and_found_later() {
        let (running, there) = (Arc::new(AtomicBool::new(false)), Mutex::new(None));
        let there = Arc::new(there);
        let (asked, kept) = (Arc::clone(&running), Arc::clone(&there));
        let connect = move || {
            if !asked.load(Ordering::SeqCst) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            let (ours, theirs) = UnixStream::pair()?;
            *lock(&kept) = Some(theirs);
            Ok(ours)
        };
        let exchange = Exchange::new(connect, patient());
        for _ in 0..2 {
            assert_eq!(exchange.answer("send p\nhello"), "ok");
            assert_eq!(
                exchange.answer("receive p"),
                error(ErrorCode::AppUnavailable)
            );
        }
        running.store(true, Ordering::SeqCst);
        assert_eq!(exchange.answer("send p\nhello again"), "ok");
        assert_eq!(read(lock(&there).as_mut().unwrap()), b"hello again");
    }

    #[test]
    fn the_limits_of_a_frame_are_those_of_the_other_browsers() {
        let (exchange, app) = with_app(patient());
        let largest = "x".repeat(aegis_ipc::MAX_FRAME_LEN);
        let sender = Arc::clone(&exchange);
        let request = format!("send p\n{largest}");
        let sending = thread::spawn(move || sender.answer(&request));
        let mut app = connection(&app);
        assert_eq!(read(&mut app), largest.as_bytes());
        assert_eq!(sending.join().unwrap(), "ok");
        assert_eq!(exchange.answer(&format!("send p\n{largest}x")), "ok");
        assert_eq!(exchange.answer("receive p"), error(ErrorCode::TooLarge));
        assert_eq!(exchange.answer("receive p"), "closed");
        assert!(is_over(&mut app), "nothing of it reached the app");

        // and one of the app that announces too much
        let (exchange, apps) = with_app(patient());
        exchange.answer("send q\nhello");
        let mut app = connection(&apps);
        io::Write::write_all(&mut app, &u32::MAX.to_le_bytes()).unwrap();
        assert_eq!(exchange.answer("receive q"), error(ErrorCode::Internal));
        assert_eq!(exchange.answer("receive q"), "closed");
    }

    #[test]
    fn a_port_nobody_asks_about_is_closed() {
        let patience = Patience {
            receive: Duration::from_millis(300),
            idle: Duration::from_millis(50),
        };
        let (exchange, app) = with_app(patience);
        exchange.answer("send p\nhello");
        let mut app = connection(&app);
        read(&mut app);
        // a receive that waits longer than that keeps it
        assert_eq!(exchange.answer("receive p"), "wait");
        app.set_nonblocking(true).unwrap();
        let open = app.read(&mut [0; 1]).unwrap_err();
        assert_eq!(open.kind(), io::ErrorKind::WouldBlock);
        app.set_nonblocking(false).unwrap();
        // and then the extension is gone
        assert!(is_over(&mut app));
        let gone = (0..2000).any(|_| {
            thread::sleep(Duration::from_millis(1));
            lock(&exchange.ports).is_empty()
        });
        assert!(gone, "its place is free again");
    }

    #[test]
    fn there_is_a_limit_to_the_ports() {
        let (exchange, app) = with_app(patient());
        for n in 0..MAX_PORTS {
            assert_eq!(exchange.answer(&format!("send p{n}\nhello")), "ok");
        }
        assert_eq!(exchange.answer("send one-more\nhello"), "closed");
        assert_eq!(app.try_iter().count(), MAX_PORTS);
        exchange.answer("close p0");
        assert_eq!(exchange.answer("send one-more\nhello"), "ok");
    }

    #[test]
    fn what_is_not_a_request_is_refused() {
        let (exchange, app) = with_app(patient());
        let long = format!("send {}\nx", "p".repeat(MAX_NAME + 1));
        for request in [
            "",
            "send",
            "send \nx",
            "send a b\nx",
            "send ../x\nx",
            "receive",
            "SEND p\nx",
            &long,
        ] {
            assert_eq!(exchange.answer(request), "unknown", "{request:?}");
        }
        assert_eq!(exchange.answer("receive nobody"), "closed");
        assert_eq!(exchange.answer("awake"), "ok");
        assert_eq!(app.try_iter().count(), 0);
    }
}
