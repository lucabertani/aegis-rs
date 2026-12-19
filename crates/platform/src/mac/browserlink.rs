//! The browser link on a Unix socket (M3.1 of `PLAN-MACOS.md`).
//!
//! - One socket (the path is given by the caller: `aegis_ipc::pipe::channel_path()`), that only
//!   the user can open: its folder is made with mode `0700`, the socket has mode `0600`. Every
//!   client is asked to macOS who it is (`getpeereid`), and one of another user, the
//!   administrator included, is turned away before a byte is read.
//! - A socket left by a program that crashed is taken away; one where somebody listens, or a file
//!   that is not a socket, is left alone and the start fails.
//! - One thread serves everything: it waits (`poll`) on the socket, on the clients and on a pair
//!   of sockets of ours that wakes it up when the app has something to say (`send`, `close`).
//! - A client that does not read is waited for at most [`WRITE_TIMEOUT_MS`], then disconnected
//!   rather than blocking the others.
//! - At most [`MAX_CONNECTIONS`] clients at once; one more is disconnected at once.
//! - Whoever runs as the same user and opens the socket is not trusted for that: the protocol
//!   authenticates with the key approved in the app (`docs/protocol.md`).

use std::fs::{DirBuilder, Permissions};
use std::io::{self, ErrorKind, Read as _, Write as _};
use std::os::fd::{AsRawFd as _, RawFd};
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, PermissionsExt as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zeroize::{Zeroize as _, Zeroizing};

use crate::PlatformError;
use crate::browser::{BrowserLink, BrowserLinkEvent, BrowserLinkHandler, ConnectionId};

/// Most clients served at the same time.
const MAX_CONNECTIONS: usize = 16;
/// Most bytes of one read.
const BUFFER: usize = 16 * 1024;
/// How long a write may wait for a client that does not read.
const WRITE_TIMEOUT_MS: libc::c_int = 3000;
/// The pause after a client that could not be accepted (too many open files, say), so that the
/// thread does not take a whole core while that lasts.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// Waits until one of `sockets` has what it was asked for, or for `timeout` milliseconds (for
/// ever when negative). False when the time is over.
fn wait(sockets: &mut [libc::pollfd], timeout: libc::c_int) -> io::Result<bool> {
    let count = libc::nfds_t::try_from(sockets.len()).map_err(io::Error::other)?;
    loop {
        // SAFETY: the pointer and the count are those of a slice that is ours for the whole call.
        let ready = unsafe { libc::poll(sockets.as_mut_ptr(), count, timeout) };
        if ready >= 0 {
            return Ok(ready > 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn waiting_for(socket: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd: socket,
        events,
        revents: 0,
    }
}

/// The user this program runs as.
fn this_user() -> libc::uid_t {
    // SAFETY: no arguments, and it cannot fail.
    unsafe { libc::geteuid() }
}

/// The user of the program at the other end, as macOS knows it.
fn user_of(client: &UnixStream) -> Option<libc::uid_t> {
    let (mut user, mut group) = (0, 0);
    // SAFETY: the socket is open for the whole call and the two results are ours.
    let answer = unsafe { libc::getpeereid(client.as_raw_fd(), &raw mut user, &raw mut group) };
    (answer == 0).then_some(user)
}

/// Makes the socket at `path` and listens on it.
fn listen(path: &Path) -> Result<UnixListener, PlatformError> {
    let failed = |e: io::Error| PlatformError::failed(format!("the socket: {e}"));
    let taken = || PlatformError::already_in_use("the place of the socket is taken");
    if let Some(folder) = path.parent() {
        // one that is there already keeps its permissions: it may not be ours (`--browser-pipe`)
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(folder)
            .map_err(failed)?;
    }
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(failed(e)),
        Ok(there) => {
            let left_behind = there.file_type().is_socket()
                && UnixStream::connect(path)
                    .is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused);
            if !left_behind {
                return Err(taken());
            }
            std::fs::remove_file(path).map_err(failed)?;
        }
    }
    let listener = UnixListener::bind(path).map_err(|e| match e.kind() {
        ErrorKind::AddrInUse => taken(),
        _ => failed(e),
    })?;
    std::fs::set_permissions(path, Permissions::from_mode(0o600))
        .and_then(|()| listener.set_nonblocking(true))
        .map_err(failed)?;
    Ok(listener)
}

enum Command {
    Send(ConnectionId, Zeroizing<Vec<u8>>),
    Close(ConnectionId),
    Stop,
}

/// What the thread owns.
struct Server {
    path: PathBuf,
    listener: UnixListener,
    /// The only user whose programs are served.
    user: libc::uid_t,
    handler: BrowserLinkHandler,
    commands: Receiver<Command>,
    /// A byte arrives here for each command.
    wake: UnixStream,
    connections: Vec<(ConnectionId, UnixStream)>,
    next_id: ConnectionId,
    buffer: Zeroizing<Vec<u8>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Server {
    fn run(mut self) {
        loop {
            let mut sockets = vec![
                waiting_for(self.wake.as_raw_fd(), libc::POLLIN),
                waiting_for(self.listener.as_raw_fd(), libc::POLLIN),
            ];
            sockets.extend(
                self.connections
                    .iter()
                    .map(|(_, client)| waiting_for(client.as_raw_fd(), libc::POLLIN)),
            );
            if wait(&mut sockets, -1).is_err() {
                return;
            }
            // by their number: the list changes while they are served
            let ready: Vec<ConnectionId> = self
                .connections
                .iter()
                .zip(&sockets[2..])
                .filter(|(_, socket)| socket.revents != 0)
                .map(|((id, _), _)| *id)
                .collect();
            if sockets[0].revents != 0 && self.run_commands() {
                return;
            }
            for id in ready {
                self.read(id);
            }
            if sockets[1].revents != 0 {
                self.accept();
            }
        }
    }

    /// Executes what the app asked. True to stop.
    fn run_commands(&mut self) -> bool {
        // the bytes first: one that comes later finds the thread awake again
        let mut bytes = [0; 64];
        while matches!(self.wake.read(&mut bytes), Ok(count) if count == bytes.len()) {}
        loop {
            match self.commands.try_recv() {
                Ok(Command::Send(id, bytes)) => {
                    if let Some(position) = self.position(id)
                        && !write(&self.connections[position].1, &bytes)
                    {
                        self.lose(position);
                    }
                }
                Ok(Command::Close(id)) => {
                    if let Some(position) = self.position(id) {
                        self.connections.remove(position);
                    }
                }
                Ok(Command::Stop) | Err(TryRecvError::Disconnected) => return true,
                Err(TryRecvError::Empty) => return false,
            }
        }
    }

    fn position(&self, id: ConnectionId) -> Option<usize> {
        self.connections.iter().position(|(other, _)| *other == id)
    }

    fn accept(&mut self) {
        let client = match self.listener.accept() {
            Ok((client, _)) => client,
            // the client has already changed its mind
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ConnectionAborted
                ) =>
            {
                return;
            }
            Err(_) => {
                thread::sleep(ACCEPT_PAUSE);
                return;
            }
        };
        // a client that is not kept is disconnected here, when it is dropped
        if user_of(&client) != Some(self.user)
            || self.connections.len() >= MAX_CONNECTIONS
            || client.set_nonblocking(true).is_err()
        {
            return;
        }
        let id = self.next_id;
        self.next_id += 1;
        self.connections.push((id, client));
        (self.handler)(BrowserLinkEvent::Connected(id));
    }

    /// Hands over what a client has written, if it is still there: what is left over is for the
    /// next turn.
    fn read(&mut self, id: ConnectionId) {
        let Some(position) = self.position(id) else {
            return;
        };
        match self.connections[position].1.read(&mut self.buffer) {
            Ok(0) => self.lose(position),
            Ok(count) => {
                let data = Zeroizing::new(self.buffer[..count].to_vec());
                self.buffer[..count].zeroize();
                (self.handler)(BrowserLinkEvent::Data(id, data));
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => {}
            Err(_) => self.lose(position),
        }
    }

    /// Forgets a client that is gone, or that does not read, and tells the app.
    fn lose(&mut self, position: usize) {
        let (id, client) = self.connections.remove(position);
        drop(client);
        (self.handler)(BrowserLinkEvent::Closed(id));
    }
}

/// Writes all of `bytes`, waiting for the client at most [`WRITE_TIMEOUT_MS`] per piece.
fn write(mut client: &UnixStream, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        match client.write(bytes) {
            Ok(0) => return false,
            Ok(count) => bytes = &bytes[count..],
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                let mut socket = [waiting_for(client.as_raw_fd(), libc::POLLOUT)];
                if !matches!(wait(&mut socket, WRITE_TIMEOUT_MS), Ok(true)) {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// The server of the browser link on a Unix socket. See the [module documentation](self).
pub struct MacBrowserLink {
    commands: Sender<Command>,
    wake: UnixStream,
    thread: Option<JoinHandle<()>>,
}

impl MacBrowserLink {
    /// Makes the socket `path` and starts serving. `handler` is called, on the link's thread, for
    /// every event.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the socket cannot be made (of kind
    /// [`AlreadyInUse`](crate::PlatformErrorKind::AlreadyInUse) when somebody listens there or the
    /// file is not a socket) or the thread cannot start.
    pub fn new(path: &str, handler: BrowserLinkHandler) -> Result<Self, PlatformError> {
        Self::for_user(Path::new(path), handler, this_user())
    }

    fn for_user(
        path: &Path,
        handler: BrowserLinkHandler,
        user: libc::uid_t,
    ) -> Result<Self, PlatformError> {
        let failed = |e: io::Error| PlatformError::failed(format!("the thread of the socket: {e}"));
        let (wake, woken) = UnixStream::pair().map_err(failed)?;
        wake.set_nonblocking(true).map_err(failed)?;
        woken.set_nonblocking(true).map_err(failed)?;
        let (sender, commands) = mpsc::channel();
        let server = Server {
            listener: listen(path)?,
            path: path.to_owned(),
            user,
            handler,
            commands,
            wake: woken,
            connections: Vec::new(),
            next_id: 1,
            buffer: Zeroizing::new(vec![0; BUFFER]),
        };
        let thread = thread::Builder::new()
            .name("aegis-browser-link".to_owned())
            .spawn(move || server.run())
            .map_err(failed)?;
        Ok(Self {
            commands: sender,
            wake,
            thread: Some(thread),
        })
    }

    fn post(&self, command: Command) {
        // a stopped thread has nobody to serve
        if self.commands.send(command).is_ok() {
            // when there is no room for the byte the thread has many to wake it up already
            let _ = (&self.wake).write(&[1]);
        }
    }
}

impl BrowserLink for MacBrowserLink {
    fn send(&mut self, connection: ConnectionId, bytes: &[u8]) {
        self.post(Command::Send(connection, Zeroizing::new(bytes.to_vec())));
    }

    fn close(&mut self, connection: ConnectionId) {
        self.post(Command::Close(connection));
    }
}

impl Drop for MacBrowserLink {
    fn drop(&mut self) {
        self.post(Command::Stop);
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left that we could clean up
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::PlatformErrorKind;

    /// A folder of its own for each test, short enough for a socket.
    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let folder = std::env::temp_dir().join(format!(
                "aegis-link-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&folder).expect("a new folder");
            Self(folder)
        }

        fn socket(&self) -> PathBuf {
            self.0.join("nm.sock")
        }

        fn serve(
            &self,
            user: libc::uid_t,
        ) -> Result<(MacBrowserLink, Receiver<BrowserLinkEvent>), PlatformError> {
            let (sender, events) = mpsc::channel();
            let sender = Mutex::new(sender);
            let handler = move |event| {
                let _ = sender.lock().expect("no panic").send(event);
            };
            MacBrowserLink::for_user(&self.socket(), Box::new(handler), user)
                .map(|link| (link, events))
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const SOON: Duration = Duration::from_secs(5);

    #[test]
    fn a_program_of_another_user_is_turned_away_unheard() {
        let folder = Folder::new();
        // as if Aegis ran as another user: this test is then the stranger
        let (_link, events) = folder.serve(this_user() + 1).expect("served");
        let mut client = UnixStream::connect(folder.socket()).expect("the file lets us in");
        let _ = client.write_all(b"hello");
        client.set_read_timeout(Some(SOON)).expect("a limit");
        assert!(matches!(client.read(&mut [0]), Ok(0)) || client.write_all(b"again").is_err());
        assert!(events.recv_timeout(Duration::from_millis(200)).is_err());
    }

    #[test]
    fn a_program_of_the_same_user_is_heard() {
        let folder = Folder::new();
        let (_link, events) = folder.serve(this_user()).expect("served");
        let _client = UnixStream::connect(folder.socket()).expect("connected");
        let event = events.recv_timeout(SOON).expect("an event");
        assert!(matches!(event, BrowserLinkEvent::Connected(1)));
    }

    #[test]
    fn a_socket_left_by_a_crash_is_replaced() {
        let folder = Folder::new();
        drop(UnixListener::bind(folder.socket()).expect("a socket"));
        assert!(folder.socket().exists(), "left behind");
        let (_link, events) = folder.serve(this_user()).expect("served");
        let _client = UnixStream::connect(folder.socket()).expect("connected");
        assert!(events.recv_timeout(SOON).is_ok());
    }

    #[test]
    fn a_file_that_is_not_a_socket_is_left_alone() {
        let folder = Folder::new();
        std::fs::write(folder.socket(), b"mine").expect("a file");
        let error = folder.serve(this_user()).err().expect("refused");
        assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse, "{error}");
        assert_eq!(
            std::fs::read(folder.socket()).expect("still there"),
            b"mine"
        );
    }

    #[test]
    fn only_the_user_can_open_the_socket_and_a_new_folder() {
        let folder = Folder::new();
        let path = folder.0.join("new").join("nm.sock");
        let link = MacBrowserLink::new(path.to_str().expect("text"), Box::new(|_| {}));
        let _link = link.expect("served");
        let mode = |path: &Path| {
            let metadata = std::fs::metadata(path).expect("there");
            metadata.permissions().mode() & 0o777
        };
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(path.parent().expect("a folder")), 0o700);
    }

    #[test]
    fn a_path_too_long_for_a_socket_is_an_error() {
        let folder = Folder::new();
        let path = folder.0.join("x".repeat(120));
        let link = MacBrowserLink::new(path.to_str().expect("text"), Box::new(|_| {}));
        assert!(link.is_err());
    }

    #[test]
    fn a_client_that_does_not_read_is_disconnected_and_the_others_are_served() {
        let folder = Folder::new();
        let (mut link, events) = folder.serve(this_user()).expect("served");
        let _stuck = UnixStream::connect(folder.socket()).expect("connected");
        assert!(events.recv_timeout(SOON).is_ok());
        let mut good = UnixStream::connect(folder.socket()).expect("connected");
        assert!(events.recv_timeout(SOON).is_ok());
        link.send(1, &vec![0; 4 * 1024 * 1024]);
        link.send(2, b"hello");
        let event = events.recv_timeout(SOON).expect("within the limit");
        assert!(matches!(event, BrowserLinkEvent::Closed(1)), "{event:?}");
        let mut bytes = [0; 5];
        good.set_read_timeout(Some(SOON)).expect("a limit");
        good.read_exact(&mut bytes).expect("served");
        assert_eq!(&bytes, b"hello");
    }
}
