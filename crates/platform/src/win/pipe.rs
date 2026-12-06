//! The browser link on a Windows named pipe (step 5.2).
//!
//! - One pipe (the name is given by the caller: `aegis_ipc::pipe::pipe_path()`), byte mode,
//!   **remote clients rejected** and an access control list that gives access to the current
//!   user only (`D:P(A;;GA;;;<SID>)`: protected, nobody else, not even administrators). The first
//!   instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so that a program that took the
//!   name before us makes the start fail instead of serving clients that talk to someone else.
//! - One thread serves everything with overlapped I/O: it waits on the wake-up event, on the
//!   pending `ConnectNamedPipe` and on the pending `ReadFile` of each connection. That is
//!   one thread and a few kilobytes per connection, which matters while the window is in the
//!   tray (V2). The app's calls (`send`, `close`) go to that thread through a channel and an
//!   event, so no handle is ever used from two threads.
//! - A write waits for completion on the I/O thread for at most [`WRITE_TIMEOUT_MS`]; a client
//!   that does not read is disconnected rather than blocking the others.
//! - At most [`MAX_CONNECTIONS`] clients at once; one more is disconnected at once.
//! - Whoever runs as the same user and opens the pipe is not trusted for that: the protocol
//!   authenticates with the key approved in the app (`docs/protocol.md`).

use std::ffi::c_void;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread::{self, JoinHandle};

use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE, LocalFree, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, ResetEvent, SetEvent,
    WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};
use zeroize::{Zeroize, Zeroizing};

use super::wide;
use crate::PlatformError;
use crate::browser::{BrowserLink, BrowserLinkEvent, BrowserLinkHandler, ConnectionId};

/// Most clients served at the same time.
const MAX_CONNECTIONS: usize = 16;
/// Bytes asked of each read; also the size of the pipe's own buffers.
const BUFFER: usize = 16 * 1024;
/// How long a write may wait for a client that does not read.
const WRITE_TIMEOUT_MS: u32 = 3000;

fn handle(raw: isize) -> HANDLE {
    HANDLE(raw as *mut c_void)
}

fn raw(handle: HANDLE) -> isize {
    handle.0 as isize
}

/// The SID of the current user as text (`S-1-5-21-...`).
fn current_user_sid() -> Result<String, PlatformError> {
    let mut token = HANDLE::default();
    // SAFETY: the pseudo-handle of the current process needs no closing; `token` is a valid
    // out parameter and is closed below on every path.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }
        .map_err(|e| PlatformError::failed(format!("the process token: {e}")))?;
    let result = sid_of_token(token);
    // SAFETY: `token` was opened above and is closed exactly once; nothing can be done if
    // closing fails.
    let _ = unsafe { CloseHandle(token) };
    result
}

fn sid_of_token(token: HANDLE) -> Result<String, PlatformError> {
    let mut needed = 0u32;
    // SAFETY: a size query: no buffer, `needed` is a valid out parameter. It fails with
    // "insufficient buffer" and sets `needed`; that error is expected.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Err(PlatformError::failed("the token has no user"));
    }
    // 8-byte aligned storage for a TOKEN_USER (which holds a pointer)
    let mut buffer = vec![0u64; usize::try_from(needed).unwrap_or(0).div_ceil(8)];
    // SAFETY: `buffer` holds at least `needed` bytes and lives past the call.
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }
    .map_err(|e| PlatformError::failed(format!("the token user: {e}")))?;
    // SAFETY: the call above filled the buffer with a TOKEN_USER whose SID points inside it;
    // the buffer is aligned for it and outlives this use.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    let mut text = PWSTR::null();
    // SAFETY: `sid` is valid (see above); on success `text` is a system-allocated string that
    // is freed below.
    unsafe { ConvertSidToStringSidW(sid, &mut text) }
        .map_err(|e| PlatformError::failed(format!("the SID as text: {e}")))?;
    // SAFETY: `text` is a NUL-terminated UTF-16 string the system just gave us.
    let sid_text = unsafe { text.to_string() };
    // SAFETY: the string was allocated by the system for us and is freed exactly once.
    let _ = unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
    sid_text.map_err(|_| PlatformError::failed("the SID text is not valid"))
}

/// A security descriptor made from SDDL, freed on drop.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn only_user(sid: &str) -> Result<Self, PlatformError> {
        let sddl = wide(&format!("D:P(A;;GA;;;{sid})"));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: `sddl` is NUL-terminated and outlives the call; `descriptor` is a valid out
        // parameter; on success the system allocated the descriptor, freed in `drop`.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
        }
        .map_err(|e| PlatformError::failed(format!("the pipe's access list: {e}")))?;
        Ok(Self(descriptor))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system in `only_user`, freed exactly once.
        let _ = unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

/// A Win32 kernel handle owned by this module, closed once on drop.
struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }

    fn take(&mut self) -> HANDLE {
        std::mem::replace(&mut self.0, INVALID_HANDLE_VALUE)
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            close(self.0);
            self.0 = INVALID_HANDLE_VALUE;
        }
    }
}

/// Creates one instance of the pipe, for overlapped I/O.
fn create_instance(
    name: &[u16],
    first: bool,
    security: &Descriptor,
) -> Result<OwnedHandle, PlatformError> {
    let attributes = security.attributes();
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: `name` is NUL-terminated and outlives the call; `attributes` and the descriptor it
    // points to live past the call.
    let pipe = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER as u32,
            BUFFER as u32,
            0,
            Some(&attributes),
        )
    };
    if pipe == INVALID_HANDLE_VALUE || pipe.is_invalid() {
        let error = windows::core::Error::from_thread();
        return Err(
            if first && error.code() == ERROR_ACCESS_DENIED.to_hresult() {
                PlatformError::already_in_use("the pipe name is taken by another program")
            } else {
                PlatformError::failed(format!("the pipe could not be created: {error}"))
            },
        );
    }
    Ok(OwnedHandle(pipe))
}

fn new_event(manual: bool) -> Result<OwnedHandle, PlatformError> {
    // SAFETY: no attributes, no name.
    unsafe { CreateEventW(None, manual, false, PCWSTR::null()) }
        .map(OwnedHandle)
        .map_err(|e| PlatformError::failed(format!("an event: {e}")))
}

fn close(handle: HANDLE) {
    // SAFETY: a handle this module created, closed once; nothing can be done if it fails.
    let _ = unsafe { CloseHandle(handle) };
}

/// An overlapped request in flight (or finished) and the event that tells so. The boxes keep the
/// addresses stable for the kernel.
struct Request {
    overlapped: Box<OVERLAPPED>,
    pending: bool,
}

impl Request {
    fn new(event: HANDLE) -> Self {
        let mut overlapped = Box::new(OVERLAPPED::default());
        overlapped.hEvent = event;
        Self {
            overlapped,
            pending: false,
        }
    }

    /// Prepares for a new operation.
    fn reset(&mut self) {
        let event = self.overlapped.hEvent;
        *self.overlapped = OVERLAPPED::default();
        self.overlapped.hEvent = event;
    }

    /// Cancels the operation if one is in flight and waits until the system is done with the
    /// memory it refers to.
    fn cancel_and_wait(&mut self, pipe: HANDLE) {
        if !self.pending {
            return;
        }
        self.pending = false;
        let mut transferred = 0u32;
        // SAFETY: the pipe and the overlapped structure are valid; after the cancellation we
        // wait for the operation to finish, so the kernel no longer uses our buffers.
        unsafe {
            let _ = CancelIoEx(pipe, Some(&*self.overlapped));
            let _ = GetOverlappedResult(pipe, &*self.overlapped, &mut transferred, true);
        }
    }
}

/// A client.
struct Connection {
    id: ConnectionId,
    pipe: OwnedHandle,
    event: OwnedHandle,
    read: Request,
    buffer: Zeroizing<Vec<u8>>,
}

impl Connection {
    fn new(id: ConnectionId, pipe: OwnedHandle) -> Result<Self, PlatformError> {
        let event = new_event(true)?;
        let read = Request::new(event.raw());
        Ok(Self {
            id,
            pipe,
            event,
            read,
            buffer: Zeroizing::new(vec![0u8; BUFFER]),
        })
    }

    /// Starts the next read. False when the client is gone.
    fn start_read(&mut self) -> bool {
        self.read.reset();
        // SAFETY: the buffer and the overlapped structure are boxed/heap data owned by `self`
        // and stay alive until the operation ends (`cancel_and_wait` in `Drop` before they are freed).
        let started = unsafe {
            ReadFile(
                self.pipe.raw(),
                Some(&mut self.buffer[..]),
                None,
                Some(&mut *self.read.overlapped),
            )
        };
        match started {
            // finished at once: the event is signaled all the same
            Ok(()) => {
                self.read.pending = true;
                true
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                self.read.pending = true;
                true
            }
            Err(_) => false,
        }
    }

    /// The bytes of the finished read, or `None` when the client is gone or the read failed.
    fn finish_read(&mut self) -> Option<usize> {
        self.read.pending = false;
        let mut transferred = 0u32;
        // SAFETY: the read was started on this pipe with this structure and its event is
        // signaled: the result is ready.
        unsafe {
            GetOverlappedResult(
                self.pipe.raw(),
                &*self.read.overlapped,
                &mut transferred,
                false,
            )
        }
        .ok()?;
        (transferred > 0).then_some(transferred as usize)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if !self.pipe.raw().is_invalid() {
            // Must cancel and wait before `self.read`, `self.buffer`, `self.pipe` and `self.event`
            // are dropped so the kernel cannot touch freed memory.
            self.read.cancel_and_wait(self.pipe.raw());
            // SAFETY: a connected pipe instance of ours; the pending read is finished.
            unsafe {
                let _ = DisconnectNamedPipe(self.pipe.raw());
            }
        }
    }
}

/// The pipe instance that waits for the next client.
struct Listener {
    pipe: OwnedHandle,
    event: OwnedHandle,
    accept: Request,
    /// The client had connected before `ConnectNamedPipe` was called.
    connected: bool,
}

impl Listener {
    fn start(pipe: OwnedHandle) -> Result<Self, PlatformError> {
        let event = new_event(true)?;
        let accept = Request::new(event.raw());
        let mut listener = Self {
            pipe,
            event,
            accept,
            connected: false,
        };
        listener.listen()?;
        Ok(listener)
    }

    fn listen(&mut self) -> Result<(), PlatformError> {
        self.accept.reset();
        // SAFETY: the pipe is ours, the overlapped structure is boxed and lives as long as the
        // listener (`Drop` cancels and waits before freeing).
        match unsafe { ConnectNamedPipe(self.pipe.raw(), Some(&mut *self.accept.overlapped)) } {
            Ok(()) => {
                self.accept.pending = true;
                Ok(())
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                self.accept.pending = true;
                Ok(())
            }
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {
                self.connected = true;
                // SAFETY: our event.
                let _ = unsafe { SetEvent(self.event.raw()) };
                Ok(())
            }
            Err(e) => Err(PlatformError::failed(format!("waiting for a client: {e}"))),
        }
    }

    /// True when a client is connected to this instance now.
    fn accepted(&mut self) -> bool {
        if self.connected {
            return true;
        }
        self.accept.pending = false;
        let mut transferred = 0u32;
        // SAFETY: the operation was started on this pipe and its event is signaled.
        unsafe {
            GetOverlappedResult(
                self.pipe.raw(),
                &*self.accept.overlapped,
                &mut transferred,
                false,
            )
        }
        .is_ok()
    }

    /// Transfers ownership of the connected pipe handle after `accepted()` returned true; the
    /// listener's own event is closed when `self` drops.
    fn take_pipe(mut self) -> OwnedHandle {
        self.accept.pending = false;
        OwnedHandle(self.pipe.take())
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if !self.pipe.raw().is_invalid() {
            // Cancel any in-flight `ConnectNamedPipe` and wait before `self.accept`, `self.pipe`
            // and `self.event` drop.
            self.accept.cancel_and_wait(self.pipe.raw());
        }
    }
}

enum Command {
    Send(ConnectionId, Zeroizing<Vec<u8>>),
    Close(ConnectionId),
    Stop,
}

/// What the I/O thread owns.
struct Server {
    name: Vec<u16>,
    security: Descriptor,
    handler: BrowserLinkHandler,
    commands: Receiver<Command>,
    wake: OwnedHandle,
    write_event: OwnedHandle,
    listener: Option<Listener>,
    connections: Vec<Connection>,
    next_id: ConnectionId,
}

impl Drop for Server {
    fn drop(&mut self) {
        // Drop connections and listener (cancelling overlapped I/O) before `write_event` and `wake`.
        self.connections.clear();
        self.listener = None;
    }
}

impl Server {
    fn run(mut self) {
        loop {
            if self.listener.is_none() && self.connections.len() < MAX_CONNECTIONS {
                self.listener = create_instance(&self.name, false, &self.security)
                    .and_then(Listener::start)
                    .ok();
            }
            let mut waits = vec![self.wake.raw()];
            waits.extend(self.listener.iter().map(|l| l.event.raw()));
            let listener_slots = waits.len() - 1;
            waits.extend(self.connections.iter().map(|c| c.event.raw()));
            // SAFETY: every handle is an event of ours that stays valid during the wait.
            let signaled = unsafe { WaitForMultipleObjects(&waits, false, INFINITE) };
            let index = signaled.0.wrapping_sub(WAIT_OBJECT_0.0) as usize;
            if index >= waits.len() {
                break;
            }
            if index == 0 {
                if self.run_commands() {
                    break;
                }
            } else if index <= listener_slots {
                self.accept();
            } else {
                self.read(index - 1 - listener_slots);
            }
        }
    }

    /// Executes what the app asked. True to stop.
    fn run_commands(&mut self) -> bool {
        loop {
            match self.commands.try_recv() {
                Ok(Command::Send(id, bytes)) => {
                    if let Some(position) = self.position(id)
                        && !self.write(position, &bytes)
                    {
                        self.drop_connection(position, true);
                    }
                }
                Ok(Command::Close(id)) => {
                    if let Some(position) = self.position(id) {
                        self.drop_connection(position, false);
                    }
                }
                Ok(Command::Stop) | Err(TryRecvError::Disconnected) => return true,
                Err(TryRecvError::Empty) => return false,
            }
        }
    }

    fn position(&self, id: ConnectionId) -> Option<usize> {
        self.connections.iter().position(|c| c.id == id)
    }

    fn accept(&mut self) {
        let Some(mut listener) = self.listener.take() else {
            return;
        };
        if !listener.accepted() {
            // the wait failed: start over with a fresh instance (`Drop` cleans up `listener`)
            return;
        }
        // the pipe now belongs to the connection; the listener's event is closed when `listener` drops
        let pipe = listener.take_pipe();
        if self.connections.len() >= MAX_CONNECTIONS {
            // SAFETY: the instance is ours; it is closed on drop right after.
            unsafe {
                let _ = DisconnectNamedPipe(pipe.raw());
            }
            return;
        }
        let Ok(mut connection) = Connection::new(self.next_id, pipe) else {
            return;
        };
        self.next_id += 1;
        let id = connection.id;
        if connection.start_read() {
            self.connections.push(connection);
            (self.handler)(BrowserLinkEvent::Connected(id));
        }
    }

    fn read(&mut self, position: usize) {
        let Some(connection) = self.connections.get_mut(position) else {
            return;
        };
        match connection.finish_read() {
            Some(count) => {
                let id = connection.id;
                let data = Zeroizing::new(connection.buffer[..count].to_vec());
                connection.buffer[..count].zeroize();
                if self.connections[position].start_read() {
                    (self.handler)(BrowserLinkEvent::Data(id, data));
                } else {
                    (self.handler)(BrowserLinkEvent::Data(id, data));
                    self.drop_connection(position, true);
                }
            }
            None => self.drop_connection(position, true),
        }
    }

    /// Writes all of `bytes`, waiting for the client at most [`WRITE_TIMEOUT_MS`] per piece.
    fn write(&mut self, position: usize, bytes: &[u8]) -> bool {
        let pipe = self.connections[position].pipe.raw();
        let mut done = 0usize;
        while done < bytes.len() {
            let mut request = Request::new(self.write_event.raw());
            // SAFETY: our event.
            let _ = unsafe { ResetEvent(self.write_event.raw()) };
            // SAFETY: `bytes` and the overlapped structure outlive the operation: below we wait
            // for it, or cancel it and wait for the cancellation, before returning.
            let started = unsafe {
                WriteFile(
                    pipe,
                    Some(&bytes[done..]),
                    None,
                    Some(&mut *request.overlapped),
                )
            };
            match started {
                Ok(()) => request.pending = true,
                Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => request.pending = true,
                Err(_) => return false,
            }
            // SAFETY: our event, valid during the wait.
            let waited = unsafe { WaitForSingleObject(self.write_event.raw(), WRITE_TIMEOUT_MS) };
            if waited != WAIT_OBJECT_0 {
                request.cancel_and_wait(pipe);
                return false;
            }
            request.pending = false;
            let mut written = 0u32;
            // SAFETY: the operation was started on this pipe with this structure and its event
            // is signaled.
            let result =
                unsafe { GetOverlappedResult(pipe, &*request.overlapped, &mut written, false) };
            if result.is_err() || written == 0 {
                return false;
            }
            done += written as usize;
        }
        true
    }

    fn drop_connection(&mut self, position: usize, tell_app: bool) {
        let connection = self.connections.remove(position);
        let id = connection.id;
        drop(connection);
        if tell_app {
            (self.handler)(BrowserLinkEvent::Closed(id));
        }
    }
}

/// The named-pipe server of the browser link. See the [module documentation](self).
pub struct WindowsBrowserLink {
    commands: Sender<Command>,
    /// The wake-up event as an integer so that the struct is `Send`. Owned by the thread.
    wake: isize,
    thread: Option<JoinHandle<()>>,
}

impl WindowsBrowserLink {
    /// Creates the pipe `pipe_name` and starts serving. `handler` is
    /// called, on the link's thread, for every event.
    ///
    /// # Errors
    ///
    /// [`PlatformError`] when the pipe cannot be created (of kind
    /// [`AlreadyInUse`](crate::PlatformErrorKind::AlreadyInUse) when the name is taken) or the
    /// thread cannot start.
    pub fn new(pipe_name: &str, handler: BrowserLinkHandler) -> Result<Self, PlatformError> {
        let sid = current_user_sid()?;
        let security = Descriptor::only_user(&sid)?;
        let name = wide(pipe_name);
        // Create the events before starting an overlapped accept on the pipe instance;
        // every handle is RAII-owned so any error path cancels pending I/O and closes cleanly.
        let wake = new_event(false)?;
        let write_event = new_event(true)?;
        let first = create_instance(&name, true, &security)?;
        let listener = Listener::start(first)?;
        let (sender, commands) = mpsc::channel();
        // the wake handle travels back as an integer while ownership moves to the I/O thread
        let wake_raw = raw(wake.raw());
        let server = Server {
            name,
            security,
            handler,
            commands,
            wake,
            write_event,
            listener: Some(listener),
            connections: Vec::new(),
            next_id: 1,
        };
        struct Send<T>(T);
        // SAFETY: the server's handles and pointers are only ever used by the thread it moves
        // to; this thread keeps only the integer of the wake-up event, which is used for
        // `SetEvent` only while the thread (which closes it) is still running.
        unsafe impl<T> std::marker::Send for Send<T> {}
        let moved = Send(server);
        let thread = thread::Builder::new()
            .name("aegis-browser-link".to_owned())
            .spawn(move || {
                let moved = moved;
                moved.0.run();
            })
            .map_err(|e| PlatformError::failed(format!("the pipe thread could not start: {e}")))?;
        Ok(Self {
            commands: sender,
            wake: wake_raw,
            thread: Some(thread),
        })
    }

    fn post(&self, command: Command) {
        // a stopped thread has nobody to serve
        if self.commands.send(command).is_ok() {
            // SAFETY: the wake-up event is closed only by the thread after it has stopped,
            // which happens after `Drop` has joined it.
            let _ = unsafe { SetEvent(handle(self.wake)) };
        }
    }
}

impl BrowserLink for WindowsBrowserLink {
    fn send(&mut self, connection: ConnectionId, bytes: &[u8]) {
        self.post(Command::Send(connection, Zeroizing::new(bytes.to_vec())));
    }

    fn close(&mut self, connection: ConnectionId) {
        self.post(Command::Close(connection));
    }
}

impl Drop for WindowsBrowserLink {
    fn drop(&mut self) {
        self.post(Command::Stop);
        if let Some(thread) = self.thread.take() {
            // a thread that panicked has nothing left that we could clean up
            let _ = thread.join();
        }
    }
}
