//! The link between the app and the browser extension's native host: a local byte stream
//! (step 5.2).
//!
//! The app speaks the protocol of `aegis-ipc` over it; this layer knows nothing of that. It
//! accepts connections of the current user only, hands the app the bytes that arrive, and
//! writes the bytes the app gives it. Framing and everything above it is the app's business
//! (`docs/protocol.md`).
//!
//! Like the tray and the hotkey, an implementation is built with a handler that is called from
//! its own thread; the handler must only hand the event over (to the app's mailbox) and return.

use zeroize::Zeroizing;

/// Identifies one connection for as long as it lasts. Never reused during a run.
pub type ConnectionId = u64;

/// Something that happened on the link.
#[derive(Debug)]
pub enum BrowserLinkEvent {
    /// A client connected.
    Connected(ConnectionId),
    /// Bytes arrived (any number, a frame may be split or several may be joined). Wiped when
    /// dropped.
    Data(ConnectionId, Zeroizing<Vec<u8>>),
    /// The client went away (or the connection failed). Not sent for a connection the app
    /// closed itself.
    Closed(ConnectionId),
}

/// Receives the events of a [`BrowserLink`]. Called from the link's own thread.
pub type BrowserLinkHandler = Box<dyn Fn(BrowserLinkEvent) + Send + Sync>;

/// The server side of the link. Dropping it stops listening and closes every connection.
pub trait BrowserLink: Send {
    /// Writes `bytes` to the connection. Never blocks the caller for long: a client that does not
    /// read is disconnected. Unknown or closed connections are ignored.
    fn send(&mut self, connection: ConnectionId, bytes: &[u8]);

    /// Closes the connection (after what was sent has been written). No [`BrowserLinkEvent::Closed`]
    /// follows.
    fn close(&mut self, connection: ConnectionId);
}
