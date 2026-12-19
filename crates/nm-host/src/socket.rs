//! Client side of the app's Unix socket (macOS). Its two directions are independent, so the two
//! halves are the same socket.

use std::io;
use std::os::unix::net::UnixStream;

/// One half of the connection.
pub type Half = UnixStream;

/// Opens the socket at `path` and returns its read and write halves. Fails (typically with "file
/// not found", or "connection refused" after a crash) when the app is not running.
pub fn connect(path: &str) -> io::Result<(Half, Half)> {
    let socket = UnixStream::connect(path)?;
    Ok((socket.try_clone()?, socket))
}
