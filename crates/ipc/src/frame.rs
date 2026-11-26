//! Framing: a 4-byte length in little-endian order, then that many bytes of payload.
//!
//! It is the native-messaging framing (the browsers use the platform's byte order, little-endian
//! on every platform Aegis targets), reused unchanged on the named pipe, so `nm-host` relays
//! frames without decoding them. The length is checked against [`MAX_FRAME_LEN`] before
//! anything is allocated; an empty frame is invalid.

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

use crate::MAX_FRAME_LEN;

/// Why a frame cannot be read.
#[derive(Debug)]
pub enum FrameError {
    /// The announced length is zero or larger than [`MAX_FRAME_LEN`]; the stream cannot be
    /// resynchronised and must be closed.
    BadLength(u32),
    /// The stream ended in the middle of a frame.
    Truncated,
    /// Any other I/O error.
    Io(io::Error),
}

impl std::fmt::Display for FrameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadLength(len) => write!(f, "invalid frame length {len}"),
            Self::Truncated => f.write_str("the stream ended inside a frame"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

fn check_len(len: u32) -> Result<usize, FrameError> {
    let n = len as usize;
    if n == 0 || n > MAX_FRAME_LEN {
        Err(FrameError::BadLength(len))
    } else {
        Ok(n)
    }
}

/// The 4-byte header for a payload of `len` bytes, or `None` when `len` is not allowed.
pub fn header(len: usize) -> Option<[u8; 4]> {
    if len == 0 || len > MAX_FRAME_LEN {
        return None;
    }
    Some((len as u32).to_le_bytes())
}

/// Writes one frame. Fails with `InvalidInput` when the payload is empty or too large.
pub fn write_frame<W: Write>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let head = header(payload.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame length out of range"))?;
    w.write_all(&head)?;
    w.write_all(payload)?;
    w.flush()
}

/// Reads one frame. `Ok(None)` when the stream ends cleanly before a new frame.
pub fn read_frame<R: Read>(r: &mut R) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
    let mut head = [0u8; 4];
    let mut got = 0;
    while got < head.len() {
        match r.read(&mut head[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(FrameError::Truncated),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    let len = check_len(u32::from_le_bytes(head))?;
    let mut payload = Zeroizing::new(vec![0u8; len]);
    r.read_exact(&mut payload).map_err(|e| match e.kind() {
        io::ErrorKind::UnexpectedEof => FrameError::Truncated,
        _ => FrameError::Io(e),
    })?;
    Ok(Some(payload))
}

/// Incremental reader for non-blocking or overlapped I/O: feed it whatever bytes arrive, take
/// out whole frames.
#[derive(Default)]
pub struct FrameDecoder {
    buf: Zeroizing<Vec<u8>>,
    failed: bool,
}

impl FrameDecoder {
    /// An empty decoder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bytes received and not yet returned as a frame.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Appends received bytes. The length in a frame header is checked as soon as the header
    /// is complete, so a bad length fails before its payload is buffered. The caller bounds how
    /// much it pushes between two calls of [`FrameDecoder::next_frame`] (one read of the pipe).
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), FrameError> {
        if self.failed {
            return Err(FrameError::BadLength(0));
        }
        // Grow by hand: a reallocation done by Vec would leave an unwiped copy.
        let needed = self.buf.len() + bytes.len();
        if needed > self.buf.capacity() {
            let mut bigger = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two().max(64)));
            bigger.extend_from_slice(&self.buf);
            self.buf = bigger;
        }
        self.buf.extend_from_slice(bytes);
        if self.buf.len() >= 4 {
            let len = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
            check_len(len).inspect_err(|_| self.failed = true)?;
        }
        Ok(())
    }

    /// The next whole frame, if one is buffered.
    pub fn next_frame(&mut self) -> Result<Option<Zeroizing<Vec<u8>>>, FrameError> {
        if self.failed {
            return Err(FrameError::BadLength(0));
        }
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
        let n = check_len(len).inspect_err(|_| self.failed = true)?;
        if self.buf.len() < 4 + n {
            return Ok(None);
        }
        let frame = Zeroizing::new(self.buf[4..4 + n].to_vec());
        let rest = Zeroizing::new(self.buf[4 + n..].to_vec());
        self.buf = rest;
        Ok(Some(frame))
    }
}
