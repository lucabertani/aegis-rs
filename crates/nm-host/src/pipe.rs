//! Client side of the app's named pipe, with overlapped I/O.
//!
//! A synchronous handle serialises its operations: a read waiting for the app would block the
//! write of the next browser message. With `FILE_FLAG_OVERLAPPED` each call carries its own
//! `OVERLAPPED` and event, so the two relay directions run independently on one handle.
//!
//! This is the only `unsafe` code of the crate: plain calls to the Win32 file API.

use std::io::{self, Read, Write};
use std::sync::Arc;
use std::thread::sleep;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows::Win32::System::IO::{GetOverlappedResult, OVERLAPPED};
use windows::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};
use windows::core::{HSTRING, PCWSTR};

const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_IO_PENDING: i32 = 997;
const ERROR_NO_DATA: i32 = 232;

/// How long to wait for a pipe whose instance is busy (the server is between two clients).
const BUSY_RETRIES: u32 = 20;
const BUSY_DELAY: Duration = Duration::from_millis(50);

struct Handle(HANDLE);

// SAFETY: a file handle can be used from any thread; each operation has its own OVERLAPPED.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the handle is owned by this value and closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// One half of the connection; the two halves share the handle.
pub struct Half(Arc<Handle>);

fn os_error(e: &windows::core::Error) -> io::Error {
    // HRESULT_FROM_WIN32 keeps the Win32 code in the low 16 bits.
    io::Error::from_raw_os_error(e.code().0 & 0xFFFF)
}

/// Runs one overlapped operation to the end and returns the byte count.
fn complete(
    h: &Handle,
    ov: &mut OVERLAPPED,
    started: windows::core::Result<()>,
) -> io::Result<usize> {
    if let Err(e) = started {
        let code = os_error(&e);
        if code.raw_os_error() != Some(ERROR_IO_PENDING) {
            return Err(code);
        }
    }
    let mut n = 0u32;
    // SAFETY: `ov` is the structure the operation was started with and is still alive.
    unsafe {
        WaitForSingleObject(ov.hEvent, INFINITE);
        GetOverlappedResult(h.0, ov, &mut n, false).map_err(|e| os_error(&e))?;
    }
    Ok(n as usize)
}

fn event() -> io::Result<Handle> {
    // SAFETY: plain call; the event is closed by Handle::drop.
    unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .map(Handle)
        .map_err(|e| os_error(&e))
}

impl Read for Half {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ev = event()?;
        let mut ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        // SAFETY: `buf` and `ov` outlive the operation, which `complete` waits for.
        let started = unsafe { ReadFile(self.0.0, Some(buf), None, Some(&mut ov)) };
        match complete(&self.0, &mut ov, started) {
            Ok(n) => Ok(n),
            Err(e) if matches!(e.raw_os_error(), Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA)) => Ok(0),
            Err(e) => Err(e),
        }
    }
}

impl Write for Half {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let ev = event()?;
        let mut ov = OVERLAPPED {
            hEvent: ev.0,
            ..Default::default()
        };
        // SAFETY: as in `read`.
        let started = unsafe { WriteFile(self.0.0, Some(buf), None, Some(&mut ov)) };
        complete(&self.0, &mut ov, started)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Opens the pipe at `path` and returns its read and write halves. Fails (typically with
/// "file not found") when the app is not running.
pub fn connect(path: &str) -> io::Result<(Half, Half)> {
    let wide = HSTRING::from(path);
    for attempt in 0.. {
        // SAFETY: `wide` is a valid NUL-terminated string for the duration of the call.
        let opened = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | GENERIC_WRITE.0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                None,
            )
        };
        match opened {
            Ok(h) => {
                let h = Arc::new(Handle(h));
                return Ok((Half(Arc::clone(&h)), Half(h)));
            }
            Err(e) => {
                let err = os_error(&e);
                if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < BUSY_RETRIES {
                    sleep(BUSY_DELAY);
                } else {
                    return Err(err);
                }
            }
        }
    }
    unreachable!()
}
