//! The bridge against a real channel (a named pipe on Windows, a Unix socket on macOS), with a fake
//! app server in the test.
#![cfg(any(windows, target_os = "macos"))]

use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::thread;

use aegis_ipc::frame;
use aegis_nm_host::{Outcome, pipe, run};

/// The app's side on a real named pipe.
#[cfg(windows)]
mod server {
    use std::io::{self, Read, Write};

    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::FileSystem::{PIPE_ACCESS_DUPLEX, ReadFile, WriteFile};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::core::HSTRING;

    pub struct Server(HANDLE);
    unsafe impl Send for Server {}
    impl Server {
        /// Waits for the client.
        pub fn accept(&self) {
            // SAFETY: valid handle.
            let _ = unsafe { ConnectNamedPipe(self.0, None) };
        }
    }
    impl Read for &Server {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let mut n = 0u32;
            // SAFETY: valid handle and buffer.
            match unsafe { ReadFile(self.0, Some(buf), Some(&mut n), None) } {
                Ok(()) => Ok(n as usize),
                Err(_) => Ok(0),
            }
        }
    }
    impl Write for &Server {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut n = 0u32;
            // SAFETY: valid handle and buffer.
            unsafe { WriteFile(self.0, Some(buf), Some(&mut n), None) }
                .map_err(|e| io::Error::other(e.to_string()))?;
            Ok(n as usize)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            // SAFETY: owned handle.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    pub fn create(path: &str) -> Server {
        // SAFETY: valid string; one instance, byte mode.
        let h = unsafe {
            CreateNamedPipeW(
                &HSTRING::from(path),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                65536,
                65536,
                0,
                None,
            )
        };
        assert!(!h.is_invalid());
        Server(h)
    }

    pub fn unique(name: &str) -> String {
        format!(r"\\.\pipe\aegis-nm-test-{}-{name}", std::process::id())
    }
}

/// The app's side on a real Unix socket.
#[cfg(target_os = "macos")]
mod server {
    use std::io::{self, Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::OnceLock;

    pub struct Server {
        listener: UnixListener,
        client: OnceLock<UnixStream>,
        path: String,
    }
    impl Server {
        /// Waits for the client.
        pub fn accept(&self) {
            let (client, _) = self.listener.accept().unwrap();
            self.client.set(client).unwrap();
        }
    }
    impl Read for &Server {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.client.get().unwrap().read(buf)
        }
    }
    impl Write for &Server {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.client.get().unwrap().write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    pub fn create(path: &str) -> Server {
        Server {
            listener: UnixListener::bind(path).unwrap(),
            client: OnceLock::new(),
            path: path.to_owned(),
        }
    }

    pub fn unique(name: &str) -> String {
        let name = format!("aegis-nm-test-{}-{name}", std::process::id());
        std::env::temp_dir().join(name).display().to_string()
    }
}

use server::{create, unique};

struct ChanReader(mpsc::Receiver<Vec<u8>>, Vec<u8>);
impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.is_empty() {
            match self.0.recv() {
                Ok(v) => self.1 = v,
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.1.len());
        buf[..n].copy_from_slice(&self.1[..n]);
        self.1.drain(..n);
        Ok(n)
    }
}

#[derive(Clone, Default)]
struct Out(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
impl Write for Out {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn round_trip_over_a_real_pipe() {
    let path = unique("rt");
    let server = create(&path);
    let srv = thread::spawn(move || {
        server.accept();
        let mut r = &server;
        let mut w = &server;
        // An event before any request: the two directions are independent.
        frame::write_frame(&mut w, b"event").unwrap();
        let req = frame::read_frame(&mut r).unwrap().unwrap();
        let mut reply = b"re:".to_vec();
        reply.extend_from_slice(&req);
        frame::write_frame(&mut w, &reply).unwrap();
        // A large frame (the limit) in both directions.
        let big = frame::read_frame(&mut r).unwrap().unwrap();
        frame::write_frame(&mut w, &big).unwrap();
        // Dropping the server closes the pipe: the bridge sees the end.
        drop(server);
    });

    let (tx, rx) = mpsc::channel();
    let out = Out::default();
    let o2 = out.clone();
    let p = path.clone();
    let bridge = thread::spawn(move || run(|| pipe::connect(&p), ChanReader(rx, Vec::new()), o2));

    let wait = |n: usize| {
        for _ in 0..1000 {
            if out.0.lock().unwrap().len() >= n {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("timeout");
    };
    let mut f = Vec::new();
    frame::write_frame(&mut f, b"req").unwrap();
    tx.send(f).unwrap();
    wait(9 + 7);
    let mut f = Vec::new();
    frame::write_frame(&mut f, &vec![9u8; aegis_ipc::MAX_FRAME_LEN]).unwrap();
    tx.send(f).unwrap();
    assert_eq!(bridge.join().unwrap(), Outcome::AppClosed);
    srv.join().unwrap();
    let got = out.0.lock().unwrap().clone();
    let mut want = Vec::new();
    frame::write_frame(&mut want, b"event").unwrap();
    frame::write_frame(&mut want, b"re:req").unwrap();
    frame::write_frame(&mut want, &vec![9u8; aegis_ipc::MAX_FRAME_LEN]).unwrap();
    assert!(got == want);
    drop(tx);
}

#[test]
fn missing_pipe_answers_app_unavailable_to_each_message() {
    let path = unique("absent");
    let out = Out::default();
    let (tx, rx) = mpsc::channel();
    let (o2, p) = (out.clone(), path.clone());
    let bridge = thread::spawn(move || run(|| pipe::connect(&p), ChanReader(rx, Vec::new()), o2));
    let mut f = Vec::new();
    frame::write_frame(&mut f, b"hello").unwrap();
    tx.send(f.clone()).unwrap();
    tx.send(f).unwrap();
    drop(tx);
    assert_eq!(bridge.join().unwrap(), Outcome::BrowserClosed);
    let got = out.0.lock().unwrap().clone();
    let mut one = Vec::new();
    frame::write_frame(
        &mut one,
        br#"{"type":"error","v":1,"code":"app_unavailable"}"#,
    )
    .unwrap();
    assert!(got == [one.clone(), one].concat());
}
