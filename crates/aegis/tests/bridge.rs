//! The bridge mode of the real executable (step 8.0, D115): the program started the way the
//! browsers start a native host, with its standard streams redirected, against a real channel (a
//! named pipe on Windows, a Unix socket on macOS) served by the test. No browser and no GUI: a
//! bridge launch never reaches either.
#![cfg(any(windows, target_os = "macos"))]

use std::io::Write;
#[cfg(windows)]
use std::os::windows::process::CommandExt;
#[cfg(windows)]
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use aegis_ipc::frame;

const EXE: &str = env!("CARGO_BIN_EXE_aegis");
const CHROME_ORIGIN: &str = "chrome-extension://ljjmblabdfpibdlpgpkpekhpckaceede/";
const APP_UNAVAILABLE: &[u8] = br#"{"type":"error","v":1,"code":"app_unavailable"}"#;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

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
    // SAFETY: a pipe handle can be used from any thread.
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
        format!(r"\\.\pipe\aegis-bridge-test-{}-{name}", std::process::id())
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
        let name = format!("aegis-bridge-test-{}-{name}", std::process::id());
        std::env::temp_dir().join(name).display().to_string()
    }
}

use server::{create, unique};

fn framed(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    frame::write_frame(&mut v, payload).unwrap();
    v
}

/// How the process is started.
#[derive(Clone, Copy, Debug)]
enum How {
    /// Chrome and Edge. On Windows `cmd.exe /d /s /c "<exe> <origin> --parent-window=<n>"` with the
    /// browser's pipes as the standard handles of cmd, which passes them on; on macOS the program
    /// itself, with the origin alone.
    Chrome,
    /// Firefox: the program itself with the manifest path and the add-on id, the browser's pipes
    /// inherited.
    Firefox,
}

fn start(how: How, pipe: &str) -> Child {
    let mut command = match how {
        #[cfg(windows)]
        How::Chrome => {
            let mut c = Command::new("cmd.exe");
            c.raw_arg(format!(
                r#"/d /s /c ""{EXE}" {CHROME_ORIGIN} --parent-window=0 --browser-pipe {pipe}""#
            ));
            c
        }
        #[cfg(not(windows))]
        How::Chrome => {
            let mut c = Command::new(EXE);
            c.args([CHROME_ORIGIN, "--browser-pipe", pipe]);
            c
        }
        How::Firefox => {
            let mut c = Command::new(EXE);
            c.args([
                r"C:\Users\x\AppData\Roaming\Aegis\native-messaging\com.aegis.nm.firefox.json",
                "aegis@aegis.local",
                "--browser-pipe",
                pipe,
            ]);
            c
        }
    };
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("start")
}

/// Reads one frame from the child's stdout, with a limit of time (a hung bridge fails the test).
fn read_frame_within(child: &mut Child, seconds: u64) -> Option<Vec<u8>> {
    let mut stdout = child.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let frame = frame::read_frame(&mut stdout)
            .ok()
            .flatten()
            .map(|p| p.to_vec());
        let _ = tx.send((frame, stdout));
    });
    match rx.recv_timeout(Duration::from_secs(seconds)) {
        Ok((frame, stdout)) => {
            child.stdout = Some(stdout);
            frame
        }
        Err(_) => panic!("no frame within {seconds} s"),
    }
}

fn wait_end(child: &mut Child) {
    for _ in 0..600 {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("the process did not end");
}

/// A browser and an app talking through the real executable: a request, the answer, an event the
/// app sends unasked, and the app closing the pipe ends the stream.
fn round_trip(how: How, name: &str) {
    let path = unique(name);
    let server = create(&path);
    let srv = thread::spawn(move || {
        server.accept();
        let (mut r, mut w) = (&server, &server);
        let req = frame::read_frame(&mut r).unwrap().unwrap();
        let mut reply = b"re:".to_vec();
        reply.extend_from_slice(&req);
        frame::write_frame(&mut w, &reply).unwrap();
        frame::write_frame(&mut w, b"event").unwrap();
        // the pipe closes when the server is dropped: the bridge ends
        let again = frame::read_frame(&mut r).unwrap().unwrap();
        assert_eq!(&again[..], b"second");
    });
    let mut child = start(how, &path);
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(&framed(b"hello")).unwrap();
    assert_eq!(read_frame_within(&mut child, 20).unwrap(), b"re:hello");
    assert_eq!(read_frame_within(&mut child, 20).unwrap(), b"event");
    stdin.write_all(&framed(b"second")).unwrap();
    srv.join().unwrap();
    // the app is gone: the stream the browser reads ends (no frame, no hang)
    assert!(read_frame_within(&mut child, 20).is_none());
    drop(stdin);
    wait_end(&mut child);
}

/// With the app off every message gets `app_unavailable` and the bridge stays; closing stdin
/// ends it.
fn app_off(how: How, name: &str) {
    let path = unique(name);
    let mut child = start(how, &path);
    let mut stdin = child.stdin.take().expect("stdin");
    for _ in 0..2 {
        stdin.write_all(&framed(b"hello")).unwrap();
        assert_eq!(read_frame_within(&mut child, 20).unwrap(), APP_UNAVAILABLE);
    }
    // the app starts after the browser: the next message finds it
    let server = create(&path);
    let srv = thread::spawn(move || {
        server.accept();
        let (mut r, mut w) = (&server, &server);
        let req = frame::read_frame(&mut r).unwrap().unwrap();
        frame::write_frame(&mut w, &req).unwrap();
        // wait for the bridge to end when the browser closes
        assert!(frame::read_frame(&mut r).unwrap().is_none());
    });
    stdin.write_all(&framed(b"found")).unwrap();
    assert_eq!(read_frame_within(&mut child, 20).unwrap(), b"found");
    drop(stdin);
    srv.join().unwrap();
    assert!(read_frame_within(&mut child, 20).is_none());
    wait_end(&mut child);
}

#[test]
fn chrome_round_trip() {
    round_trip(How::Chrome, "cr");
}

#[test]
fn firefox_round_trip() {
    round_trip(How::Firefox, "ff");
}

#[test]
fn chrome_with_the_app_off() {
    app_off(How::Chrome, "croff");
}

#[test]
fn firefox_with_the_app_off() {
    app_off(How::Firefox, "ffoff");
}

#[test]
fn stdin_closed_by_the_browser_ends_the_bridge_with_success() {
    let path = unique("eof");
    let mut child = start(How::Firefox, &path);
    drop(child.stdin.take());
    wait_end(&mut child);
    assert!(child.try_wait().unwrap().unwrap().success());
}

#[cfg(windows)]
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aegis-bridge-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(windows)]
fn manifests(folder: &Path) -> Vec<String> {
    let mut texts = Vec::new();
    for entry in std::fs::read_dir(folder.join("native-messaging")).unwrap() {
        texts.push(std::fs::read_to_string(entry.unwrap().path()).unwrap());
    }
    texts
}

/// A start with the arguments of a normal run is not a bridge: it does the normal thing (here the
/// one-shot registration, in a registry key of the test and a temporary folder) and the manifests
/// name `aegis.exe`, replacing a leftover of the separate bridge program.
#[cfg(windows)]
#[test]
fn a_normal_start_is_not_a_bridge_and_registers_aegis_exe() {
    let dir = scratch("register");
    let root = format!(r"Software\AegisTest\bridge-{}", std::process::id());
    let manifest_folder = dir.join("native-messaging");
    std::fs::create_dir_all(&manifest_folder).unwrap();
    // what an installation before step 8.0 left behind
    let old_exe = Path::new(EXE).with_file_name("aegis-nm-host.exe");
    std::fs::write(
        manifest_folder.join("com.aegis.nm.chrome.json"),
        format!(
            r#"{{"name":"com.aegis.nm","path":{:?}}}"#,
            old_exe.display().to_string()
        ),
    )
    .unwrap();
    let run = |flag: &str| {
        let mut child = Command::new(EXE)
            .args([flag, "--data-dir"])
            .arg(&dir)
            .args(["--native-host-root", &root])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        wait_end(&mut child);
        child.try_wait().unwrap().unwrap().success()
    };
    assert!(run("--register-native-host"));
    let texts = manifests(&dir);
    assert!(!texts.is_empty());
    for text in &texts {
        assert!(text.contains("aegis.exe"), "{text}");
        assert!(!text.contains("nm-host"), "{text}");
    }
    assert!(run("--unregister-native-host"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// The program is not fixed to the name `aegis.exe` (step 8.0a, D116): a copy renamed and moved
/// into a folder with spaces and non-ASCII letters rewrites the manifests of the old place with
/// its own real path.
#[cfg(windows)]
#[test]
fn a_renamed_and_moved_copy_realigns_the_manifests_to_itself() {
    let dir = scratch("renamed");
    let root = format!(r"Software\AegisTest\renamed-{}", std::process::id());
    let home = dir.join("Programmi di Prova è ü 日本");
    std::fs::create_dir_all(&home).unwrap();
    let copy = home.join("il mio aegis (copia).exe");
    std::fs::copy(EXE, &copy).unwrap();
    let data = dir.join("data");
    let run = |exe: &Path, flag: &str| {
        let mut child = Command::new(exe)
            .args([flag, "--data-dir"])
            .arg(&data)
            .args(["--native-host-root", &root])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        wait_end(&mut child);
        child.try_wait().unwrap().unwrap().success()
    };
    // registered by the original, then by the renamed copy
    assert!(run(Path::new(EXE), "--register-native-host"));
    let first = manifests(&data);
    assert!(first.iter().all(|t| t.contains("aegis.exe")), "{first:?}");
    assert!(run(&copy, "--register-native-host"));
    let escaped = copy.to_str().unwrap().replace('\\', "\\\\");
    let second = manifests(&data);
    assert!(!second.is_empty());
    for text in &second {
        assert!(text.contains(&format!("\"path\": \"{escaped}\"")), "{text}");
    }
    assert!(run(&copy, "--unregister-native-host"));
    let _ = std::fs::remove_dir_all(&dir);
}
