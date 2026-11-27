//! A small test client of the browser link (step 5.2): what the extension does, without a
//! browser. Windows only.
//!
//! ```text
//! # 1. approve a browser without the dialog: writes <data-dir>/browsers.bin (protected by the
//! #    Windows account, like the app does) and the pairing to <pairing-file>
//! cargo run --release -p aegis-app --example browser_client -- seed <data-dir> <pairing-file>
//! # 2. connect to the pipe, handshake, open the session, ask `status`, stay connected
//! #    for <seconds> printing the events (lock / unlock), then leave
//! cargo run --release -p aegis-app --example browser_client -- run <pairing-file> [seconds] [pipe]
//! ```
//!
//! Run the app with `--data-dir <data-dir> --browser-pipe <pipe>` (a pipe path such as
//! `\\.\pipe\aegis-test-1`: an explicit data folder does not serve the user's pipe, D82/278) and
//! pass the same `<pipe>` to `run`. Only temporary folders: never the real settings folder.

#[cfg(windows)]
fn main() {
    if let Err(message) = real_main() {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("this example needs Windows");
}

#[cfg(windows)]
fn real_main() -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    use aegis_app::{StdPairingStorage, write_pairings};
    use aegis_ipc::crypto::{PairingId, PairingKey};
    use aegis_ipc::encoding::{base64_decode_array, base64_encode};
    use aegis_ipc::frame::{FrameDecoder, header};
    use aegis_ipc::message::{Inbound, Request, Response};
    use aegis_ipc::session::ClientSession;
    use aegis_platform::WindowsKeyProtector;

    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("seed") if args.len() == 3 => {
            let id = PairingId::generate().map_err(|e| e.to_string())?;
            let key = PairingKey::generate().map_err(|e| e.to_string())?;
            let storage = StdPairingStorage::new(&args[1]);
            std::fs::create_dir_all(&args[1]).map_err(|e| e.to_string())?;
            let ok = write_pairings(
                &storage,
                &mut WindowsKeyProtector::new(),
                &[(id, key.clone(), "Test client".into(), "example".into())],
            );
            if !ok {
                return Err("could not write browsers.bin".into());
            }
            std::fs::write(
                &args[2],
                format!("{} {}\n", id.to_hex(), base64_encode(key.as_bytes())),
            )
            .map_err(|e| e.to_string())?;
            println!("approved a test browser in {}", args[1]);
            Ok(())
        }
        Some("run") if args.len() >= 2 => {
            let text = std::fs::read_to_string(&args[1]).map_err(|e| e.to_string())?;
            let (id_hex, key_b64) = text.trim().split_once(' ').ok_or("bad pairing file")?;
            let id = PairingId::from_hex(id_hex).ok_or("bad id")?;
            let key = PairingKey::from_bytes(*base64_decode_array::<32>(key_b64).ok_or("bad key")?);
            let seconds: u64 = args
                .get(2)
                .map_or(Ok(0), |s| s.parse())
                .map_err(|_| "bad seconds")?;
            // a bare name is a pipe of the local namespace
            let pipe = match args.get(3) {
                Some(name) if name.starts_with(r"\\") => name.clone(),
                Some(name) => format!(r"\\.\pipe\{name}"),
                None => aegis_ipc::pipe::pipe_path(),
            };
            let mut stream = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&pipe)
                .map_err(|e| format!("cannot open {pipe}: {e}"))?;
            let send = |stream: &mut std::fs::File, payload: &[u8]| -> Result<(), String> {
                let head = header(payload.len()).ok_or("frame too large")?;
                stream.write_all(&head).map_err(|e| e.to_string())?;
                stream.write_all(payload).map_err(|e| e.to_string())
            };
            let mut decoder = FrameDecoder::new();
            let mut buf = [0u8; 4096];
            let mut next = |stream: &mut std::fs::File| -> Result<Vec<u8>, String> {
                loop {
                    if let Some(frame) = decoder.next_frame().map_err(|e| e.to_string())? {
                        return Ok(frame.to_vec());
                    }
                    let n = stream.read(&mut buf).map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err("the app closed the connection".into());
                    }
                    decoder.push(&buf[..n]).map_err(|e| e.to_string())?;
                }
            };
            let (mut client, hello) =
                ClientSession::new("example", "0.1.0").map_err(|e| e.to_string())?;
            send(&mut stream, &hello)?;
            let welcome = next(&mut stream)?;
            client.on_welcome(&welcome).map_err(|e| e.to_string())?;
            send(
                &mut stream,
                &client.open(&id, &key).map_err(|e| e.to_string())?,
            )?;
            let opened = next(&mut stream)?;
            client.on_opened(&opened).map_err(|e| e.to_string())?;
            println!("session open (version {})", client.version());
            let (_, request) = client
                .request(&Request::Status)
                .map_err(|e| e.to_string())?;
            send(&mut stream, &request)?;
            let reply = next(&mut stream)?;
            match client.receive(&reply).map_err(|e| e.to_string())? {
                Inbound::Response {
                    response: Response::Status { locked },
                    ..
                } => println!("status: locked = {locked}"),
                other => return Err(format!("unexpected answer {other:?}")),
            }
            let until = Instant::now() + Duration::from_secs(seconds);
            // the blocking read cannot time out: the wait for events only runs while a lock or
            // unlock arrives; for a plain hold the process is stopped by its caller
            while Instant::now() < until {
                std::thread::sleep(Duration::from_millis(200));
            }
            println!("done");
            Ok(())
        }
        _ => Err(
            "usage: seed <data-dir> <pairing-file> | run <pairing-file> [seconds] [pipe]".into(),
        ),
    }
}
