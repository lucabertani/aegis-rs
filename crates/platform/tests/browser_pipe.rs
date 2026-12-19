//! The browser link on a real channel (a named pipe on Windows, a Unix socket on macOS): a client
//! of this process talks to the server over it. Each test uses a name of its own, so nothing here
//! can meet the channel of a running Aegis.
#![cfg(any(windows, target_os = "macos"))]

use std::io::{self, Read, Write};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use aegis_platform::browser::{BrowserLink, BrowserLinkEvent};
use aegis_platform::{PlatformErrorKind, os};

#[cfg(windows)]
mod system {
    use std::fs::{File, OpenOptions};
    use std::io;

    pub type Client = File;

    pub fn name_of(tag: &str) -> String {
        format!(r"\\.\pipe\aegis-test-{tag}-{}", std::process::id())
    }

    pub fn open(name: &str) -> io::Result<Client> {
        OpenOptions::new().read(true).write(true).open(name)
    }
}

#[cfg(target_os = "macos")]
mod system {
    use std::io;
    use std::os::unix::net::UnixStream;

    pub type Client = UnixStream;

    pub fn name_of(tag: &str) -> String {
        let name = format!("aegis-test-{tag}-{}", std::process::id());
        std::env::temp_dir().join(name).display().to_string()
    }

    pub fn open(name: &str) -> io::Result<Client> {
        UnixStream::connect(name)
    }
}

use system::{Client, name_of, open};

const WAIT: Duration = Duration::from_secs(10);

fn start(tag: &str) -> (os::BrowserLink, Receiver<BrowserLinkEvent>, String) {
    let name = name_of(tag);
    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let link = os::BrowserLink::new(
        &name,
        Box::new(move |event| {
            let _ = tx.lock().unwrap().send(event);
        }),
    )
    .expect("the channel starts");
    (link, rx, name)
}

/// Opens the pipe, retrying while the server has not yet made its next instance ready (what a
/// real client does on "all pipe instances are busy").
fn connect(name: &str) -> Client {
    for _ in 0..100 {
        if let Ok(client) = open(name) {
            return client;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("could not connect to the channel");
}

/// Whether a client is turned away: a pipe without a free instance does not open, a socket opens
/// and is closed at once.
fn turned_away(client: io::Result<Client>) -> bool {
    client.map_or(true, |mut client| {
        matches!(client.read(&mut [0u8; 1]), Ok(0) | Err(_))
    })
}

fn next(rx: &Receiver<BrowserLinkEvent>) -> BrowserLinkEvent {
    rx.recv_timeout(WAIT).expect("an event")
}

#[test]
fn bytes_travel_both_ways_and_the_close_is_reported() {
    let (mut link, rx, name) = start("roundtrip");
    let mut client = connect(&name);
    let BrowserLinkEvent::Connected(id) = next(&rx) else {
        panic!("expected a connection");
    };
    client.write_all(b"hello").unwrap();
    let mut got = Vec::new();
    while got.len() < 5 {
        match next(&rx) {
            BrowserLinkEvent::Data(from, bytes) => {
                assert_eq!(from, id);
                got.extend_from_slice(&bytes);
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(got, b"hello");

    link.send(id, b"world!");
    let mut reply = [0u8; 6];
    client.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"world!");

    // a big write goes through in pieces
    let big = vec![7u8; 200_000];
    let writer = std::thread::spawn({
        let mut client = client.try_clone().unwrap();
        let big = big.clone();
        move || client.write_all(&big).unwrap()
    });
    let mut total = 0;
    while total < big.len() {
        match next(&rx) {
            BrowserLinkEvent::Data(_, bytes) => {
                assert!(bytes.iter().all(|b| *b == 7));
                total += bytes.len();
            }
            other => panic!("{other:?}"),
        }
    }
    writer.join().unwrap();

    drop(client);
    match next(&rx) {
        BrowserLinkEvent::Closed(from) => assert_eq!(from, id),
        other => panic!("{other:?}"),
    }
}

#[test]
fn closing_from_the_app_ends_the_client_without_an_event() {
    let (mut link, rx, name) = start("close");
    let mut client = connect(&name);
    let BrowserLinkEvent::Connected(id) = next(&rx) else {
        panic!("expected a connection");
    };
    link.close(id);
    let mut byte = [0u8; 1];
    // the client sees the end of the stream (or a broken pipe)
    assert!(matches!(client.read(&mut byte), Ok(0) | Err(_)));
    assert!(rx.recv_timeout(Duration::from_millis(300)).is_err());
}

#[test]
fn a_second_server_on_the_same_name_is_refused() {
    let (_link, _rx, name) = start("twice");
    let (tx, _rx2) = mpsc::channel();
    let tx = std::sync::Mutex::new(tx);
    let second = os::BrowserLink::new(
        &name,
        Box::new(move |event| {
            let _ = tx.lock().unwrap().send(event);
        }),
    );
    let error = second.err().expect("the name is taken");
    assert_eq!(error.kind, PlatformErrorKind::AlreadyInUse, "{error}");
}

#[test]
fn clients_beyond_the_limit_are_turned_away_and_a_freed_place_is_reused() {
    let (_link, rx, name) = start("limit");
    let mut clients: Vec<Client> = (0..16).map(|_| connect(&name)).collect();
    for _ in 0..16 {
        assert!(matches!(next(&rx), BrowserLinkEvent::Connected(_)));
    }
    // the 17th finds no place
    std::thread::sleep(Duration::from_millis(200));
    assert!(turned_away(open(&name)));
    clients.pop();
    assert!(matches!(next(&rx), BrowserLinkEvent::Closed(_)));
    // a place is free again
    let _again = loop {
        match open(&name) {
            Ok(client) => break client,
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    };
    assert!(matches!(next(&rx), BrowserLinkEvent::Connected(_)));
}

#[test]
fn dropping_the_link_closes_the_connections_and_frees_the_name() {
    let (link, rx, name) = start("drop");
    let mut client = connect(&name);
    assert!(matches!(next(&rx), BrowserLinkEvent::Connected(_)));
    drop(link);
    let mut byte = [0u8; 1];
    assert!(matches!(client.read(&mut byte), Ok(0) | Err(_)));
    assert!(open(&name).is_err());
}
