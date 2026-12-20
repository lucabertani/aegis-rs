//! Test vectors for the TypeScript client (`extension/test/vectors.json`).
//!
//! The file is generated from this crate's own state machines with fixed keys and nonces, and
//! the test below fails when it is out of date, so the extension's tests always check against
//! what the Rust side really produces. Regenerate with
//! `AEGIS_UPDATE_VECTORS=1 cargo test -p aegis-ipc vectors`.

use std::fmt::Write as _;

use crate::crypto::{Direction, PairingId, PairingKey, SessionKeys};
use crate::encoding::{base64_encode, hex_encode};
use crate::error::ErrorCode;
use crate::message::{EntryId, GroupId, GroupInfo, Login, MatchQuality, Request, Response, Secret};
use crate::passkey::{
    PasskeyAsserted, PasskeyCreate, PasskeyCreated, PasskeyGet, UserVerification,
};
use crate::session::{ClientSession, ServerAction, ServerSession};
use crate::wire::Envelope;

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../extension/test/vectors.json"
);

fn pattern(start: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = start.wrapping_add(i as u8);
    }
    out
}

fn text(frame: &[u8]) -> String {
    String::from_utf8(frame.to_vec()).expect("frames are UTF-8 JSON")
}

/// JSON string literal for ASCII-only text without quotes or backslashes (all our values).
fn q(s: &str) -> String {
    assert!(
        s.chars()
            .all(|c| c.is_ascii() && c != '"' && c != '\\' && !c.is_control())
    );
    format!("\"{s}\"")
}

fn generate() -> String {
    let key = PairingKey::from_bytes(pattern(0x40));
    let id = PairingId([0xa5; 16]);
    let nonce_c = pattern(0x00);
    let nonce_s = pattern(0x80);
    let store = |i: &PairingId| (*i == id).then(|| key.clone());

    // Connection 1: first association.
    let (mut client, hello) = ClientSession::with(vec![1], "firefox", "0.1.0", nonce_c);
    let mut server = ServerSession::with_nonce("0.1.0", nonce_s);
    let ServerAction::Send(welcome) = server.handle(&hello, &store) else {
        panic!("welcome expected");
    };
    client.on_welcome(&welcome).expect("welcome");
    let (code, associate) = client.associate(&key, "Firefox").expect("associate");
    let ServerAction::AskUser(asked) = server.handle(&associate, &store) else {
        panic!("approval expected");
    };
    assert_eq!(asked.code, code);
    // The real `associated` has a random id; the vector fixes it.
    let associated = Envelope::Associated { id }.encode(1);

    // Connection 2: an existing pairing, then requests and responses.
    let (mut client, hello2) = ClientSession::with(vec![1], "firefox", "0.1.0", nonce_c);
    assert_eq!(hello2.as_slice(), hello.as_slice());
    let mut server = ServerSession::with_nonce("0.1.0", nonce_s);
    server.handle(&hello, &store);
    client.on_welcome(&welcome).expect("welcome");
    let open = client.open(&id, &key).expect("open");
    let ServerAction::Send(opened) = server.handle(&open, &store) else {
        panic!("opened expected");
    };
    client.on_opened(&opened).expect("opened");

    let entry = EntryId([
        0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ]);
    let group = GroupId([
        0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69,
        0x78,
    ]);
    let url = "https://example.com/login";
    let requests = [
        Request::Status,
        Request::GetLogins { url: url.into() },
        Request::GetCredentials {
            url: url.into(),
            entry,
        },
        // Step 5.7 (D102/531).
        Request::CheckPassword {
            url: url.into(),
            entry,
            password: Secret::from("hunter2"),
        },
        // Step 7.2, as the extension sends them since step 7.3.
        Request::PasskeyCreate(Box::new(PasskeyCreate {
            url: url.into(),
            rp_id: Some("example.com".into()),
            rp_name: "Example".into(),
            user_id: vec![1, 2, 3, 4],
            user_name: "alice".into(),
            challenge: (0..16u8).collect(),
            algorithms: vec![-7, -257],
            exclude: vec![vec![9; 16]],
            user_verification: UserVerification::Required,
            cross_origin: false,
        })),
        Request::PasskeyGet(Box::new(PasskeyGet {
            url: url.into(),
            rp_id: None,
            challenge: (16..32u8).collect(),
            allow: Vec::new(),
            user_verification: UserVerification::Preferred,
            cross_origin: false,
        })),
        // Step 6.20 (D137): the groups, and a save into one of them.
        Request::GetGroups,
        Request::SaveLogin {
            url: url.into(),
            title: None,
            username: "alice".into(),
            password: Secret::from("hunter2"),
            group: Some(group),
        },
        // D151: a password from the app's generator.
        Request::GeneratePassword,
    ];
    let mut client_frames = Vec::new();
    for request in &requests {
        let (rid, frame) = client.request(request).expect("request");
        let ServerAction::Request {
            id: sid,
            request: got,
        } = server.handle(&frame, &store)
        else {
            panic!("request expected");
        };
        assert_eq!((sid, &got), (rid, request));
        client_frames.push((text(&frame), request.type_name()));
    }
    let responses = [
        Response::Status { locked: false },
        Response::Logins(vec![Login {
            entry,
            title: "Example".into(),
            username: "alice".into(),
            quality: MatchQuality::SameHostAndPath,
            has_totp: true,
        }]),
        Response::Credentials {
            entry,
            username: Secret::from("alice"),
            password: Secret::from("hunter2"),
            totp: None,
        },
        Response::PasswordChecked { entry, same: true },
        Response::PasskeyCreated(Box::new(PasskeyCreated {
            credential_id: vec![0x11; 16],
            client_data_json: br#"{"type":"webauthn.create"}"#.to_vec(),
            authenticator_data: vec![0x22; 37],
            attestation_object: vec![0x33; 8],
            public_key: vec![0x44; 91],
            algorithm: -7,
        })),
        Response::PasskeyAsserted(Box::new(PasskeyAsserted {
            credential_id: vec![0x11; 16],
            client_data_json: br#"{"type":"webauthn.get"}"#.to_vec(),
            authenticator_data: vec![0x22; 37],
            signature: vec![0x55; 70],
            user_handle: Some(vec![1, 2, 3, 4]),
        })),
        Response::Groups {
            groups: vec![
                GroupInfo {
                    group: GroupId([0x11; 16]),
                    path: "Family".into(),
                },
                GroupInfo {
                    group,
                    path: "Mail/Work".into(),
                },
            ],
            default: group,
        },
        Response::Saved { entry },
        Response::Generated {
            password: Secret::from("Fresh-Pass-20-chars!"),
        },
    ];
    let mut server_frames = Vec::new();
    for (i, response) in responses.iter().enumerate() {
        let frame = server.respond(i as u64 + 1, response).expect("respond");
        server_frames.push((text(&frame), response.type_name()));
    }

    // Raw sealing, including an empty message, several blocks and a sequence number above 2^32.
    let (keys, _) = (SessionKeys::derive(&key, 1, &nonce_c, &nonce_s, &id), ());
    let long: Vec<u8> = (0..100u8).collect();
    let seals: Vec<(Direction, u64, Vec<u8>)> = vec![
        (Direction::ClientToServer, 0, Vec::new()),
        (Direction::ClientToServer, 1, b"a".to_vec()),
        (Direction::ServerToClient, 0, b"0123456789abcdef".to_vec()),
        (Direction::ServerToClient, 7, long),
        (
            Direction::ClientToServer,
            (1u64 << 32) + 5,
            b"high sequence".to_vec(),
        ),
        (
            Direction::ServerToClient,
            (1u64 << 53) - 1,
            "caf\u{e9}".as_bytes().to_vec(),
        ),
    ];

    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"version\": 1,");
    let _ = writeln!(
        out,
        "  \"pairing_key\": {},",
        q(&hex_encode(key.as_bytes()))
    );
    let _ = writeln!(out, "  \"pairing_id\": {},", q(&id.to_hex()));
    let _ = writeln!(out, "  \"client_nonce\": {},", q(&hex_encode(&nonce_c)));
    let _ = writeln!(out, "  \"server_nonce\": {},", q(&hex_encode(&nonce_s)));
    let _ = writeln!(out, "  \"pairing_code\": {},", q(&code));
    let _ = writeln!(out, "  \"frames\": {{");
    let frames = [
        ("hello", text(&hello)),
        ("welcome", text(&welcome)),
        ("associate", text(&associate)),
        ("associated", text(&associated)),
        ("open", text(&open)),
        ("opened", text(&opened)),
        // What `nm-host` sends when the app is off (D94/390).
        (
            "app_unavailable",
            text(
                &Envelope::Error {
                    code: ErrorCode::AppUnavailable,
                    versions: Vec::new(),
                }
                .encode(1),
            ),
        ),
    ];
    for (i, (name, frame)) in frames.iter().enumerate() {
        let comma = if i + 1 < frames.len() { "," } else { "" };
        let _ = writeln!(out, "    {}: {}{comma}", q(name), json_string(frame));
    }
    let _ = writeln!(out, "  }},");
    let _ = writeln!(out, "  \"client_requests\": [");
    for (i, (frame, ty)) in client_frames.iter().enumerate() {
        let comma = if i + 1 < client_frames.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"type\": {}, \"frame\": {}}}{comma}",
            q(ty),
            json_string(frame)
        );
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  \"server_responses\": [");
    for (i, (frame, ty)) in server_frames.iter().enumerate() {
        let comma = if i + 1 < server_frames.len() { "," } else { "" };
        let _ = writeln!(
            out,
            "    {{\"type\": {}, \"frame\": {}}}{comma}",
            q(ty),
            json_string(frame)
        );
    }
    let _ = writeln!(out, "  ],");
    let _ = writeln!(out, "  \"seals\": [");
    for (i, (dir, seq, plain)) in seals.iter().enumerate() {
        let comma = if i + 1 < seals.len() { "," } else { "" };
        let dir_name = match dir {
            Direction::ClientToServer => "c2s",
            Direction::ServerToClient => "s2c",
        };
        let data = base64_encode(&keys.seal(*dir, *seq, plain));
        let _ = writeln!(
            out,
            "    {{\"dir\": {}, \"seq\": {seq}, \"plaintext_hex\": {}, \"data\": {}}}{comma}",
            q(dir_name),
            q(&hex_encode(plain)),
            q(&data)
        );
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

/// A JSON string literal for a frame (JSON text: only quotes need escaping).
fn json_string(s: &str) -> String {
    assert!(s.is_ascii() && !s.contains('\\') && !s.chars().any(char::is_control));
    format!("\"{}\"", s.replace('"', "\\\""))
}

#[test]
fn extension_vectors_are_current() {
    let fresh = generate();
    if std::env::var_os("AEGIS_UPDATE_VECTORS").is_some() {
        std::fs::write(PATH, &fresh).expect("write vectors");
        return;
    }
    let stored = std::fs::read_to_string(PATH).unwrap_or_default();
    assert_eq!(
        stored.replace("\r\n", "\n"),
        fresh,
        "extension/test/vectors.json is out of date: run AEGIS_UPDATE_VECTORS=1 cargo test -p aegis-ipc vectors"
    );
}
