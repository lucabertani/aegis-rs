//! Tests of the whole protocol: encodings, framing, crypto test vectors, envelopes, messages and
//! the two state machines against each other.

use std::collections::HashMap;
use std::io::Cursor;

use crate::crypto::{
    self, Direction, PairingId, PairingKey, SessionKeys, aes256_ctr, hkdf_sha256, pairing_code,
};
use crate::encoding::{base64_decode, base64_encode, hex_decode_array, hex_encode};
use crate::frame::{FrameDecoder, FrameError, read_frame, write_frame};
use crate::json::{MAX_DEPTH, MAX_OBJECT_KEYS, ParseError, Value};
use crate::message::{
    EntryId, Event, GroupId, GroupInfo, Inbound, Login, MAX_FIELD_LEN, MAX_URL_LEN, MatchQuality,
    Request, Response, Secret,
};
use crate::session::{ClientSession, NewPairing, PairingStore, ServerAction, ServerSession};
use crate::wire::Envelope;
use crate::{Error, ErrorCode, MAX_FRAME_LEN, MAX_PLAINTEXT_LEN};

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- encoding

#[test]
fn base64_rfc4648_vectors() {
    let cases = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];
    for (plain, encoded) in cases {
        assert_eq!(base64_encode(plain.as_bytes()), encoded);
        assert_eq!(&base64_decode(encoded).unwrap()[..], plain.as_bytes());
    }
    let all: Vec<u8> = (0..=255).collect();
    assert_eq!(&base64_decode(&base64_encode(&all)).unwrap()[..], &all[..]);
}

#[test]
fn base64_rejects_non_canonical() {
    for bad in [
        "Zg", "Zg=", "Zh==", "Zm9=", "Z===", "Zg==Zg==", "Zm9v\n", "Zm 9", "Zm-v", "=Zm9",
    ] {
        assert!(base64_decode(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn hex_round_trip_and_rejects() {
    let bytes = [0x00, 0x7f, 0xab, 0xff];
    assert_eq!(hex_encode(&bytes), "007fabff");
    assert_eq!(hex_decode_array::<4>("007fabff"), Some(bytes));
    assert_eq!(hex_decode_array::<4>("007FABFF"), None);
    assert_eq!(hex_decode_array::<4>("007fab"), None);
    assert_eq!(hex_decode_array::<2>("0g00"), None);
}

// ---------------------------------------------------------------- json

#[test]
fn json_round_trip() {
    let value = Value::object([
        ("s", Value::str("a\"b\\c\n\r\t\u{8}\u{c}\u{1}/ è 𝄞")),
        ("n", Value::Int(9_007_199_254_740_991)),
        ("z", Value::Int(0)),
        ("b", Value::Bool(true)),
        ("f", Value::Bool(false)),
        ("x", Value::Null),
        (
            "a",
            Value::Array(vec![Value::Int(1), Value::object([]), Value::Array(vec![])]),
        ),
    ]);
    let bytes = value.to_bytes();
    assert_eq!(bytes.len(), value.encoded_len());
    assert_eq!(Value::parse(&bytes).unwrap(), value);
}

#[test]
fn json_reads_escapes_and_whitespace() {
    let v = Value::parse(br#" { "k" : "\u00e8\ud834\udd1e\/" , "e" : [ ] } "#).unwrap();
    assert_eq!(v.get("k").and_then(Value::as_str), Some("è𝄞/"));
    assert_eq!(
        v.get("e").and_then(Value::as_array).map(<[Value]>::len),
        Some(0)
    );
}

#[test]
fn json_rejects() {
    let cases: &[(&[u8], ParseError)] = &[
        (b"[1]", ParseError::NotAnObject),
        (br#""x""#, ParseError::NotAnObject),
        (b"", ParseError::NotAnObject),
        (br#"{"a":1,"a":2}"#, ParseError::DuplicateKey),
        (br#"{"a":-1}"#, ParseError::Syntax),
        (br#"{"a":1.5}"#, ParseError::Syntax),
        (br#"{"a":1e3}"#, ParseError::Syntax),
        (br#"{"a":01}"#, ParseError::Syntax),
        (br#"{"a":9007199254740992}"#, ParseError::Syntax),
        (br#"{"a":"\ud834"}"#, ParseError::Syntax),
        (br#"{"a":"\udd1e"}"#, ParseError::Syntax),
        (br#"{"a":"\x"}"#, ParseError::Syntax),
        (b"{\"a\":\"tab\there\"}", ParseError::Syntax),
        (br#"{"a":1,}"#, ParseError::Syntax),
        (br#"{"a":1} x"#, ParseError::Syntax),
        (br#"{"a":tru}"#, ParseError::Syntax),
        (br#"{"a":"open"#, ParseError::Syntax),
        (b"{\"a\":\"\xff\"}", ParseError::Utf8),
    ];
    for (input, expected) in cases {
        assert_eq!(
            Value::parse(input),
            Err(*expected),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn json_depth_limit() {
    let nested = |depth: usize| {
        let mut s = String::new();
        for _ in 0..depth - 1 {
            s.push_str(r#"{"a":"#);
        }
        s.push_str("{}");
        for _ in 0..depth - 1 {
            s.push('}');
        }
        s
    };
    assert!(Value::parse(nested(MAX_DEPTH).as_bytes()).is_ok());
    assert_eq!(
        Value::parse(nested(MAX_DEPTH + 1).as_bytes()),
        Err(ParseError::TooDeep)
    );
    // Very deep input fails cleanly instead of overflowing the stack.
    assert_eq!(
        Value::parse(nested(100_000).as_bytes()),
        Err(ParseError::TooDeep)
    );
}

#[test]
fn json_object_key_limit_and_duplicate_check() {
    let make_obj = |count: usize, duplicate_last: bool| {
        let mut s = String::from("{");
        for i in 0..count {
            if i > 0 {
                s.push(',');
            }
            let key_idx = if duplicate_last && i + 1 == count {
                0
            } else {
                i
            };
            s.push_str(&format!(r#""k{key_idx}":{i}"#));
        }
        s.push('}');
        s
    };

    // Exactly MAX_OBJECT_KEYS distinct keys succeed (exercises the HashSet path).
    let max_ok = make_obj(MAX_OBJECT_KEYS, false);
    let parsed = Value::parse(max_ok.as_bytes()).unwrap();
    assert_eq!(
        parsed
            .get(&format!("k{}", MAX_OBJECT_KEYS - 1))
            .and_then(Value::as_u64),
        Some((MAX_OBJECT_KEYS - 1) as u64)
    );

    // Duplicate detected via HashSet path (> 16 keys).
    let dup = make_obj(40, true);
    assert_eq!(Value::parse(dup.as_bytes()), Err(ParseError::DuplicateKey));

    // One key past the limit is rejected cleanly with TooManyKeys.
    let too_many = make_obj(MAX_OBJECT_KEYS + 1, false);
    assert_eq!(
        Value::parse(too_many.as_bytes()),
        Err(ParseError::TooManyKeys)
    );

    // Huge adversarial object (100k keys) fails fast instead of O(N^2).
    let huge = make_obj(10_000, false);
    assert_eq!(Value::parse(huge.as_bytes()), Err(ParseError::TooManyKeys));
}

// ---------------------------------------------------------------- frame

#[test]
fn frame_round_trip() {
    let mut buf = Vec::new();
    write_frame(&mut buf, b"{}").unwrap();
    write_frame(&mut buf, br#"{"a":1}"#).unwrap();
    assert_eq!(&buf[..4], &[2, 0, 0, 0]);
    let mut r = Cursor::new(buf);
    assert_eq!(&read_frame(&mut r).unwrap().unwrap()[..], b"{}");
    assert_eq!(&read_frame(&mut r).unwrap().unwrap()[..], br#"{"a":1}"#);
    assert!(read_frame(&mut r).unwrap().is_none());
}

#[test]
fn frame_rejects_bad_lengths() {
    let mut sink = Vec::new();
    assert!(write_frame(&mut sink, b"").is_err());
    assert!(write_frame(&mut sink, &vec![b' '; MAX_FRAME_LEN + 1]).is_err());
    assert!(sink.is_empty());
    assert!(write_frame(&mut sink, &vec![b' '; MAX_FRAME_LEN]).is_ok());

    // Rejected from the header alone, before allocating 4 GiB.
    let mut r = Cursor::new(vec![0xff, 0xff, 0xff, 0xff, b'{']);
    assert!(matches!(
        read_frame(&mut r),
        Err(FrameError::BadLength(u32::MAX))
    ));
    let too_big = ((MAX_FRAME_LEN + 1) as u32).to_le_bytes();
    assert!(matches!(
        read_frame(&mut Cursor::new(too_big.to_vec())),
        Err(FrameError::BadLength(_))
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(vec![0, 0, 0, 0])),
        Err(FrameError::BadLength(0))
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(vec![5, 0, 0, 0, b'{'])),
        Err(FrameError::Truncated)
    ));
    assert!(matches!(
        read_frame(&mut Cursor::new(vec![5, 0])),
        Err(FrameError::Truncated)
    ));
}

#[test]
fn frame_decoder_incremental() {
    let mut stream = Vec::new();
    write_frame(&mut stream, b"first").unwrap();
    write_frame(&mut stream, b"second").unwrap();
    let mut d = FrameDecoder::new();
    for b in &stream[..7] {
        d.push(&[*b]).unwrap();
    }
    assert!(d.next_frame().unwrap().is_none());
    d.push(&stream[7..]).unwrap();
    assert_eq!(&d.next_frame().unwrap().unwrap()[..], b"first");
    assert_eq!(&d.next_frame().unwrap().unwrap()[..], b"second");
    assert!(d.next_frame().unwrap().is_none());
    assert_eq!(d.buffered(), 0);

    let mut bad = FrameDecoder::new();
    assert!(bad.push(&u32::MAX.to_le_bytes()).is_err());
    assert!(bad.next_frame().is_err());
    assert!(bad.push(b"x").is_err());
}

// ---------------------------------------------------------------- crypto

#[test]
fn hkdf_rfc5869_case_1() {
    let ikm = [0x0b; 22];
    let salt = unhex("000102030405060708090a0b0c");
    let info = unhex("f0f1f2f3f4f5f6f7f8f9");
    let mut okm = [0u8; 42];
    hkdf_sha256(&salt, &ikm, &info, &mut okm);
    assert_eq!(
        okm.to_vec(),
        unhex(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    );
}

#[test]
fn aes256_ctr_sp800_38a_f55() {
    let key: [u8; 32] = unhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
        .try_into()
        .unwrap();
    let counter: [u8; 16] = unhex("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        .try_into()
        .unwrap();
    let plain = unhex(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
         30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    let cipher = unhex(
        "601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5
         2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6",
    );
    let mut data = plain.clone();
    aes256_ctr(&key, counter, &mut data);
    assert_eq!(data, cipher);
    // A partial last block.
    let mut short = plain[..20].to_vec();
    aes256_ctr(&key, counter, &mut short);
    assert_eq!(short, cipher[..20]);
    aes256_ctr(&key, counter, &mut data);
    assert_eq!(data, plain);
}

fn test_keys(byte: u8) -> SessionKeys {
    SessionKeys::derive(
        &PairingKey::from_bytes([byte; 32]),
        1,
        &[1; 32],
        &[2; 32],
        &PairingId([3; 16]),
    )
}

#[test]
fn seal_open_and_tampering() {
    let keys = test_keys(7);
    let sealed = keys.seal(Direction::ClientToServer, 5, b"secret message");
    assert_eq!(sealed.len(), 14 + crypto::TAG_LEN);
    assert_eq!(
        &keys.open(Direction::ClientToServer, 5, &sealed).unwrap()[..],
        b"secret message"
    );
    let auth = |r: crate::Result<_>| matches!(r, Err(Error::Protocol(ErrorCode::AuthFailed, _)));
    // Wrong sequence number, wrong direction, wrong key, any flipped bit, truncation.
    assert!(auth(keys.open(Direction::ClientToServer, 6, &sealed)));
    assert!(auth(keys.open(Direction::ServerToClient, 5, &sealed)));
    assert!(auth(test_keys(8).open(
        Direction::ClientToServer,
        5,
        &sealed
    )));
    for i in 0..sealed.len() {
        let mut t = sealed.clone();
        t[i] ^= 1;
        assert!(
            auth(keys.open(Direction::ClientToServer, 5, &t)),
            "byte {i}"
        );
    }
    assert!(auth(keys.open(Direction::ClientToServer, 5, &sealed[..31])));
    // The same plaintext encrypts differently under another sequence number.
    let other = keys.seal(Direction::ClientToServer, 6, b"secret message");
    assert_ne!(sealed[..14], other[..14]);
}

#[test]
fn derived_keys_depend_on_every_input() {
    let base = test_keys(7).client_proof();
    let key = PairingKey::from_bytes([7; 32]);
    let id = PairingId([3; 16]);
    let variants = [
        SessionKeys::derive(&key, 2, &[1; 32], &[2; 32], &id),
        SessionKeys::derive(&key, 1, &[9; 32], &[2; 32], &id),
        SessionKeys::derive(&key, 1, &[1; 32], &[9; 32], &id),
        SessionKeys::derive(&key, 1, &[1; 32], &[2; 32], &PairingId([9; 16])),
        test_keys(8),
    ];
    for k in variants {
        assert_ne!(k.client_proof(), base);
    }
    let keys = test_keys(7);
    assert_ne!(keys.client_proof(), keys.server_proof());
    assert!(keys.verify_proof(Direction::ClientToServer, &keys.client_proof()));
    assert!(!keys.verify_proof(Direction::ServerToClient, &keys.client_proof()));
}

#[test]
fn pairing_code_format() {
    let key = PairingKey::from_bytes([1; 32]);
    let code = pairing_code(&key, &[2; 32], &[3; 32]);
    assert_eq!(code.len(), 9);
    assert_eq!(code.as_bytes()[4], b' ');
    assert!(
        code.chars()
            .filter(|&c| c != ' ')
            .all(|c| c.is_ascii_digit())
    );
    assert_eq!(code, pairing_code(&key, &[2; 32], &[3; 32]));
    assert_ne!(code, pairing_code(&key, &[2; 32], &[4; 32]));
}

#[test]
fn secrets_are_not_printed() {
    let key = PairingKey::from_bytes([0x41; 32]);
    assert_eq!(format!("{key:?}"), "PairingKey(..)");
    let s = Secret::from("hunter2");
    assert_eq!(format!("{s:?}"), "Secret(..)");
    let r = Request::SaveLogin {
        url: "https://a.example/".into(),
        title: None,
        username: "u".into(),
        password: s,
        group: None,
    };
    assert!(!format!("{r:?}").contains("hunter2"));
}

// ---------------------------------------------------------------- wire

fn all_envelopes() -> Vec<Envelope> {
    vec![
        Envelope::Hello {
            versions: vec![1, 2],
            browser: "firefox".into(),
            browser_version: "136.0".into(),
            extension: "0.1.0".into(),
            nonce: [1; 32],
        },
        Envelope::Welcome {
            app: "0.1.0".into(),
            nonce: [2; 32],
        },
        Envelope::Associate {
            key: PairingKey::from_bytes([3; 32]),
            name: "Firefox \"lavoro\"".into(),
        },
        Envelope::Associated {
            id: PairingId([4; 16]),
        },
        Envelope::Open {
            id: PairingId([5; 16]),
            proof: [6; 32],
        },
        Envelope::Opened { proof: [7; 32] },
        Envelope::Sealed {
            seq: 9_007_199_254_740_991,
            data: vec![8; 100],
        },
        Envelope::Error {
            code: ErrorCode::UnsupportedVersion,
            versions: vec![1],
        },
        Envelope::Error {
            code: ErrorCode::Denied,
            versions: vec![],
        },
    ]
}

#[test]
fn envelope_round_trip() {
    for env in all_envelopes() {
        let bytes = env.encode(1);
        let (v, back) = Envelope::decode(&bytes).unwrap();
        assert_eq!(back, env);
        let expected_v = if matches!(env, Envelope::Hello { .. }) {
            None
        } else {
            Some(1)
        };
        assert_eq!(v, expected_v);
    }
}

#[test]
fn envelope_wire_form_is_stable() {
    // The extension is written against these exact strings (docs/protocol.md).
    let hello = Envelope::Hello {
        versions: vec![1],
        browser: "firefox".into(),
        browser_version: String::new(),
        extension: "0.1.0".into(),
        nonce: [0; 32],
    };
    assert_eq!(
        std::str::from_utf8(&hello.encode(0)).unwrap(),
        r#"{"type":"hello","versions":[1],"browser":"firefox","extension":"0.1.0","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#
    );
    let sealed = Envelope::Sealed {
        seq: 3,
        data: vec![0xff; 3],
    };
    assert_eq!(
        std::str::from_utf8(&sealed.encode(1)).unwrap(),
        r#"{"type":"sealed","v":1,"seq":3,"data":"////"}"#
    );
}

#[test]
fn envelope_rejects() {
    let code = |input: &[u8]| Envelope::decode(input).unwrap_err().code();
    assert_eq!(code(br#"{"type":"bogus","v":1}"#), ErrorCode::UnknownType);
    assert_eq!(
        code(br#"{"type":"opened","proof":"x"}"#),
        ErrorCode::Malformed
    );
    assert_eq!(code(br#"{"v":1}"#), ErrorCode::Malformed);
    assert_eq!(code(b"not json"), ErrorCode::Malformed);
    assert_eq!(
        code(br#"{"type":"open","v":1,"id":"00","proof":""}"#),
        ErrorCode::Malformed
    );
    // A key of the wrong length.
    assert_eq!(
        code(br#"{"type":"associate","v":1,"key":"AAAA","name":"x"}"#),
        ErrorCode::Malformed
    );
    // A name with a control character, or too long.
    let key = base64_encode(&[0; 32]);
    let assoc =
        |name: &str| format!(r#"{{"type":"associate","v":1,"key":"{key}","name":"{name}"}}"#);
    assert_eq!(code(assoc("a\\nb").as_bytes()), ErrorCode::Malformed);
    assert_eq!(
        code(assoc(&"x".repeat(65)).as_bytes()),
        ErrorCode::Malformed
    );
    assert!(Envelope::decode(assoc(&"x".repeat(64)).as_bytes()).is_ok());
    // Too large: the whole payload, or the sealed data alone.
    assert_eq!(code(&vec![b' '; MAX_FRAME_LEN + 1]), ErrorCode::TooLarge);
    let big = format!(
        r#"{{"type":"sealed","v":1,"seq":0,"data":"{}"}}"#,
        "A".repeat(crate::encoding::base64_len(MAX_PLAINTEXT_LEN + 32) + 4)
    );
    assert_eq!(code(big.as_bytes()), ErrorCode::TooLarge);
    // Unknown fields are ignored.
    assert!(
        Envelope::decode(br#"{"type":"error","v":1,"code":"busy","later":[1,{"x":null}]}"#).is_ok()
    );
    // An error code from a newer peer still decodes.
    assert_eq!(
        Envelope::decode(br#"{"type":"error","v":1,"code":"from_the_future"}"#)
            .unwrap()
            .1,
        Envelope::Error {
            code: ErrorCode::Internal,
            versions: vec![]
        }
    );
}

#[test]
fn error_codes_round_trip() {
    for code in ErrorCode::ALL {
        assert_eq!(ErrorCode::from_wire(code.as_str()), code);
    }
}

#[test]
fn app_unavailable_wire_form_and_round_trip() {
    assert_eq!(ErrorCode::AppUnavailable.as_str(), "app_unavailable");
    assert_eq!(
        ErrorCode::from_wire("app_unavailable"),
        ErrorCode::AppUnavailable
    );
    assert!(ErrorCode::ALL.contains(&ErrorCode::AppUnavailable));
    let error = || Envelope::Error {
        code: ErrorCode::AppUnavailable,
        versions: vec![],
    };
    // The exact bytes `nm-host` sends: protocol version 1, no `versions`.
    let bytes = error().encode(1);
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        r#"{"type":"error","v":1,"code":"app_unavailable"}"#
    );
    assert_eq!(Envelope::decode(&bytes).unwrap(), (Some(1), error()));
    // The code does not depend on `v`.
    for version in [0, 1, 2, u32::MAX] {
        let decoded = Envelope::decode(&error().encode(version)).unwrap();
        assert_eq!(decoded, (Some(version), error()));
    }
    // A client reads it as the peer's error, at the point where it waits for `welcome`.
    let (mut client, _hello) = ClientSession::new("firefox", "0.1.0").unwrap();
    assert_eq!(
        client.on_welcome(&bytes).unwrap_err(),
        Error::Remote(ErrorCode::AppUnavailable)
    );
}

#[test]
fn largest_message_fits_in_a_frame() {
    let keys = test_keys(1);
    let data = keys.seal(Direction::ServerToClient, 0, &vec![b'x'; MAX_PLAINTEXT_LEN]);
    let frame = Envelope::Sealed {
        seq: crate::json::MAX_SAFE_INTEGER,
        data,
    }
    .encode(u32::MAX);
    assert!(frame.len() <= MAX_FRAME_LEN, "{}", frame.len());
}

// ---------------------------------------------------------------- messages

const ENTRY: EntryId = EntryId([
    0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
]);
const URL: &str = "https://login.example.com/session?next=%2F";

fn all_requests() -> Vec<Request> {
    vec![
        Request::Status,
        Request::Unlock,
        Request::GetLogins { url: URL.into() },
        Request::GetCredentials {
            url: URL.into(),
            entry: ENTRY,
        },
        Request::GetTotp {
            url: URL.into(),
            entry: ENTRY,
        },
        Request::SaveLogin {
            url: URL.into(),
            title: Some("Example".into()),
            username: "mario@example.com".into(),
            password: Secret::from("p\"äss\\wörd\u{1}"),
            group: None,
        },
        Request::SaveLogin {
            url: URL.into(),
            title: None,
            username: "mario".into(),
            password: Secret::from("pw"),
            group: Some(GROUP),
        },
        Request::GetGroups,
        Request::SaveLogin {
            url: URL.into(),
            title: None,
            username: String::new(),
            password: Secret::from(""),
            group: None,
        },
        Request::UpdatePassword {
            url: URL.into(),
            entry: ENTRY,
            password: Secret::from("new"),
        },
        Request::CheckPassword {
            url: URL.into(),
            entry: ENTRY,
            password: Secret::from("typed \"in\" the pägé"),
        },
        Request::CheckPassword {
            url: URL.into(),
            entry: ENTRY,
            password: Secret::from(""),
        },
    ]
    .into_iter()
    .chain(
        crate::passkey_tests::sample_creates()
            .into_iter()
            .map(|r| Request::PasskeyCreate(Box::new(r))),
    )
    .chain(
        crate::passkey_tests::sample_gets()
            .into_iter()
            .map(|r| Request::PasskeyGet(Box::new(r))),
    )
    .collect()
}

fn all_responses() -> Vec<Response> {
    vec![
        Response::Status { locked: true },
        Response::Status { locked: false },
        Response::UnlockShown,
        Response::Logins(vec![]),
        Response::Logins(vec![
            Login {
                entry: ENTRY,
                title: "Example".into(),
                username: "mario".into(),
                quality: MatchQuality::SameHostAndPath,
                has_totp: true,
            },
            Login {
                entry: EntryId([0; 16]),
                title: String::new(),
                username: "luigi".into(),
                quality: MatchQuality::SameDomain,
                has_totp: false,
            },
            Login {
                entry: EntryId([0xff; 16]),
                title: "𝄞".into(),
                username: String::new(),
                quality: MatchQuality::SameHost,
                has_totp: false,
            },
        ]),
        Response::Credentials {
            entry: ENTRY,
            username: Secret::from("mario"),
            password: Secret::from("hunter2"),
            totp: Some(Secret::from("123456")),
        },
        Response::Credentials {
            entry: ENTRY,
            username: Secret::from(""),
            password: Secret::from("x"),
            totp: None,
        },
        Response::Totp {
            code: Secret::from("654321"),
            expires_in: 17,
        },
        Response::Saved { entry: ENTRY },
        Response::Groups {
            groups: vec![
                GroupInfo {
                    group: GroupId([0; 16]),
                    path: "Family".into(),
                },
                GroupInfo {
                    group: GROUP,
                    path: "Mail/W\u{f6}rk \"x\"".into(),
                },
            ],
            default: GROUP,
        },
        Response::PasswordChecked {
            entry: ENTRY,
            same: true,
        },
        Response::PasswordChecked {
            entry: ENTRY,
            same: false,
        },
        Response::PasskeyCreated(Box::new(crate::passkey_tests::sample_created())),
        Response::Error(ErrorCode::Locked),
    ]
}

#[test]
fn request_round_trip() {
    for (i, req) in all_requests().into_iter().enumerate() {
        let id = i as u64 + 1;
        let bytes = req.encode(id);
        let (back_id, back) = Request::decode(&bytes).unwrap();
        assert_eq!(back_id, id);
        assert_eq!(back.unwrap(), req);
    }
}

#[test]
fn response_and_event_round_trip() {
    for (i, resp) in all_responses().into_iter().enumerate() {
        let id = i as u64 + 1;
        let back = Inbound::decode(&resp.encode(id)).unwrap();
        assert_eq!(back, Inbound::Response { id, response: resp });
    }
    for event in [Event::Locked, Event::Unlocked] {
        assert_eq!(
            Inbound::decode(&event.encode()).unwrap(),
            Inbound::Event(event)
        );
    }
}

#[test]
fn entry_id_text_form() {
    assert_eq!(ENTRY.to_text(), "12345678-9abc-def0-0123-456789abcdef");
    assert_eq!(EntryId::from_text(&ENTRY.to_text()), Some(ENTRY));
    for bad in [
        "123456789abcdef00123456789abcdef",
        "12345678-9abc-def0-0123-456789abcde",
        "12345678-9ABC-def0-0123-456789abcdef",
        "12345678x9abc-def0-0123-456789abcdef",
        "1234567-89abc-def0-0123-456789abcdef",
    ] {
        assert_eq!(EntryId::from_text(bad), None, "{bad}");
    }
}

#[test]
fn request_decode_errors() {
    // Unknown type: answerable (the id is known), the session goes on.
    let (id, r) = Request::decode(br#"{"id":4,"type":"teleport","url":"x"}"#).unwrap();
    assert_eq!(id, 4);
    assert_eq!(r.unwrap_err().code(), ErrorCode::UnknownType);
    // A bad field of a known type: answerable too.
    let (_, r) =
        Request::decode(br#"{"id":5,"type":"get_credentials","url":"https://a/"}"#).unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::Malformed);
    let (_, r) = Request::decode(br#"{"id":5,"type":"get_logins","url":""}"#).unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::Malformed);
    let long = format!(
        r#"{{"id":6,"type":"get_logins","url":"https://a/{}"}}"#,
        "x".repeat(MAX_URL_LEN)
    );
    let (_, r) = Request::decode(long.as_bytes()).unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::TooLarge);
    // No usable id: not answerable.
    for bad in [
        &br#"{"type":"status"}"#[..],
        br#"{"id":0,"type":"status"}"#,
        br#"{"id":"1","type":"status"}"#,
        b"[]",
    ] {
        assert!(Request::decode(bad).is_err());
    }
    // Unknown fields are ignored.
    let (_, r) = Request::decode(br#"{"id":1,"type":"status","hint":{"a":[true]}}"#).unwrap();
    assert_eq!(r.unwrap(), Request::Status);
}

const GROUP: GroupId = GroupId([
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
]);

/// Step 6.20 (D137): `get_groups`, `groups` and the optional `group` of `save_login`.
#[test]
fn groups_wire_form() {
    assert_eq!(
        std::str::from_utf8(&Request::GetGroups.encode(3)).unwrap(),
        r#"{"id":3,"type":"get_groups"}"#
    );
    let resp = Response::Groups {
        groups: vec![
            GroupInfo {
                group: GroupId([0x11; 16]),
                path: "Home".into(),
            },
            GroupInfo {
                group: GROUP,
                path: "Mail/Work".into(),
            },
        ],
        default: GROUP,
    };
    assert_eq!(
        std::str::from_utf8(&resp.encode(3)).unwrap(),
        r#"{"id":3,"type":"groups","groups":[{"group":"11111111-1111-1111-1111-111111111111","path":"Home"},{"group":"fedcba98-7654-3210-0f1e-2d3c4b5a6978","path":"Mail/Work"}],"default":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}"#
    );
    let save = Request::SaveLogin {
        url: "https://a.example/".into(),
        title: None,
        username: "u".into(),
        password: Secret::from("pw"),
        group: Some(GROUP),
    };
    assert_eq!(
        std::str::from_utf8(&save.encode(4)).unwrap(),
        r#"{"id":4,"type":"save_login","url":"https://a.example/","username":"u","password":"pw","group":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}"#
    );
    // an older extension sends no group: the app uses the default one
    let (_, r) = Request::decode(
        br#"{"id":1,"type":"save_login","url":"https://a/","username":"u","password":"p"}"#,
    )
    .unwrap();
    assert!(matches!(r.unwrap(), Request::SaveLogin { group: None, .. }));
    // a group that is not a UUID is `malformed`
    for bad in [
        r#""x""#,
        "7",
        r#""FEDCBA98-7654-3210-0F1E-2D3C4B5A6978""#,
        "null",
    ] {
        let text = format!(
            r#"{{"id":1,"type":"save_login","url":"https://a/","username":"u","password":"p","group":{bad}}}"#
        );
        let (_, r) = Request::decode(text.as_bytes()).unwrap();
        assert_eq!(r.unwrap_err().code(), ErrorCode::Malformed, "{bad}");
    }
    // a `groups` answer without its default, or with a bad item, does not read
    for bad in [
        r#"{"id":1,"type":"groups","groups":[]}"#,
        r#"{"id":1,"type":"groups","groups":[{"group":"x","path":"a"}],"default":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}"#,
        r#"{"id":1,"type":"groups","groups":[{"group":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}],"default":"fedcba98-7654-3210-0f1e-2d3c4b5a6978"}"#,
    ] {
        assert!(Inbound::decode(bad.as_bytes()).is_err(), "{bad}");
    }
    assert_eq!(GroupId::from_text(&GROUP.to_text()), Some(GROUP));
}

#[test]
fn generate_password_wire_form() {
    // D151: a request with no field, an answer with the password
    assert_eq!(
        std::str::from_utf8(&Request::GeneratePassword.encode(4)).unwrap(),
        r#"{"id":4,"type":"generate_password"}"#
    );
    let (id, r) = Request::decode(br#"{"id":4,"type":"generate_password"}"#).unwrap();
    assert_eq!((id, r.unwrap()), (4, Request::GeneratePassword));
    let resp = Response::Generated {
        password: Secret::from("pw"),
    };
    assert_eq!(
        std::str::from_utf8(&resp.encode(4)).unwrap(),
        r#"{"id":4,"type":"generated","password":"pw"}"#
    );
    assert_eq!(
        Inbound::decode(br#"{"id":4,"type":"generated","password":"pw"}"#).unwrap(),
        Inbound::Response {
            id: 4,
            response: resp
        }
    );
    // The answer needs its password, as a string of an acceptable size.
    let long = format!(
        r#"{{"id":4,"type":"generated","password":"{}"}}"#,
        "x".repeat(MAX_FIELD_LEN + 1)
    );
    assert_eq!(
        Inbound::decode(long.as_bytes()).unwrap_err().code(),
        ErrorCode::TooLarge
    );
    for bad in [
        &br#"{"id":4,"type":"generated"}"#[..],
        br#"{"id":4,"type":"generated","password":7}"#,
    ] {
        assert_eq!(
            Inbound::decode(bad).unwrap_err().code(),
            ErrorCode::Malformed
        );
    }
}

#[test]
fn check_password_wire_form() {
    let req = Request::CheckPassword {
        url: "https://a.example/".into(),
        entry: ENTRY,
        password: Secret::from("pw"),
    };
    assert_eq!(
        std::str::from_utf8(&req.encode(9)).unwrap(),
        r#"{"id":9,"type":"check_password","url":"https://a.example/","entry":"12345678-9abc-def0-0123-456789abcdef","password":"pw"}"#
    );
    let resp = Response::PasswordChecked {
        entry: ENTRY,
        same: false,
    };
    assert_eq!(
        std::str::from_utf8(&resp.encode(9)).unwrap(),
        r#"{"id":9,"type":"password_checked","entry":"12345678-9abc-def0-0123-456789abcdef","same":false}"#
    );
    // A request without a password is `malformed`, and so is one without an entry.
    let (_, r) = Request::decode(
        br#"{"id":1,"type":"check_password","url":"https://a/","entry":"12345678-9abc-def0-0123-456789abcdef"}"#,
    )
    .unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::Malformed);
    let (_, r) =
        Request::decode(br#"{"id":1,"type":"check_password","url":"https://a/","password":"x"}"#)
            .unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::Malformed);
    // An oversized password is `too_large`.
    let long = format!(
        r#"{{"id":1,"type":"check_password","url":"https://a/","entry":"12345678-9abc-def0-0123-456789abcdef","password":"{}"}}"#,
        "x".repeat(MAX_FIELD_LEN + 1)
    );
    let (_, r) = Request::decode(long.as_bytes()).unwrap();
    assert_eq!(r.unwrap_err().code(), ErrorCode::TooLarge);
    // The answer needs its boolean.
    for bad in [
        &br#"{"id":2,"type":"password_checked","entry":"12345678-9abc-def0-0123-456789abcdef"}"#[..],
        br#"{"id":2,"type":"password_checked","entry":"12345678-9abc-def0-0123-456789abcdef","same":"yes"}"#,
    ] {
        assert_eq!(
            Inbound::decode(bad).unwrap_err().code(),
            ErrorCode::Malformed
        );
    }
}

#[test]
fn secrets_are_compared_whole() {
    use crate::crypto::secrets_equal;
    assert!(secrets_equal(b"", b""));
    assert!(secrets_equal(b"hunter2", b"hunter2"));
    assert!(secrets_equal("pässwörd".as_bytes(), "pässwörd".as_bytes()));
    for (a, b) in [
        (&b"hunter2"[..], &b"hunter3"[..]),
        (b"hunter2", b"hunter"),
        (b"hunter", b"hunter2"),
        (b"", b"x"),
        (b"Hunter2", b"hunter2"),
        (b"hunter2 ", b"hunter2"),
    ] {
        assert!(!secrets_equal(a, b), "{a:?} {b:?}");
    }
}

// ---------------------------------------------------------------- sessions

#[derive(Default)]
struct Store(HashMap<PairingId, PairingKey>);

impl PairingStore for Store {
    fn key(&self, id: &PairingId) -> Option<PairingKey> {
        self.0.get(id).cloned()
    }
}

fn send(action: ServerAction) -> Vec<u8> {
    match action {
        ServerAction::Send(frame) => frame.to_vec(),
        other => panic!("expected Send, got {other:?}"),
    }
}

/// The error code of a `Close` action.
fn closed_with(action: ServerAction) -> ErrorCode {
    match action {
        ServerAction::Close(frame) => match Envelope::decode(&frame).unwrap().1 {
            Envelope::Error { code, .. } => code,
            other => panic!("not an error envelope: {other:?}"),
        },
        other => panic!("expected Close, got {other:?}"),
    }
}

fn hello(server: &mut ServerSession, store: &Store) -> ClientSession {
    let (mut client, hello) = ClientSession::new("firefox", "0.1.0").unwrap();
    let welcome = send(server.handle(&hello, store));
    client.on_welcome(&welcome).unwrap();
    client
}

fn hello_raw(server: &mut ServerSession, store: &Store) -> Vec<u8> {
    let (_, hello) = ClientSession::with(vec![1], "firefox", "0.1.0", [1; 32]);
    send(server.handle(&hello, store))
}

/// Associates a new browser over one connection and returns the open session pair.
fn associate(store: &mut Store) -> (ClientSession, ServerSession, NewPairing) {
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, store);
    let key = PairingKey::generate().unwrap();
    let (client_code, frame) = client.associate(&key, "Firefox").unwrap();
    let ServerAction::AskUser(ask) = server.handle(&frame, store) else {
        panic!("expected AskUser")
    };
    assert_eq!(ask.code, client_code);
    assert_eq!(ask.name, "Firefox");
    assert_eq!(ask.browser, "firefox");
    let (pairing, frame) = server.approve().unwrap();
    assert_eq!(pairing.key, key);
    let id = client.on_associated(&frame).unwrap();
    assert_eq!(id, pairing.id);
    store.0.insert(pairing.id, pairing.key.clone());
    let open = client.open(&id, &key).unwrap();
    let opened = send(server.handle(&open, store));
    client.on_opened(&opened).unwrap();
    assert!(client.is_open() && server.is_open());
    (client, server, pairing)
}

fn open_existing(store: &Store, pairing: &NewPairing) -> (ClientSession, ServerSession) {
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, store);
    let open = client.open(&pairing.id, &pairing.key).unwrap();
    client
        .on_opened(&send(server.handle(&open, store)))
        .unwrap();
    (client, server)
}

#[test]
fn full_session() {
    let mut store = Store::default();
    let (mut client, mut server, pairing) = associate(&mut store);

    // Request → response, for every request type.
    for req in all_requests() {
        let (id, frame) = client.request(&req).unwrap();
        let ServerAction::Request {
            id: got_id,
            request,
        } = server.handle(&frame, &store)
        else {
            panic!("expected Request")
        };
        assert_eq!((got_id, &request), (id, &req));
        let response = match request {
            Request::PasskeyCreate(_) | Request::PasskeyGet(_) => {
                Response::Error(ErrorCode::NoCredentials)
            }
            _ => Response::Status { locked: false },
        };
        let reply = server.respond(id, &response).unwrap();
        assert_eq!(
            client.receive(&reply).unwrap(),
            Inbound::Response { id, response }
        );
    }
    // Events from the app (D23).
    for event in [Event::Locked, Event::Unlocked] {
        let frame = server.event(event).unwrap();
        assert_eq!(client.receive(&frame).unwrap(), Inbound::Event(event));
    }

    // A later connection opens with the stored pairing, without asking the user again (D24).
    let (mut client, mut server) = open_existing(&store, &pairing);
    let (id, frame) = client
        .request(&Request::GetLogins { url: URL.into() })
        .unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::Request { .. }
    ));
    let logins = all_responses().swap_remove(4);
    let reply = server.respond(id, &logins).unwrap();
    assert_eq!(
        client.receive(&reply).unwrap(),
        Inbound::Response {
            id,
            response: logins
        }
    );
}

#[test]
fn ciphertext_hides_secrets() {
    let mut store = Store::default();
    let (mut client, mut server, _) = associate(&mut store);
    let (_, frame) = client
        .request(&Request::SaveLogin {
            url: URL.into(),
            title: None,
            username: "mario".into(),
            password: Secret::from("hunter2hunter2"),
            group: None,
        })
        .unwrap();
    let text = String::from_utf8(frame.to_vec()).unwrap();
    assert!(!text.contains("hunter2") && !text.contains("mario") && !text.contains("example"));
    let ServerAction::Request { request, .. } = server.handle(&frame, &store) else {
        panic!("expected Request")
    };
    let Request::SaveLogin { password, .. } = request else {
        panic!("expected SaveLogin")
    };
    assert_eq!(password.expose(), "hunter2hunter2");
}

#[test]
fn version_negotiation() {
    let store = Store::default();
    // The client also speaks a future version 7: the server picks 1.
    let mut server = ServerSession::new("0.1.0").unwrap();
    let (mut client, hello) = ClientSession::with(vec![7, 1], "chrome", "9", [1; 32]);
    let welcome = send(server.handle(&hello, &store));
    client.on_welcome(&welcome).unwrap();
    assert_eq!((client.version(), server.version()), (1, 1));

    // Only unknown versions: unsupported_version, with the server's list.
    let mut server = ServerSession::new("0.1.0").unwrap();
    let (_, hello) = ClientSession::with(vec![2, 3], "chrome", "9", [1; 32]);
    let ServerAction::Close(frame) = server.handle(&hello, &store) else {
        panic!("expected Close")
    };
    assert_eq!(
        Envelope::decode(&frame).unwrap().1,
        Envelope::Error {
            code: ErrorCode::UnsupportedVersion,
            versions: vec![1]
        }
    );
    // The session is over.
    assert_eq!(
        closed_with(server.handle(&hello, &store)),
        ErrorCode::UnexpectedMessage
    );

    // An empty list too.
    let mut server = ServerSession::new("0.1.0").unwrap();
    let (_, hello) = ClientSession::with(vec![], "chrome", "9", [1; 32]);
    assert_eq!(
        closed_with(server.handle(&hello, &store)),
        ErrorCode::UnsupportedVersion
    );

    // After welcome, a message tagged with another version.
    let mut server = ServerSession::new("0.1.0").unwrap();
    hello_raw(&mut server, &store);
    let open = Envelope::Open {
        id: PairingId([0; 16]),
        proof: [0; 32],
    }
    .encode(2);
    assert_eq!(
        closed_with(server.handle(&open, &store)),
        ErrorCode::UnsupportedVersion
    );

    // The client refuses a welcome for a version it did not offer.
    let (mut client, _) = ClientSession::with(vec![1], "chrome", "9", [1; 32]);
    let welcome = Envelope::Welcome {
        app: "x".into(),
        nonce: [2; 32],
    }
    .encode(5);
    assert_eq!(
        client.on_welcome(&welcome).unwrap_err().code(),
        ErrorCode::UnsupportedVersion
    );
}

#[test]
fn unassociated_sessions_are_refused() {
    let mut store = Store::default();
    let (mut paired, _, pairing) = associate(&mut store);

    // A sealed request before open.
    let mut server = ServerSession::new("0.1.0").unwrap();
    hello_raw(&mut server, &store);
    let (_, frame) = paired.request(&Request::Status).unwrap();
    assert_eq!(
        closed_with(server.handle(&frame, &store)),
        ErrorCode::NotAssociated
    );

    // A request before hello.
    let mut server = ServerSession::new("0.1.0").unwrap();
    assert_eq!(
        closed_with(server.handle(&frame, &store)),
        ErrorCode::UnexpectedMessage
    );

    // An unknown pairing id.
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, &store);
    let open = client
        .open(&PairingId([0xee; 16]), &PairingKey::from_bytes([1; 32]))
        .unwrap();
    assert_eq!(
        closed_with(server.handle(&open, &store)),
        ErrorCode::NotAssociated
    );

    // A known id with the wrong key (a process that guessed or read only the id).
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, &store);
    let open = client
        .open(&pairing.id, &PairingKey::from_bytes([1; 32]))
        .unwrap();
    assert_eq!(
        closed_with(server.handle(&open, &store)),
        ErrorCode::AuthFailed
    );

    // A pairing removed from the app (the user revoked the browser).
    store.0.clear();
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, &store);
    let open = client.open(&pairing.id, &pairing.key).unwrap();
    assert_eq!(
        closed_with(server.handle(&open, &store)),
        ErrorCode::NotAssociated
    );
}

#[test]
fn denied_association() {
    let store = Store::default();
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, &store);
    let (_, frame) = client
        .associate(&PairingKey::generate().unwrap(), "Edge")
        .unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::AskUser(_)
    ));
    let denied = server.deny();
    assert_eq!(
        client.on_associated(&denied),
        Err(Error::Remote(ErrorCode::Denied))
    );
    assert!(!server.is_open());
    assert_eq!(server.approve().unwrap_err(), Error::Closed);
}

#[test]
fn nothing_is_accepted_while_the_dialog_is_open() {
    let store = Store::default();
    let mut server = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut server, &store);
    let key = PairingKey::generate().unwrap();
    let (_, frame) = client.associate(&key, "Edge").unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::AskUser(_)
    ));
    // A second associate (or anything else) while waiting for the user ends the session.
    assert_eq!(
        closed_with(server.handle(&frame, &store)),
        ErrorCode::UnexpectedMessage
    );
}

#[test]
fn replayed_and_reordered_messages_are_refused() {
    let mut store = Store::default();
    let (mut client, mut server, pairing) = associate(&mut store);
    let (_, first) = client.request(&Request::Status).unwrap();
    let (_, second) = client.request(&Request::Unlock).unwrap();

    // Out of order.
    assert_eq!(
        closed_with(server.handle(&second, &store)),
        ErrorCode::BadSequence
    );

    // Replayed within the session.
    let (mut client, mut server) = open_existing(&store, &pairing);
    let (_, frame) = client.request(&Request::Status).unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::Request { .. }
    ));
    assert_eq!(
        closed_with(server.handle(&frame, &store)),
        ErrorCode::BadSequence
    );

    // Replayed into another session: same seq, but the keys differ.
    let (_, mut server) = open_existing(&store, &pairing);
    assert_eq!(
        closed_with(server.handle(&first, &store)),
        ErrorCode::AuthFailed
    );

    // A recorded open replayed to a new server: the server nonce changed, so the proof fails.
    let mut server_a = ServerSession::new("0.1.0").unwrap();
    let (mut client, hello_frame) = ClientSession::with(vec![1], "firefox", "1", [9; 32]);
    client
        .on_welcome(&send(server_a.handle(&hello_frame, &store)))
        .unwrap();
    let recorded_open = client.open(&pairing.id, &pairing.key).unwrap();
    let mut server_b = ServerSession::new("0.1.0").unwrap();
    send(server_b.handle(&hello_frame, &store));
    assert_eq!(
        closed_with(server_b.handle(&recorded_open, &store)),
        ErrorCode::AuthFailed
    );

    // The client also refuses a reordered or replayed server message.
    let (mut client, mut server) = open_existing(&store, &pairing);
    let _first = server.event(Event::Locked).unwrap();
    let second = server.event(Event::Unlocked).unwrap();
    assert_eq!(
        client.receive(&second).unwrap_err().code(),
        ErrorCode::BadSequence
    );
    let (mut client, mut server) = open_existing(&store, &pairing);
    let event = server.event(Event::Locked).unwrap();
    client.receive(&event).unwrap();
    assert_eq!(
        client.receive(&event).unwrap_err().code(),
        ErrorCode::BadSequence
    );
}

#[test]
fn tampered_sealed_message_ends_the_session() {
    let mut store = Store::default();
    let (mut client, mut server, _) = associate(&mut store);
    let (_, frame) = client.request(&Request::Status).unwrap();
    let (_, Envelope::Sealed { seq, mut data }) = Envelope::decode(&frame).unwrap() else {
        panic!("expected Sealed")
    };
    data[0] ^= 0x80;
    let forged = Envelope::Sealed { seq, data }.encode(1);
    assert_eq!(
        closed_with(server.handle(&forged, &store)),
        ErrorCode::AuthFailed
    );
}

#[test]
fn client_refuses_a_server_without_the_key() {
    // A process squatting the pipe name answers open with a made-up proof.
    let mut store = Store::default();
    let (_, _, pairing) = associate(&mut store);
    let mut fake = ServerSession::new("0.1.0").unwrap();
    let mut client = hello(&mut fake, &store);
    client.open(&pairing.id, &pairing.key).unwrap();
    let opened = Envelope::Opened { proof: [0; 32] }.encode(1);
    assert_eq!(
        client.on_opened(&opened).unwrap_err().code(),
        ErrorCode::AuthFailed
    );
    assert!(!client.is_open());
}

#[test]
fn unknown_request_type_keeps_the_session() {
    let mut store = Store::default();
    let (mut client, mut server, _) = associate(&mut store);
    let frame = client.seal_plain(br#"{"id":1,"type":"teleport"}"#).unwrap();
    let reply = send(server.handle(&frame, &store));
    assert_eq!(
        client.receive(&reply).unwrap(),
        Inbound::Response {
            id: 1,
            response: Response::Error(ErrorCode::UnknownType)
        }
    );
    // The session still works.
    let (id, frame) = client.request(&Request::Status).unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::Request { id: got, .. } if got == id
    ));
    // A plaintext without an id cannot be answered: the session ends.
    let frame = client.seal_plain(br#"{"type":"status"}"#).unwrap();
    assert_eq!(
        closed_with(server.handle(&frame, &store)),
        ErrorCode::Malformed
    );
}

#[test]
fn oversized_messages() {
    let mut store = Store::default();
    let (mut client, mut server, pairing) = associate(&mut store);
    // A frame over the limit is refused before parsing.
    assert_eq!(
        closed_with(server.handle(&vec![b'{'; MAX_FRAME_LEN + 1], &store)),
        ErrorCode::TooLarge
    );
    // The client side refuses to seal too much as well.
    assert_eq!(
        client
            .seal_plain(&vec![b' '; MAX_PLAINTEXT_LEN + 1])
            .unwrap_err()
            .code(),
        ErrorCode::TooLarge
    );

    // A response too large to send fails without consuming a sequence number, so the app can
    // answer with something smaller.
    let (mut client, mut server) = open_existing(&store, &pairing);
    let (id, frame) = client
        .request(&Request::GetLogins { url: URL.into() })
        .unwrap();
    assert!(matches!(
        server.handle(&frame, &store),
        ServerAction::Request { .. }
    ));
    let huge = Response::Logins(
        (0..2000)
            .map(|_| Login {
                entry: ENTRY,
                title: "t".repeat(300),
                username: "u".into(),
                quality: MatchQuality::SameHost,
                has_totp: false,
            })
            .collect(),
    );
    assert_eq!(
        server.respond(id, &huge).unwrap_err().code(),
        ErrorCode::TooLarge
    );
    let small = Response::Logins(vec![]);
    let reply = server.respond(id, &small).unwrap();
    assert_eq!(
        client.receive(&reply).unwrap(),
        Inbound::Response {
            id,
            response: small
        }
    );
}

#[test]
fn client_error_envelope_ends_the_session() {
    let store = Store::default();
    let mut server = ServerSession::new("0.1.0").unwrap();
    hello_raw(&mut server, &store);
    let bye = Envelope::Error {
        code: ErrorCode::Internal,
        versions: vec![],
    }
    .encode(1);
    assert!(matches!(
        server.handle(&bye, &store),
        ServerAction::Ended(ErrorCode::Internal)
    ));
    assert!(!server.is_open());
}

#[test]
fn server_side_envelopes_from_the_client_are_refused() {
    let store = Store::default();
    for env in [
        Envelope::Welcome {
            app: "x".into(),
            nonce: [0; 32],
        },
        Envelope::Associated {
            id: PairingId([0; 16]),
        },
        Envelope::Opened { proof: [0; 32] },
    ] {
        let mut server = ServerSession::new("0.1.0").unwrap();
        hello_raw(&mut server, &store);
        assert_eq!(
            closed_with(server.handle(&env.encode(1), &store)),
            ErrorCode::UnexpectedMessage
        );
    }
    // A second hello.
    let mut server = ServerSession::new("0.1.0").unwrap();
    hello_raw(&mut server, &store);
    let (_, hello) = ClientSession::with(vec![1], "firefox", "0.1.0", [1; 32]);
    assert_eq!(
        closed_with(server.handle(&hello, &store)),
        ErrorCode::UnexpectedMessage
    );
}

#[test]
fn closure_store_works() {
    let key = PairingKey::from_bytes([5; 32]);
    let id = PairingId([6; 16]);
    let store = |asked: &PairingId| (*asked == id).then(|| key.clone());
    let mut server = ServerSession::new("0.1.0").unwrap();
    let (mut client, hello) = ClientSession::new("firefox", "0.1.0").unwrap();
    client
        .on_welcome(&send(server.handle(&hello, &store)))
        .unwrap();
    let open = client.open(&id, &key).unwrap();
    client
        .on_opened(&send(server.handle(&open, &store)))
        .unwrap();
    assert!(server.is_open());
}

#[test]
fn passkeys_over_an_encrypted_session() {
    use crate::authenticator::{Approval, respond};
    use crate::passkey_tests::{sample_creates, sample_gets};

    let mut store = Store::default();
    let (mut client, mut server, _) = associate(&mut store);
    let mut vault = aegis_core::vault::Vault::create(
        "session",
        aegis_core::vault::Credentials::new().with_password("pw"),
        &aegis_core::vault::CryptoSettings {
            kdf: aegis_core::vault::Kdf::AesKdf { rounds: 1_000 },
            ..aegis_core::vault::CryptoSettings::default()
        },
        &aegis_core::vault::CreateOptions::default(),
    )
    .unwrap();
    let approval = Approval {
        user_verified: true,
        entry: None,
        group: None,
    };
    let mut answer = |request: Request| {
        let (id, frame) = client.request(&request).unwrap();
        let ServerAction::Request { id: got, request } = server.handle(&frame, &store) else {
            panic!("expected Request")
        };
        assert_eq!(got, id);
        let response = respond(&mut vault, &request, &approval);
        let reply = server.respond(id, &response).unwrap();
        match client.receive(&reply).unwrap() {
            Inbound::Response { id: back, response } => {
                assert_eq!(back, id);
                response
            }
            other => panic!("{other:?}"),
        }
    };
    let create = sample_creates().remove(0);
    let Response::PasskeyCreated(created) = answer(Request::PasskeyCreate(Box::new(create))) else {
        panic!("not created")
    };
    let get = sample_gets().remove(0);
    let Response::PasskeyAsserted(asserted) = answer(Request::PasskeyGet(Box::new(get))) else {
        panic!("not asserted")
    };
    assert_eq!(asserted.credential_id, created.credential_id);
    // the answer never contains the private key
    assert!(!String::from_utf8_lossy(&asserted.client_data_json).contains("PRIVATE"));
}
