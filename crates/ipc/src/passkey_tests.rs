//! Tests of step 7.2: the passkey messages and the authenticator that answers them, checked by a
//! relying party written here on top of `p256` (independent of the code under test).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use aegis_core::vault::{CreateOptions, Credentials, CryptoSettings, Kdf, Vault};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use sha2::{Digest, Sha256};

use crate::ErrorCode;
use crate::authenticator::{self, Approval, candidates, check_create, create, get, respond};
use crate::encoding::base64_encode;
use crate::json::Value;
use crate::message::{EntryId, Inbound, Request, Response};
use crate::passkey::{
    PasskeyAsserted, PasskeyCreate, PasskeyCreated, PasskeyGet, UserVerification,
};

pub(crate) const PAGE: &str = "https://login.example.com/signin?next=%2F";
const ORIGIN: &str = "https://login.example.com";

// ---- samples for the round trips ------------------------------------------------------------

pub(crate) fn sample_creates() -> Vec<PasskeyCreate> {
    vec![
        create_request(),
        PasskeyCreate {
            rp_id: Some("example.com".into()),
            algorithms: vec![-7, -257, -8, 0, 1],
            exclude: vec![vec![1; 32], vec![0xff; 1023]],
            user_verification: UserVerification::Required,
            cross_origin: true,
            ..create_request()
        },
        PasskeyCreate {
            rp_name: String::new(),
            user_name: "ünï\"cödé 𝄞".into(),
            user_id: vec![0; 64],
            challenge: vec![0xab; 1024],
            user_verification: UserVerification::Discouraged,
            ..create_request()
        },
    ]
}

pub(crate) fn sample_gets() -> Vec<PasskeyGet> {
    vec![
        get_request(),
        PasskeyGet {
            rp_id: Some("example.com".into()),
            allow: vec![vec![7; 32], vec![9]],
            user_verification: UserVerification::Required,
            cross_origin: true,
            ..get_request()
        },
    ]
}

pub(crate) fn sample_created() -> PasskeyCreated {
    PasskeyCreated {
        credential_id: vec![1; 32],
        client_data_json: b"{}".to_vec(),
        authenticator_data: vec![2; 37],
        attestation_object: vec![3; 100],
        public_key: vec![4; 91],
        algorithm: -7,
    }
}

pub(crate) fn sample_asserted() -> Vec<PasskeyAsserted> {
    let with = PasskeyAsserted {
        credential_id: vec![1; 32],
        client_data_json: b"{}".to_vec(),
        authenticator_data: vec![2; 37],
        signature: vec![3; 71],
        user_handle: Some(vec![5; 16]),
    };
    vec![
        PasskeyAsserted {
            user_handle: None,
            ..with.clone()
        },
        with,
    ]
}

fn create_request() -> PasskeyCreate {
    PasskeyCreate {
        url: PAGE.into(),
        rp_id: None,
        rp_name: "Example".into(),
        user_id: vec![0x75; 16],
        user_name: "mario@example.com".into(),
        challenge: vec![0xc4; 32],
        algorithms: vec![-7, -257],
        exclude: Vec::new(),
        user_verification: UserVerification::Preferred,
        cross_origin: false,
    }
}

fn get_request() -> PasskeyGet {
    PasskeyGet {
        url: PAGE.into(),
        rp_id: None,
        challenge: vec![0x9d; 32],
        allow: Vec::new(),
        user_verification: UserVerification::Preferred,
        cross_origin: false,
    }
}

// ---- the relying party ------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Map(Vec<(Cbor, Cbor)>),
}

fn cbor(data: &[u8]) -> (Cbor, usize) {
    let major = data[0] >> 5;
    let (arg, mut at) = match data[0] & 0x1f {
        n @ 0..=23 => (usize::from(n), 1),
        24 => (usize::from(data[1]), 2),
        25 => (usize::from(u16::from_be_bytes([data[1], data[2]])), 3),
        other => panic!("unsupported CBOR info {other}"),
    };
    let item = match major {
        0 => Cbor::Int(arg as i128),
        1 => Cbor::Int(-1 - arg as i128),
        2 | 3 => {
            let raw = data[at..at + arg].to_vec();
            at += arg;
            if major == 2 {
                Cbor::Bytes(raw)
            } else {
                Cbor::Text(String::from_utf8(raw).unwrap())
            }
        }
        5 => {
            let mut pairs = Vec::new();
            for _ in 0..arg {
                let (k, used) = cbor(&data[at..]);
                at += used;
                let (v, used) = cbor(&data[at..]);
                at += used;
                pairs.push((k, v));
            }
            Cbor::Map(pairs)
        }
        other => panic!("unsupported CBOR major {other}"),
    };
    (item, at)
}

fn field<'a>(map: &'a Cbor, key: &Cbor) -> Option<&'a Cbor> {
    match map {
        Cbor::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
        _ => None,
    }
}

fn text(s: &str) -> Cbor {
    Cbor::Text(s.to_owned())
}

/// What the relying party keeps after a registration.
struct Credential {
    id: Vec<u8>,
    public_key: VerifyingKey,
    /// 0x4x COSE x || y, to compare with the SPKI.
    point: Vec<u8>,
}

/// The expected values of a page, which the relying party chose or knows.
struct Expect<'a> {
    kind: &'a str,
    challenge: &'a [u8],
    origin: &'a str,
    rp_id: &'a str,
    cross_origin: bool,
    user_verified: bool,
}

fn b64url(data: &[u8]) -> String {
    aegis_core::passkey::base64url_encode(data)
}

/// WebAuthn "Verifying the registration/assertion", the steps on clientDataJSON and the
/// authenticator data, shared by both.
fn check_client_data(client_data: &[u8], expect: &Expect) {
    let json = Value::parse(client_data).unwrap();
    assert_eq!(json.get("type").and_then(Value::as_str), Some(expect.kind));
    assert_eq!(
        json.get("challenge").and_then(Value::as_str),
        Some(b64url(expect.challenge).as_str())
    );
    assert_eq!(
        json.get("origin").and_then(Value::as_str),
        Some(expect.origin)
    );
    assert_eq!(
        json.get("crossOrigin").and_then(Value::as_bool),
        Some(expect.cross_origin)
    );
}

fn check_head(auth_data: &[u8], expect: &Expect) -> u8 {
    assert_eq!(auth_data[..32], Sha256::digest(expect.rp_id.as_bytes())[..]);
    let flags = auth_data[32];
    assert_ne!(flags & 0x01, 0, "user present");
    assert_eq!(flags & 0x04 != 0, expect.user_verified, "user verified");
    flags
}

fn verify_created(created: &PasskeyCreated, expect: &Expect) -> Credential {
    check_client_data(&created.client_data_json, expect);
    let (object, used) = cbor(&created.attestation_object);
    assert_eq!(used, created.attestation_object.len());
    assert_eq!(field(&object, &text("fmt")), Some(&text("none")));
    assert_eq!(field(&object, &text("attStmt")), Some(&Cbor::Map(vec![])));
    let Some(Cbor::Bytes(auth_data)) = field(&object, &text("authData")) else {
        panic!("no authData")
    };
    assert_eq!(auth_data, &created.authenticator_data);
    let flags = check_head(auth_data, expect);
    assert_ne!(flags & 0x40, 0, "attested credential data");
    let rest = &auth_data[37..];
    let id_len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
    let id = rest[18..18 + id_len].to_vec();
    assert_eq!(id, created.credential_id);
    let (cose, used) = cbor(&rest[18 + id_len..]);
    assert_eq!(18 + id_len + used, rest.len());
    assert_eq!(created.algorithm, -7);
    assert_eq!(field(&cose, &Cbor::Int(3)), Some(&Cbor::Int(-7)));
    let (Some(Cbor::Bytes(x)), Some(Cbor::Bytes(y))) =
        (field(&cose, &Cbor::Int(-2)), field(&cose, &Cbor::Int(-3)))
    else {
        panic!("no x / y")
    };
    let mut point = vec![0x04];
    point.extend_from_slice(x);
    point.extend_from_slice(y);
    // getPublicKey(): a SubjectPublicKeyInfo that holds the same point
    assert_eq!(created.public_key.len(), 91);
    assert_eq!(created.public_key[26..], point[..]);
    Credential {
        id,
        public_key: VerifyingKey::from_sec1_bytes(&point).unwrap(),
        point,
    }
}

fn verify_asserted(
    asserted: &PasskeyAsserted,
    credential: &Credential,
    expect: &Expect,
) -> Result<(), String> {
    check_client_data(&asserted.client_data_json, expect);
    assert_eq!(asserted.credential_id, credential.id);
    let flags = check_head(&asserted.authenticator_data, expect);
    assert_eq!(
        flags & 0x40,
        0,
        "no attested credential data in an assertion"
    );
    assert_eq!(asserted.authenticator_data.len(), 37);
    let mut signed = asserted.authenticator_data.clone();
    signed.extend_from_slice(&Sha256::digest(&asserted.client_data_json));
    let signature = Signature::from_der(&asserted.signature).map_err(|e| e.to_string())?;
    credential
        .public_key
        .verify(&signed, &signature)
        .map_err(|_| "bad signature".to_owned())
}

fn expect<'a>(kind: &'a str, challenge: &'a [u8], rp_id: &'a str) -> Expect<'a> {
    Expect {
        kind,
        challenge,
        origin: ORIGIN,
        rp_id,
        cross_origin: false,
        user_verified: true,
    }
}

// ---- helpers ------------------------------------------------------------------------------------

fn vault() -> Vault {
    Vault::create(
        "passkey ipc tests",
        Credentials::new().with_password("pw"),
        &CryptoSettings {
            kdf: Kdf::AesKdf { rounds: 1_000 },
            ..CryptoSettings::default()
        },
        &CreateOptions::default(),
    )
    .unwrap()
}

fn approved() -> Approval {
    Approval {
        user_verified: true,
        entry: None,
        group: None,
    }
}

fn reopen(vault: &mut Vault) -> Vault {
    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    Vault::open(&out, Credentials::new().with_password("pw")).unwrap()
}

// ---- message round trips -----------------------------------------------------------------

fn round_trip_request(request: Request) {
    let plain = request.encode(7);
    let (id, decoded) = Request::decode(&plain).unwrap();
    assert_eq!(id, 7);
    assert_eq!(decoded.unwrap(), request);
}

#[test]
fn passkey_requests_round_trip() {
    for create in sample_creates() {
        round_trip_request(Request::PasskeyCreate(Box::new(create)));
    }
    for get in sample_gets() {
        round_trip_request(Request::PasskeyGet(Box::new(get)));
    }
}

#[test]
fn passkey_responses_round_trip() {
    let mut all = vec![Response::PasskeyCreated(Box::new(sample_created()))];
    all.extend(
        sample_asserted()
            .into_iter()
            .map(|a| Response::PasskeyAsserted(Box::new(a))),
    );
    for code in [
        ErrorCode::NotAllowed,
        ErrorCode::NoCredentials,
        ErrorCode::NotSupported,
        ErrorCode::Excluded,
        ErrorCode::Denied,
        ErrorCode::UrlMismatch,
    ] {
        all.push(Response::Error(code));
    }
    for response in all {
        let plain = response.encode(9);
        assert_eq!(
            Inbound::decode(&plain).unwrap(),
            Inbound::Response { id: 9, response }
        );
    }
}

#[test]
fn passkey_wire_form_is_stable() {
    let request = Request::PasskeyGet(Box::new(PasskeyGet {
        url: "https://example.com/".into(),
        rp_id: Some("example.com".into()),
        challenge: vec![0, 1, 2],
        allow: vec![vec![255]],
        user_verification: UserVerification::Required,
        cross_origin: false,
    }));
    assert_eq!(
        String::from_utf8(request.encode(2).to_vec()).unwrap(),
        r#"{"id":2,"type":"passkey_get","url":"https://example.com/","rp_id":"example.com","challenge":"AAEC","allow":["/w=="],"user_verification":"required","cross_origin":false}"#
    );
    let request = Request::PasskeyCreate(Box::new(PasskeyCreate {
        url: "https://example.com/".into(),
        rp_id: None,
        rp_name: "Ex".into(),
        user_id: vec![1],
        user_name: "u".into(),
        challenge: vec![0, 1, 2],
        algorithms: vec![-7, -257],
        exclude: vec![],
        user_verification: UserVerification::Preferred,
        cross_origin: true,
    }));
    assert_eq!(
        String::from_utf8(request.encode(3).to_vec()).unwrap(),
        r#"{"id":3,"type":"passkey_create","url":"https://example.com/","rp_name":"Ex","user_id":"AQ==","user_name":"u","challenge":"AAEC","algorithms":["-7","-257"],"exclude":[],"user_verification":"preferred","cross_origin":true}"#
    );
}

#[test]
fn optional_fields_default_and_unknown_fields_are_ignored() {
    let plain = br#"{"id":1,"type":"passkey_get","url":"https://example.com/","challenge":"AAEC","future":[1,2]}"#;
    let (_, request) = Request::decode(plain).unwrap();
    let Ok(Request::PasskeyGet(get)) = request else {
        panic!("not a passkey_get")
    };
    assert_eq!(get.rp_id, None);
    assert!(get.allow.is_empty());
    assert_eq!(get.user_verification, UserVerification::Preferred);
    assert!(!get.cross_origin);
}

#[test]
fn passkey_requests_reject_bad_fields() {
    let good = |extra: &str| {
        format!(
            r#"{{"id":1,"type":"passkey_create","url":"https://example.com/","rp_name":"E","user_id":"AQ==","user_name":"u","challenge":"AAEC"{extra}}}"#
        )
    };
    let decode = |text: String| Request::decode(text.as_bytes()).unwrap().1;
    assert!(decode(good("")).is_ok());
    for (extra, code) in [
        (r#","algorithms":["-7.0"]"#, ErrorCode::Malformed),
        (r#","algorithms":["07"]"#, ErrorCode::Malformed),
        (r#","algorithms":["+7"]"#, ErrorCode::Malformed),
        (r#","algorithms":[7]"#, ErrorCode::Malformed),
        (r#","algorithms":"-7""#, ErrorCode::Malformed),
        (r#","user_verification":"always""#, ErrorCode::Malformed),
        (r#","cross_origin":"no""#, ErrorCode::Malformed),
        (r#","rp_id":"""#, ErrorCode::Malformed),
        (r#","exclude":["AQ"]"#, ErrorCode::Malformed),
        (r#","exclude":[""]"#, ErrorCode::Malformed),
        (r#","exclude":[1]"#, ErrorCode::Malformed),
    ] {
        let error = decode(good(extra)).unwrap_err();
        assert_eq!(error.code(), code, "{extra}");
    }
    // sizes
    let many = format!(r#","exclude":[{}]"#, vec![r#""AQ==""#; 65].join(","));
    assert_eq!(decode(good(&many)).unwrap_err().code(), ErrorCode::TooLarge);
    let long = base64_encode(&[1; 1024]);
    assert_eq!(
        decode(good(&format!(r#","exclude":["{long}"]"#)))
            .unwrap_err()
            .code(),
        ErrorCode::TooLarge
    );
    let long_user = base64_encode(&[1; 65]);
    let text = good("").replace("AQ==", &long_user);
    assert_eq!(decode(text).unwrap_err().code(), ErrorCode::TooLarge);
    // missing and empty required fields
    for field in ["user_id", "challenge", "user_name", "rp_name", "url"] {
        let text = good("").replace(&format!(r#""{field}":"#), r#""x_":"#);
        assert_eq!(
            decode(text).unwrap_err().code(),
            ErrorCode::Malformed,
            "{field}"
        );
    }
    let text = good("").replace(r#""challenge":"AAEC""#, r#""challenge":"""#);
    assert_eq!(decode(text).unwrap_err().code(), ErrorCode::Malformed);
    // multi-kilobyte challenges (e.g. Google/YouTube ~5 KiB) are accepted up to MAX_CHALLENGE_LEN
    let big_ok = base64_encode(&[0x5a; 5044]);
    let text = good("").replace(
        r#""challenge":"AAEC""#,
        &format!(r#""challenge":"{big_ok}""#),
    );
    assert!(decode(text).is_ok());
    let too_big = base64_encode(&[0x5a; crate::passkey::MAX_CHALLENGE_LEN + 1]);
    let text = good("").replace(
        r#""challenge":"AAEC""#,
        &format!(r#""challenge":"{too_big}""#),
    );
    assert_eq!(decode(text).unwrap_err().code(), ErrorCode::TooLarge);
}

// ---- registration and assertion through the messages -----------------------------------------

/// The whole path of the messages: encode, decode, answer, encode, decode.
fn through_the_wire(vault: &mut Vault, request: Request, approval: &Approval) -> Response {
    let (_, decoded) = Request::decode(&request.encode(1)).unwrap();
    let response = respond(vault, &decoded.unwrap(), approval);
    match Inbound::decode(&response.encode(1)).unwrap() {
        Inbound::Response { id: 1, response } => response,
        other => panic!("{other:?}"),
    }
}

fn created(response: Response) -> PasskeyCreated {
    match response {
        Response::PasskeyCreated(created) => *created,
        other => panic!("{other:?}"),
    }
}

fn asserted(response: Response) -> PasskeyAsserted {
    match response {
        Response::PasskeyAsserted(asserted) => *asserted,
        other => panic!("{other:?}"),
    }
}

fn error(response: Response) -> ErrorCode {
    match response {
        Response::Error(code) => code,
        other => panic!("{other:?}"),
    }
}

fn request_create(request: PasskeyCreate) -> Request {
    Request::PasskeyCreate(Box::new(request))
}

fn request_get(request: PasskeyGet) -> Request {
    Request::PasskeyGet(Box::new(request))
}

#[test]
fn registration_then_assertion_through_the_messages() {
    let mut vault = vault();
    let register = create_request();
    let created = created(through_the_wire(
        &mut vault,
        request_create(register.clone()),
        &approved(),
    ));
    let credential = verify_created(
        &created,
        &expect("webauthn.create", &register.challenge, "login.example.com"),
    );
    assert_eq!(credential.point.len(), 65);

    // the passkey is in the vault, in KeePassXC's fields, under the origin
    assert_eq!(vault.entry_count(), 1);
    let entry = vault
        .entry(vault.passkey_entries("login.example.com")[0])
        .unwrap();
    assert_eq!(entry.title(), "Example (Passkey)");
    assert_eq!(entry.url(), ORIGIN);
    assert_eq!(entry.username(), "mario@example.com");
    let info = entry.passkey().unwrap();
    assert_eq!(info.credential_id_bytes().unwrap(), credential.id);

    // the assertion, from the vault as it is after a save and an open
    let mut vault = reopen(&mut vault);
    let ask = get_request();
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(ask.clone()),
        &approved(),
    ));
    verify_asserted(
        &reply,
        &credential,
        &expect("webauthn.get", &ask.challenge, "login.example.com"),
    )
    .unwrap();
    assert_eq!(reply.user_handle, Some(register.user_id.clone()));
}

/// Step 6.20 (D137): the new entry goes to the group the user chose; a group that is gone or in
/// the recycle bin gives the root group.
#[test]
fn a_new_passkey_goes_to_the_chosen_group_or_else_the_root() {
    let mut vault = vault();
    let root = vault.root().id();
    let web = vault.create_group(root, "Web").unwrap();
    let old = vault.create_group(root, "Old").unwrap();
    vault.delete_group(old).unwrap();
    assert!(vault.group(old).unwrap().in_recycle_bin());
    let gone = aegis_core::vault::GroupId::from_bytes([0x77; 16]);
    let cases = [
        (Some(web), web, "a@x"),
        (Some(old), root, "b@x"),
        (Some(gone), root, "c@x"),
        (None, root, "d@x"),
    ];
    for (wanted, expected, user) in cases {
        let mut request = create_request();
        request.user_name = user.to_owned();
        request.user_id = user.as_bytes().to_vec();
        let approval = Approval {
            group: wanted,
            ..approved()
        };
        created(through_the_wire(
            &mut vault,
            request_create(request),
            &approval,
        ));
        let entry = vault
            .passkey_entries("login.example.com")
            .into_iter()
            .filter_map(|id| vault.entry(id))
            .find(|entry| entry.username() == user)
            .unwrap();
        assert_eq!(entry.group(), expected, "{user}");
    }
}

#[test]
fn a_parent_domain_rp_id_works_from_a_subdomain_and_on_another_one() {
    let mut vault = vault();
    let register = PasskeyCreate {
        rp_id: Some("example.com".into()),
        ..create_request()
    };
    let created = created(through_the_wire(
        &mut vault,
        request_create(register.clone()),
        &approved(),
    ));
    let credential = verify_created(
        &created,
        &expect("webauthn.create", &register.challenge, "example.com"),
    );
    // the same account from www.example.com, naming the same rp id
    let ask = PasskeyGet {
        url: "https://www.example.com/".into(),
        rp_id: Some("example.com".into()),
        ..get_request()
    };
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(ask.clone()),
        &approved(),
    ));
    let mut want = expect("webauthn.get", &ask.challenge, "example.com");
    want.origin = "https://www.example.com";
    verify_asserted(&reply, &credential, &want).unwrap();
    // without naming it, www.example.com means rp id www.example.com: no passkey
    let ask = PasskeyGet {
        url: "https://www.example.com/".into(),
        ..get_request()
    };
    assert_eq!(
        error(through_the_wire(&mut vault, request_get(ask), &approved())),
        ErrorCode::NoCredentials
    );
}

#[test]
fn origin_and_rp_id_are_checked() {
    let mut vault = vault();
    created(through_the_wire(
        &mut vault,
        request_create(create_request()),
        &approved(),
    ));
    let before = vault.entry_count();
    let bad = [
        // another site asking for this site's rp id
        ("https://evil.com/", Some("example.com")),
        ("https://example.com.evil.com/", Some("example.com")),
        ("https://notexample.com/", Some("example.com")),
        ("https://evil.com/", Some("login.example.com")),
        // a sibling asking for a deeper name
        ("https://example.com/", Some("login.example.com")),
        ("https://www.example.com/", Some("login.example.com")),
        // public suffixes and nonsense
        ("https://login.example.com/", Some("com")),
        ("https://foo.github.io/", Some("github.io")),
        ("https://login.example.com/", Some("Example.com")),
        ("https://login.example.com/", Some("example.com.")),
        // not a secure origin, not a domain name, not a URL
        ("http://login.example.com/", None),
        ("https://192.168.1.1/", None),
        ("https://192.168.1.1/", Some("192.168.1.1")),
        ("ftp://login.example.com/", None),
        ("javascript:alert(1)", None),
        ("login.example.com", None),
    ];
    for (url, rp_id) in bad {
        let register = PasskeyCreate {
            url: url.into(),
            rp_id: rp_id.map(str::to_owned),
            ..create_request()
        };
        assert_eq!(
            error(through_the_wire(
                &mut vault,
                request_create(register),
                &approved()
            )),
            ErrorCode::UrlMismatch,
            "create {url} {rp_id:?}"
        );
        let ask = PasskeyGet {
            url: url.into(),
            rp_id: rp_id.map(str::to_owned),
            ..get_request()
        };
        assert_eq!(
            error(through_the_wire(&mut vault, request_get(ask), &approved())),
            ErrorCode::UrlMismatch,
            "get {url} {rp_id:?}"
        );
    }
    assert_eq!(
        vault.entry_count(),
        before,
        "a refused request changes nothing"
    );
    // localhost is a secure origin for development, with its port in the origin
    let local = PasskeyCreate {
        url: "http://localhost:8080/app".into(),
        ..create_request()
    };
    let created = created(through_the_wire(
        &mut vault,
        request_create(local.clone()),
        &approved(),
    ));
    let mut want = expect("webauthn.create", &local.challenge, "localhost");
    want.origin = "http://localhost:8080";
    verify_created(&created, &want);
}

#[test]
fn excluded_credentials_refuse_the_registration() {
    let mut vault = vault();
    let first = created(through_the_wire(
        &mut vault,
        request_create(create_request()),
        &approved(),
    ));
    assert_eq!(vault.entry_count(), 1);
    // the account's credential is listed: refused, nothing created
    let again = PasskeyCreate {
        exclude: vec![vec![1; 32], first.credential_id.clone()],
        ..create_request()
    };
    assert_eq!(
        error(through_the_wire(
            &mut vault,
            request_create(again.clone()),
            &approved()
        )),
        ErrorCode::Excluded
    );
    assert_eq!(
        check_create(&vault, &again, &approved()),
        Err(ErrorCode::Excluded)
    );
    assert_eq!(vault.entry_count(), 1);
    // an ID the vault does not have, or one that belongs to another relying party: accepted
    let other = created_for(&mut vault, "https://other.org/");
    let fine = PasskeyCreate {
        exclude: vec![vec![1; 32], other.credential_id],
        ..create_request()
    };
    created(through_the_wire(
        &mut vault,
        request_create(fine),
        &approved(),
    ));
    assert_eq!(vault.entry_count(), 3);
}

fn created_for(vault: &mut Vault, url: &str) -> PasskeyCreated {
    created(through_the_wire(
        vault,
        request_create(PasskeyCreate {
            url: url.into(),
            ..create_request()
        }),
        &approved(),
    ))
}

#[test]
fn only_es256_is_supported() {
    let mut vault = vault();
    for algorithms in [vec![-257], vec![-8, -257, 0, 1], vec![-35, -36]] {
        let register = PasskeyCreate {
            algorithms: algorithms.clone(),
            ..create_request()
        };
        assert_eq!(
            error(through_the_wire(
                &mut vault,
                request_create(register),
                &approved()
            )),
            ErrorCode::NotSupported,
            "{algorithms:?}"
        );
    }
    assert_eq!(vault.entry_count(), 0);
    // ES256 anywhere in the list, or no list (WebAuthn: ES256 and RS256), is enough
    for algorithms in [vec![-257, -7], vec![-7], vec![]] {
        let register = PasskeyCreate {
            algorithms,
            ..create_request()
        };
        created(through_the_wire(
            &mut vault,
            request_create(register),
            &approved(),
        ));
    }
    assert_eq!(vault.entry_count(), 3);
}

#[test]
fn user_verification_is_reported_honestly_and_can_be_required() {
    let mut vault = vault();
    let unverified = Approval::default();
    let required = PasskeyCreate {
        user_verification: UserVerification::Required,
        ..create_request()
    };
    assert_eq!(
        error(through_the_wire(
            &mut vault,
            request_create(required.clone()),
            &unverified
        )),
        ErrorCode::NotAllowed
    );
    assert_eq!(vault.entry_count(), 0);
    // preferred: made without verification, and the authenticator data says so
    let preferred = create_request();
    let made = created(through_the_wire(
        &mut vault,
        request_create(preferred.clone()),
        &unverified,
    ));
    let mut want = expect("webauthn.create", &preferred.challenge, "login.example.com");
    want.user_verified = false;
    let credential = verify_created(&made, &want);
    // required and verified: UV set
    let made = created(through_the_wire(
        &mut vault,
        request_create(required),
        &approved(),
    ));
    verify_created(
        &made,
        &expect(
            "webauthn.create",
            &create_request().challenge,
            "login.example.com",
        ),
    );
    // assertions: same
    let ask = PasskeyGet {
        user_verification: UserVerification::Required,
        ..get_request()
    };
    assert_eq!(
        error(through_the_wire(&mut vault, request_get(ask), &unverified)),
        ErrorCode::NotAllowed
    );
    let ask = get_request();
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(PasskeyGet {
            allow: vec![credential.id.clone()],
            ..ask.clone()
        }),
        &unverified,
    ));
    let mut want_get = expect("webauthn.get", &ask.challenge, "login.example.com");
    want_get.user_verified = false;
    verify_asserted(&reply, &credential, &want_get).unwrap();
}

#[test]
fn assertion_candidates_allow_list_and_choice() {
    let mut vault = vault();
    let ask = get_request();
    assert_eq!(
        error(through_the_wire(
            &mut vault,
            request_get(ask.clone()),
            &approved()
        )),
        ErrorCode::NoCredentials
    );
    assert_eq!(candidates(&vault, &ask), Err(ErrorCode::NoCredentials));
    let first = created(through_the_wire(
        &mut vault,
        request_create(create_request()),
        &approved(),
    ));
    let second = created(through_the_wire(
        &mut vault,
        request_create(PasskeyCreate {
            user_name: "luigi".into(),
            user_id: vec![0x11; 8],
            ..create_request()
        }),
        &approved(),
    ));
    // a passkey of another relying party is never offered
    created_for(&mut vault, "https://other.org/");

    let found = candidates(&vault, &ask).unwrap();
    assert_eq!(
        found
            .iter()
            .map(|c| c.username.as_str())
            .collect::<Vec<_>>(),
        ["mario@example.com", "luigi"]
    );
    assert!(found.iter().all(|c| c.rp_id == "login.example.com"));

    // an allow list picks; an unknown ID means nothing to offer
    let only_second = PasskeyGet {
        allow: vec![vec![5; 32], second.credential_id.clone()],
        ..ask.clone()
    };
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(only_second),
        &approved(),
    ));
    assert_eq!(reply.credential_id, second.credential_id);
    assert_eq!(reply.user_handle, Some(vec![0x11; 8]));
    let nobody = PasskeyGet {
        allow: vec![vec![5; 32]],
        ..ask.clone()
    };
    assert_eq!(
        error(through_the_wire(
            &mut vault,
            request_get(nobody),
            &approved()
        )),
        ErrorCode::NoCredentials
    );
    // no allow list and no choice: the first; with a choice: that one; a choice that is not a
    // candidate (another site's entry) is refused
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(ask.clone()),
        &approved(),
    ));
    assert_eq!(reply.credential_id, first.credential_id);
    let pick = Approval {
        user_verified: true,
        entry: Some(found[1].entry),
        group: None,
    };
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(ask.clone()),
        &pick,
    ));
    assert_eq!(reply.credential_id, second.credential_id);
    let other_rp = vault
        .passkey_entries("other.org")
        .first()
        .map(|id| EntryId(*id.as_bytes()))
        .unwrap();
    let pick = Approval {
        user_verified: true,
        entry: Some(other_rp),
        group: None,
    };
    assert_eq!(
        error(through_the_wire(&mut vault, request_get(ask), &pick)),
        ErrorCode::NotAllowed
    );
}

#[test]
fn the_signature_binds_challenge_and_origin() {
    let mut vault = vault();
    let register = create_request();
    let made = created(through_the_wire(
        &mut vault,
        request_create(register.clone()),
        &approved(),
    ));
    let credential = verify_created(
        &made,
        &expect("webauthn.create", &register.challenge, "login.example.com"),
    );
    let ask = get_request();
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(ask.clone()),
        &approved(),
    ));
    let want = expect("webauthn.get", &ask.challenge, "login.example.com");
    verify_asserted(&reply, &credential, &want).unwrap();

    // replay: the relying party issues a new challenge; the old assertion does not fit it
    let replayed = std::panic::catch_unwind(|| {
        let mut other = expect("webauthn.get", &[0x01; 32], "login.example.com");
        other.origin = ORIGIN;
        check_client_data(&reply.client_data_json, &other);
    });
    assert!(
        replayed.is_err(),
        "a replayed assertion carries the old challenge"
    );
    // and swapping in a client data with the new challenge breaks the signature
    let forged = PasskeyAsserted {
        client_data_json: format!(
            r#"{{"type":"webauthn.get","challenge":"{}","origin":"{ORIGIN}","crossOrigin":false}}"#,
            b64url(&[0x01; 32])
        )
        .into_bytes(),
        ..reply.clone()
    };
    let mut forged_want = expect("webauthn.get", &[0x01; 32], "login.example.com");
    forged_want.origin = ORIGIN;
    assert_eq!(
        verify_asserted(&forged, &credential, &forged_want),
        Err("bad signature".to_owned())
    );
    // an assertion for the same challenge from another origin carries that origin
    let elsewhere = PasskeyGet {
        url: "https://example.com/".into(),
        rp_id: Some("example.com".into()),
        ..ask.clone()
    };
    assert_eq!(
        error(through_the_wire(
            &mut vault,
            request_get(elsewhere),
            &approved()
        )),
        ErrorCode::NoCredentials
    );
    // the same assertion from a frame of another origin says so
    let framed = PasskeyGet {
        cross_origin: true,
        ..ask.clone()
    };
    let reply = asserted(through_the_wire(
        &mut vault,
        request_get(framed),
        &approved(),
    ));
    let mut want = want;
    want.cross_origin = true;
    verify_asserted(&reply, &credential, &want).unwrap();
}

#[test]
fn respond_answers_only_the_passkey_messages() {
    let mut vault = vault();
    for request in [
        Request::Status,
        Request::Unlock,
        Request::GetLogins { url: PAGE.into() },
    ] {
        assert_eq!(
            error(respond(&mut vault, &request, &approved())),
            ErrorCode::UnknownType
        );
    }
}

#[test]
fn direct_functions_match_respond() {
    let mut vault = vault();
    let made = create(&mut vault, &create_request(), &approved()).unwrap();
    let reply = get(&vault, &get_request(), &approved()).unwrap();
    assert_eq!(reply.credential_id, made.credential_id);
    let _ = authenticator::Approval::default();
}
