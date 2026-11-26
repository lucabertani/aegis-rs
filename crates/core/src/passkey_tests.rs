//! Tests of the authenticator, with fixed vectors and with a relying party written here on top
//! of `p256` (the verification steps of WebAuthn Level 3, `7.1 "Registering a New Credential"
//! and `7.2 "Verifying an Authentication Assertion", the ones that concern the authenticator's
//! output).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};

use super::*;

/// RFC 6979, appendix A.2.5: the P-256 private key and its public key.
pub(crate) const RFC6979_D: &str =
    "C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721";
const RFC6979_UX: &str = "60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6";
const RFC6979_UY: &str = "7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299";

/// The PEM of the RFC 6979 key, computed by hand from the DER layout of RFC 5208 / RFC 5915
/// (version 0, id-ecPublicKey with prime256v1, ECPrivateKey version 1 with the public key).
pub(crate) const RFC6979_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgya+p2EW6dRZrXCFX\n\
Z7HWk05Qw9s26JsSe4piKxIPZyGhRANCAARg/tS6JVqdMclh63TGNW1owEm4kjth\n\
+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\n\
-----END PRIVATE KEY-----\n";

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

pub(crate) fn rfc6979_key() -> PasskeyKey {
    PasskeyKey::from_scalar(&unhex(RFC6979_D).try_into().unwrap()).unwrap()
}

/// A relying party: what a server does with the authenticator's output. Independent of the code
/// under test except for `p256`'s verification and `sha2`.
pub(crate) mod rp {
    use super::*;

    /// A decoded CBOR item (only what WebAuthn uses: definite lengths, no tags, no floats).
    #[derive(Debug, Clone, PartialEq)]
    pub(crate) enum Cbor {
        Int(i128),
        Bytes(Vec<u8>),
        Text(String),
        Array(Vec<Cbor>),
        Map(Vec<(Cbor, Cbor)>),
    }

    impl Cbor {
        pub(crate) fn get(&self, key: &Cbor) -> Option<&Cbor> {
            match self {
                Cbor::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
    }

    /// Decodes one item at the start of `data`; returns it and the bytes it took.
    pub(crate) fn decode(data: &[u8]) -> Result<(Cbor, usize), String> {
        let first = *data.first().ok_or("empty CBOR")?;
        let major = first >> 5;
        let info = first & 0x1f;
        let (arg, mut at): (u64, usize) = match info {
            0..=23 => (u64::from(info), 1),
            24 => (u64::from(*data.get(1).ok_or("short")?), 2),
            25 => (
                u64::from(u16::from_be_bytes(
                    data.get(1..3).ok_or("short")?.try_into().unwrap(),
                )),
                3,
            ),
            26 => (
                u64::from(u32::from_be_bytes(
                    data.get(1..5).ok_or("short")?.try_into().unwrap(),
                )),
                5,
            ),
            27 => (
                u64::from_be_bytes(data.get(1..9).ok_or("short")?.try_into().unwrap()),
                9,
            ),
            _ => return Err(format!("unsupported additional info {info}")),
        };
        let len = usize::try_from(arg).unwrap();
        let item = match major {
            0 => Cbor::Int(i128::from(arg)),
            1 => Cbor::Int(-1 - i128::from(arg)),
            2 | 3 => {
                let bytes = data.get(at..at + len).ok_or("short string")?.to_vec();
                at += len;
                if major == 2 {
                    Cbor::Bytes(bytes)
                } else {
                    Cbor::Text(String::from_utf8(bytes).map_err(|e| e.to_string())?)
                }
            }
            4 => {
                let mut items = Vec::new();
                for _ in 0..len {
                    let (item, used) = decode(&data[at..])?;
                    at += used;
                    items.push(item);
                }
                Cbor::Array(items)
            }
            5 => {
                let mut pairs = Vec::new();
                for _ in 0..len {
                    let (key, used) = decode(&data[at..])?;
                    at += used;
                    let (value, used) = decode(&data[at..])?;
                    at += used;
                    pairs.push((key, value));
                }
                Cbor::Map(pairs)
            }
            _ => return Err(format!("unsupported major type {major}")),
        };
        Ok((item, at))
    }

    fn text(s: &str) -> Cbor {
        Cbor::Text(s.to_owned())
    }

    /// What the relying party keeps after a registration.
    #[derive(Debug, Clone)]
    pub(crate) struct Credential {
        pub(crate) id: Vec<u8>,
        pub(crate) public_key: VerifyingKey,
        pub(crate) sign_count: u32,
        pub(crate) flags: u8,
        pub(crate) aaguid: [u8; 16],
    }

    /// The fixed part of the authenticator data: rpIdHash, flags, signCount.
    fn check_head(auth_data: &[u8], rp_id: &str, require_uv: bool) -> Result<(u8, u32), String> {
        if auth_data.len() < 37 {
            return Err("authenticator data too short".into());
        }
        let expected: [u8; 32] = sha2::Sha256::digest(rp_id.as_bytes()).into();
        if auth_data[..32] != expected {
            return Err("rpIdHash does not match".into());
        }
        let flags = auth_data[32];
        if flags & 0x01 == 0 {
            return Err("user not present".into());
        }
        if require_uv && flags & 0x04 == 0 {
            return Err("user not verified".into());
        }
        if flags & 0x10 != 0 && flags & 0x08 == 0 {
            return Err("BS set without BE".into());
        }
        Ok((
            flags,
            u32::from_be_bytes(auth_data[33..37].try_into().unwrap()),
        ))
    }

    /// `7.1, steps on the attestation object: "none" format, authenticator data, the
    /// credential's public key (ES256 only).
    pub(crate) fn verify_registration(
        attestation_object: &[u8],
        rp_id: &str,
        require_uv: bool,
    ) -> Result<Credential, String> {
        let (object, used) = decode(attestation_object)?;
        if used != attestation_object.len() {
            return Err("trailing bytes after the attestation object".into());
        }
        let Cbor::Map(pairs) = &object else {
            return Err("attestation object is not a map".into());
        };
        if pairs.len() != 3 {
            return Err("attestation object must have fmt, attStmt, authData".into());
        }
        if object.get(&text("fmt")) != Some(&text("none")) {
            return Err("fmt is not none".into());
        }
        if object.get(&text("attStmt")) != Some(&Cbor::Map(Vec::new())) {
            return Err("attStmt of none must be an empty map".into());
        }
        let Some(Cbor::Bytes(auth_data)) = object.get(&text("authData")) else {
            return Err("no authData".into());
        };
        let (flags, sign_count) = check_head(auth_data, rp_id, require_uv)?;
        if flags & 0x40 == 0 {
            return Err("no attested credential data".into());
        }
        let rest = &auth_data[37..];
        if rest.len() < 18 {
            return Err("attested credential data too short".into());
        }
        let aaguid: [u8; 16] = rest[..16].try_into().unwrap();
        let id_len = usize::from(u16::from_be_bytes(rest[16..18].try_into().unwrap()));
        if id_len > 1023 {
            return Err("credential ID too long".into());
        }
        let id = rest
            .get(18..18 + id_len)
            .ok_or("short credential ID")?
            .to_vec();
        let (cose, used) = decode(&rest[18 + id_len..])?;
        let after = &rest[18 + id_len + used..];
        if flags & 0x80 == 0 && !after.is_empty() {
            return Err("bytes after the public key without ED".into());
        }
        if cose.get(&Cbor::Int(1)) != Some(&Cbor::Int(2)) {
            return Err("kty is not EC2".into());
        }
        if cose.get(&Cbor::Int(3)) != Some(&Cbor::Int(-7)) {
            return Err("alg is not ES256".into());
        }
        if cose.get(&Cbor::Int(-1)) != Some(&Cbor::Int(1)) {
            return Err("crv is not P-256".into());
        }
        let (Some(Cbor::Bytes(x)), Some(Cbor::Bytes(y))) =
            (cose.get(&Cbor::Int(-2)), cose.get(&Cbor::Int(-3)))
        else {
            return Err("no x / y".into());
        };
        if x.len() != 32 || y.len() != 32 {
            return Err("x / y not 32 bytes".into());
        }
        let mut point = vec![0x04];
        point.extend_from_slice(x);
        point.extend_from_slice(y);
        let public_key = VerifyingKey::from_sec1_bytes(&point).map_err(|e| e.to_string())?;
        Ok(Credential {
            id,
            public_key,
            sign_count,
            flags,
            aaguid,
        })
    }

    /// `7.2, steps on the assertion: authenticator data, signature, signature counter. Returns
    /// the counter to store.
    pub(crate) fn verify_assertion(
        credential: &Credential,
        authenticator_data: &[u8],
        client_data_json: &[u8],
        signature_der: &[u8],
        rp_id: &str,
        require_uv: bool,
    ) -> Result<u32, String> {
        let (flags, sign_count) = check_head(authenticator_data, rp_id, require_uv)?;
        if flags & 0x40 != 0 {
            return Err("attested credential data in an assertion".into());
        }
        if flags & 0x80 == 0 && authenticator_data.len() != 37 {
            return Err("bytes after signCount without ED".into());
        }
        let hash = sha2::Sha256::digest(client_data_json);
        let mut signed = authenticator_data.to_vec();
        signed.extend_from_slice(&hash);
        let signature = Signature::from_der(signature_der).map_err(|e| e.to_string())?;
        credential
            .public_key
            .verify(&signed, &signature)
            .map_err(|_| "bad signature".to_owned())?;
        if (sign_count != 0 || credential.sign_count != 0) && sign_count <= credential.sign_count {
            return Err("signature counter did not grow: cloned authenticator?".into());
        }
        Ok(sign_count)
    }

    /// The `clientDataJSON` a browser sends, for the tests.
    pub(crate) fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
        format!(
            "{{\"type\":\"{kind}\",\"challenge\":\"{}\",\"origin\":\"{origin}\",\"crossOrigin\":false}}",
            base64url_encode(challenge)
        )
        .into_bytes()
    }
}

use rp::{decode, verify_assertion, verify_registration};

// ---- fixed vectors ------------------------------------------------------------------------

#[test]
fn rfc6979_key_has_the_published_public_key() {
    let key = rfc6979_key();
    let mut expected = vec![0x04];
    expected.extend(unhex(RFC6979_UX));
    expected.extend(unhex(RFC6979_UY));
    assert_eq!(key.public_key_sec1().to_vec(), expected);
}

#[test]
fn signatures_match_rfc6979_vectors() {
    // RFC 6979 A.2.5, SHA-256, messages "sample" and "test"
    let key = rfc6979_key();
    let sample = unhex(concat!(
        "3046",
        "022100EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716",
        "022100F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"
    ));
    assert_eq!(key.sign_der(b"sample"), sample);
    let test = unhex(concat!(
        "3045",
        "022100F1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367",
        "0220019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083"
    ));
    assert_eq!(key.sign_der(b"test"), test);
}

#[test]
fn cose_key_is_the_canonical_ec2_map() {
    let cose = rfc6979_key().public_key_cose();
    let mut expected = unhex("a5010203262001215820");
    expected.extend(unhex(RFC6979_UX));
    expected.extend(unhex("225820"));
    expected.extend(unhex(RFC6979_UY));
    assert_eq!(cose, expected);
    assert_eq!(cose.len(), 77);
    let (map, used) = decode(&cose).unwrap();
    assert_eq!(used, 77);
    assert_eq!(
        map.get(&rp::Cbor::Int(3)),
        Some(&rp::Cbor::Int(ES256.into()))
    );
}

#[test]
fn spki_is_the_rfc5480_layout_and_matches_the_library() {
    let key = rfc6979_key();
    let spki = key.public_key_spki_der();
    let mut expected = unhex("3059301306072a8648ce3d020106082a8648ce3d030107034200");
    expected.extend_from_slice(&key.public_key_sec1());
    assert_eq!(spki, expected);
    // what the library writes for the same key
    use p256::pkcs8::DecodePublicKey;
    let parsed = p256::PublicKey::from_public_key_der(&spki).unwrap();
    use p256::elliptic_curve::sec1::ToSec1Point;
    assert_eq!(
        parsed.to_sec1_point(false).as_bytes(),
        key.public_key_sec1().as_slice()
    );
}

#[test]
fn pkcs8_der_and_pem_are_the_expected_bytes() {
    let key = rfc6979_key();
    let der = key.to_pkcs8_der();
    assert_eq!(der.len(), 138);
    let mut expected =
        unhex("308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420");
    expected.extend(unhex(RFC6979_D));
    expected.extend(unhex("a144034200"));
    expected.extend_from_slice(&key.public_key_sec1());
    assert_eq!(der.as_slice(), expected.as_slice());
    assert_eq!(key.to_pkcs8_pem().as_str(), RFC6979_PEM);
    // the hand-made layout is what the PKCS#8 parser of the library reads
    let back = PasskeyKey::from_pkcs8_der(&der).unwrap();
    assert_eq!(back.public_key_sec1(), key.public_key_sec1());
}

#[test]
fn pem_reading_is_lenient_in_layout_only() {
    let key = rfc6979_key();
    let public = key.public_key_sec1();
    let one_line = RFC6979_PEM.replace('\n', "");
    let crlf = RFC6979_PEM.replace('\n', "\r\n");
    // the DER is 138 bytes, a multiple of 3: its base64 has no padding to drop
    let tabbed = RFC6979_PEM.replace('\n', "\n\t");
    let spaced = format!("  \n{}\n\n", RFC6979_PEM.trim_end());
    for text in [RFC6979_PEM, &one_line, &crlf, &tabbed, &spaced] {
        assert_eq!(
            PasskeyKey::from_pkcs8_pem(text).unwrap().public_key_sec1(),
            public,
            "{text:?}"
        );
    }
    // the PEM of the KeePassXC test suite is laid out on lines of 64 characters too; a body with
    // lines of other lengths reads the same
    let body: String = RFC6979_PEM
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let rewrapped = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n{}\n-----END PRIVATE KEY-----",
        &body[..10],
        &body[10..]
    );
    assert_eq!(
        PasskeyKey::from_pkcs8_pem(&rewrapped)
            .unwrap()
            .public_key_sec1(),
        public
    );
    // refused: other labels, broken base64, other curves, truncated keys
    let ec_label = RFC6979_PEM.replace("PRIVATE KEY", "EC PRIVATE KEY");
    let broken = RFC6979_PEM.replace("MIGH", "M!GH");
    let truncated = RFC6979_PEM.replace(
        "+mzmaWIuYPKftnkD/hAIuLyZpBrp6VYovGTy8bIMLX6fUXejwpTURiKZ\n",
        "",
    );
    let mut other_curve = key.to_pkcs8_der().to_vec();
    // the last byte of the curve OID changed: prime256v1 becomes a curve the parser refuses
    other_curve[26] = 0x08;
    let other_curve_pem = format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        B64STD.encode(&other_curve)
    );
    for text in [
        "",
        "garbage",
        &ec_label,
        &broken,
        &truncated,
        &other_curve_pem,
    ] {
        assert_eq!(
            PasskeyKey::from_pkcs8_pem(text).unwrap_err(),
            Error::InvalidPem,
            "{text:?}"
        );
    }
}

#[test]
fn rp_id_hash_of_example_com() {
    // the value in the examples of the WebAuthn recommendation
    assert_eq!(
        rp_id_hash("example.com").to_vec(),
        unhex("a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947")
    );
}

#[test]
fn registration_bytes_are_fixed_for_a_fixed_key_and_id() {
    let id: Vec<u8> = (0u8..32).collect();
    let reg = register_with(
        "example.com",
        rfc6979_key(),
        id.clone(),
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    let mut auth = unhex("a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947");
    // UP | UV | BE | BS | AT
    auth.push(0x5d);
    auth.extend_from_slice(&[0, 0, 0, 0]);
    auth.extend_from_slice(&[0; 16]);
    auth.extend_from_slice(&[0, 32]);
    auth.extend_from_slice(&id);
    auth.extend(rfc6979_key().public_key_cose());
    assert_eq!(reg.authenticator_data, auth);
    assert_eq!(auth.len(), 37 + 18 + 32 + 77);
    let mut object = vec![0xa3];
    object.extend_from_slice(b"\x63fmt\x64none\x67attStmt\xa0\x68authData\x58");
    object.push(u8::try_from(auth.len()).unwrap());
    object.extend_from_slice(&auth);
    assert_eq!(reg.attestation_object, object);
    assert_eq!(reg.credential_id, id);
}

#[test]
fn assertion_bytes_and_signature_are_fixed() {
    let hash = client_data_hash(b"{}");
    let one = assert(
        &rfc6979_key(),
        "example.com",
        &hash,
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    let mut auth = unhex("a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce1947");
    auth.extend_from_slice(&[0x1d, 0, 0, 0, 0]);
    assert_eq!(one.authenticator_data, auth);
    // RFC 6979 nonces: the same input gives the same signature
    let two = assert(
        &rfc6979_key(),
        "example.com",
        &hash,
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    assert_eq!(one, two);
    let mut signed = auth.clone();
    signed.extend_from_slice(&hash);
    assert_eq!(one.signature, rfc6979_key().sign_der(&signed));
}

#[test]
fn flags_follow_the_options() {
    let hash = [7u8; 32];
    let cases = [
        (AuthenticatorOptions::default(), 0x1d),
        (
            AuthenticatorOptions {
                user_verified: false,
                ..Default::default()
            },
            0x19,
        ),
        (
            AuthenticatorOptions {
                backup_eligible: false,
                backup_state: false,
                ..Default::default()
            },
            0x05,
        ),
        (
            AuthenticatorOptions {
                backup_state: false,
                ..Default::default()
            },
            0x0d,
        ),
        (
            AuthenticatorOptions {
                extensions: Some(vec![0xa0]),
                ..Default::default()
            },
            0x9d,
        ),
    ];
    for (options, flags) in cases {
        let out = assert(&rfc6979_key(), "example.com", &hash, &options).unwrap();
        assert_eq!(out.authenticator_data[32], flags, "{options:?}");
        let reg = register_with("example.com", rfc6979_key(), vec![1], &options).unwrap();
        assert_eq!(reg.authenticator_data[32], flags | flags::AT, "{options:?}");
    }
    let counted = AuthenticatorOptions {
        sign_count: 0x0102_0304,
        ..Default::default()
    };
    let out = assert(&rfc6979_key(), "example.com", &hash, &counted).unwrap();
    assert_eq!(out.authenticator_data[33..37], [1, 2, 3, 4]);
    let with_ext = AuthenticatorOptions {
        extensions: Some(vec![0xa0]),
        ..Default::default()
    };
    let out = assert(&rfc6979_key(), "example.com", &hash, &with_ext).unwrap();
    assert_eq!(out.authenticator_data.len(), 38);
    assert_eq!(out.authenticator_data[37], 0xa0);
}

// ---- against the relying party ------------------------------------------------------------

#[test]
fn relying_party_accepts_registration_and_assertions() {
    let rp_id = "login.example.com";
    let origin = "https://login.example.com";
    let reg = register(rp_id, &AuthenticatorOptions::default()).unwrap();
    assert_eq!(reg.credential_id.len(), CREDENTIAL_ID_LEN);
    let credential = verify_registration(&reg.attestation_object, rp_id, true).unwrap();
    assert_eq!(credential.id, reg.credential_id);
    assert_eq!(credential.aaguid, AAGUID);
    assert_eq!(credential.sign_count, 0);
    assert_eq!(
        credential.flags & (flags::BE | flags::BS),
        flags::BE | flags::BS
    );
    assert_eq!(
        credential.public_key.to_sec1_point(false).as_bytes(),
        reg.key.public_key_sec1().as_slice()
    );

    // the key goes to the database as PEM and comes back from it
    let pem = reg.key.to_pkcs8_pem();
    let stored = PasskeyKey::from_pkcs8_pem(&pem).unwrap();
    for challenge in [b"first challenge".as_slice(), b"second", &[0u8; 32]] {
        let client_data = rp::client_data("webauthn.get", challenge, origin);
        let out = assert(
            &stored,
            rp_id,
            &client_data_hash(&client_data),
            &AuthenticatorOptions::default(),
        )
        .unwrap();
        assert_eq!(
            verify_assertion(
                &credential,
                &out.authenticator_data,
                &client_data,
                &out.signature,
                rp_id,
                true
            ),
            Ok(0)
        );
    }
}

#[test]
fn relying_party_refuses_what_does_not_match() {
    let rp_id = "example.com";
    let reg = register(rp_id, &AuthenticatorOptions::default()).unwrap();
    let credential = verify_registration(&reg.attestation_object, rp_id, true).unwrap();
    assert!(verify_registration(&reg.attestation_object, "example.org", true).is_err());
    let client_data = rp::client_data("webauthn.get", b"c", "https://example.com");
    let out = assert(
        &reg.key,
        rp_id,
        &client_data_hash(&client_data),
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    let check = |auth: &[u8], cd: &[u8], sig: &[u8], rp: &str| {
        verify_assertion(&credential, auth, cd, sig, rp, true)
    };
    assert!(check(&out.authenticator_data, &client_data, &out.signature, rp_id).is_ok());
    // another relying party, other client data, changed authenticator data or signature
    assert!(
        check(
            &out.authenticator_data,
            &client_data,
            &out.signature,
            "evil.example"
        )
        .is_err()
    );
    let other = rp::client_data("webauthn.get", b"d", "https://example.com");
    assert_eq!(
        check(&out.authenticator_data, &other, &out.signature, rp_id),
        Err("bad signature".into())
    );
    let mut auth = out.authenticator_data.clone();
    auth[33..37].copy_from_slice(&[0, 0, 0, 9]);
    assert_eq!(
        check(&auth, &client_data, &out.signature, rp_id),
        Err("bad signature".into())
    );
    let mut sig = out.signature.clone();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    assert!(check(&out.authenticator_data, &client_data, &sig, rp_id).is_err());
    // another key
    let stranger = PasskeyKey::generate().unwrap();
    let forged = assert(
        &stranger,
        rp_id,
        &client_data_hash(&client_data),
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    assert_eq!(
        check(
            &forged.authenticator_data,
            &client_data,
            &forged.signature,
            rp_id
        ),
        Err("bad signature".into())
    );
    // user verification required but not done
    let no_uv = AuthenticatorOptions {
        user_verified: false,
        ..Default::default()
    };
    let out = assert(&reg.key, rp_id, &client_data_hash(&client_data), &no_uv).unwrap();
    assert_eq!(
        verify_assertion(
            &credential,
            &out.authenticator_data,
            &client_data,
            &out.signature,
            rp_id,
            true
        ),
        Err("user not verified".into())
    );
    assert!(
        verify_assertion(
            &credential,
            &out.authenticator_data,
            &client_data,
            &out.signature,
            rp_id,
            false
        )
        .is_ok()
    );
}

#[test]
fn relying_party_checks_a_growing_counter() {
    let rp_id = "example.com";
    let start = AuthenticatorOptions {
        sign_count: 5,
        ..Default::default()
    };
    let reg = register(rp_id, &start).unwrap();
    let credential = verify_registration(&reg.attestation_object, rp_id, true).unwrap();
    assert_eq!(credential.sign_count, 5);
    let cd = rp::client_data("webauthn.get", b"c", "https://example.com");
    let at = |count| {
        let options = AuthenticatorOptions {
            sign_count: count,
            ..Default::default()
        };
        assert(&reg.key, rp_id, &client_data_hash(&cd), &options).unwrap()
    };
    let next = at(6);
    assert_eq!(
        verify_assertion(
            &credential,
            &next.authenticator_data,
            &cd,
            &next.signature,
            rp_id,
            true
        ),
        Ok(6)
    );
    let same = at(5);
    assert!(
        verify_assertion(
            &credential,
            &same.authenticator_data,
            &cd,
            &same.signature,
            rp_id,
            true
        )
        .is_err()
    );
}

#[test]
fn every_registration_is_new() {
    let one = register("example.com", &AuthenticatorOptions::default()).unwrap();
    let two = register("example.com", &AuthenticatorOptions::default()).unwrap();
    assert_ne!(one.credential_id, two.credential_id);
    assert_ne!(one.key.public_key_sec1(), two.key.public_key_sec1());
}

#[test]
fn invalid_input_is_refused() {
    let options = AuthenticatorOptions::default();
    assert_eq!(register("", &options).unwrap_err(), Error::InvalidRpId);
    assert_eq!(
        register_with("a", rfc6979_key(), Vec::new(), &options).unwrap_err(),
        Error::InvalidCredentialId
    );
    assert_eq!(
        register_with("a", rfc6979_key(), vec![0; 1024], &options).unwrap_err(),
        Error::InvalidCredentialId
    );
    let long = register_with("a", rfc6979_key(), vec![0; 1023], &options).unwrap();
    assert_eq!(long.authenticator_data[53..55], [0x03, 0xff]);
    assert!(verify_registration(&long.attestation_object, "a", true).is_ok());
    assert_eq!(
        assert(&rfc6979_key(), "", &[0; 32], &options).unwrap_err(),
        Error::InvalidRpId
    );
    assert_eq!(
        PasskeyKey::from_scalar(&[0; 32]).unwrap_err(),
        Error::InvalidKey
    );
    assert_eq!(
        PasskeyKey::from_scalar(&[0xff; 32]).unwrap_err(),
        Error::InvalidKey
    );
}

#[test]
fn base64url_as_keepassxc_writes_it() {
    assert_eq!(base64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");
    assert_eq!(base64url_encode(&[1, 2]), "AQI");
    assert_eq!(base64url_decode("AQI").unwrap(), [1, 2]);
    assert_eq!(base64url_decode("AQI=").unwrap(), [1, 2]);
    assert_eq!(base64url_decode(" -__- ").unwrap(), [0xfb, 0xff, 0xfe]);
    assert_eq!(base64url_decode("+//+").unwrap_err(), Error::InvalidBase64);
    assert_eq!(base64url_decode("A").unwrap_err(), Error::InvalidBase64);
}

#[test]
fn debug_does_not_show_the_key() {
    let shown = format!("{:?}", rfc6979_key());
    assert_eq!(shown, "PasskeyKey(<redacted>)");
    let reg = register_with(
        "a",
        rfc6979_key(),
        vec![1],
        &AuthenticatorOptions::default(),
    )
    .unwrap();
    assert!(!format!("{reg:?}").to_lowercase().contains("c9afa9"));
}
