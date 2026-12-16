//! The envelope: the JSON object in every frame. See `docs/protocol.md` for the sequences.
//!
//! Every envelope has a `type`. All but `hello` also carry `v`, the protocol version (the
//! negotiated one, or for an `error` sent before negotiation the server's highest). Unknown
//! fields are ignored, so a later minor revision can add optional fields without a new version;
//! an unknown `type` is an error.

use zeroize::Zeroizing;

use crate::crypto::{KEY_LEN, NONCE_LEN, Nonce, PairingId, PairingKey, TAG_LEN};
use crate::encoding::{base64_decode, base64_decode_array, base64_encode, base64_len};
use crate::json::Value;
use crate::{Error, ErrorCode, MAX_FRAME_LEN, MAX_PLAINTEXT_LEN, Result};

/// Longest browser, extension or app name/version string accepted, in characters.
pub const MAX_LABEL_CHARS: usize = 64;
/// Most entries in a `versions` list.
pub const MAX_VERSIONS: usize = 16;

/// One envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Envelope {
    /// Client → server, first message: the versions the client speaks and a fresh nonce.
    Hello {
        /// Protocol versions, any order.
        versions: Vec<u32>,
        /// Browser, as the extension reports it (`firefox`, `chrome`, `edge`); informative.
        browser: String,
        /// Browser version (e.g. `136.0`), optional; empty when omitted by older extensions.
        browser_version: String,
        /// Extension version; informative.
        extension: String,
        /// Client nonce.
        nonce: Nonce,
    },
    /// Server → client: the chosen version and the server nonce.
    Welcome {
        /// App version; informative.
        app: String,
        /// Server nonce.
        nonce: Nonce,
    },
    /// Client → server: asks the user to approve this browser, with the new pairing key.
    Associate {
        /// The pairing key the extension generated.
        key: PairingKey,
        /// Name shown in the approval dialog (`Firefox`), at most [`MAX_LABEL_CHARS`].
        name: String,
    },
    /// Server → client: approved; the id to quote in `open`.
    Associated {
        /// The new pairing's id.
        id: PairingId,
    },
    /// Client → server: authenticates with an existing pairing.
    Open {
        /// The pairing.
        id: PairingId,
        /// [`crate::crypto::SessionKeys::client_proof`].
        proof: [u8; TAG_LEN],
    },
    /// Server → client: the session is open.
    Opened {
        /// [`crate::crypto::SessionKeys::server_proof`].
        proof: [u8; TAG_LEN],
    },
    /// Either way, once open: one encrypted message.
    Sealed {
        /// Sequence number, from 0, per direction.
        seq: u64,
        /// Ciphertext followed by the tag.
        data: Vec<u8>,
    },
    /// Either way: the session ends with this error.
    Error {
        /// Why.
        code: ErrorCode,
        /// With `unsupported_version`: the versions the sender speaks.
        versions: Vec<u32>,
    },
}

fn field<'a>(v: &'a mut Value, key: &'static str) -> Result<&'a mut Value> {
    v.get_mut(key).ok_or(Error::malformed(key))
}

fn label(v: &mut Value, key: &'static str) -> Result<String> {
    let s = field(v, key)?.take_str().ok_or(Error::malformed(key))?;
    if s.chars().count() > MAX_LABEL_CHARS || s.chars().any(char::is_control) {
        return Err(Error::malformed(key));
    }
    Ok(s)
}

fn versions(v: &Value, key: &'static str) -> Result<Vec<u32>> {
    let Some(items) = v.get(key).and_then(Value::as_array) else {
        return Err(Error::malformed(key));
    };
    if items.len() > MAX_VERSIONS {
        return Err(Error::malformed(key));
    }
    items
        .iter()
        .map(|i| {
            i.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(Error::malformed(key))
        })
        .collect()
}

fn bytes32(v: &Value, key: &'static str) -> Result<Zeroizing<[u8; 32]>> {
    v.get(key)
        .and_then(Value::as_str)
        .and_then(base64_decode_array::<32>)
        .ok_or(Error::malformed(key))
}

fn versions_value(versions: &[u32]) -> Value {
    Value::Array(versions.iter().map(|&n| Value::Int(u64::from(n))).collect())
}

impl Envelope {
    /// The `type` name.
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Hello { .. } => "hello",
            Self::Welcome { .. } => "welcome",
            Self::Associate { .. } => "associate",
            Self::Associated { .. } => "associated",
            Self::Open { .. } => "open",
            Self::Opened { .. } => "opened",
            Self::Sealed { .. } => "sealed",
            Self::Error { .. } => "error",
        }
    }

    /// The frame payload. `version` goes in `v` (ignored for `hello`). The payload is wiped
    /// when dropped because an `associate` envelope holds the pairing key.
    pub fn encode(&self, version: u32) -> Zeroizing<Vec<u8>> {
        let ty = ("type", Value::str(self.type_name()));
        let v = ("v", Value::Int(u64::from(version)));
        let value = match self {
            Self::Hello {
                versions,
                browser,
                browser_version,
                extension,
                nonce,
            } => {
                let mut fields = vec![
                    ("type".to_owned(), Value::str("hello")),
                    ("versions".to_owned(), versions_value(versions)),
                    ("browser".to_owned(), Value::str(browser)),
                ];
                if !browser_version.is_empty() {
                    fields.push(("browser_version".to_owned(), Value::str(browser_version)));
                }
                fields.push(("extension".to_owned(), Value::str(extension)));
                fields.push(("nonce".to_owned(), Value::Str(base64_encode(nonce))));
                Value::Object(fields)
            }
            Self::Welcome { app, nonce } => Value::object([
                ty,
                v,
                ("app", Value::str(app)),
                ("nonce", Value::Str(base64_encode(nonce))),
            ]),
            Self::Associate { key, name } => Value::object([
                ty,
                v,
                ("key", Value::Str(base64_encode(key.as_bytes()))),
                ("name", Value::str(name)),
            ]),
            Self::Associated { id } => Value::object([ty, v, ("id", Value::Str(id.to_hex()))]),
            Self::Open { id, proof } => Value::object([
                ty,
                v,
                ("id", Value::Str(id.to_hex())),
                ("proof", Value::Str(base64_encode(proof))),
            ]),
            Self::Opened { proof } => {
                Value::object([ty, v, ("proof", Value::Str(base64_encode(proof)))])
            }
            Self::Sealed { seq, data } => Value::object([
                ty,
                v,
                ("seq", Value::Int(*seq)),
                ("data", Value::Str(base64_encode(data))),
            ]),
            Self::Error { code, versions } => {
                let mut fields = vec![
                    ("type".to_owned(), Value::str("error")),
                    ("v".to_owned(), Value::Int(u64::from(version))),
                    ("code".to_owned(), Value::str(code.as_str())),
                ];
                if !versions.is_empty() {
                    fields.push(("versions".to_owned(), versions_value(versions)));
                }
                Value::Object(fields)
            }
        };
        value.to_bytes()
    }

    /// Reads a frame payload. Returns the envelope and its `v` (`None` for `hello`); the
    /// caller checks `v` against the negotiated version.
    pub fn decode(payload: &[u8]) -> Result<(Option<u32>, Envelope)> {
        if payload.len() > MAX_FRAME_LEN {
            return Err(Error::Protocol(ErrorCode::TooLarge, "frame too large"));
        }
        let mut root = Value::parse(payload).map_err(|_| Error::malformed("not a JSON object"))?;
        let ty = root
            .get("type")
            .and_then(Value::as_str)
            .ok_or(Error::malformed("type"))?
            .to_owned();
        if ty == "hello" {
            let nonce = bytes32(&root, "nonce")?;
            let browser_version = if root.get("browser_version").is_some() {
                label(&mut root, "browser_version")?
            } else {
                String::new()
            };
            return Ok((
                None,
                Self::Hello {
                    versions: versions(&root, "versions")?,
                    browser: label(&mut root, "browser")?,
                    browser_version,
                    extension: label(&mut root, "extension")?,
                    nonce: *nonce,
                },
            ));
        }
        let version = root
            .get("v")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::malformed("v"))?;
        let envelope = match ty.as_str() {
            "welcome" => {
                let nonce = bytes32(&root, "nonce")?;
                Self::Welcome {
                    app: label(&mut root, "app")?,
                    nonce: *nonce,
                }
            }
            "associate" => {
                let key = bytes32(&root, "key")?;
                Self::Associate {
                    key: PairingKey::from_bytes(*key),
                    name: label(&mut root, "name")?,
                }
            }
            "associated" => Self::Associated {
                id: pairing_id(&root)?,
            },
            "open" => Self::Open {
                id: pairing_id(&root)?,
                proof: *bytes32(&root, "proof")?,
            },
            "opened" => Self::Opened {
                proof: *bytes32(&root, "proof")?,
            },
            "sealed" => {
                let seq = root
                    .get("seq")
                    .and_then(Value::as_u64)
                    .ok_or(Error::malformed("seq"))?;
                let text = root
                    .get("data")
                    .and_then(Value::as_str)
                    .ok_or(Error::malformed("data"))?;
                if text.len() > base64_len(MAX_PLAINTEXT_LEN + TAG_LEN) {
                    return Err(Error::Protocol(
                        ErrorCode::TooLarge,
                        "sealed data too large",
                    ));
                }
                let data = base64_decode(text).ok_or(Error::malformed("data"))?;
                Self::Sealed {
                    seq,
                    data: data.to_vec(),
                }
            }
            "error" => {
                let code = root
                    .get("code")
                    .and_then(Value::as_str)
                    .map(ErrorCode::from_wire)
                    .ok_or(Error::malformed("code"))?;
                let versions = if root.get("versions").is_some() {
                    versions(&root, "versions")?
                } else {
                    Vec::new()
                };
                Self::Error { code, versions }
            }
            _ => {
                return Err(Error::Protocol(
                    ErrorCode::UnknownType,
                    "unknown envelope type",
                ));
            }
        };
        Ok((Some(version), envelope))
    }
}

fn pairing_id(root: &Value) -> Result<PairingId> {
    root.get("id")
        .and_then(Value::as_str)
        .and_then(PairingId::from_hex)
        .ok_or(Error::malformed("id"))
}

// Keeps the constants honest: a nonce and a key are both 32 bytes, like a tag.
const _: () = assert!(NONCE_LEN == 32 && KEY_LEN == 32 && TAG_LEN == 32);
