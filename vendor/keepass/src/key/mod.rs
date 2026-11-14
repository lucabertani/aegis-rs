use std::io::Read;

use base64::{engine::general_purpose as base64_engine, Engine as _};
use quick_xml::{encoding::EncodingError, events::Event, reader::Reader, XmlVersion};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypt::calculate_sha256;

// Aegis: key elements are zeroized on drop (upstream: plain `Vec<u8>`).
pub type KeyElement = Zeroizing<Vec<u8>>;
pub type KeyElements = Vec<KeyElement>;

/// Decodes hex into a zeroized buffer (`hex::decode` would leave a partial copy behind on error).
fn decode_hex(input: &[u8]) -> Option<KeyElement> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Zeroizing::new(vec![0u8; input.len() / 2]);
    hex::decode_to_slice(input, out.as_mut_slice()).ok()?;
    Some(out)
}

/// Compares the `Hash` attribute of a v2 key file with the first 4 bytes of the key's SHA-256 as
/// KeePassXC 2.8 does (`QByteArray::fromHex(attribute)` against the digest): upper or lower
/// case, and every character that is not a hex digit is skipped (spaces between the bytes, but
/// also stray letters, which KeePassXC accepts as well). Not the same number of digits as the
/// digest is a mismatch.
fn check_code_matches(attribute: &str, digest_start: &[u8]) -> bool {
    let mut digits = attribute.bytes().filter(u8::is_ascii_hexdigit);
    for byte in digest_start {
        let (Some(high), Some(low)) = (digits.next(), digits.next()) else {
            return false;
        };
        let value = |digit: u8| char::from(digit).to_digit(16).unwrap_or(16);
        if value(high) * 16 + value(low) != u32::from(*byte) {
            return false;
        }
    }
    digits.next().is_none()
}

/// Aegis: checks the text of a `Data` element of a version 2.0 key file as KeePassXC 2.8
/// (`FileKey::loadXml`) does, and returns the key. White space is removed with
/// `char::is_whitespace` (Qt's `simplified()` plus removing spaces; the upstream filter removed only
/// four characters, so a non-breaking space made a valid key file fall back to its raw text).
/// The text must be hex digits only and not empty ("Unexpected key file data"), then the first 4
/// bytes of the key's SHA-256 must match the `Hash` attribute ("Checksum mismatch"). An odd number
/// of digits cannot give a key whose check code matches, so it is refused the same way.
fn check_v2_key(text: &str, hash: Option<&str>) -> Result<KeyElement, ParseXmlKeyFileError> {
    let mut trimmed = Zeroizing::new(String::with_capacity(text.len()));
    trimmed.extend(text.chars().filter(|c| !c.is_whitespace()));
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ParseXmlKeyFileError::MalformedKeyData);
    }
    let Some(key) = decode_hex(trimmed.as_bytes()) else {
        return Err(ParseXmlKeyFileError::ChecksumMismatch);
    };
    let mut digest = calculate_sha256(&[key.as_slice()]);
    let matches = hash.is_some_and(|attribute| check_code_matches(attribute, digest.get(..4).unwrap_or_default()));
    digest.zeroize();
    if matches {
        Ok(key)
    } else {
        Err(ParseXmlKeyFileError::ChecksumMismatch)
    }
}

/// Aegis: a walk through the key file that behaves like the `QXmlStreamReader` calls KeePassXC 2.8
/// (`FileKey::loadXml`) makes. `next_start` is `readNextStartElement`: it returns at the next
/// start element and also at the *first end element of any element* (it does not skip an unknown
/// element, so everything after it is ignored), and `read_text` is `readElementText`. Every row
/// of the tables in `key_tests` and in `regressions.rs` was tried with `keepassxc-cli`.
struct Walker<'a> {
    xml: &'a [u8],
    reader: Reader<&'a [u8]>,
    xml_version: XmlVersion,
    depth: usize,
    /// the end element of an empty element (`<Data/>`) still has to be delivered
    pending_end: bool,
    /// a `QXmlStreamReader` error: nothing is read any more
    failed: bool,
    name: String,
    hash: Option<String>,
}

/// How the text of an element ended.
#[derive(PartialEq, Eq)]
enum TextEnd {
    Complete,
    /// an element inside it (KeePassXC then still looks at the text read so far)
    ChildElement,
    /// an XML error, an unknown entity or the end of the file
    Broken,
}

enum Item {
    Start,
    End,
    Chars(Zeroizing<String>),
    /// a reference to an unknown entity (an error for Qt)
    BadRef,
    Skipped,
    Stop,
}

impl<'a> Walker<'a> {
    fn new(xml: &'a [u8]) -> Self {
        Self {
            xml,
            reader: Reader::from_reader(xml),
            xml_version: XmlVersion::Implicit1_0,
            depth: 0,
            pending_end: false,
            failed: false,
            name: String::new(),
            hash: None,
        }
    }

    fn fail(&mut self) -> Item {
        self.failed = true;
        Item::Stop
    }

    fn start(&mut self, e: &quick_xml::events::BytesStart<'_>) -> Item {
        self.depth += 1;
        self.name = e.name().as_ref().to_string();
        // KeePassXC reads the attribute `Hash` (exact name); one that is not well formed is an
        // XML error (it then hashes the whole file)
        self.hash = Some(String::new());
        for attribute in e.attributes() {
            let Ok(attribute) = attribute else {
                return self.fail();
            };
            if attribute.key.as_ref() == "Hash" {
                match attribute.normalized_value(self.xml_version) {
                    Ok(value) => self.hash = Some(value.into_owned()),
                    Err(_) => return self.fail(),
                }
            }
        }
        Item::Start
    }

    fn next(&mut self) -> Item {
        if self.failed {
            return Item::Stop;
        }
        if self.pending_end {
            self.pending_end = false;
            self.depth -= 1;
            return Item::End;
        }
        let position = self.reader.buffer_position();
        let event = match self.reader.read_event() {
            Ok(event) => event,
            Err(_) => return self.fail(),
        };
        match event {
            Event::Eof => self.fail(),
            // the XML declaration must be at the very start (a byte order mark may come first)
            Event::Decl(e) => {
                let at_start = position == 0 || (position == 3 && self.xml.starts_with(&[0xEF, 0xBB, 0xBF]));
                // Qt reads XML 1.0 only, and cannot read a UTF-8 file declared as UTF-16
                let encoding_ok = match e.encoding() {
                    Some(Ok(encoding)) => !encoding.as_ref().to_ascii_lowercase().starts_with("utf-16"),
                    _ => true,
                };
                match e.xml_version() {
                    Ok(version) if at_start && encoding_ok && e.version().is_ok_and(|v| v.as_ref() == "1.0") => {
                        self.xml_version = version;
                        Item::Skipped
                    }
                    _ => self.fail(),
                }
            }
            Event::Start(e) => self.start(&e),
            Event::Empty(e) => {
                let item = self.start(&e);
                self.pending_end = true;
                item
            }
            Event::End(_) => {
                self.depth = self.depth.saturating_sub(1);
                Item::End
            }
            Event::Text(e) => {
                let text = Zeroizing::new(e.xml_content(self.xml_version).into_owned());
                // text other than white space outside the root element is an XML error
                if self.depth == 0 && !text.chars().all(char::is_whitespace) {
                    return self.fail();
                }
                Item::Chars(text)
            }
            Event::CData(e) => Item::Chars(Zeroizing::new(e.xml_content(self.xml_version).into_owned())),
            Event::GeneralRef(e) => {
                let resolved = match e.resolve_char_ref() {
                    Ok(Some(c)) => Some(c),
                    Ok(None) => match e.into_inner().as_ref() {
                        "amp" => Some('&'),
                        "lt" => Some('<'),
                        "gt" => Some('>'),
                        "apos" => Some('\''),
                        "quot" => Some('"'),
                        _ => None,
                    },
                    Err(_) => None,
                };
                match resolved {
                    Some(c) => Item::Chars(Zeroizing::new(c.to_string())),
                    None => Item::BadRef,
                }
            }
            _ => Item::Skipped,
        }
    }

    /// `readNextStartElement`: true at a start element (its name and `Hash` are in `self`), false
    /// at any end element, at the end of the file or at an error.
    fn next_start(&mut self) -> bool {
        loop {
            match self.next() {
                Item::Start => return true,
                Item::End | Item::Stop => return false,
                Item::BadRef => {
                    self.failed = true;
                    return false;
                }
                Item::Chars(_) | Item::Skipped => {}
            }
        }
    }

    /// `readElementText` after a start element: the text, whole (text, CDATA and entity
    /// references arrive in pieces), and whether it was read without an error (a child element,
    /// an unknown entity, an XML error or the end of the file are errors).
    fn read_text(&mut self) -> (Zeroizing<String>, TextEnd) {
        let mut text = Zeroizing::new(String::new());
        loop {
            match self.next() {
                Item::Chars(piece) => text.push_str(&piece),
                Item::Skipped => {}
                Item::End => return (text, TextEnd::Complete),
                Item::Start => {
                    self.failed = true;
                    return (text, TextEnd::ChildElement);
                }
                Item::BadRef => {
                    self.failed = true;
                    return (text, TextEnd::Broken);
                }
                Item::Stop => return (text, TextEnd::Broken),
            }
        }
    }
}

/// Aegis: the text of a version 1.0 `Data`: base64 (white space removed; the padding is required,
/// as Qt's strict decoding does), `None` when it decodes to nothing; the key is then the first 32
/// bytes, padded with zeros if shorter (what KeePassXC 2.8 does, checked with `keepassxc-cli`).
fn check_v1_key(text: &str) -> Result<Option<KeyElement>, ParseXmlKeyFileError> {
    let mut trimmed = Zeroizing::new(String::with_capacity(text.len()));
    trimmed.extend(text.chars().filter(|c| !c.is_whitespace()));
    // at least 32 bytes, so that padding a short key below never reallocates (the old buffer
    // would be freed without being wiped)
    let mut decoded = Zeroizing::new(Vec::with_capacity((trimmed.len().div_ceil(4) * 3).max(32)));
    let engine = base64_engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64_engine::GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    if engine.decode_vec(trimmed.as_bytes(), &mut decoded).is_err() {
        return Err(ParseXmlKeyFileError::MalformedKeyData);
    }
    if decoded.is_empty() {
        return Ok(None);
    }
    decoded.resize(32, 0);
    Ok(Some(decoded))
}

/// `FileKey::loadXmlMeta`: the version must be exactly `1.0` or `2.0` (no white space, nothing
/// else; refused as soon as it is read, wherever the `Version` element is inside `Meta`).
fn load_xml_meta(walker: &mut Walker<'_>, version: &mut String) -> Result<(), ParseXmlKeyFileError> {
    while !walker.failed && walker.next_start() {
        if walker.name == "Version" {
            // an error while reading the text still leaves the text read so far, which is checked
            let (text, _) = walker.read_text();
            if *text != "1.0" && *text != "2.0" {
                return Err(ParseXmlKeyFileError::MalformedKeyData);
            }
            text.as_str().clone_into(version);
        }
    }
    Ok(())
}

/// `FileKey::loadXmlKey`: every `Data` is read according to the version known at that point;
/// with none (`Meta` missing or after the key) it is refused.
fn load_xml_key(
    walker: &mut Walker<'_>,
    version: &str,
    key: &mut Option<KeyElement>,
) -> Result<(), ParseXmlKeyFileError> {
    while !walker.failed && walker.next_start() {
        if walker.name != "Data" {
            continue;
        }
        let hash = walker.hash.take();
        let (text, end) = walker.read_text();
        match version {
            "2.0" => {
                if end != TextEnd::Complete {
                    return Err(ParseXmlKeyFileError::MalformedKeyData);
                }
                *key = Some(check_v2_key(&text, hash.as_deref())?);
            }
            "1.0" => {
                // with an element inside, the text read so far is still checked (refused if it is
                // not base64); after any other error the file is hashed
                if end == TextEnd::Broken {
                    break;
                }
                let found = check_v1_key(&text)?;
                if end == TextEnd::ChildElement {
                    break;
                }
                // a `Data` that decodes to nothing replaces the key read before it (then none is
                // left and the file is hashed)
                *key = found;
            }
            _ => return Err(ParseXmlKeyFileError::MalformedKeyData),
        }
    }
    Ok(())
}

fn parse_xml_keyfile(xml: &[u8]) -> Result<KeyElement, ParseXmlKeyFileError> {
    let mut walker = Walker::new(xml);
    if !walker.next_start() || walker.name != "KeyFile" {
        return Err(ParseXmlKeyFileError::EmptyKey);
    }
    let mut version = String::new();
    let mut key: Option<KeyElement> = None;
    while !walker.failed && walker.next_start() {
        match walker.name.as_str() {
            "Meta" => load_xml_meta(&mut walker, &mut version)?,
            "Key" => load_xml_key(&mut walker, &version, &mut key)?,
            _ => {}
        }
    }
    match key {
        Some(key) if !walker.failed => Ok(key),
        _ => Err(ParseXmlKeyFileError::EmptyKey),
    }
}

/// Errors that can occur when parsing an XML keyfile
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ParseXmlKeyFileError {
    /// No key data element was found in the XML keyfile
    #[error("The XML keyfile is missing a key data element")]
    EmptyKey,

    /// A tag in the XML keyfile contains text that cannot be decoded as UTF-8
    #[error(transparent)]
    Encoding(#[from] EncodingError),

    /// An error occurred while reading the XML keyfile
    #[error(transparent)]
    Xml(#[from] quick_xml::Error),

    /// Aegis: a version 2.0 key file whose `Hash` attribute is missing or does not match its
    /// key (KeePassXC: "Checksum mismatch! Key file may be corrupt.")
    #[error("The key file's check code does not match its key; the key file may be corrupt")]
    ChecksumMismatch,

    /// Aegis: a version 2.0 key file whose `Data` cannot be read as a key (empty, not hex digits
    /// only, an XML error or an element inside it, or the version given after the key). KeePassXC:
    /// "Unexpected key file data! Key file may be corrupt."
    #[error("The key file's key data is malformed; the key file may be corrupt")]
    MalformedKeyData,
}

fn parse_keyfile(buffer: &[u8]) -> Result<KeyElement, DatabaseKeyError> {
    // try to parse the buffer as XML, if successful, use that data instead of full file
    // Aegis: a version 2.0 key file with a wrong check code is refused, as KeePassXC does
    // (upstream falls through to the formats below and hashes the file)
    match parse_xml_keyfile(buffer) {
        Ok(v) => return Ok(v),
        Err(ParseXmlKeyFileError::ChecksumMismatch) => return Err(DatabaseKeyError::KeyFileChecksum),
        Err(ParseXmlKeyFileError::MalformedKeyData) => return Err(DatabaseKeyError::KeyFileMalformed),
        Err(_) => {}
    }

    // legacy binary key format
    if buffer.len() == 32 {
        return Ok(Zeroizing::new(buffer.to_vec()));
    }

    // legacy hex key format
    if buffer.len() == 64 {
        if let Some(key_bytes) = decode_hex(buffer) {
            return Ok(key_bytes);
        }
    }

    // interpret as a "bare" keyfile and hash the entire file contents
    let mut hash = calculate_sha256(&[buffer]);
    let out = Zeroizing::new(hash.as_slice().to_vec());
    hash.zeroize();
    Ok(out)
}

/// A KeePass key, which might consist of a password and/or a keyfile
// Aegis: `Debug` is implemented by hand below so that the password and key file never end up in
// logs (upstream derived it and printed both in clear).
#[derive(Clone, Default, PartialEq, Zeroize, ZeroizeOnDrop)]
pub struct DatabaseKey {
    password: Option<String>,
    keyfile: Option<Vec<u8>>,
}

impl std::fmt::Debug for DatabaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DatabaseKey")
            .field("password", &self.password.as_ref().map(|_| "[redacted]"))
            .field("keyfile", &self.keyfile.as_ref().map(|_| "[redacted]"))
            .finish()
    }
}

impl DatabaseKey {
    /// Modify the database key to include a password
    pub fn with_password(mut self, password: &str) -> Self {
        self.password = Some(password.to_string());
        self
    }

    /// Modify the database key to include a keyfile
    ///
    /// The keyfile is only read as raw data but not parsed until the actual key elements are
    /// requested, so errors with keyfile parsing will only be raised at that point, not when
    /// calling this method.
    pub fn with_keyfile(mut self, keyfile: &mut dyn Read) -> Result<Self, std::io::Error> {
        let mut buf = crate::secure::read_to_end(keyfile)?;

        // the moved-out Vec is zeroized with the DatabaseKey; the emptied Zeroizing is harmless
        self.keyfile = Some(std::mem::take(&mut *buf));

        Ok(self)
    }

    /// Create a new, empty database key
    pub fn new() -> Self {
        Default::default()
    }

    pub(crate) fn get_key_elements(&self) -> Result<KeyElements, DatabaseKeyError> {
        let mut out = Vec::new();

        if let Some(p) = &self.password {
            let mut hash = calculate_sha256(&[p.as_bytes()]);
            out.push(Zeroizing::new(hash.to_vec()));
            hash.zeroize();
        }

        if let Some(ref f) = self.keyfile {
            out.push(parse_keyfile(f)?);
        }

        if out.is_empty() {
            return Err(DatabaseKeyError::EmptyKey);
        }

        Ok(out)
    }

    /// Returns true if the database key is not associated with any key component.
    pub fn is_empty(&self) -> bool {
        self.password.is_none() && self.keyfile.is_none()
    }
}

/// Aegis: size of the KDF output of a KDBX 4 file (the "transformed key").
pub const DERIVED_KEY_LEN: usize = 32;

/// Aegis: the output of the key derivation function of one KDBX 4 file (the "transformed key":
/// the KDF of the file's header, with its parameters and seed, applied to the composite key), with
/// the KDF parameters and seed it was computed with.
///
/// The file's encryption and HMAC keys are derived from it and the file's master seed, so it opens
/// every file whose header has the same KDF parameters and seed and that was written with the same
/// composite key; a file with another KDF seed needs another derived key. It is neither the
/// composite key nor the password nor the key file, and none of them can be computed from it
/// (the KDF is one-way; AES-KDF ends with SHA-256).
///
/// Got from [Database::parse_keeping_derived_key] / [Database::save_keeping_derived_key], used by
/// [Database::parse_with_derived_key] / [Database::save_with_derived_key]. The key is zeroized on
/// drop; `Debug` does not show it. Not `Clone`: a copy is made only on request, by the caller.
///
/// [Database::parse_keeping_derived_key]: crate::Database::parse_keeping_derived_key
/// [Database::save_keeping_derived_key]: crate::Database::save_keeping_derived_key
/// [Database::parse_with_derived_key]: crate::Database::parse_with_derived_key
/// [Database::save_with_derived_key]: crate::Database::save_with_derived_key
pub struct DerivedKey {
    /// on the heap (exactly [DERIVED_KEY_LEN] bytes, never reallocated), so that moving the value
    /// out of the scrubbed frames of the open/save moves a pointer, not a copy of the key
    pub(crate) transformed: Zeroizing<Vec<u8>>,
    /// the KDF seed (salt) of the header; public, not secret
    pub(crate) kdf_seed: Vec<u8>,
    pub(crate) kdf_config: crate::config::KdfConfig,
}

impl DerivedKey {
    pub(crate) fn new(transformed: &[u8], kdf_seed: Vec<u8>, kdf_config: crate::config::KdfConfig) -> Self {
        let mut key = Zeroizing::new(vec![0u8; DERIVED_KEY_LEN]);
        key.copy_from_slice(transformed);
        DerivedKey {
            transformed: key,
            kdf_seed,
            kdf_config,
        }
    }

    /// The transformed key (always [DERIVED_KEY_LEN] bytes).
    pub fn transformed_key(&self) -> &[u8] {
        &self.transformed[..]
    }

    /// The KDF seed of the header the key belongs to (public, read from the file).
    pub fn kdf_seed(&self) -> &[u8] {
        &self.kdf_seed
    }

    /// The KDF parameters the key was computed with.
    pub fn kdf_config(&self) -> &crate::config::KdfConfig {
        &self.kdf_config
    }
}

impl std::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedKey")
            .field("transformed", &"[redacted]")
            .field("kdf_config", &self.kdf_config)
            .finish_non_exhaustive()
    }
}

/// Errors that can occur when working with database keys
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DatabaseKeyError {
    /// The database key contains no components, i.e. no password or keyfile
    #[error("The key contains no components")]
    EmptyKey,

    /// The database key is incorrect
    #[error("Incorrect key")]
    IncorrectKey,

    /// An I/O error occurred while reading the keyfile
    #[error("I/O error reading keyfile: {0}")]
    Io(#[from] std::io::Error),

    /// An error occurred while parsing the XML keyfile
    #[error("XML error reading keyfile: {0}")]
    Xml(#[from] quick_xml::Error),

    /// An error occurred while parsing the non-XML keyfile
    #[error("Invalid keyfile format")]
    InvalidKeyFile,

    /// Aegis: the key file is a version 2.0 XML key file whose check code (`Hash` attribute) is
    /// missing or does not match its key. KeePassXC refuses such a file as corrupt.
    #[error("The key file's check code does not match its key; the key file may be corrupt")]
    KeyFileChecksum,

    /// Aegis: the key file is a version 2.0 XML key file whose key data is malformed (empty, not
    /// hex digits only, cut by an XML error, ...). KeePassXC refuses such a file as corrupt too.
    #[error("The key file's key data is malformed; the key file may be corrupt")]
    KeyFileMalformed,
}

#[cfg(test)]
mod key_tests {

    use super::{DatabaseKey, DatabaseKeyError};

    #[test]
    fn test_key() -> Result<(), DatabaseKeyError> {
        let ke = DatabaseKey::new().with_password("asdf").get_key_elements()?;
        assert_eq!(ke.len(), 1);

        let ke = DatabaseKey::new()
            .with_keyfile(&mut "bare-key-file".as_bytes())?
            .get_key_elements()?;
        assert_eq!(ke.len(), 1);

        let ke = DatabaseKey::new()
            .with_keyfile(&mut "0123456789ABCDEF0123456789ABCDEF".as_bytes())?
            .get_key_elements()?;
        assert_eq!(ke.len(), 1);

        let ke = DatabaseKey::new()
            .with_password("asdf")
            .with_keyfile(&mut "bare-key-file".as_bytes())?
            .get_key_elements()?;
        assert_eq!(ke.len(), 2);

        // Aegis: an XML key file with no version is refused (KeePassXC: "Unexpected key file data")
        let result = DatabaseKey::new()
            .with_keyfile(
                &mut "<KeyFile><Key><Data>0!23456789ABCDEF0123456789ABCDEF</Data></Key></KeyFile>".as_bytes(),
            )?
            .get_key_elements();
        assert!(matches!(result, Err(DatabaseKeyError::KeyFileMalformed)));

        let ke = DatabaseKey::new()
            .with_keyfile(
                &mut "<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=</Data></Key></KeyFile>"
                    .as_bytes(),
            )?
            .get_key_elements()?;
        assert_eq!(ke.len(), 1);

        let xml_keyfile_v2 = r###"
            <?xml version="1.0" encoding="utf-8"?>
            <KeyFile>
                <Meta>
                    <Version>2.0</Version>
                </Meta>
                <Key>
                    <Data Hash="A65F0C2D">
                        36057B1C 35037FD9 62257893 C0A22403
                        EE3F8FBB 504D9981 08B821CB 00D28F89
                    </Data>
                </Key>
            </KeyFile>
        "###;
        let ke = DatabaseKey::new()
            .with_keyfile(&mut xml_keyfile_v2.trim().as_bytes())?
            .get_key_elements()?;
        assert_eq!(ke.len(), 1);

        // other XML files will just be hashed as a "bare" keyfile
        let ke = DatabaseKey::new()
            .with_keyfile(&mut "<Not><A><KeyFile></KeyFile></A></Not>".as_bytes())?
            .get_key_elements()?;

        assert_eq!(ke.len(), 1);

        assert!(DatabaseKey {
            password: None,
            keyfile: None,
        }
        .get_key_elements()
        .is_err());

        Ok(())
    }

    /// Aegis: the check code of a v2 key file, as KeePassXC 2.8.0 reads it (every row of this
    /// table was tried with `keepassxc-cli ls -k <file>`: `true` = opens, `false` = refused).
    #[test]
    fn xml_v2_check_code_is_verified_like_keepassxc() {
        let data = "36057B1C 35037FD9 62257893 C0A22403\n EE3F8FBB 504D9981 08B821CB 00D28F89";
        let file = |version: &str, attributes: &str, data: &str| {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile><Meta><Version>{version}</Version></Meta>\
                 <Key><Data{attributes}>\n  {data}\n</Data></Key></KeyFile>"
            )
        };
        let hash = |value: &str| format!(" Hash=\"{value}\"");
        let good = hash("A65F0C2D");
        let key = |text: &str| DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
        let expected = key(&file("2.0", &good, data)).get_key_elements().unwrap();
        assert_eq!(expected.first().map(|e| e.len()), Some(32));

        let cases: Vec<(&str, String, bool)> = vec![
            ("valid", file("2.0", &good, data), true),
            ("lower case code", file("2.0", &hash("a65f0c2d"), data), true),
            ("spaces around the code", file("2.0", &hash(" A65F0C2D "), data), true),
            ("spaces inside the code", file("2.0", &hash("A6 5F 0C 2D"), data), true),
            ("stray letters in the code", file("2.0", &hash("ZA65F0C2DZ"), data), true),
            ("code too long", file("2.0", &hash("A65F0C2D00"), data), false),
            ("odd number of digits", file("2.0", &hash("A65F0C2"), data), false),
            ("0x prefix", file("2.0", &hash("0xA65F0C2D"), data), false),
            ("wrong code", file("2.0", &hash("00000000"), data), false),
            ("empty code", file("2.0", &hash(""), data), false),
            ("no code", file("2.0", "", data), false),
            ("attribute name in lower case", file("2.0", " hash=\"A65F0C2D\"", data), false),
            ("lower case key", file("2.0", &good, &data.to_lowercase()), true),
            ("tabs between the groups", file("2.0", &good, &data.replace(' ', "\t")), true),
            ("non-breaking spaces", file("2.0", &good, &data.replace(' ', "\u{a0}")), true),
            ("CRLF", file("2.0", &good, &data.replace('\n', "\r\n")), true),
            ("no white space", file("2.0", &good, &data.replace([' ', '\n'], "")), true),
            ("odd number of key digits", file("2.0", &good, &data[..data.len() - 1]), false),
            ("16-byte key with the 32-byte key's code", file("2.0", &good, &data[..35]), false),
        ];
        for (label, text, opens) in cases {
            let result = key(&text).get_key_elements();
            if opens {
                let elements = result.unwrap_or_else(|e| panic!("{}: {}", label, e));
                assert_eq!(elements, expected, "{}", label);
            } else {
                assert!(matches!(result, Err(DatabaseKeyError::KeyFileChecksum)), "{}: {:?}", label, result);
            }
        }

        // version 1.0 has no check code; an empty or unknown version is refused (step 1.13)
        let v1 = file("1.0", "", "NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=");
        assert!(key(&v1).get_key_elements().is_ok(), "{}", v1);
        for version in ["", "2.00", "1"] {
            let text = file(version, "", "NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=");
            assert!(matches!(key(&text).get_key_elements(), Err(DatabaseKeyError::KeyFileMalformed)), "{}", text);
        }
    }

    /// Aegis (step 1.13, decision D57): the version, the structure and the end of an XML key file
    /// are read like KeePassXC 2.8.0 (`FileKey::loadXml`, a walk with `readNextStartElement`).
    /// Every row was tried with `keepassxc-cli ls -k <file>` on a database made with the valid key
    /// file (`Refused` = a corrupt key file, `Same` = it opens, `Hashed` = another key, the hash of
    /// the whole file); `aegis-core` repeats them (125 rows) and also opens databases made by
    /// Aegis in KeePassXC.
    #[test]
    fn xml_key_file_version_and_structure_are_read_like_keepassxc() {
        #[derive(Debug, PartialEq)]
        enum Outcome {
            Refused,
            Same,
            Hashed,
        }
        const B64: &str = "NgV7HDUDf9liJXiTwKIkA+4/j7tQTZmBCLghywDSj4k=";
        const HEX: &str = "36057B1C 35037FD9 62257893 C0A22403 EE3F8FBB 504D9981 08B821CB 00D28F89";
        let v2 = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile><Meta><Version>2.0</Version></Meta><Key>\n\
             <Data Hash=\"A65F0C2D\">{HEX}</Data></Key></KeyFile>"
        );
        let v1 = format!("<KeyFile><Meta><Version>1.0</Version></Meta><Key><Data>{B64}</Data></Key></KeyFile>");
        let key = |text: &str| DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
        let expected = key(&v2).get_key_elements().unwrap();
        let cases: Vec<(&str, String, Outcome)> = vec![
            ("version 1.0, base64", v1.clone(), Outcome::Same),
            ("version 2.00", v2.replace("2.0", "2.00"), Outcome::Refused),
            ("version 2.1", v2.replace("2.0", "2.1"), Outcome::Refused),
            ("version 1.1", v1.replace("1.0", "1.1"), Outcome::Refused),
            ("version empty", v1.replace("1.0", ""), Outcome::Refused),
            ("version with spaces", v1.replace("1.0", " 1.0"), Outcome::Refused),
            ("no Meta", v1.replace("<Meta><Version>1.0</Version></Meta>", ""), Outcome::Refused),
            ("Meta without version", v2.replace("<Version>2.0</Version>", ""), Outcome::Refused),
            ("version outside Meta", v1.replace("<Meta><Version>1.0</Version></Meta>", "<Version>1.0</Version>"), Outcome::Hashed),
            ("a wrong version after the key", v1.replace("</KeyFile>", "<Meta><Version>9</Version></Meta></KeyFile>"), Outcome::Refused),
            ("version only, unknown", "<KeyFile><Meta><Version>3.0</Version></Meta></KeyFile>".to_owned(), Outcome::Refused),
            ("no key", "<KeyFile><Meta><Version>1.0</Version></Meta></KeyFile>".to_owned(), Outcome::Hashed),
            ("unknown element before the key", v1.replace("<Key>", "<Other/><Key>"), Outcome::Hashed),
            ("v1 not base64", v1.replace(B64, "hello world"), Outcome::Refused),
            ("v1 base64 without padding", v1.replace(B64, B64.trim_end_matches('=')), Outcome::Refused),
            ("v1 base64 with white space", v1.replace(B64, &format!(" {}\n{}\t", &B64[..20], &B64[20..])), Outcome::Same),
            ("v1 empty data", v1.replace(B64, ""), Outcome::Hashed),
            ("v1 data with an element inside", v1.replace(&B64[..20], &format!("{}<b/>", &B64[..20])), Outcome::Hashed),
            ("cut after </Data>", v2[..v2.find("</Data>").unwrap() + 7].to_owned(), Outcome::Hashed),
            ("cut after </Key>", v1[..v1.find("</Key>").unwrap() + 6].to_owned(), Outcome::Hashed),
            ("leading space before the declaration", format!(" {v2}"), Outcome::Hashed),
            ("leading space, no declaration", format!("  {}", v1), Outcome::Same),
            ("a byte order mark", format!("\u{feff}{v2}"), Outcome::Same),
            ("declaration version 1.1", v2.replace("version=\"1.0\"", "version=\"1.1\""), Outcome::Hashed),
            ("declared UTF-16", v2.replace("UTF-8", "UTF-16"), Outcome::Hashed),
            ("trailing text", format!("{v2}junk"), Outcome::Same),
            ("trailing end tag", format!("{v2}</Foo>"), Outcome::Same),
            ("trailing element", format!("{v1}<Other/>"), Outcome::Same),
        ];
        for (label, text, wanted) in cases {
            let outcome = match key(&text).get_key_elements() {
                Err(DatabaseKeyError::KeyFileChecksum | DatabaseKeyError::KeyFileMalformed) => Outcome::Refused,
                Ok(elements) if elements == expected => Outcome::Same,
                Ok(elements) => {
                    assert_eq!(elements.first().map(|e| e.len()), Some(32), "{}", label);
                    Outcome::Hashed
                }
                Err(other) => panic!("{}: {:?}", label, other),
            };
            assert_eq!(outcome, wanted, "{}", label);
        }

        // a version 1.0 key is the first 32 bytes of the decoded data, padded with zeros
        let short = key(&v1.replace(B64, "aGVsbG8=")).get_key_elements().unwrap();
        let mut padded = b"hello".to_vec();
        padded.resize(32, 0);
        assert_eq!(short.first().map(|e| e.to_vec()), Some(padded));
    }

    /// Aegis: a version 2.0 key file whose `Data` is malformed is refused, as KeePassXC 2.8.0
    /// (`FileKey::loadXml`) refuses it ("Unexpected key file data" / "Checksum mismatch"); an XML
    /// error anywhere else makes it hash the whole file. Every row was tried with
    /// `keepassxc-cli ls -k <file>` on a database made with the valid key file (`Refused` = the
    /// command reports a corrupt key file, `Same` = it opens, `Hashed` = it derives another key).
    #[test]
    fn xml_v2_malformed_key_data_is_refused_like_keepassxc() {
        #[derive(Debug, PartialEq)]
        enum Outcome {
            Refused,
            Same,
            Hashed,
        }
        const HEX: &str = "36057B1C 35037FD9 62257893 C0A22403 EE3F8FBB 504D9981 08B821CB 00D28F89";
        let valid = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile><Meta><Version>2.0</Version></Meta><Key>\
             <Data Hash=\"A65F0C2D\">{HEX}</Data></Key></KeyFile>"
        );
        let key = |text: &str| DatabaseKey::new().with_keyfile(&mut text.as_bytes()).unwrap();
        let expected = key(&valid).get_key_elements().unwrap();
        let change = |from: &str, to: &str| valid.replace(from, to);
        let cases: Vec<(&str, String, Outcome)> = vec![
            ("not hex", change("36057B1C", "not hex"), Outcome::Refused),
            ("a stray letter", change("36057B1C", "36057B1CZ"), Outcome::Refused),
            ("empty data", change(HEX, ""), Outcome::Refused),
            ("white space only", change(HEX, " \n "), Outcome::Refused),
            ("self-closing data", change(&format!(">{HEX}</Data>"), "/>"), Outcome::Refused),
            ("unescaped ampersand", change("36057B1C", "3605&7B1C"), Outcome::Refused),
            ("unknown entity", change("36057B1C", "3605&foo;7B1C"), Outcome::Refused),
            ("element inside data", change("36057B1C", "3605<b/>7B1C"), Outcome::Refused),
            ("cut inside the key", change(&format!("{HEX}</Data></Key></KeyFile>"), "36057B1C"), Outcome::Refused),
            ("a second data that is not hex", change("</Data>", "</Data><Data>zz</Data>"), Outcome::Refused),
            (
                "version given after the key",
                change("<Meta><Version>2.0</Version></Meta>", "")
                    .replace("</Key>", "</Key><Meta><Version>2.0</Version></Meta>"),
                Outcome::Refused,
            ),
            ("character reference", change("36057B1C", "3605&#55;B1C"), Outcome::Same),
            ("character reference to a space", change("36057B1C", "36057B1C&#32;"), Outcome::Same),
            ("CDATA", change("36057B1C 35037FD9", "<![CDATA[36057B1C 35037FD9]]>"), Outcome::Same),
            (
                "the same data twice",
                change("</Data>", &format!("</Data><Data Hash=\"A65F0C2D\">{HEX}</Data>")),
                Outcome::Same,
            ),
            ("attribute without quotes", change("\"A65F0C2D\"", "A65F0C2D"), Outcome::Hashed),
            ("end tag that does not match", change("</Key>", "</Keyy>"), Outcome::Hashed),
            ("cut in the data tag", change(&format!(" Hash=\"A65F0C2D\">{HEX}</Data></Key></KeyFile>"), " Ha"), Outcome::Hashed),
        ];
        for (label, text, wanted) in cases {
            let outcome = match key(&text).get_key_elements() {
                Err(DatabaseKeyError::KeyFileChecksum | DatabaseKeyError::KeyFileMalformed) => Outcome::Refused,
                Ok(elements) if elements == expected => Outcome::Same,
                Ok(elements) => {
                    assert_eq!(elements.first().map(|e| e.len()), Some(32), "{}", label);
                    Outcome::Hashed
                }
                Err(other) => panic!("{}: {:?}", label, other),
            };
            assert_eq!(outcome, wanted, "{}", label);
        }
    }
}
