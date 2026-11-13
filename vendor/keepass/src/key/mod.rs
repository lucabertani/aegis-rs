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

fn parse_xml_keyfile(xml: &[u8]) -> Result<KeyElement, ParseXmlKeyFileError> {
    let mut tag_stack = Vec::new();

    let mut key_version: Option<String> = None;
    let mut key_value: Option<Zeroizing<String>> = None;
    // Aegis: the `Hash` attribute of `KeyFile/Key/Data` (the check code of a v2 key file)
    let mut key_hash: Option<String> = None;
    // Aegis: the text of the `Data` element being read, in a key file that declared version 2.0
    // (`Some` only inside it), and the key of the last such element once it was checked.
    let mut v2_text: Option<Zeroizing<String>> = None;
    let mut v2_key: Option<KeyElement> = None;

    // Aegis: borrowed events (`read_event`) instead of `read_event_into`, so the key file is not
    // copied into a scratch buffer that is freed without being cleared.
    let mut reader = Reader::from_reader(xml);
    let mut xml_version = XmlVersion::Implicit1_0;

    loop {
        // Aegis: KeePassXC (a `QXmlStreamReader` error while it reads the text of a version 2.0
        // `Data` element leaves it with an empty or partial key) refuses the file as corrupt; an
        // error anywhere else makes it hash the whole file, as before.
        let event = match reader.read_event() {
            Ok(event) => event,
            Err(_) if v2_text.is_some() => return Err(ParseXmlKeyFileError::MalformedKeyData),
            Err(err) => return Err(err.into()),
        };
        match event {
            Event::Eof if v2_text.is_some() => return Err(ParseXmlKeyFileError::MalformedKeyData),
            Event::Eof => break,

            Event::Decl(e) => {
                xml_version = e.xml_version()?;
            }

            Event::Start(e) => {
                if v2_text.is_some() {
                    // an element inside `Data`: KeePassXC cannot read the key text
                    return Err(ParseXmlKeyFileError::MalformedKeyData);
                }
                tag_stack.push(e.name().as_ref().to_string());

                if tag_stack == ["KeyFile", "Key", "Data"] {
                    // Aegis: KeePassXC reads the attribute `Hash` (exact name) of the `Data`
                    // element; a missing attribute is an empty check code.
                    if key_version.as_deref() == Some("2.0") {
                        v2_text = Some(Zeroizing::new(String::new()));
                    }
                    key_hash = Some(String::new());
                    // Aegis: an attribute that is not well formed is an XML error (KeePassXC then
                    // hashes the whole file); upstream skipped it
                    for attribute in e.attributes() {
                        let attribute = attribute.map_err(quick_xml::Error::from)?;
                        if attribute.key.as_ref() == "Hash" {
                            key_hash = Some(attribute.normalized_value(xml_version)?.into_owned());
                        }
                    }
                }
            }

            Event::Empty(_) if v2_text.is_some() => return Err(ParseXmlKeyFileError::MalformedKeyData),

            // Aegis: `<Data/>` of a version 2.0 key file has no key: KeePassXC refuses it.
            Event::Empty(e) if v2_text.is_none() && tag_stack == ["KeyFile", "Key"] && e.name().as_ref() == "Data" => {
                if key_version.as_deref() == Some("2.0") {
                    return Err(ParseXmlKeyFileError::MalformedKeyData);
                }
            }

            Event::End(_) => {
                if tag_stack == ["KeyFile", "Key", "Data"] {
                    if let Some(text) = v2_text.take() {
                        v2_key = Some(check_v2_key(&text, key_hash.as_deref())?);
                    }
                }
                tag_stack.pop();
            }

            // Aegis: inside the `Data` of a version 2.0 key file the text is collected whole
            // (the reader splits it at every entity reference and CDATA section, as
            // `QXmlStreamReader::readElementText` joins them), then checked at the end tag.
            Event::CData(e) if v2_text.is_some() => {
                if let Some(text) = v2_text.as_mut() {
                    let chunk = e.xml_content(xml_version);
                    text.push_str(&chunk);
                }
            }

            Event::GeneralRef(e) if v2_text.is_some() => {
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
                match (v2_text.as_mut(), resolved) {
                    (Some(text), Some(c)) => text.push(c),
                    _ => return Err(ParseXmlKeyFileError::MalformedKeyData),
                }
            }

            Event::Text(e) => {
                let s = Zeroizing::new(e.xml_content(xml_version).into_owned());

                if let Some(text) = v2_text.as_mut() {
                    text.push_str(&s);
                }

                if tag_stack == ["KeyFile", "Meta", "Version"] {
                    key_version = Some(s.to_string());
                    continue;
                }

                if tag_stack == ["KeyFile", "Key", "Data"] {
                    key_value = Some(s);
                    continue;
                }
            }

            _ => (),
        }
    }

    // Aegis: a version 2.0 key file whose `Data` was checked above
    if let Some(key) = v2_key {
        return Ok(key);
    }

    let key_value = key_value.ok_or(ParseXmlKeyFileError::EmptyKey)?;

    // Aegis: the version came after the key: KeePassXC reads the key without knowing its format
    // and refuses the file ("Unexpected key file data").
    if key_version.as_deref() == Some("2.0") {
        return Err(ParseXmlKeyFileError::MalformedKeyData);
    }

    let key_bytes: KeyElement = Zeroizing::new(key_value.as_bytes().to_vec());

    // Check if the key is base64-encoded. If yes, return decoded bytes
    let mut decoded = Zeroizing::new(Vec::with_capacity(key_bytes.len().div_ceil(4) * 3));
    if base64_engine::STANDARD.decode_vec(&*key_bytes, &mut decoded).is_ok() {
        Ok(decoded)
    } else {
        Ok(key_bytes)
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

        let ke = DatabaseKey::new()
            .with_keyfile(
                &mut "<KeyFile><Key><Data>0!23456789ABCDEF0123456789ABCDEF</Data></Key></KeyFile>".as_bytes(),
            )?
            .get_key_elements()?;
        assert_eq!(ke.len(), 1);

        let ke = DatabaseKey::new()
            .with_keyfile(
                &mut "<KeyFile><Key><Data>NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw=</Data></Key></KeyFile>"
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

        // key files that are not version 2.0 have no check code: they are not affected
        for text in [
            file("1.0", "", "NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw="),
            file("", "", "NXyYiJMHg3ls+eBmjbAjWec9lcOToJiofbhNiFMTJMw="),
        ] {
            assert!(key(&text).get_key_elements().is_ok(), "{}", text);
        }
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
