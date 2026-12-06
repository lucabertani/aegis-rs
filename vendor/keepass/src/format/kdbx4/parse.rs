//! Parse the kdbx4 format

use std::convert::{TryFrom, TryInto};

use hybrid_array::{typenum::U32, Array as GenericArray};
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::{
    config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    crypt::{self, ciphers::Cipher},
    db::{Database, DatabaseFormatError, DatabaseOpenError, UnknownHeaderFields, Value},
    format::{
        hmac_block_stream,
        kdbx4::{
            KDBX4OuterHeader, HEADER_COMMENT, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END, HEADER_KDF_PARAMS,
            HEADER_MASTER_SEED, HEADER_OUTER_ENCRYPTION_ID, HEADER_PUBLIC_CUSTOM_DATA,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
        DatabaseVersion,
    },
    key::{DatabaseKey, DatabaseKeyError, DerivedKey, DERIVED_KEY_LEN},
};

use super::KDBX4InnerHeader;

/// Open, decrypt and parse a KeePass database from a source and key elements
pub(crate) fn parse_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<Database, DatabaseOpenError> {
    // Aegis: the derived key is dropped (zeroized) here
    parse_kdbx4_with(data, OpenKey::Composite(db_key)).map(|(db, _)| db)
}

/// Aegis: what opens a KDBX 4 file: the password/key file, or the KDF output of that very file
/// (see [DerivedKey]), which skips the key derivation.
pub(crate) enum OpenKey<'a> {
    Composite(&'a DatabaseKey),
    Transformed(&'a [u8]),
}

/// Aegis: [parse_kdbx4] with either kind of key; also returns the file's derived key.
pub(crate) fn parse_kdbx4_with(data: &[u8], key: OpenKey<'_>) -> Result<(Database, DerivedKey), DatabaseOpenError> {
    let DecryptedKdbx4 {
        config,
        header_attachments,
        mut inner_decryptor,
        xml,
        unknown_header_fields,
        derived_key,
    } = decrypt_kdbx4_with(data, key)?;

    let mut db = crate::format::xml_db::parse_xml(&xml, header_attachments, &mut *inner_decryptor)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::Xml(e))))?;

    db.config = config;
    db.unknown_header_fields = unknown_header_fields;

    Ok((db, derived_key))
}

/// Aegis: what [decrypt_kdbx4] returns (upstream: a tuple without the unknown header fields).
pub(crate) struct DecryptedKdbx4 {
    pub(crate) config: DatabaseConfig,
    pub(crate) header_attachments: Vec<Value<Vec<u8>>>,
    pub(crate) inner_decryptor: Box<dyn Cipher>,
    /// the decrypted, decompressed XML document; zeroized on drop
    pub(crate) xml: Zeroizing<Vec<u8>>,
    pub(crate) unknown_header_fields: UnknownHeaderFields,
    /// the transformed key that opened the file, with the file's KDF parameters and seed
    pub(crate) derived_key: DerivedKey,
}

/// Open and decrypt a KeePass KDBX4 database from a source and key elements
///
/// Aegis: every intermediate holding key material or plaintext is zeroized on drop.
pub(crate) fn decrypt_kdbx4(data: &[u8], db_key: &DatabaseKey) -> Result<DecryptedKdbx4, DatabaseOpenError> {
    decrypt_kdbx4_with(data, OpenKey::Composite(db_key))
}

/// Aegis: [decrypt_kdbx4] with the composite key or the file's transformed key (upstream: only
/// the composite key).
pub(crate) fn decrypt_kdbx4_with(data: &[u8], key: OpenKey<'_>) -> Result<DecryptedKdbx4, DatabaseOpenError> {
    let version = DatabaseVersion::parse(data)?;

    // parse header
    let (outer_header, inner_header_start) = parse_outer_header(data)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::OuterHeader(e))))?;

    // split file into segments:
    //      header_data         - The outer header data
    //      header_sha256       - A Sha256 hash of header_data (for verification of header integrity)
    //      header_hmac         - A HMAC of the header_data (for verification of the key_elements)
    //      hmac_block_stream   - A HMAC-verified block stream of encrypted and compressed blocks
    #[allow(clippy::indexing_slicing)] // inner_header_start is provided by parse_outer_header
    let header_data = &data[0..inner_header_start];

    let header_sha256 = data
        .get(inner_header_start..(inner_header_start + 32))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let header_hmac = data
        .get((inner_header_start + 32)..(inner_header_start + 64))
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    let hmac_block_stream = data
        .get((inner_header_start + 64)..)
        .ok_or(DatabaseOpenError::UnexpectedEof)?;

    // verify header
    if header_sha256 != crypt::calculate_sha256(&[header_data]).as_slice() {
        return Err(DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(
            Kdbx4OpenError::HeaderHashMismatch,
        )));
    }

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let transformed_key = match key {
        OpenKey::Composite(db_key) => {
            let key_elements = db_key.get_key_elements()?;
            let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
            let composite_key = Zeroizing::new(crypt::calculate_sha256(&key_elements));
            Zeroizing::new(
                outer_header
                    .kdf_config
                    .get_kdf_seeded(&outer_header.kdf_seed)
                    .transform_key(&composite_key)?,
            )
        }
        // Aegis: the caller has the KDF output already; a key of another length cannot be this
        // file's, and is refused like a wrong password (checked here, after the header hash, as a
        // wrong password is)
        OpenKey::Transformed(bytes) => {
            if bytes.len() != DERIVED_KEY_LEN {
                return Err(DatabaseKeyError::IncorrectKey.into());
            }
            let mut transformed = Zeroizing::new(GenericArray::<u8, U32>::default());
            transformed.copy_from_slice(bytes);
            transformed
        }
    };
    let master_key = Zeroizing::new(crypt::calculate_sha256(&[
        outer_header.master_seed.as_ref(),
        &transformed_key,
    ]));

    // verify credentials
    let hmac_key = Zeroizing::new(crypt::calculate_sha512(&[
        &outer_header.master_seed,
        &transformed_key,
        &hmac_block_stream::HMAC_KEY_END,
    ]));
    let header_hmac_key = Zeroizing::new(hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key));

    #[allow(clippy::expect_used)] // HMAC block key is always correctly sized, so this can't fail
    if header_hmac
        != crypt::calculate_hmac(&[header_data], &header_hmac_key)
            .expect("HMAC block key always correctly sized")
            .as_slice()
    {
        return Err(DatabaseKeyError::IncorrectKey.into());
    }

    // Aegis: the transformed key that opened the file, handed to the caller with the KDF
    // parameters and seed it belongs to (dropped, zeroized, by callers that do not want it)
    let derived_key = DerivedKey::new(
        &transformed_key,
        outer_header.kdf_seed.clone(),
        outer_header.kdf_config.clone(),
    );

    // read encrypted payload from hmac-verified block stream
    let payload_encrypted = hmac_block_stream::read_hmac_block_stream(hmac_block_stream, &hmac_key)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::BlockStream(e))))?;

    // Decrypt and decompress encrypted payload
    let payload_compressed = outer_header
        .outer_cipher_config
        .get_cipher(&master_key, &outer_header.outer_iv)?
        .decrypt(&payload_encrypted)?;
    drop(payload_encrypted);

    let mut payload = outer_header
        .compression_config
        .get_compression()
        .decompress(&payload_compressed)?;
    drop(payload_compressed);

    // KDBX4 has inner header, too - parse it
    let (header_attachments, inner_header, body_start) = parse_inner_header(&payload)
        .map_err(|e| DatabaseOpenError::Format(DatabaseFormatError::Kdbx4(Kdbx4OpenError::InnerHeader(e))))?;

    // after inner header is one XML document. Aegis: moved down in place instead of copied
    // (`xml.to_vec()` upstream); the bytes left past the new length are zeroized with the buffer.
    if body_start > payload.len() {
        return Err(DatabaseOpenError::UnexpectedEof);
    }
    let xml_len = payload.len() - body_start;
    let xml = if body_start > 0 && payload.capacity() > xml_len.saturating_mul(2).max(64 * 1024) {
        // Aegis: the inner header attachments take most of the buffer: the XML is copied into a
        // buffer of its own and the large one is zeroized and freed before the database is built
        let xml = Zeroizing::new(payload.get(body_start..).ok_or(DatabaseOpenError::UnexpectedEof)?.to_vec());
        drop(payload);
        xml
    } else {
        payload.drain(..body_start);
        // Aegis: `get_xml` hands the buffer out of its `Zeroizing`: clear the stale bytes now
        payload.spare_capacity_mut().zeroize();
        payload
    };

    // initialize the inner decryptor
    let inner_decryptor = inner_header
        .inner_random_stream
        .get_cipher(&inner_header.inner_random_stream_key)?;

    let config = DatabaseConfig {
        version,
        outer_cipher_config: outer_header.outer_cipher_config,
        compression_config: outer_header.compression_config,
        inner_cipher_config: inner_header.inner_random_stream,
        kdf_config: outer_header.kdf_config,
        public_custom_data: outer_header.public_custom_data,
    };

    Ok(DecryptedKdbx4 {
        config,
        header_attachments,
        inner_decryptor,
        xml,
        unknown_header_fields: UnknownHeaderFields {
            outer: outer_header.unknown_fields,
            inner: inner_header.unknown_fields,
        },
        derived_key,
    })
}


fn parse_outer_header(data: &[u8]) -> Result<(KDBX4OuterHeader, usize), Kdbx4OuterHeaderError> {
    // skip over the version header
    let mut pos = DatabaseVersion::get_version_header_size();

    let mut outer_cipher: Option<OuterCipherConfig> = None;
    let mut compression_config: Option<CompressionConfig> = None;
    let mut master_seed: Option<Vec<u8>> = None;
    let mut outer_iv: Option<Vec<u8>> = None;
    let mut kdf_config: Option<KdfConfig> = None;
    let mut kdf_seed: Option<Vec<u8>> = None;
    let mut public_custom_data: Option<VariantDictionary> = None;
    let mut unknown_fields: Vec<(u8, Vec<u8>)> = Vec::new();

    // parse header
    loop {
        // parse header blocks.
        //
        // every block is a triplet of (3 + entry_length) bytes with this structure:
        //
        // (
        //   entry_type: u8,                        // a numeric entry type identifier
        //   entry_length: u32,                     // length of the entry buffer
        //   entry_buffer: [u8; entry_length]       // the entry buffer
        // )

        let entry_type = data.get(pos).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        // Aegis: offsets with checked arithmetic; a fixed-size field must have exactly its size
        // (`InvalidFieldLength`; upstream panicked on a shorter one and read the start of a longer one)
        let len_start = pos.checked_add(1).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let len_end = pos.checked_add(5).ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;
        let entry_length_bytes: [u8; 4] = data
            .get(len_start..len_end)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?
            .try_into()
            .map_err(|_| Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_length: usize = u32::from_le_bytes(entry_length_bytes) as usize;
        let buf_end = len_end
            .checked_add(entry_length)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        let entry_buffer = data
            .get(len_end..buf_end)
            .ok_or(Kdbx4OuterHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match *entry_type {
            HEADER_END => {
                break;
            }

            // Aegis: the comment (never interpreted) and fields with an unknown id are kept and written
            // back on save (upstream: comment dropped, unknown id = error, file unopenable)
            HEADER_COMMENT => unknown_fields.push((*entry_type, entry_buffer.to_vec())),

            HEADER_OUTER_ENCRYPTION_ID => {
                outer_cipher = Some(OuterCipherConfig::try_from(entry_buffer)?);
            }

            HEADER_COMPRESSION_ID => {
                let bytes = <[u8; 4]>::try_from(entry_buffer).map_err(|_| {
                    Kdbx4OuterHeaderError::InvalidFieldLength {
                        entry_type: HEADER_COMPRESSION_ID,
                        expected: 4,
                        actual: entry_buffer.len(),
                    }
                })?;
                compression_config = Some(CompressionConfig::try_from(u32::from_le_bytes(bytes))?);
            }

            HEADER_MASTER_SEED => master_seed = Some(entry_buffer.to_vec()),

            HEADER_ENCRYPTION_IV => outer_iv = Some(entry_buffer.to_vec()),

            HEADER_KDF_PARAMS => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseKdfConfig)?;

                let (kconf, kseed) = vd.try_into()?;
                kdf_config = Some(kconf);
                kdf_seed = Some(kseed)
            }

            HEADER_PUBLIC_CUSTOM_DATA => {
                let vd =
                    VariantDictionary::parse(entry_buffer).map_err(Kdbx4OuterHeaderError::ParseCustomData)?;

                public_custom_data = Some(vd)
            }

            _ => unknown_fields.push((*entry_type, entry_buffer.to_vec())),
        };
    }

    // at this point, the header needs to be fully defined - unwrap options and return errors if
    // something is missing

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4OuterHeaderError> {
        v.ok_or(Kdbx4OuterHeaderError::Incomplete(err))
    }

    let outer_cipher_config = get_or_err(outer_cipher, "Outer Cipher ID")?;
    let compression_config = get_or_err(compression_config, "Compression ID")?;
    let master_seed = get_or_err(master_seed, "Master seed")?;
    let outer_iv = get_or_err(outer_iv, "Outer IV")?;
    let kdf_config = get_or_err(kdf_config, "Key Derivation Function Parameters")?;
    let kdf_seed = get_or_err(kdf_seed, "Key Derivation Function Seed")?;

    Ok((
        KDBX4OuterHeader {
            outer_cipher_config,
            compression_config,
            master_seed,
            outer_iv,
            kdf_config,
            kdf_seed,
            public_custom_data,
            unknown_fields,
        },
        pos,
    ))
}

/// Errors that can occur while parsing the KDBX4 outer header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OuterHeaderError {
    /// The file ended unexpectedly while parsing the outer header
    #[error("Unexpected end of file while parsing outer header")]
    UnexpectedEof,

    /// Errors related to the outer cipher configuration
    #[error(transparent)]
    OuterCipherConfig(#[from] crate::config::OuterCipherConfigError),

    /// Errors related to the compression configuration
    #[error(transparent)]
    CompressionConfig(#[from] crate::config::CompressionConfigError),

    /// Errors related to parsing the key derivation function configuration
    #[error("error parsing KDF config: {0}")]
    ParseKdfConfig(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to parsing the public custom data
    #[error("error parsing public custom data: {0}")]
    ParseCustomData(#[source] crate::format::variant_dictionary::VariantDictionaryError),

    /// Errors related to the key derivation function configuration
    #[error(transparent)]
    KdfConfig(#[from] crate::config::KdfConfigError),

    /// The outer header contains an entry with an unrecognized or invalid entry type identifier
    #[error("Invalid outer header entry: {0}")]
    InvalidEntry(u8),

    /// The outer header is missing a required field
    #[error("Outer header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// Aegis: an outer header field had an unexpected byte length
    #[error(
        "Invalid outer header field length for entry {entry_type}: expected {expected} bytes, got {actual}"
    )]
    InvalidFieldLength {
        /// The header entry type
        entry_type: u8,
        /// The expected byte length
        expected: usize,
        /// The actual byte length
        actual: usize,
    },
}

#[allow(clippy::type_complexity)]
fn parse_inner_header(
    data: &[u8],
) -> Result<(Vec<Value<Vec<u8>>>, KDBX4InnerHeader, usize), Kdbx4InnerHeaderError> {
    let mut pos = 0;

    let mut inner_random_stream = None;
    let mut inner_random_stream_key = None;
    let mut header_attachments = Vec::new();
    let mut unknown_fields = Vec::new();

    loop {
        let entry_type = *data.get(pos).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        // Aegis: as in the outer header (checked offsets, exact size of the stream id)
        let len_start = pos.checked_add(1).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;
        let len_end = pos.checked_add(5).ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_length_bytes: [u8; 4] = data
            .get(len_start..len_end)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?
            .try_into()
            .map_err(|_| Kdbx4InnerHeaderError::UnexpectedEof)?;
        let entry_length: usize = u32::from_le_bytes(entry_length_bytes) as usize;
        let buf_end = len_end
            .checked_add(entry_length)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        let entry_buffer = data
            .get(len_end..buf_end)
            .ok_or(Kdbx4InnerHeaderError::UnexpectedEof)?;

        pos = buf_end;

        match entry_type {
            INNER_HEADER_END => break,

            INNER_HEADER_RANDOM_STREAM_ID => {
                let bytes = <[u8; 4]>::try_from(entry_buffer).map_err(|_| {
                    Kdbx4InnerHeaderError::InvalidFieldLength {
                        entry_type: INNER_HEADER_RANDOM_STREAM_ID,
                        expected: 4,
                        actual: entry_buffer.len(),
                    }
                })?;
                inner_random_stream = Some(InnerCipherConfig::try_from(u32::from_le_bytes(bytes))?);
            }

            INNER_HEADER_RANDOM_STREAM_KEY => inner_random_stream_key = Some(Zeroizing::new(entry_buffer.to_vec())),

            #[allow(clippy::indexing_slicing)] // we check entry buffer length at the beginning of the block
            INNER_HEADER_BINARY_ATTACHMENTS => {
                if entry_buffer.is_empty() {
                    return Err(Kdbx4InnerHeaderError::UnexpectedEof);
                }

                let flags = entry_buffer[0];
                let data = entry_buffer[1..].to_vec();

                let protected = flags & 0x01 != 0;

                let data = if protected {
                    Value::protected(data)
                } else {
                    Value::unprotected(data)
                };

                header_attachments.push(data);
            }

            // Aegis: fields with an unknown id are kept (zeroized on drop, they come from the
            // encrypted payload) and written back on save (upstream: error, file unopenable)
            _ => unknown_fields.push((entry_type, Zeroizing::new(entry_buffer.to_vec()))),
        }
    }

    fn get_or_err<T>(v: Option<T>, err: &'static str) -> Result<T, Kdbx4InnerHeaderError> {
        v.ok_or(Kdbx4InnerHeaderError::Incomplete(err))
    }

    let inner_random_stream = get_or_err(inner_random_stream, "Inner random stream")?;
    let inner_random_stream_key = get_or_err(inner_random_stream_key, "Inner random stream key")?;

    let inner_header = KDBX4InnerHeader {
        inner_random_stream,
        inner_random_stream_key,
        unknown_fields,
    };

    Ok((header_attachments, inner_header, pos))
}

/// Errors that can occur while parsing the KDBX4 inner header
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4InnerHeaderError {
    /// Errors related to the inner cipher configuration
    #[error(transparent)]
    InnerCipherConfig(#[from] crate::config::InnerCipherConfigError),

    /// Encountered an invalid header entry
    #[error("Invalid inner header entry: {0}")]
    InvalidEntry(u8),

    /// The inner header is missing a required field
    #[error("Inner header incomplete - missing {0}")]
    Incomplete(&'static str),

    /// The file ended unexpectedly while parsing the inner header
    #[error("Unexpected end of file while parsing inner header")]
    UnexpectedEof,

    /// Aegis: an inner header field had an unexpected byte length
    #[error(
        "Invalid inner header field length for entry {entry_type}: expected {expected} bytes, got {actual}"
    )]
    InvalidFieldLength {
        /// The inner header entry type
        entry_type: u8,
        /// The expected byte length
        expected: usize,
        /// The actual byte length
        actual: usize,
    },
}

/// Errors that can occur while parsing a KDBX4 database
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Kdbx4OpenError {
    /// Errors related to XML parsing of the inner database
    #[error(transparent)]
    Xml(#[from] crate::format::xml_db::ParseXmlError),

    /// Errors related to parsing the outer header of the KDBX4 file
    #[error(transparent)]
    OuterHeader(#[from] Kdbx4OuterHeaderError),

    /// Errors related to parsing the inner header of the KDBX4 file
    #[error(transparent)]
    InnerHeader(#[from] Kdbx4InnerHeaderError),

    /// The SHA256 hash of the outer header did not match the expected value, indicating that the
    /// header may be corrupted or tampered with.
    #[error("Header hash mismatch - the header may be corrupted")]
    HeaderHashMismatch,

    /// Errors related to the HMAC-verified block stream of the KDBX4 file
    #[error(transparent)]
    BlockStream(#[from] hmac_block_stream::BlockStreamError),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncated_outer_header_compression_field_returns_error() {
        let mut data = Vec::new();
        // 12-byte KDBX 4.1 version header
        data.extend_from_slice(&[0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x01, 0x00, 0x04, 0x00]);
        // HEADER_COMPRESSION_ID with only 2 bytes instead of 4
        data.push(HEADER_COMPRESSION_ID);
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&[0x01, 0x00]);
        let res = parse_outer_header(&data);
        assert!(matches!(
            res,
            Err(Kdbx4OuterHeaderError::InvalidFieldLength {
                entry_type: HEADER_COMPRESSION_ID,
                expected: 4,
                actual: 2,
            })
        ));
    }

    #[test]
    fn truncated_inner_header_random_stream_id_returns_error() {
        let mut data = Vec::new();
        // INNER_HEADER_RANDOM_STREAM_ID with only 1 byte instead of 4
        data.push(INNER_HEADER_RANDOM_STREAM_ID);
        data.extend_from_slice(&1u32.to_le_bytes());
        data.push(0x03);
        let res = parse_inner_header(&data);
        assert!(matches!(
            res,
            Err(Kdbx4InnerHeaderError::InvalidFieldLength {
                entry_type: INNER_HEADER_RANDOM_STREAM_ID,
                expected: 4,
                actual: 1,
            })
        ));
    }
}
