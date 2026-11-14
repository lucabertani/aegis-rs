use std::io::Write;

use byteorder::{LittleEndian, WriteBytesExt};
use hybrid_array::{typenum::U32, Array as GenericArray};
use zeroize::Zeroizing;

use crate::{
    crypt,
    db::{Database, DatabaseSaveError, Value},
    format::{
        hmac_block_stream,
        io::WriteLengthTaggedExt,
        kdbx4::{
            KDBX4InnerHeader, KDBX4OuterHeader, HEADER_COMPRESSION_ID, HEADER_ENCRYPTION_IV, HEADER_END,
            HEADER_KDF_PARAMS, HEADER_MASTER_SEED, HEADER_MASTER_SEED_SIZE, HEADER_OUTER_ENCRYPTION_ID,
            INNER_HEADER_BINARY_ATTACHMENTS, INNER_HEADER_END, INNER_HEADER_RANDOM_STREAM_ID,
            INNER_HEADER_RANDOM_STREAM_KEY,
        },
        variant_dictionary::VariantDictionary,
    },
    key::{DatabaseKey, DerivedKey},
    secure::SecretWriter,
};

use super::HEADER_PUBLIC_CUSTOM_DATA;

/// Dump a KeePass database using the key elements
///
/// Aegis: always writes KDBX 4.1 (see [Database::save_version]); every intermediate holding key
/// material or plaintext is zeroized on drop; header fields with unknown ids read from the file
/// are written back.
pub fn dump_kdbx4(
    db: &Database,
    db_key: &DatabaseKey,
    writer: &mut dyn Write,
) -> Result<(), DatabaseSaveError> {
    // Aegis: the derived key is dropped (zeroized) here
    dump_kdbx4_with(db, SaveKey::Composite(db_key), writer).map(|_| ())
}

/// Aegis: what a KDBX 4 file is written with. `Composite`: the password/key file; a new KDF seed
/// is drawn and the KDF runs (as upstream). `Derived`: the KDF output of an existing file (see
/// [DerivedKey]); its KDF seed is written again and the KDF does not run. Everything else (master
/// seed, IV, inner stream key) is drawn anew in both cases.
pub(crate) enum SaveKey<'a> {
    Composite(&'a DatabaseKey),
    Derived(&'a DerivedKey),
}

/// Aegis: [dump_kdbx4] with either kind of key; returns the derived key of the file written (a
/// new one for `Composite`, a copy of the given one for `Derived`). Refuses a `Derived` key whose
/// KDF parameters are not the database's ([DatabaseSaveError::DerivedKeyMismatch]) before
/// writing anything.
pub(crate) fn dump_kdbx4_with(
    db: &Database,
    key: SaveKey<'_>,
    writer: &mut dyn Write,
) -> Result<DerivedKey, DatabaseSaveError> {
    let version = db.save_version()?;

    // Aegis: a derived key only opens a file written with the KDF parameters it was computed with
    if let SaveKey::Derived(derived) = &key {
        if derived.kdf_config != db.config.kdf_config {
            return Err(DatabaseSaveError::DerivedKeyMismatch);
        }
    }

    // generate encryption keys and seeds on the fly when saving
    let mut master_seed = vec![0; HEADER_MASTER_SEED_SIZE];
    getrandom::fill(&mut master_seed)?;

    let mut outer_iv = vec![0; db.config.outer_cipher_config.get_iv_size()];
    getrandom::fill(&mut outer_iv)?;

    let mut inner_random_stream_key = Zeroizing::new(vec![0; db.config.inner_cipher_config.get_key_size()]);
    getrandom::fill(&mut inner_random_stream_key)?;

    // Aegis: a new KDF seed only with the composite key; a derived key keeps the one it belongs to
    enum Transform<'k> {
        Run(Box<dyn crate::crypt::kdf::Kdf>, &'k DatabaseKey),
        Given(&'k DerivedKey),
    }
    let (transform, kdf_seed) = match key {
        SaveKey::Composite(db_key) => {
            let (kdf, kdf_seed) = db.config.kdf_config.get_kdf_and_seed()?;
            (Transform::Run(kdf, db_key), kdf_seed)
        }
        SaveKey::Derived(derived) => (Transform::Given(derived), derived.kdf_seed.clone()),
    };
    let written_kdf_seed = kdf_seed.clone();

    // dump the outer header - need to buffer so that SHA256 can be computed
    let mut header_data = Vec::new();

    version.dump(&mut header_data)?;

    KDBX4OuterHeader {
        outer_cipher_config: db.config.outer_cipher_config.clone(),
        compression_config: db.config.compression_config.clone(),
        master_seed: master_seed.clone(),
        outer_iv: outer_iv.clone(),
        kdf_config: db.config.kdf_config.clone(),
        kdf_seed,
        public_custom_data: db.config.public_custom_data.clone(),
        unknown_fields: db.unknown_header_fields.outer.clone(),
    }
    .dump(&mut header_data)?;

    let header_sha256 = crypt::calculate_sha256(&[&header_data]);

    // write out header and header hash
    writer.write_all(&header_data)?;
    writer.write_all(&header_sha256)?;

    // derive master key from composite key, transform_seed, transform_rounds and master_seed
    let transformed_key = match transform {
        Transform::Run(kdf, db_key) => {
            let key_elements = db_key.get_key_elements()?;
            let key_elements: Vec<&[u8]> = key_elements.iter().map(|v| &v[..]).collect();
            let composite_key = Zeroizing::new(crypt::calculate_sha256(&key_elements));
            Zeroizing::new(kdf.transform_key(&composite_key)?)
        }
        // Aegis: the KDF output is given; the KDF does not run
        Transform::Given(derived) => {
            let mut transformed = Zeroizing::new(GenericArray::<u8, U32>::default());
            transformed.copy_from_slice(&derived.transformed[..]);
            transformed
        }
    };
    let derived_key = DerivedKey::new(&transformed_key, written_kdf_seed, db.config.kdf_config.clone());
    let master_key = Zeroizing::new(crypt::calculate_sha256(&[&master_seed, &transformed_key]));

    // verify credentials
    let hmac_key = Zeroizing::new(crypt::calculate_sha512(&[
        &master_seed,
        &transformed_key,
        &hmac_block_stream::HMAC_KEY_END,
    ]));
    let header_hmac_key = Zeroizing::new(hmac_block_stream::get_hmac_block_key(u64::MAX, &hmac_key));

    #[allow(clippy::expect_used)] // HMAC key is always correctly sized, so this can't fail
    let header_hmac =
        crypt::calculate_hmac(&[&header_data], &header_hmac_key).expect("HMAC key always correctly sized");

    writer.write_all(&header_hmac)?;

    // Initialize inner encryptor from inner header params
    let mut inner_cipher = db
        .config
        .inner_cipher_config
        .get_cipher(&inner_random_stream_key)?;

    // convert database to XML and header attachments
    let (xml, mut attachments) = crate::format::xml_db::to_xml(db, &mut *inner_cipher)?;

    // dump inner header into buffer. Aegis: sized up front and zeroized on drop (it holds every
    // attachment and the XML in clear)
    let attachments_len: usize = attachments.iter().map(|a| a.len() + 6).sum();
    let mut payload = SecretWriter::with_capacity(attachments_len + xml.len() + 256);
    let inner_header = KDBX4InnerHeader {
        inner_random_stream: db.config.inner_cipher_config.clone(),
        inner_random_stream_key,
        unknown_fields: db.unknown_header_fields.inner.clone(),
    };
    let dumped = inner_header.dump(&attachments, &mut payload);
    // the unprotected attachment copies are not zeroized on drop by their type
    attachments.iter_mut().for_each(crate::secure::wipe);
    dumped?;

    payload.write_all(&xml)?;
    drop(xml);

    let payload_compressed = db
        .config
        .compression_config
        .get_compression()
        .compress(&payload.0)?;
    drop(payload);

    let payload_encrypted = db
        .config
        .outer_cipher_config
        .get_cipher(&master_key, &outer_iv)?
        .encrypt(&payload_compressed)?;
    drop(payload_compressed);

    let payload_hmac = hmac_block_stream::write_hmac_block_stream(&payload_encrypted, &hmac_key);
    writer.write_all(&payload_hmac)?;

    Ok(derived_key)
}

impl KDBX4OuterHeader {
    fn dump(&self, writer: &mut dyn Write) -> Result<(), DatabaseSaveError> {
        writer.write_u8(HEADER_OUTER_ENCRYPTION_ID)?;
        writer.write_with_len(&self.outer_cipher_config.dump())?;

        writer.write_u8(HEADER_COMPRESSION_ID)?;
        writer.write_with_len(&self.compression_config.dump())?;

        writer.write_u8(HEADER_ENCRYPTION_IV)?;
        writer.write_with_len(&self.outer_iv)?;

        writer.write_u8(HEADER_MASTER_SEED)?;
        writer.write_with_len(&self.master_seed)?;

        let vd: VariantDictionary = self.kdf_config.to_variant_dictionary(&self.kdf_seed);
        let mut vd_buffer = Vec::new();
        vd.dump(&mut vd_buffer)?;

        writer.write_u8(HEADER_KDF_PARAMS)?;
        writer.write_with_len(&vd_buffer)?;

        if let Some(pcd) = &self.public_custom_data {
            let mut vd_buffer = Vec::new();
            pcd.dump(&mut vd_buffer)?;

            writer.write_u8(HEADER_PUBLIC_CUSTOM_DATA)?;
            writer.write_with_len(&vd_buffer)?;
        }

        // Aegis: fields read from the file with an id this crate does not know
        for (id, data) in &self.unknown_fields {
            writer.write_u8(*id)?;
            writer.write_with_len(data)?;
        }

        writer.write_u8(HEADER_END)?;
        writer.write_with_len(&[])?;

        Ok(())
    }
}

impl KDBX4InnerHeader {
    fn dump(
        &self,
        header_attachments: &[Value<Vec<u8>>],
        writer: &mut dyn Write,
    ) -> Result<(), DatabaseSaveError> {
        writer.write_all(&[INNER_HEADER_RANDOM_STREAM_ID])?;
        writer.write_u32::<LittleEndian>(4)?;
        writer.write_u32::<LittleEndian>(self.inner_random_stream.dump())?;

        writer.write_u8(INNER_HEADER_RANDOM_STREAM_KEY)?;
        writer.write_with_len(&self.inner_random_stream_key)?;

        for attachment in header_attachments {
            writer.write_u8(INNER_HEADER_BINARY_ATTACHMENTS)?;
            writer.write_u32::<LittleEndian>((attachment.len() + 1) as u32)?;
            writer.write_u8(if attachment.is_protected() { 0x01 } else { 0x00 })?;
            writer.write_all(attachment.get())?;
        }

        // Aegis: fields read from the file with an id this crate does not know
        for (id, data) in &self.unknown_fields {
            writer.write_u8(*id)?;
            writer.write_with_len(data)?;
        }

        writer.write_u8(INNER_HEADER_END)?;
        writer.write_with_len(&[])?;

        Ok(())
    }
}
