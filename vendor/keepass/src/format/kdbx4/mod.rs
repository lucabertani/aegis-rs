#[cfg(feature = "save_kdbx4")]
mod dump;
mod parse;

use crate::{
    config::{CompressionConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
    format::variant_dictionary::VariantDictionary,
};

#[cfg(feature = "save_kdbx4")]
pub(crate) use crate::format::kdbx4::dump::{dump_kdbx4, dump_kdbx4_with, SaveKey};
pub(crate) use crate::format::kdbx4::parse::{decrypt_kdbx4, parse_kdbx4, parse_kdbx4_with, OpenKey};
#[cfg(test)]
pub(crate) use crate::format::kdbx4::parse::decrypt_kdbx4_with;

use zeroize::Zeroizing;

pub use crate::format::kdbx4::parse::{Kdbx4InnerHeaderError, Kdbx4OpenError, Kdbx4OuterHeaderError};

#[cfg(feature = "save_kdbx4")]
/// Size for a master seed in bytes
pub const HEADER_MASTER_SEED_SIZE: usize = 32;

/// Header entry denoting the end of the header
pub const HEADER_END: u8 = 0;
/// Header entry denoting a comment
pub const HEADER_COMMENT: u8 = 1;
/// A UUID specifying which cipher suite should be used to encrypt the payload
pub const HEADER_OUTER_ENCRYPTION_ID: u8 = 2;
/// First byte determines compression of payload
pub const HEADER_COMPRESSION_ID: u8 = 3;
/// Master seed for deriving the master key
pub const HEADER_MASTER_SEED: u8 = 4;
/// Initialization Vector for decrypting the payload
pub const HEADER_ENCRYPTION_IV: u8 = 7;
/// Parameters for the key derivation function
pub const HEADER_KDF_PARAMS: u8 = 11;
/// Custom data of plugins/ports.
pub const HEADER_PUBLIC_CUSTOM_DATA: u8 = 12;

/// Inner header entry denoting the end of the inner header
pub const INNER_HEADER_END: u8 = 0x00;
/// Inner header entry denoting the UUID of the inner cipher
pub const INNER_HEADER_RANDOM_STREAM_ID: u8 = 0x01;
/// Inner header entry denoting the key of the inner cipher
pub const INNER_HEADER_RANDOM_STREAM_KEY: u8 = 0x02;
/// Inner header entry denoting a binary attachment
pub const INNER_HEADER_BINARY_ATTACHMENTS: u8 = 0x03;

struct KDBX4OuterHeader {
    outer_cipher_config: OuterCipherConfig,
    compression_config: CompressionConfig,
    master_seed: Vec<u8>,
    outer_iv: Vec<u8>,
    kdf_config: KdfConfig,
    kdf_seed: Vec<u8>,
    public_custom_data: Option<VariantDictionary>,
    /// Aegis: header fields with an unknown id (and the comment), as (id, data)
    unknown_fields: Vec<(u8, Vec<u8>)>,
}

struct KDBX4InnerHeader {
    inner_random_stream: InnerCipherConfig,
    // Aegis: zeroized on drop (upstream: plain `Vec<u8>`)
    inner_random_stream_key: Zeroizing<Vec<u8>>,
    /// Aegis: inner header fields with an unknown id, as (id, data)
    unknown_fields: Vec<(u8, Zeroizing<Vec<u8>>)>,
}

#[cfg(feature = "save_kdbx4")]
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod kdbx4_tests {
    use super::*;

    use crate::db::{fields, Value};
    use crate::format::kdbx4::dump::dump_kdbx4;
    use crate::format::DatabaseVersion;
    use crate::{
        config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig},
        db::{Database, DatabaseOpenError, DatabaseSaveError},
        format::KDBX4_CURRENT_MINOR_VERSION,
        key::{DatabaseKey, DatabaseKeyError},
    };

    fn test_with_config(config: DatabaseConfig) {
        let mut db = Database::with_config(config);

        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Demo Entry");
            e.set_protected(fields::PASSWORD, "secret")
        });

        db.root_mut().add_entry();
        db.root_mut().add_entry();

        let mut password_bytes: Vec<u8> = vec![];
        let mut password: String = "".to_string();
        password_bytes.resize(40, 0);
        getrandom::fill(&mut password_bytes).unwrap();
        for random_char in password_bytes {
            password += &std::char::from_u32(u32::from(random_char)).unwrap().to_string();
        }

        let db_key = DatabaseKey::new().with_password(&password);

        let mut encrypted_db = Vec::new();
        dump_kdbx4(&db, &db_key, &mut encrypted_db).unwrap();

        let decrypted_db = parse_kdbx4(&encrypted_db, &db_key).unwrap();

        assert_eq!(decrypted_db.num_entries(), 3);

        let root = decrypted_db.root();
        let entry = root.entry_by_name("Demo Entry").unwrap();
        assert_eq!(entry.get_password(), Some("secret"));
    }

    #[test]
    pub fn test_config_matrix() {
        let outer_cipher_configs = [
            OuterCipherConfig::AES256,
            OuterCipherConfig::Twofish,
            OuterCipherConfig::ChaCha20,
        ];

        let compression_configs = [CompressionConfig::None, CompressionConfig::GZip];

        let inner_cipher_configs = [
            InnerCipherConfig::Plain,
            InnerCipherConfig::Salsa20,
            InnerCipherConfig::ChaCha20,
        ];

        let kdf_configs = [
            KdfConfig::Aes { rounds: 10 },
            KdfConfig::Argon2 {
                iterations: 10,
                memory: 65536,
                parallelism: 2,
                version: argon2::Version::Version13,
            },
            KdfConfig::Argon2id {
                iterations: 10,
                memory: 65536,
                parallelism: 2,
                version: argon2::Version::Version13,
            },
        ];

        for outer_cipher_config in &outer_cipher_configs {
            for compression_config in &compression_configs {
                for inner_cipher_config in &inner_cipher_configs {
                    for kdf_config in &kdf_configs {
                        let config = DatabaseConfig {
                            version: DatabaseVersion::KDB4(KDBX4_CURRENT_MINOR_VERSION),
                            outer_cipher_config: outer_cipher_config.clone(),
                            compression_config: compression_config.clone(),
                            inner_cipher_config: inner_cipher_config.clone(),
                            kdf_config: kdf_config.clone(),
                            public_custom_data: Default::default(),
                        };

                        println!("Testing with config: {config:?}");

                        test_with_config(config);
                    }
                }
            }
        }
    }

    #[test]
    pub fn test_attachments() {
        let mut db = Database::new();

        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Demo entry");

            e.add_attachment("file1.txt", Value::protected(vec![0x01, 0x02, 0x03, 0x04]));
            e.add_attachment("file2.txt", Value::unprotected(vec![0x04, 0x03, 0x02, 0x01]));
        });

        let db_key = DatabaseKey::new().with_password("test");

        let mut encrypted_db = Vec::new();
        dump_kdbx4(&db, &db_key, &mut encrypted_db).unwrap();

        let decrypted_db = parse_kdbx4(&encrypted_db, &db_key).unwrap();

        assert_eq!(decrypted_db.num_entries(), 1);

        let root = decrypted_db.root();

        let entry = root.entry_by_name("Demo entry").unwrap();

        assert_eq!(entry.attachments().count(), 2);

        assert!(entry.attachment_by_name("file1.txt").is_some());
        assert!(entry.attachment_by_name("file1.txt").unwrap().is_protected());
        assert_eq!(
            entry.attachment_by_name("file1.txt").unwrap().get(),
            &[0x01, 0x02, 0x03, 0x04]
        );

        assert!(entry.attachment_by_name("file2.txt").is_some());
        assert!(!entry.attachment_by_name("file2.txt").unwrap().is_protected());
        assert_eq!(
            entry.attachment_by_name("file2.txt").unwrap().get(),
            &[0x04, 0x03, 0x02, 0x01]
        );

        // attachments_named() yields (name, AttachmentRef) pairs, allowing callers
        // to recover the per-entry filename without a separate lookup.
        let mut seen = std::collections::HashSet::new();
        for (name, attachment) in entry.attachments_named() {
            let expected: &[u8] = match name {
                "file1.txt" => &[0x01, 0x02, 0x03, 0x04],
                "file2.txt" => &[0x04, 0x03, 0x02, 0x01],
                _ => panic!("unexpected attachment name: {}", name),
            };
            assert_eq!(attachment.get(), expected);
            assert!(seen.insert(name.to_owned()), "duplicate name: {}", name);
        }
        assert_eq!(seen.len(), 2);
    }

    /// Aegis: header fields with ids this crate does not know survive a save (upstream: the file
    /// could not be opened)
    #[test]
    pub fn test_unknown_header_fields_round_trip() {
        let mut db = Database::with_config(DatabaseConfig {
            kdf_config: KdfConfig::Aes { rounds: 10 },
            ..Default::default()
        });
        db.unknown_header_fields.outer.push((0x7e, b"outer-extra".to_vec()));
        db.unknown_header_fields.outer.push((1, b"a comment".to_vec()));
        db.unknown_header_fields
            .inner
            .push((0x55, zeroize::Zeroizing::new(b"inner-extra".to_vec())));

        let db_key = DatabaseKey::new().with_password("test");
        let mut encrypted_db = Vec::new();
        dump_kdbx4(&db, &db_key, &mut encrypted_db).unwrap();

        let decrypted_db = parse_kdbx4(&encrypted_db, &db_key).unwrap();
        assert_eq!(decrypted_db.unknown_header_fields, db.unknown_header_fields);
        assert_eq!(decrypted_db, db);
    }

    /// Aegis: a small database with a fast KDF, for the derived key tests
    fn derived_key_db() -> Database {
        let mut db = Database::with_config(DatabaseConfig {
            kdf_config: KdfConfig::Aes { rounds: 10 },
            ..Default::default()
        });
        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Derived");
            e.set_protected(fields::PASSWORD, "secret")
        });
        db
    }

    /// Aegis: the master seed of a KDBX 4 file written by this crate (the first header fields
    /// are cipher, compression, IV, then master seed; see `KDBX4OuterHeader::dump`)
    #[allow(clippy::indexing_slicing)] // test helper on a file this crate just wrote
    fn master_seed_of(data: &[u8]) -> Vec<u8> {
        use std::convert::TryInto;

        let mut pos = DatabaseVersion::get_version_header_size();
        loop {
            let len = u32::from_le_bytes(data[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if data[pos] == HEADER_MASTER_SEED {
                return data[pos + 5..pos + 5 + len].to_vec();
            }
            pos += 5 + len;
        }
    }

    /// Aegis: the derived key returned by a save is the one the open computes, and opens the file
    /// without the composite key
    #[test]
    pub fn test_derived_key_round_trip() {
        let db = derived_key_db();
        let db_key = DatabaseKey::new().with_password("test");
        let mut encrypted_db = Vec::new();
        let saved = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut encrypted_db).unwrap();
        assert_eq!(saved.transformed_key().len(), crate::DERIVED_KEY_LEN);

        let (by_password, opened) = parse_kdbx4_with(&encrypted_db, OpenKey::Composite(&db_key)).unwrap();
        assert_eq!(opened.transformed_key(), saved.transformed_key());
        assert_eq!(opened.kdf_seed(), saved.kdf_seed());
        assert_eq!(opened.kdf_config(), &db.config.kdf_config);
        assert_eq!(by_password, db);

        let (by_key, reopened) =
            parse_kdbx4_with(&encrypted_db, OpenKey::Transformed(saved.transformed_key())).unwrap();
        assert_eq!(by_key, db);
        assert_eq!(reopened.transformed_key(), saved.transformed_key());
        assert_eq!(reopened.kdf_seed(), saved.kdf_seed());

        assert!(!format!("{saved:?}").contains(&format!("{:?}", saved.transformed_key())));
    }

    /// Aegis: saving with a derived key writes its KDF seed again and draws a new master seed;
    /// both the composite key and the derived key open the result
    #[test]
    pub fn test_save_with_derived_key_keeps_the_kdf_seed() {
        let db = derived_key_db();
        let db_key = DatabaseKey::new().with_password("test");
        let mut first = Vec::new();
        let key = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut first).unwrap();

        let mut second = Vec::new();
        let again = dump_kdbx4_with(&db, SaveKey::Derived(&key), &mut second).unwrap();
        assert_eq!(again.transformed_key(), key.transformed_key());
        assert_eq!(again.kdf_seed(), key.kdf_seed());
        assert_ne!(master_seed_of(&first), master_seed_of(&second));
        assert_ne!(first, second);

        assert_eq!(parse_kdbx4(&second, &db_key).unwrap(), db);
        let (_, opened) = parse_kdbx4_with(&second, OpenKey::Composite(&db_key)).unwrap();
        assert_eq!(opened.transformed_key(), key.transformed_key());
        let (by_key, _) = parse_kdbx4_with(&second, OpenKey::Transformed(key.transformed_key())).unwrap();
        assert_eq!(by_key, db);
    }

    /// Aegis: every save with the composite key draws a new KDF seed, so the derived key of one
    /// file does not open the next
    #[test]
    pub fn test_saves_with_the_composite_key_draw_a_new_kdf_seed() {
        let db = derived_key_db();
        let db_key = DatabaseKey::new().with_password("test");
        let (mut first, mut second) = (Vec::new(), Vec::new());
        let a = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut first).unwrap();
        let b = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut second).unwrap();
        assert_ne!(a.kdf_seed(), b.kdf_seed());
        assert_ne!(a.transformed_key(), b.transformed_key());
        assert!(matches!(
            parse_kdbx4_with(&second, OpenKey::Transformed(a.transformed_key())),
            Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
        ));
    }

    /// Aegis: a derived key cannot save a database whose KDF parameters changed; nothing written
    #[test]
    pub fn test_save_with_a_derived_key_of_other_kdf_parameters_is_refused() {
        let mut db = derived_key_db();
        let db_key = DatabaseKey::new().with_password("test");
        let mut first = Vec::new();
        let key = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut first).unwrap();
        db.config.kdf_config = KdfConfig::Aes { rounds: 11 };
        let mut out = Vec::new();
        assert!(matches!(
            dump_kdbx4_with(&db, SaveKey::Derived(&key), &mut out),
            Err(DatabaseSaveError::DerivedKeyMismatch)
        ));
        assert!(out.is_empty());
    }

    /// Aegis: wrong transformed keys, of any length, fail as a wrong password does
    #[test]
    #[allow(clippy::indexing_slicing)] // the key is always DERIVED_KEY_LEN bytes
    pub fn test_wrong_transformed_keys_are_an_incorrect_key() {
        let db = derived_key_db();
        let db_key = DatabaseKey::new().with_password("test");
        let mut encrypted_db = Vec::new();
        let key = dump_kdbx4_with(&db, SaveKey::Composite(&db_key), &mut encrypted_db).unwrap();
        let mut flipped = key.transformed_key().to_vec();
        flipped[31] ^= 0x80;
        let short = &key.transformed_key()[..31];
        let mut long = key.transformed_key().to_vec();
        long.push(0);
        for wrong in [&flipped[..], short, &long[..], &[][..], &[0u8; 32][..]] {
            assert!(matches!(
                parse_kdbx4_with(&encrypted_db, OpenKey::Transformed(wrong)),
                Err(DatabaseOpenError::Key(DatabaseKeyError::IncorrectKey))
            ));
        }
    }

    /// Aegis: only KDBX 4 opens with (or hands out) a derived key
    #[test]
    pub fn test_derived_key_functions_refuse_kdbx3() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/xc-ref-keyfile.kdbx");
        let v3 = std::fs::read(path).unwrap();
        assert!(matches!(DatabaseVersion::parse(&v3), Ok(DatabaseVersion::KDB3(_))));
        assert!(matches!(
            Database::parse_with_derived_key(&v3, &[0u8; 32]),
            Err(DatabaseOpenError::UnsupportedVersion)
        ));
        assert!(matches!(
            Database::parse_keeping_derived_key(&v3, DatabaseKey::new().with_password("spike-ref-kf")),
            Err(DatabaseOpenError::UnsupportedVersion)
        ));
    }

    #[test]
    pub fn test_icons() {
        let mut db = Database::new();

        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Entry without icon");
        });

        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Entry with built-in icon");
            e.set_icon_builtin(42);
        });

        db.root_mut().add_entry().edit(|e| {
            e.set_unprotected(fields::TITLE, "Entry with custom icon");
            e.set_icon_custom_new(vec![0x01, 0x02, 0x03, 0x04]);
        });

        db.root_mut().add_group().edit(|g| {
            g.name = "Group with custom icon".into();
            g.set_icon_custom_new(vec![0x04, 0x03, 0x02, 0x01]);
        });

        let db_key = DatabaseKey::new().with_password("test");

        let mut encrypted_db = Vec::new();
        dump_kdbx4(&db, &db_key, &mut encrypted_db).unwrap();

        let decrypted_db = parse_kdbx4(&encrypted_db, &db_key).unwrap();

        dbg!(&db, &decrypted_db);

        assert_eq!(decrypted_db.num_entries(), 3);

        let root = decrypted_db.root();

        let entry1 = root.entry_by_name("Entry without icon").unwrap();
        assert_eq!(entry1.icon(), None);

        let entry2 = root.entry_by_name("Entry with built-in icon").unwrap();
        assert_eq!(entry2.icon(), Some(&crate::db::Icon::BuiltIn(42)));

        let entry3 = root.entry_by_name("Entry with custom icon").unwrap();
        assert_eq!(entry3.custom_icon().unwrap().data, &[0x01, 0x02, 0x03, 0x04]);

        let group = root.group_by_name("Group with custom icon").unwrap();
        assert_eq!(group.custom_icon().unwrap().data, &[0x04, 0x03, 0x02, 0x01]);
    }
}
