//! Encryption settings of a database as plain data.

use keepass::config::{
    CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};

/// How the database file is encrypted and compressed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoSettings {
    /// Cipher of the file payload.
    pub cipher: Cipher,
    /// Stream cipher that protects protected values inside the payload.
    pub inner_stream: InnerStream,
    /// Compression of the payload.
    pub compression: Compression,
    /// Key derivation function that turns the credentials into the file key.
    pub kdf: Kdf,
}

/// Cipher of the file payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cipher {
    /// AES-256 in CBC mode.
    Aes256,
    /// Twofish in CBC mode.
    Twofish,
    /// ChaCha20.
    ChaCha20,
}

/// Stream cipher for protected values inside the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InnerStream {
    /// No inner encryption (protected values stored as plain text inside the encrypted payload).
    None,
    /// Salsa20 (KDBX 3 default).
    Salsa20,
    /// ChaCha20 (KDBX 4 default).
    ChaCha20,
}

/// Compression of the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// Not compressed.
    None,
    /// GZip.
    Gzip,
}

/// Key derivation function and its parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kdf {
    /// AES-KDF: repeated AES encryption.
    AesKdf {
        /// Number of AES rounds.
        rounds: u64,
    },
    /// Argon2d.
    Argon2d(Argon2Params),
    /// Argon2id.
    Argon2id(Argon2Params),
}

/// Parameters of Argon2d / Argon2id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Number of passes over the memory.
    pub iterations: u64,
    /// Memory in bytes (KDBX stores bytes; KeePass shows MiB).
    pub memory_bytes: u64,
    /// Number of lanes.
    pub parallelism: u32,
    /// Argon2 version number as stored in the file: `0x10` or `0x13`.
    pub version: u32,
}

impl CryptoSettings {
    /// Reads the settings of an opened database. `None` when the backend reports a variant
    /// this module does not know (its enums are `#[non_exhaustive]`); the vendored backend
    /// defines no such variant today.
    pub(crate) fn from_config(config: &DatabaseConfig) -> Option<Self> {
        let cipher = match config.outer_cipher_config {
            OuterCipherConfig::AES256 => Cipher::Aes256,
            OuterCipherConfig::Twofish => Cipher::Twofish,
            OuterCipherConfig::ChaCha20 => Cipher::ChaCha20,
            _ => return None,
        };
        let inner_stream = match config.inner_cipher_config {
            InnerCipherConfig::Plain => InnerStream::None,
            InnerCipherConfig::Salsa20 => InnerStream::Salsa20,
            InnerCipherConfig::ChaCha20 => InnerStream::ChaCha20,
            _ => return None,
        };
        let compression = match config.compression_config {
            CompressionConfig::None => Compression::None,
            CompressionConfig::GZip => Compression::Gzip,
            _ => return None,
        };
        let kdf = match &config.kdf_config {
            KdfConfig::Aes { rounds } => Kdf::AesKdf { rounds: *rounds },
            KdfConfig::Argon2 {
                iterations,
                memory,
                parallelism,
                version,
            } => Kdf::Argon2d(Argon2Params {
                iterations: *iterations,
                memory_bytes: *memory,
                parallelism: *parallelism,
                version: version.as_u32(),
            }),
            KdfConfig::Argon2id {
                iterations,
                memory,
                parallelism,
                version,
            } => Kdf::Argon2id(Argon2Params {
                iterations: *iterations,
                memory_bytes: *memory,
                parallelism: *parallelism,
                version: version.as_u32(),
            }),
            _ => return None,
        };
        Some(Self {
            cipher,
            inner_stream,
            compression,
            kdf,
        })
    }
}
