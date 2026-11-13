//! Encryption settings of a database as plain data, their defaults for a new database and the
//! limits Aegis accepts when they are changed.

use std::{fmt, ops::RangeInclusive};

use keepass::config::{
    CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};

/// How the database file is encrypted and compressed.
///
/// [`CryptoSettings::default`] gives the settings of a new database (see
/// [`CryptoSettings::NEW_DATABASE`]).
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
    /// Read, but never accepted as a new setting: KeePassXC refuses such files.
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

const MIB: u64 = 1024 * 1024;

impl Kdf {
    /// AES-KDF rounds accepted by [`CryptoSettings::validate`]: the range of KeePassXC 2.8's
    /// encryption settings (`transformRoundsSpinBox`, 1 to 1,000,000,000).
    pub const AES_ROUNDS: RangeInclusive<u64> = 1..=1_000_000_000;
}

impl Argon2Params {
    /// Argon2 version 1.0 (`0x10`). Read, but never accepted as a new setting: KeePassXC 2.8
    /// derives a different key for it than the backend does and refuses such a file (found in
    /// step 1.3).
    pub const VERSION_10: u32 = 0x10;
    /// Argon2 version 1.3 (`0x13`), the one KeePass and KeePassXC write, and the only one
    /// accepted by [`CryptoSettings::validate`].
    pub const VERSION_13: u32 = 0x13;

    /// Iterations accepted by [`CryptoSettings::validate`]: as KeePassXC 2.8's settings (1 to
    /// 1,000,000,000).
    pub const ITERATIONS: RangeInclusive<u64> = 1..=1_000_000_000;
    /// Memory accepted by [`CryptoSettings::validate`] for **new** settings: 1 MiB to 4 GiB
    /// (decision D45; KeePassXC 2.8's own dialog goes up to 1 TiB, which no machine can give);
    /// it must also be a whole number of KiB (Argon2 counts KiB).
    ///
    /// The ceiling only applies to settings a caller chooses ([`Vault::create`](super::Vault::create),
    /// [`Vault::set_crypto_settings`](super::Vault::set_crypto_settings)). Opening a file whose
    /// header asks for more memory, and saving it again, never check it: the values are read
    /// with [`Vault::crypto_settings`](super::Vault::crypto_settings) as they are (whether the
    /// machine can actually allocate that much is another matter: the open then fails when the
    /// key derivation cannot get the memory). Passing such read-back settings to
    /// `set_crypto_settings` is accepted while the memory is still the file's own value
    /// (decision D53, see [`CryptoSettings::validate_replacing`]); any other value above the
    /// ceiling is refused.
    pub const MEMORY_BYTES: RangeInclusive<u64> = MIB..=4096 * MIB;
    /// Lanes accepted by [`CryptoSettings::validate`]: as KeePassXC 2.8's settings (1 to 128).
    pub const PARALLELISM: RangeInclusive<u32> = 1..=128;

    /// Argon2 parameters of a new database: KeePassXC 2.8's defaults before its decryption-time
    /// benchmark (`ARGON2_DEFAULT_ROUNDS` 10, `ARGON2_DEFAULT_MEMORY` 64 MiB,
    /// `ARGON2_DEFAULT_PARALLELISM` 4, `ARGON2_DEFAULT_VERSION` 0x13). Aegis does not benchmark.
    pub const NEW_DATABASE: Self = Self {
        iterations: 10,
        memory_bytes: 64 * MIB,
        parallelism: 4,
        version: Self::VERSION_13,
    };

    /// `inherited_memory` is the memory the file already has: a value above the ceiling is
    /// accepted when it is exactly that one (decision D53).
    fn validate(&self, inherited_memory: Option<u64>) -> Result<(), SettingError> {
        if !Self::ITERATIONS.contains(&self.iterations) {
            return Err(SettingError::Argon2Iterations(self.iterations));
        }
        let inherited = inherited_memory == Some(self.memory_bytes);
        let too_little = self.memory_bytes < *Self::MEMORY_BYTES.start();
        let too_much = self.memory_bytes > *Self::MEMORY_BYTES.end() && !inherited;
        if too_little || too_much {
            return Err(SettingError::Argon2Memory(self.memory_bytes));
        }
        if !self.memory_bytes.is_multiple_of(1024) {
            return Err(SettingError::Argon2MemoryNotWholeKib(self.memory_bytes));
        }
        if !Self::PARALLELISM.contains(&self.parallelism) {
            return Err(SettingError::Argon2Parallelism(self.parallelism));
        }
        // Argon2 itself needs 8 KiB per lane; 1 MiB covers 128 lanes, so this always holds
        // within the limits above. Checked anyway, so that a change of limits cannot let an
        // invalid combination through to the backend.
        if self.memory_bytes / 1024 < 8 * u64::from(self.parallelism) {
            return Err(SettingError::Argon2Memory(self.memory_bytes));
        }
        if self.version != Self::VERSION_13 {
            return Err(SettingError::Argon2Version(self.version));
        }
        Ok(())
    }
}

impl Default for CryptoSettings {
    /// [`CryptoSettings::NEW_DATABASE`].
    fn default() -> Self {
        Self::NEW_DATABASE
    }
}

impl CryptoSettings {
    /// Settings of a new database, as KeePassXC 2.8 sets up a new database
    /// (`DatabaseSettingsWidgetEncryption::initialize`): AES-256, Argon2d with
    /// [`Argon2Params::NEW_DATABASE`], GZip, ChaCha20 for protected values (KDBX 4).
    pub const NEW_DATABASE: Self = Self {
        cipher: Cipher::Aes256,
        inner_stream: InnerStream::ChaCha20,
        compression: Compression::Gzip,
        kdf: Kdf::Argon2d(Argon2Params::NEW_DATABASE),
    };

    /// Checks that the settings can be written: every parameter within the limits above
    /// ([`Kdf::AES_ROUNDS`], [`Argon2Params::ITERATIONS`], [`Argon2Params::MEMORY_BYTES`],
    /// [`Argon2Params::PARALLELISM`], version `0x13`) and an inner stream other than
    /// [`InnerStream::None`].
    ///
    /// # Errors
    ///
    /// The first parameter found out of range.
    pub fn validate(&self) -> Result<(), SettingError> {
        self.validate_replacing(None)
    }

    /// As [`validate`](Self::validate), for settings that replace those of an existing file
    /// (`current`, what [`Vault::crypto_settings`](super::Vault::crypto_settings) returns): an
    /// Argon2 memory above the ceiling is accepted when it is the very value `current` has
    /// (decision D53), so that the other settings of a file made elsewhere with more memory can
    /// be changed. A *different* value above the ceiling is refused, and so is any other
    /// parameter out of range. With `None` it is `validate`.
    ///
    /// # Errors
    ///
    /// The first parameter found out of range.
    pub fn validate_replacing(&self, current: Option<&CryptoSettings>) -> Result<(), SettingError> {
        let inherited_memory = match current.map(|settings| &settings.kdf) {
            Some(Kdf::Argon2d(params) | Kdf::Argon2id(params)) => Some(params.memory_bytes),
            _ => None,
        };
        if self.inner_stream == InnerStream::None {
            return Err(SettingError::InnerStreamNone);
        }
        match &self.kdf {
            Kdf::AesKdf { rounds } if !Kdf::AES_ROUNDS.contains(rounds) => {
                Err(SettingError::AesRounds(*rounds))
            }
            Kdf::AesKdf { .. } => Ok(()),
            Kdf::Argon2d(params) | Kdf::Argon2id(params) => params.validate(inherited_memory),
        }
    }

    /// `base` with these settings in place of its cipher, inner stream, compression and KDF
    /// (version and public custom data are kept), after [`validate`](Self::validate).
    pub(crate) fn to_config(
        &self,
        base: &DatabaseConfig,
        current: Option<&CryptoSettings>,
    ) -> Result<DatabaseConfig, SettingError> {
        self.validate_replacing(current)?;
        let mut config = base.clone();
        config.outer_cipher_config = match self.cipher {
            Cipher::Aes256 => OuterCipherConfig::AES256,
            Cipher::Twofish => OuterCipherConfig::Twofish,
            Cipher::ChaCha20 => OuterCipherConfig::ChaCha20,
        };
        config.inner_cipher_config = match self.inner_stream {
            InnerStream::None => InnerCipherConfig::Plain,
            InnerStream::Salsa20 => InnerCipherConfig::Salsa20,
            InnerStream::ChaCha20 => InnerCipherConfig::ChaCha20,
        };
        config.compression_config = match self.compression {
            Compression::None => CompressionConfig::None,
            Compression::Gzip => CompressionConfig::GZip,
        };
        // the backend's Argon2 version type belongs to a crate this one does not depend on;
        // version 1.3 (the only one accepted) is the one of the backend's default settings
        let version = |params: &Argon2Params| match DatabaseConfig::default().kdf_config {
            KdfConfig::Argon2 { version, .. } if version.as_u32() == params.version => Ok(version),
            _ => Err(SettingError::Argon2Version(params.version)),
        };
        config.kdf_config = match &self.kdf {
            Kdf::AesKdf { rounds } => KdfConfig::Aes { rounds: *rounds },
            Kdf::Argon2d(params) => KdfConfig::Argon2 {
                iterations: params.iterations,
                memory: params.memory_bytes,
                parallelism: params.parallelism,
                version: version(params)?,
            },
            Kdf::Argon2id(params) => KdfConfig::Argon2id {
                iterations: params.iterations,
                memory: params.memory_bytes,
                parallelism: params.parallelism,
                version: version(params)?,
            },
        };
        Ok(config)
    }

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

/// An encryption setting Aegis refuses to write, with the value that was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingError {
    /// AES-KDF rounds outside [`Kdf::AES_ROUNDS`].
    AesRounds(u64),
    /// Argon2 iterations outside [`Argon2Params::ITERATIONS`].
    Argon2Iterations(u64),
    /// Argon2 memory (bytes) outside [`Argon2Params::MEMORY_BYTES`].
    Argon2Memory(u64),
    /// Argon2 memory (bytes) that is not a whole number of KiB.
    Argon2MemoryNotWholeKib(u64),
    /// Argon2 lanes outside [`Argon2Params::PARALLELISM`].
    Argon2Parallelism(u32),
    /// Argon2 version other than `0x13` (KeePassXC cannot open `0x10` files written here).
    Argon2Version(u32),
    /// [`InnerStream::None`]: KeePassXC cannot open a file without inner encryption.
    InnerStreamNone,
}

impl fmt::Display for SettingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (min, max) = (Kdf::AES_ROUNDS.start(), Kdf::AES_ROUNDS.end());
        let (min_it, max_it) = (
            Argon2Params::ITERATIONS.start(),
            Argon2Params::ITERATIONS.end(),
        );
        let (min_mib, max_mib) = (
            Argon2Params::MEMORY_BYTES.start() / MIB,
            Argon2Params::MEMORY_BYTES.end() / MIB,
        );
        let (min_p, max_p) = (
            Argon2Params::PARALLELISM.start(),
            Argon2Params::PARALLELISM.end(),
        );
        match self {
            Self::AesRounds(v) => write!(f, "AES-KDF rounds must be {min} to {max} (got {v})"),
            Self::Argon2Iterations(v) => {
                write!(f, "Argon2 iterations must be {min_it} to {max_it} (got {v})")
            }
            Self::Argon2Memory(v) => write!(
                f,
                "Argon2 memory must be {min_mib} to {max_mib} MiB (got {v} bytes)"
            ),
            Self::Argon2MemoryNotWholeKib(v) => write!(
                f,
                "Argon2 memory must be a whole number of KiB (got {v} bytes)"
            ),
            Self::Argon2Parallelism(v) => {
                write!(f, "Argon2 parallelism must be {min_p} to {max_p} (got {v})")
            }
            Self::Argon2Version(v) => {
                write!(f, "Argon2 version must be 0x13 (got {v:#x})")
            }
            Self::InnerStreamNone => f.write_str(
                "protected values must be encrypted (ChaCha20 or Salsa20) for KeePassXC to open the file",
            ),
        }
    }
}

impl std::error::Error for SettingError {}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn with_kdf(kdf: Kdf) -> CryptoSettings {
        CryptoSettings {
            kdf,
            ..CryptoSettings::NEW_DATABASE
        }
    }

    fn argon(iterations: u64, memory_bytes: u64, parallelism: u32, version: u32) -> Kdf {
        Kdf::Argon2id(Argon2Params {
            iterations,
            memory_bytes,
            parallelism,
            version,
        })
    }

    #[test]
    fn defaults_are_keepassxc_new_database_settings() {
        let s = CryptoSettings::default();
        assert_eq!(s, CryptoSettings::NEW_DATABASE);
        assert_eq!(s.cipher, Cipher::Aes256);
        assert_eq!(s.inner_stream, InnerStream::ChaCha20);
        assert_eq!(s.compression, Compression::Gzip);
        assert_eq!(
            s.kdf,
            Kdf::Argon2d(Argon2Params {
                iterations: 10,
                memory_bytes: 64 * 1024 * 1024,
                parallelism: 4,
                version: 0x13
            })
        );
        s.validate().unwrap();
    }

    #[test]
    fn limits_are_inclusive_and_enforced() {
        let ok = [
            Kdf::AesKdf { rounds: 1 },
            Kdf::AesKdf {
                rounds: 1_000_000_000,
            },
            argon(1, MIB, 1, 0x13),
            argon(1_000_000_000, 4096 * MIB, 128, 0x13),
            argon(2, MIB + 1024, 128, 0x13),
            Kdf::Argon2d(Argon2Params::NEW_DATABASE),
        ];
        for kdf in ok {
            with_kdf(kdf)
                .validate()
                .unwrap_or_else(|e| panic!("{kdf:?}: {e}"));
        }
        let bad = [
            (Kdf::AesKdf { rounds: 0 }, SettingError::AesRounds(0)),
            (
                Kdf::AesKdf {
                    rounds: 1_000_000_001,
                },
                SettingError::AesRounds(1_000_000_001),
            ),
            (
                Kdf::AesKdf { rounds: u64::MAX },
                SettingError::AesRounds(u64::MAX),
            ),
            (argon(0, MIB, 1, 0x13), SettingError::Argon2Iterations(0)),
            (
                argon(u64::MAX, MIB, 1, 0x13),
                SettingError::Argon2Iterations(u64::MAX),
            ),
            (
                argon(1, MIB - 1024, 1, 0x13),
                SettingError::Argon2Memory(MIB - 1024),
            ),
            (argon(1, 0, 1, 0x13), SettingError::Argon2Memory(0)),
            (
                argon(1, 4096 * MIB + 1024, 1, 0x13),
                SettingError::Argon2Memory(4096 * MIB + 1024),
            ),
            (
                argon(1, 4097 * MIB, 1, 0x13),
                SettingError::Argon2Memory(4097 * MIB),
            ),
            (
                argon(1, 1_048_576 * MIB, 1, 0x13),
                SettingError::Argon2Memory(1_048_576 * MIB),
            ),
            (
                argon(1, u64::MAX, 1, 0x13),
                SettingError::Argon2Memory(u64::MAX),
            ),
            (
                argon(1, MIB + 1, 1, 0x13),
                SettingError::Argon2MemoryNotWholeKib(MIB + 1),
            ),
            (argon(1, MIB, 0, 0x13), SettingError::Argon2Parallelism(0)),
            (
                argon(1, MIB, 129, 0x13),
                SettingError::Argon2Parallelism(129),
            ),
            (
                argon(1, MIB, u32::MAX, 0x13),
                SettingError::Argon2Parallelism(u32::MAX),
            ),
            (argon(1, MIB, 1, 0x12), SettingError::Argon2Version(0x12)),
            (argon(1, MIB, 1, 0x10), SettingError::Argon2Version(0x10)),
            (argon(1, MIB, 1, 0), SettingError::Argon2Version(0)),
        ];
        for (kdf, expected) in bad {
            assert_eq!(with_kdf(kdf).validate(), Err(expected), "{kdf:?}");
            assert_eq!(
                with_kdf(kdf).to_config(&DatabaseConfig::default(), None),
                Err(expected)
            );
            assert!(!expected.to_string().is_empty());
        }
        let none = CryptoSettings {
            inner_stream: InnerStream::None,
            ..CryptoSettings::NEW_DATABASE
        };
        assert_eq!(none.validate(), Err(SettingError::InnerStreamNone));
        assert!(
            SettingError::Argon2Version(0x12)
                .to_string()
                .contains("0x12")
        );
        assert!(
            SettingError::AesRounds(0)
                .to_string()
                .contains("1000000000")
        );
    }

    /// The ceiling is for new settings only: reading a header never validates, so a file that
    /// asks for more than 4 GiB shows its real values (opening it then depends on the machine).
    #[test]
    fn reading_settings_does_not_apply_the_ceiling() {
        let mut config = DatabaseConfig::default();
        config.kdf_config = KdfConfig::Argon2 {
            iterations: 3,
            memory: 2048 * 1024 * MIB, // 2 TiB
            parallelism: 8,
            version: match DatabaseConfig::default().kdf_config {
                KdfConfig::Argon2 { version, .. } => version,
                _ => unreachable!("the default KDF is Argon2d"),
            },
        };
        let read = CryptoSettings::from_config(&config).expect("known settings");
        let Kdf::Argon2d(params) = read.kdf else {
            panic!("Argon2d expected");
        };
        assert_eq!(params.memory_bytes, 2048 * 1024 * MIB);
        assert_eq!(
            read.validate(),
            Err(SettingError::Argon2Memory(2048 * 1024 * MIB)),
            "as a new setting it is refused"
        );
        assert!(
            SettingError::Argon2Memory(0)
                .to_string()
                .contains("4096 MiB")
        );
    }

    #[test]
    fn to_config_round_trips_through_from_config() {
        let base = DatabaseConfig::default();
        for cipher in [Cipher::Aes256, Cipher::Twofish, Cipher::ChaCha20] {
            for inner_stream in [InnerStream::Salsa20, InnerStream::ChaCha20] {
                for compression in [Compression::None, Compression::Gzip] {
                    for kdf in [
                        Kdf::AesKdf { rounds: 1234 },
                        Kdf::Argon2d(Argon2Params::NEW_DATABASE),
                        argon(3, 16 * MIB, 2, 0x13),
                    ] {
                        let settings = CryptoSettings {
                            cipher,
                            inner_stream,
                            compression,
                            kdf,
                        };
                        let config = settings.to_config(&base, None).unwrap();
                        assert_eq!(config.version, base.version);
                        assert_eq!(CryptoSettings::from_config(&config), Some(settings));
                    }
                }
            }
        }
    }
}
