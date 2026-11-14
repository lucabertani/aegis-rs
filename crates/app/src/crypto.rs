//! The encryption form of the GUI and the core's settings, converted both ways (D45).

use aegis_core::vault::{
    Argon2Params, Cipher, Compression, CryptoSettings, InnerStream, Kdf, SettingError,
};
use aegis_ui_api::{Bounds, CipherChoice, CryptoForm, CryptoLimits, KdfChoice};

use crate::text::CryptoProblem;

const MIB: u64 = 1024 * 1024;

/// The limits the form's numbers must respect, from the core's own.
pub(crate) fn limits() -> CryptoLimits {
    let argon = |range: &std::ops::RangeInclusive<u64>| Bounds {
        min: *range.start(),
        max: *range.end(),
    };
    CryptoLimits {
        aes_rounds: argon(&Kdf::AES_ROUNDS),
        argon2_iterations: argon(&Argon2Params::ITERATIONS),
        argon2_memory_mib: Bounds {
            min: Argon2Params::MEMORY_BYTES.start() / MIB,
            max: Argon2Params::MEMORY_BYTES.end() / MIB,
        },
        argon2_parallelism: Bounds {
            min: u64::from(*Argon2Params::PARALLELISM.start()),
            max: u64::from(*Argon2Params::PARALLELISM.end()),
        },
    }
}

/// The form of a new database: the defaults of D45 (AES-256, Argon2d, 10 iterations, 64 MiB,
/// 4 lanes, GZip).
pub(crate) fn default_form() -> CryptoForm {
    form_of(&CryptoSettings::default()).0
}

/// The form for `settings`, and the exact memory in bytes when it is not a whole number of
/// MiB (the form shows it rounded; the exact value is kept unless the user changes the field).
pub(crate) fn form_of(settings: &CryptoSettings) -> (CryptoForm, Option<u64>) {
    let defaults = Argon2Params::NEW_DATABASE;
    let mut form = CryptoForm {
        cipher: match settings.cipher {
            Cipher::Aes256 => CipherChoice::Aes256,
            Cipher::Twofish => CipherChoice::Twofish,
            Cipher::ChaCha20 => CipherChoice::ChaCha20,
        },
        kdf: KdfChoice::Argon2d,
        aes_rounds: 100_000,
        argon2_iterations: defaults.iterations,
        argon2_memory_mib: defaults.memory_bytes / MIB,
        argon2_parallelism: u64::from(defaults.parallelism),
        compression: settings.compression == Compression::Gzip,
    };
    let mut exact = None;
    match settings.kdf {
        Kdf::AesKdf { rounds } => {
            form.kdf = KdfChoice::AesKdf;
            form.aes_rounds = rounds;
        }
        Kdf::Argon2d(params) | Kdf::Argon2id(params) => {
            form.kdf = if matches!(settings.kdf, Kdf::Argon2id(_)) {
                KdfChoice::Argon2id
            } else {
                KdfChoice::Argon2d
            };
            form.argon2_iterations = params.iterations;
            form.argon2_memory_mib = params.memory_bytes / MIB;
            form.argon2_parallelism = u64::from(params.parallelism);
            if params.memory_bytes % MIB != 0 {
                exact = Some(params.memory_bytes);
            }
        }
    }
    (form, exact)
}

/// The core settings for `form`. `exact_memory` is the memory of the existing file when it is
/// not a whole number of MiB: kept while the form still shows its rounded value.
pub(crate) fn settings_of(form: &CryptoForm, exact_memory: Option<u64>) -> CryptoSettings {
    let memory_bytes = match exact_memory {
        Some(exact) if exact / MIB == form.argon2_memory_mib => exact,
        _ => form.argon2_memory_mib.saturating_mul(MIB),
    };
    let params = Argon2Params {
        iterations: form.argon2_iterations,
        memory_bytes,
        parallelism: u32::try_from(form.argon2_parallelism).unwrap_or(u32::MAX),
        version: Argon2Params::VERSION_13,
    };
    CryptoSettings {
        cipher: match form.cipher {
            CipherChoice::Aes256 => Cipher::Aes256,
            CipherChoice::Twofish => Cipher::Twofish,
            CipherChoice::ChaCha20 => Cipher::ChaCha20,
        },
        // the inner stream is always ChaCha20 for settings Aegis writes (D45)
        inner_stream: InnerStream::ChaCha20,
        compression: if form.compression {
            Compression::Gzip
        } else {
            Compression::None
        },
        kdf: match form.kdf {
            KdfChoice::AesKdf => Kdf::AesKdf {
                rounds: form.aes_rounds,
            },
            KdfChoice::Argon2d => Kdf::Argon2d(params),
            KdfChoice::Argon2id => Kdf::Argon2id(params),
        },
    }
}

/// Which setting a core refusal is about.
pub(crate) fn problem_of(error: &SettingError) -> CryptoProblem {
    match error {
        SettingError::AesRounds(_) => CryptoProblem::AesRounds,
        SettingError::Argon2Iterations(_) => CryptoProblem::Iterations,
        SettingError::Argon2Memory(_) | SettingError::Argon2MemoryNotWholeKib(_) => {
            CryptoProblem::Memory
        }
        SettingError::Argon2Parallelism(_) => CryptoProblem::Parallelism,
        _ => CryptoProblem::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_form_is_d45() {
        let form = default_form();
        assert_eq!(form.cipher, CipherChoice::Aes256);
        assert_eq!(form.kdf, KdfChoice::Argon2d);
        assert_eq!(form.argon2_iterations, 10);
        assert_eq!(form.argon2_memory_mib, 64);
        assert_eq!(form.argon2_parallelism, 4);
        assert!(form.compression);
        assert_eq!(settings_of(&form, None), CryptoSettings::default());
    }

    #[test]
    fn odd_memory_is_kept_until_the_field_changes() {
        let odd = CryptoSettings {
            kdf: Kdf::Argon2id(Argon2Params {
                iterations: 3,
                memory_bytes: 5 * MIB + 1024,
                parallelism: 2,
                version: Argon2Params::VERSION_13,
            }),
            ..CryptoSettings::default()
        };
        let (mut form, exact) = form_of(&odd);
        assert_eq!(form.argon2_memory_mib, 5);
        assert_eq!(exact, Some(5 * MIB + 1024));
        assert_eq!(settings_of(&form, exact), odd);
        form.argon2_memory_mib = 6;
        match settings_of(&form, exact).kdf {
            Kdf::Argon2id(params) => assert_eq!(params.memory_bytes, 6 * MIB),
            other => panic!("{other:?}"),
        }
    }
}
