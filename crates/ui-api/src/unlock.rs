//! Unlock screen: open an existing database, or create a new one, with its encryption settings.

use crate::Bounds;

/// The screen shown while no database is unlocked.
///
/// Typed passwords are not part of this state: the GUI's password box holds them until the user
/// submits, then they travel once in the action and the GUI clears the box
/// ([`Transient::ClearSecretInputs`](crate::Transient::ClearSecretInputs)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockScreen {
    /// Path of the database to open, for display and editing.
    pub database_path: String,
    /// Path of the key file to use, if one is chosen.
    pub key_file_path: Option<String>,
    /// Unlocking with the operating system (Windows Hello, D11) is offered.
    pub system_unlock_available: bool,
    /// The key is being derived: inputs disabled, progress shown.
    pub busy: bool,
    /// Why the last attempt failed, translated.
    pub error: Option<String>,
    /// `Some` while the "new database" form is shown instead of the unlock form.
    pub create: Option<Box<CreateForm>>,
}

/// The "new database" form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateForm {
    /// Where the file will be created.
    pub path: String,
    /// Key file to protect the database with.
    pub key_file: KeyFileChoice,
    /// Encryption settings (D45 defaults supplied by the app).
    pub crypto: CryptoForm,
    /// Limits of the encryption settings.
    pub crypto_limits: CryptoLimits,
    /// The database is being created.
    pub busy: bool,
    /// Why the last attempt failed, translated.
    pub error: Option<String>,
}

/// Which key file protects a database being created or changed.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyFileChoice {
    /// No key file.
    None,
    /// An existing key file at this path.
    Existing(String),
    /// A new key file the app generates at this path.
    Generate(String),
}

/// Cipher of the database file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CipherChoice {
    /// AES-256.
    Aes256,
    /// Twofish.
    Twofish,
    /// ChaCha20.
    ChaCha20,
}

/// Key derivation function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KdfChoice {
    /// AES-KDF.
    AesKdf,
    /// Argon2d (default of a new database, D45).
    Argon2d,
    /// Argon2id.
    Argon2id,
}

/// Encryption settings as the form edits them. Only the fields of the chosen KDF matter; the
/// others keep their values so that switching back and forth does not lose them. Settings that
/// are never offered (Argon2 0x10, no inner encryption, D45) are not representable here; the
/// inner stream is always ChaCha20 for settings Aegis writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CryptoForm {
    /// Cipher.
    pub cipher: CipherChoice,
    /// Key derivation function.
    pub kdf: KdfChoice,
    /// AES-KDF rounds.
    pub aes_rounds: u64,
    /// Argon2 iterations.
    pub argon2_iterations: u64,
    /// Argon2 memory in MiB. For an existing file whose memory is not a whole number of MiB the
    /// app shows it rounded and keeps the exact value unless this field is changed.
    pub argon2_memory_mib: u64,
    /// Argon2 lanes.
    pub argon2_parallelism: u64,
    /// GZip compression.
    pub compression: bool,
}

/// Limits of [`CryptoForm`]'s numbers, supplied by the app (from the core's validation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CryptoLimits {
    /// AES-KDF rounds.
    pub aes_rounds: Bounds,
    /// Argon2 iterations.
    pub argon2_iterations: Bounds,
    /// Argon2 memory in MiB.
    pub argon2_memory_mib: Bounds,
    /// Argon2 lanes.
    pub argon2_parallelism: Bounds,
}
