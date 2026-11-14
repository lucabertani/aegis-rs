//! The key of one database file, kept by key custody (decisions D10, D38, D74).

use std::fmt;

use zeroize::Zeroizing;

/// The key that opens one database file, without the password or the key file.
///
/// The bytes are the output of the file's key derivation function (KDBX 4's "transformed key":
/// the KDF named in the file's header, with its parameters and its random seed, applied to the
/// composite key made from the password and/or key file). The file's encryption and HMAC keys are
/// hashes of these bytes and of the file's master seed, so they open the file, but:
///
/// - they open only a file whose header has the same KDF parameters and seed: another database
///   protected by the same password has another seed (drawn at random at each save), so another
///   file key. A copy of the file (a backup, or a [save as](super::VaultFile::save_as) of a vault
///   opened with this key) has the same seed and opens with it too;
/// - the password, the key file and the composite key cannot be computed from them (the KDF is
///   one-way; AES-KDF ends with SHA-256): finding the password means trying candidates through
///   the KDF, the same work as attacking the file itself.
///
/// When the key stops working: a save of a vault holding the password/key file draws a new KDF
/// seed, so every such save makes a new file key, and the previous one does not open the new
/// file (get the new one with [`Vault::file_key`](super::Vault::file_key) or the value returned by
/// [`VaultFile::save_returning_key`](super::VaultFile::save_returning_key)). A vault opened with a
/// file key saves with the same seed and the same file key (see
/// [`Vault::open_with_file_key`](super::Vault::open_with_file_key)). A change of password, key
/// file or key derivation settings, once saved, always makes the old file key useless.
///
/// The bytes are wiped when the value is dropped; `Debug` does not show them. Not `Clone`: every
/// [`Vault::file_key`](super::Vault::file_key) call makes a new copy, so a copy exists only where
/// it was asked for.
pub struct FileKey(Zeroizing<Vec<u8>>);

impl FileKey {
    /// Length of a file key made by Aegis (32 bytes). [`from_bytes`](Self::from_bytes) accepts
    /// any length; a key of another length simply does not open any file.
    pub const LEN: usize = keepass::DERIVED_KEY_LEN;

    /// The file key with these bytes (copied into a wiped-on-drop buffer; the caller remains
    /// responsible for wiping its own copy). Nothing is checked here: a wrong key (of any length)
    /// is refused when opening, as a wrong password is.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut owned = Vec::with_capacity(bytes.len());
        owned.extend_from_slice(bytes);
        Self(Zeroizing::new(owned))
    }

    /// The raw bytes of the key, to be protected by the platform before they are stored. Whoever
    /// holds them can open the file (see the type's documentation).
    pub fn expose_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The key of a file the backend opened or wrote.
    pub(crate) fn from_derived(key: &keepass::DerivedKey) -> Self {
        Self::from_bytes(key.transformed_key())
    }
}

impl fmt::Debug for FileKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileKey(<redacted>)")
    }
}
