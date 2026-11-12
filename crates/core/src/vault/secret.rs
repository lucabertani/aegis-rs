//! Owned secret text returned by the explicit secret accessors.

use std::fmt;

use zeroize::Zeroizing;

/// A copy of a secret value (an entry password or a protected field), wiped from memory when
/// dropped. `Debug` never shows the text.
///
/// Values of this type are only produced by the explicit secret accessors
/// ([`EntryView::password`](super::EntryView::password),
/// [`EntryView::field_secret`](super::EntryView::field_secret)); listing never creates one.
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Copies `text` into a new buffer of exactly its length (so it is never reallocated and
    /// no unzeroized copy is left behind).
    pub(crate) fn copy_of(text: &str) -> Self {
        let mut owned = String::with_capacity(text.len());
        owned.push_str(text);
        Self(Zeroizing::new(owned))
    }

    /// The secret text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Length of the secret in bytes (UTF-8).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when the secret is the empty string.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

/// A copy of secret bytes (the content of an attachment), wiped from memory when dropped.
/// `Debug` never shows the content.
///
/// Only produced by [`Vault::read_attachment`](super::Vault::read_attachment) and
/// [`Vault::read_history_attachment`](super::Vault::read_history_attachment).
pub struct SecretBytes(Zeroizing<Vec<u8>>);

impl SecretBytes {
    /// Copies `bytes` into a new buffer of exactly their length (so it is never reallocated and
    /// no unzeroized copy is left behind).
    pub(crate) fn copy_of(bytes: &[u8]) -> Self {
        let mut owned = Vec::with_capacity(bytes.len());
        owned.extend_from_slice(bytes);
        Self(Zeroizing::new(owned))
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when there are no bytes (an empty attachment).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for SecretBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBytes")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_bytes_keep_content_and_exact_capacity() {
        let secret = SecretBytes::copy_of(&[0, 1, 2, 255]);
        assert_eq!(secret.as_slice(), [0, 1, 2, 255]);
        assert_eq!(secret.len(), 4);
        assert_eq!(secret.0.capacity(), 4);
        assert!(!secret.is_empty());
        assert!(SecretBytes::copy_of(&[]).is_empty());
        assert!(!format!("{secret:?}").contains("255"));
    }

    #[test]
    fn copy_keeps_text_and_exact_capacity() {
        let secret = SecretString::copy_of("hunter2");
        assert_eq!(secret.as_str(), "hunter2");
        assert_eq!(secret.len(), 7);
        assert!(!secret.is_empty());
        assert_eq!(secret.0.capacity(), 7);
        assert!(SecretString::copy_of("").is_empty());
    }

    #[test]
    fn debug_output_does_not_leak_the_secret() {
        let secret = SecretString::copy_of("hunter2");
        let shown = format!("{secret:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("redacted"));
    }
}
