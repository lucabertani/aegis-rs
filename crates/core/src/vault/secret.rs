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

#[cfg(test)]
mod tests {
    use super::*;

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
