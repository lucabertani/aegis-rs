//! Secret text that has to cross the boundary.

use std::fmt;

use zeroize::Zeroizing;

/// A secret crossing between app and GUI: a master password typed in the unlock screen, a
/// password typed in the editor, a TOTP secret, or a value the app reveals on request (an entry
/// password, a protected field, a TOTP code, a generated password).
///
/// The text is wiped when the value is dropped. `Debug` never shows it, there is no `Display`
/// and no `Clone`: every copy is explicit ([`copy_of`](Self::copy_of)).
///
/// What this does **not** cover: the copy a GUI framework keeps inside its own widgets (the
/// text of a password box, for instance) lives in framework strings that are not wiped. A GUI
/// keeps such copies only while the widget is on screen and clears them when told
/// ([`Transient::ClearSecretInputs`](crate::Transient::ClearSecretInputs),
/// [`Transient::Conceal`](crate::Transient::Conceal)).
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    /// Copies `text` into a new buffer of exactly its length, so that it is never reallocated
    /// and leaves no unwiped copy behind.
    pub fn copy_of(text: &str) -> Self {
        let mut owned = String::with_capacity(text.len());
        owned.push_str(text);
        Self(Zeroizing::new(owned))
    }

    /// Takes ownership of `text` and wipes it on drop. Copies left behind by earlier
    /// reallocations of that `String` (while it was being built) cannot be wiped: prefer
    /// [`copy_of`](Self::copy_of) from a buffer that is wiped by its owner.
    pub fn from_string(text: String) -> Self {
        Self(Zeroizing::new(text))
    }

    /// The secret text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Length in bytes (UTF-8).
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True when the text is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(<redacted>)")
    }
}

/// Whether a secret field holds a value, without the value (editor password, protected custom
/// field, TOTP secret).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct SecretState {
    /// The field holds a non-empty value.
    pub has_value: bool,
    /// The value was changed in this editing session (not saved yet).
    pub changed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copy_has_exact_capacity() {
        let secret = SecretText::copy_of("hunter2");
        assert_eq!(secret.as_str(), "hunter2");
        assert_eq!(secret.len(), 7);
        assert_eq!(secret.0.capacity(), 7);
        assert!(!secret.is_empty());
        assert!(SecretText::copy_of("").is_empty());
    }

    #[test]
    fn from_string_keeps_text() {
        let secret = SecretText::from_string(String::from("correct horse"));
        assert_eq!(secret.as_str(), "correct horse");
    }

    #[test]
    fn debug_does_not_leak() {
        let secret = SecretText::copy_of("hunter2");
        let shown = format!("{secret:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("redacted"));
    }
}
