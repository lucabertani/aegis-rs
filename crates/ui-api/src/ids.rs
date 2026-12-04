//! Opaque identifiers of the things a GUI shows and acts on.
//!
//! A GUI never interprets an identifier: it receives one in the state and gives it back in an
//! action. The raw value is reachable only so that a GUI can store it in its framework's own
//! model types (a Slint model row, say).

use std::fmt;

macro_rules! uuid_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 16]);

        impl $name {
            /// Builds the identifier from its 16 raw bytes (supplied by the app).
            pub const fn from_bytes(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }

            /// The 16 raw bytes.
            pub const fn as_bytes(&self) -> &[u8; 16] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", stringify!($name))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }
    };
}

macro_rules! token_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(u64);

        impl $name {
            /// Builds the identifier from its raw value (allocated by the app).
            pub const fn new(raw: u64) -> Self {
                Self(raw)
            }

            /// The raw value.
            pub const fn get(self) -> u64 {
                self.0
            }
        }
    };
}

uuid_id!(
    /// An entry. Stable across lock/unlock and across a GUI rebuild.
    EntryId
);
uuid_id!(
    /// A group. Stable across lock/unlock and across a GUI rebuild.
    GroupId
);
uuid_id!(
    /// A custom icon stored in the database.
    CustomIconId
);
uuid_id!(
    /// A passkey stored in an entry (Phase 7).
    PasskeyId
);

token_id!(
    /// An attachment of the entry shown in the detail pane or in the editor. Allocated by the
    /// app; valid while the entry (or the editor) that listed it is shown.
    AttachmentId
);
token_id!(
    /// A custom field of the entry shown in the detail pane or in the editor. Allocated by the
    /// app (fields are named in the file, and a name can change while editing); valid while the
    /// entry (or the editor) that listed it is shown.
    FieldId
);
token_id!(
    /// An additional URL of the entry shown in the detail pane (its position in the list) or in
    /// the editor (allocated by the app). Valid while the entry (or the editor) that listed it is
    /// shown.
    UrlId
);
token_id!(
    /// A history version of an entry. Allocated by the app; valid while the entry that listed
    /// it is shown.
    VersionId
);
token_id!(
    /// An open dialog.
    DialogId
);
token_id!(
    /// One of the choices (buttons) of a dialog.
    ChoiceId
);
token_id!(
    /// Version of a shared table (entry rows): a row order is valid only for the table revision
    /// it was computed on.
    Revision
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_values_round_trip() {
        let bytes = [7u8; 16];
        assert_eq!(EntryId::from_bytes(bytes).as_bytes(), &bytes);
        assert_eq!(FieldId::new(42).get(), 42);
        assert_ne!(GroupId::from_bytes([1; 16]), GroupId::from_bytes([2; 16]));
    }

    #[test]
    fn uuid_debug_is_hex() {
        let mut bytes = [0u8; 16];
        bytes[15] = 0xab;
        assert_eq!(
            format!("{:?}", EntryId::from_bytes(bytes)),
            "EntryId(000000000000000000000000000000ab)"
        );
    }
}
