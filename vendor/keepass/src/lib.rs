#![doc = include_str!("../README.md")]
#![recursion_limit = "1024"]
// Aegis: lints that the newer clippy of this workspace raises on unchanged upstream code; allowed
// here rather than reformatting the crate (see VENDORED.md).
#![allow(clippy::new_without_default, clippy::derivable_impls)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod compression;
pub mod config;
pub(crate) mod crypt;
pub mod db;
pub mod error;
pub(crate) mod format;

mod key;
mod secure;

pub use self::db::Database;

pub use self::key::DatabaseKey;
// Aegis: the KDF output of one file, to open and save it without the composite key
pub use self::key::{DerivedKey, DERIVED_KEY_LEN};
