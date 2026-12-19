//! Key custody's protection on macOS (Q10 of `PLAN-MACOS.md`): a random key in the login Keychain
//! of the user, which encrypts what Aegis keeps on disk.
//!
//! - The key is made at the first [`protect`](KeyProtector::protect), with the generator of the
//!   system, and kept as a password item of the Keychain ([`LABEL`]). It is never written anywhere
//!   else. A blob copied to another account or another computer is useless: the key is not there.
//! - The blob is AES-256-CBC with a random initial vector, then HMAC-SHA-256 of everything before
//!   it (encrypt, then authenticate), with two separate halves of the key. A damaged, truncated or
//!   foreign blob is refused before anything is decrypted.
//! - macOS lets only the program that made the item read it, recognised by its signature. After an
//!   update **it may ask the user** whether the new one may (accepted, Q18): so, unlike on Windows,
//!   a call can wait for an answer. It is made on the thread of the app, never on the one of the
//!   windows. A refusal is an error: the app asks for the master password, as for a missing file.
//! - The key is asked for once per run and then kept in memory, protected like the key of a locked
//!   database ([`MacMemoryProtector`]), so that the user is not asked twice at the start.
//! - An Aegis started with a data folder of its own (`--data-dir`: trials, D82) has an item of its
//!   own, named after the folder: it never meets the key of the user's Aegis.
//! - An item that is there but cannot be read is **never replaced**: the next start may read it.
//! - What cannot be wiped: the copies the system makes inside its own calls, and the `NSData` the
//!   key travels in.

use std::ffi::c_void;
use std::path::Path;

use objc2::rc::Retained;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSData, NSMutableDictionary, NSNumber, NSString};

use super::MacMemoryProtector;
use super::crypto::{
    BLOCK, KEY_LEN, MAC_LEN, Operation, Padding, aes256_cbc, hmac_sha256, random, same_mac,
};
use crate::wipe::Wiped;
use crate::{KeyProtector, MemoryProtector as _, PlatformError, SecretBytes};

/// The item of the Keychain: the service and the account that identify it.
const SERVICE: &str = "io.github.lucabertani.aegis";
const ACCOUNT: &str = "key custody";
/// Its name in Keychain Access and in the question macOS asks after an update.
const LABEL: &str = "Aegis key custody";

/// What a blob starts with: the format and its version.
const MAGIC: &[u8; 8] = b"AEGISMK1";
/// Authenticated with the blob and not written in it: keeps it apart from anything else that may
/// be protected with the same key one day. Not a secret.
const DOMAIN: &[u8] = b"Aegis key custody (Q10) v1";
/// One half encrypts, the other authenticates.
const STORED_LEN: usize = 2 * KEY_LEN;

/// `errSecDuplicateItem` and `errSecItemNotFound`.
const DUPLICATE_ITEM: i32 = -25299;
const ITEM_NOT_FOUND: i32 = -25300;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecClass: &'static NSString;
    static kSecClassGenericPassword: &'static NSString;
    static kSecAttrService: &'static NSString;
    static kSecAttrAccount: &'static NSString;
    static kSecAttrLabel: &'static NSString;
    static kSecValueData: &'static NSString;
    static kSecReturnData: &'static NSString;

    // the dictionaries are `CFDictionaryRef`, the same objects as `NSDictionary`
    fn SecItemAdd(attributes: *const c_void, result: *mut *mut AnyObject) -> i32;
    fn SecItemCopyMatching(query: *const c_void, result: *mut *mut AnyObject) -> i32;
    fn SecItemDelete(query: *const c_void) -> i32;
}

/// Whether [`KeyStore::add`] added the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Added {
    Yes,
    /// There is one already, left as it is.
    AlreadyThere,
}

/// Where the key is kept: the Keychain, or a pretended one in the tests.
trait KeyStore: Send {
    /// The key, `None` when there is none. May wait for the user.
    fn load(&self) -> Result<Option<Wiped<u8>>, PlatformError>;
    /// Keeps `key`, unless there is one already.
    fn add(&self, key: &[u8]) -> Result<Added, PlatformError>;
}

type Query = NSMutableDictionary<NSString, AnyObject>;

/// The item of the login Keychain with this service and this account.
struct Keychain {
    service: String,
    account: String,
}

impl Keychain {
    /// The item of the user's Aegis, or of the one with the data folder `folder`.
    fn of(folder: Option<&Path>) -> Self {
        Self {
            service: SERVICE.to_owned(),
            account: match folder {
                None => ACCOUNT.to_owned(),
                // the same folder written in two ways is the same item, as far as the text tells
                Some(folder) => {
                    let folder = std::path::absolute(folder).unwrap_or_else(|_| folder.into());
                    format!("{ACCOUNT}: {}", folder.display())
                }
            },
        }
    }

    /// The description of the item, to look for it or to add to.
    fn item(&self) -> Retained<Query> {
        let query = Query::new();
        // SAFETY: constants of the Security framework, set when it is loaded and never changed.
        let (class, password, service, account) = unsafe {
            (
                kSecClass,
                kSecClassGenericPassword,
                kSecAttrService,
                kSecAttrAccount,
            )
        };
        query.insert(class, password);
        query.insert(service, &*NSString::from_str(&self.service));
        query.insert(account, &*NSString::from_str(&self.account));
        query
    }

    /// Takes the item away; nothing to do when there is none.
    fn remove(&self) -> Result<(), PlatformError> {
        let query = self.item();
        // SAFETY: a live dictionary of the kind the function asks for, only read.
        match unsafe { SecItemDelete(Retained::as_ptr(&query).cast()) } {
            0 | ITEM_NOT_FOUND => Ok(()),
            status => Err(refused("SecItemDelete", status)),
        }
    }
}

/// Only the code of the system: it says nothing about the data.
fn refused(what: &str, status: i32) -> PlatformError {
    PlatformError::failed(format!("{what} failed: {status}"))
}

impl KeyStore for Keychain {
    fn load(&self) -> Result<Option<Wiped<u8>>, PlatformError> {
        let query = self.item();
        // SAFETY: a constant of the Security framework, as in `item`.
        query.insert(unsafe { kSecReturnData }, &*NSNumber::new_bool(true));
        let mut found: *mut AnyObject = std::ptr::null_mut();
        // SAFETY: a live dictionary, only read, and a valid place for the result.
        let status =
            unsafe { SecItemCopyMatching(Retained::as_ptr(&query).cast(), &raw mut found) };
        // SAFETY: the result is null or an object this caller owns (the rule of "Copy"), released
        // by `Retained` on every path.
        let found = unsafe { Retained::from_raw(found) };
        match status {
            0 => {
                let data = found
                    .and_then(|object| object.downcast::<NSData>().ok())
                    .ok_or_else(|| PlatformError::failed("the Keychain gave no data"))?;
                Ok(Some(Wiped(data.to_vec())))
            }
            ITEM_NOT_FOUND => Ok(None),
            status => Err(refused("SecItemCopyMatching", status)),
        }
    }

    fn add(&self, key: &[u8]) -> Result<Added, PlatformError> {
        let item = self.item();
        // SAFETY: constants of the Security framework, as in `item`.
        let (label, value) = unsafe { (kSecAttrLabel, kSecValueData) };
        item.insert(label, &*NSString::from_str(LABEL));
        item.insert(value, &*NSData::with_bytes(key));
        // SAFETY: a live dictionary, only read; no result is asked for.
        match unsafe { SecItemAdd(Retained::as_ptr(&item).cast(), std::ptr::null_mut()) } {
            0 => Ok(Added::Yes),
            DUPLICATE_ITEM => Ok(Added::AlreadyThere),
            status => Err(refused("SecItemAdd", status)),
        }
    }
}

/// Takes the key of the custody out of the Keychain (`--uninstall`): what was protected with it
/// cannot be read any more. Nothing to do when there is none. `folder` as in
/// [`MacKeyProtector::for_folder`].
pub fn forget_custody_key(folder: Option<&Path>) -> Result<(), PlatformError> {
    Keychain::of(folder).remove()
}

/// The two halves of the key, for one call.
struct Halves {
    encrypt: Wiped<u8>,
    authenticate: Wiped<u8>,
}

impl Halves {
    fn of(stored: &[u8]) -> Result<Self, PlatformError> {
        if stored.len() != STORED_LEN {
            return Err(PlatformError::failed(format!(
                "the key in the Keychain has {} bytes, not {STORED_LEN}",
                stored.len()
            )));
        }
        let (encrypt, authenticate) = stored.split_at(KEY_LEN);
        Ok(Self {
            encrypt: Wiped(encrypt.to_vec()),
            authenticate: Wiped(authenticate.to_vec()),
        })
    }

    fn half(bytes: &Wiped<u8>) -> Result<&[u8; KEY_LEN], PlatformError> {
        bytes
            .0
            .as_slice()
            .try_into()
            .map_err(|_| PlatformError::failed("half a key of the wrong length"))
    }

    /// The code of a blob up to its own code.
    fn code(&self, body: &[u8]) -> Result<[u8; MAC_LEN], PlatformError> {
        let mut data = Vec::with_capacity(DOMAIN.len() + body.len());
        data.extend_from_slice(DOMAIN);
        data.extend_from_slice(body);
        Ok(hmac_sha256(Self::half(&self.authenticate)?, &data))
    }

    fn seal(&self, secret: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let mut iv = [0_u8; BLOCK];
        random(&mut iv)?;
        let mut encrypted = vec![0_u8; secret.len() + BLOCK];
        let written = aes256_cbc(
            Operation::Encrypt,
            Padding::Pkcs7,
            Self::half(&self.encrypt)?,
            &iv,
            secret,
            &mut encrypted,
        )?;
        let mut blob = Vec::with_capacity(MAGIC.len() + BLOCK + written + MAC_LEN);
        blob.extend_from_slice(MAGIC);
        blob.extend_from_slice(&iv);
        blob.extend_from_slice(&encrypted[..written]);
        let code = self.code(&blob)?;
        blob.extend_from_slice(&code);
        Ok(blob)
    }

    fn open(&self, parts: &Parts<'_>) -> Result<SecretBytes, PlatformError> {
        if !same_mac(&self.code(parts.body)?, parts.code) {
            return Err(PlatformError::failed(
                "the protected data is damaged or was protected with another key",
            ));
        }
        let mut plain = Wiped(vec![0_u8; parts.encrypted.len()]);
        let written = aes256_cbc(
            Operation::Decrypt,
            Padding::Pkcs7,
            Self::half(&self.encrypt)?,
            parts.iv,
            parts.encrypted,
            &mut plain.0,
        )?;
        // exactly the final size, so that the copy never grows; `plain` is wiped on the way out
        let mut secret = Vec::with_capacity(written);
        secret.extend_from_slice(&plain.0[..written]);
        Ok(SecretBytes::new(secret))
    }
}

/// The parts of a blob whose shape is right.
struct Parts<'a> {
    /// Everything before the code.
    body: &'a [u8],
    iv: &'a [u8; BLOCK],
    encrypted: &'a [u8],
    code: &'a [u8],
}

impl<'a> Parts<'a> {
    fn of(blob: &'a [u8]) -> Option<Self> {
        let (body, code) = blob.split_at_checked(blob.len().checked_sub(MAC_LEN)?)?;
        let rest = body.strip_prefix(MAGIC.as_slice())?;
        let (iv, encrypted) = rest.split_first_chunk::<BLOCK>()?;
        (!encrypted.is_empty() && encrypted.len().is_multiple_of(BLOCK)).then_some(Self {
            body,
            iv,
            encrypted,
            code,
        })
    }
}

/// [`KeyProtector`] with the key in the login Keychain. Keeps the key, protected, from the first
/// use on.
pub struct MacKeyProtector {
    store: Box<dyn KeyStore>,
    memory: MacMemoryProtector,
    /// The key as [`MacMemoryProtector`] protected it.
    held: Option<Vec<u8>>,
}

impl std::fmt::Debug for MacKeyProtector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacKeyProtector")
            .field("held", &self.held.is_some())
            .finish_non_exhaustive()
    }
}

impl Default for MacKeyProtector {
    fn default() -> Self {
        Self::new()
    }
}

impl MacKeyProtector {
    /// A protector for the current user. Asks the Keychain nothing until it is used.
    pub fn new() -> Self {
        Self::for_folder(None)
    }

    /// The protector of the Aegis with the data folder `folder`; `None` is the user's one, with
    /// the default folder.
    pub fn for_folder(folder: Option<&Path>) -> Self {
        Self::with_store(Box::new(Keychain::of(folder)))
    }

    fn with_store(store: Box<dyn KeyStore>) -> Self {
        Self {
            store,
            memory: MacMemoryProtector::new(),
            held: None,
        }
    }

    /// The key: the one kept from before, or the one of the Keychain; `None` when there is none.
    fn key(&mut self) -> Result<Option<Halves>, PlatformError> {
        if let Some(held) = &self.held {
            let mut copy = Wiped(held.clone());
            self.memory.unprotect(&mut copy.0)?;
            return Halves::of(&copy.0).map(Some);
        }
        match self.store.load()? {
            Some(stored) => self.hold(stored).map(Some),
            None => Ok(None),
        }
    }

    /// The key, made now if the Keychain has none.
    fn key_or_new(&mut self) -> Result<Halves, PlatformError> {
        if let Some(key) = self.key()? {
            return Ok(key);
        }
        let mut fresh = Wiped(vec![0_u8; STORED_LEN]);
        random(&mut fresh.0)?;
        match self.store.add(&fresh.0)? {
            Added::Yes => self.hold(fresh),
            // another Aegis made one meanwhile: that one counts
            Added::AlreadyThere => self.key()?.ok_or_else(|| {
                PlatformError::failed("the key is in the Keychain and cannot be found")
            }),
        }
    }

    /// Keeps `stored` for the next calls, and gives it for this one.
    fn hold(&mut self, mut stored: Wiped<u8>) -> Result<Halves, PlatformError> {
        let halves = Halves::of(&stored.0)?;
        // a failure wipes the buffer and only means asking the Keychain again
        if self.memory.protect(&mut stored.0).is_ok() {
            self.held = Some(stored.0.clone());
        }
        Ok(halves)
    }
}

impl KeyProtector for MacKeyProtector {
    fn protect(&mut self, secret: &[u8]) -> Result<Vec<u8>, PlatformError> {
        if secret.is_empty() {
            return Err(PlatformError::failed("nothing to protect"));
        }
        self.key_or_new()?.seal(secret)
    }

    fn unprotect(&mut self, blob: &[u8]) -> Result<SecretBytes, PlatformError> {
        // before the Keychain is asked: a file that is not ours must not make macOS ask the user
        let parts = Parts::of(blob)
            .ok_or_else(|| PlatformError::failed("not data protected by Aegis on macOS"))?;
        self.key()?
            .ok_or_else(|| PlatformError::failed("the key is not in the Keychain"))?
            .open(&parts)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef-test-bytes-only";

    /// A pretended Keychain: what it holds, what it refuses and how often it was asked.
    #[derive(Default)]
    struct Pretended {
        key: Option<Vec<u8>>,
        refuses: bool,
        /// Put there by "another program" just before the next `add`.
        rival: Option<Vec<u8>>,
        loads: usize,
        adds: usize,
    }

    #[derive(Clone, Default)]
    struct Store(Arc<Mutex<Pretended>>);

    impl KeyStore for Store {
        fn load(&self) -> Result<Option<Wiped<u8>>, PlatformError> {
            let mut state = self.0.lock().unwrap();
            state.loads += 1;
            if state.refuses {
                return Err(refused("SecItemCopyMatching", -128));
            }
            Ok(state.key.clone().map(Wiped))
        }

        fn add(&self, key: &[u8]) -> Result<Added, PlatformError> {
            let mut state = self.0.lock().unwrap();
            state.adds += 1;
            if let Some(rival) = state.rival.take() {
                state.key = Some(rival);
            }
            if state.key.is_some() {
                return Ok(Added::AlreadyThere);
            }
            state.key = Some(key.to_vec());
            Ok(Added::Yes)
        }
    }

    fn protector(store: &Store) -> MacKeyProtector {
        MacKeyProtector::with_store(Box::new(store.clone()))
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn protect_then_unprotect_gives_the_secret_back() {
        let store = Store::default();
        for len in [1, 15, 16, 17, 32, 100, 5000] {
            let secret: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let blob = protector(&store).protect(&secret).unwrap();
            // another run of the program: only the Keychain is the same
            let back = protector(&store).unprotect(&blob).unwrap();
            assert_eq!(back.expose(), secret, "{len}");
        }
        assert_eq!(store.0.lock().unwrap().adds, 1);
    }

    #[test]
    fn the_blob_holds_neither_the_secret_nor_the_key() {
        let store = Store::default();
        let mut protector = protector(&store);
        let blob = protector.protect(SECRET).unwrap();
        let key = store.0.lock().unwrap().key.clone().unwrap();
        for piece in SECRET.chunks(8).chain(key.chunks(8)) {
            assert!(!contains(&blob, piece), "{piece:?}");
        }
        // the same secret twice: two different blobs
        assert_ne!(blob, protector.protect(SECRET).unwrap());
    }

    #[test]
    fn every_damage_is_an_error() {
        let store = Store::default();
        let mut protector = protector(&store);
        let blob = protector.protect(SECRET).unwrap();
        for at in 0..blob.len() {
            let mut damaged = blob.clone();
            damaged[at] ^= 0x5A;
            assert!(protector.unprotect(&damaged).is_err(), "byte {at}");
            assert!(protector.unprotect(&blob[..at]).is_err(), "cut at {at}");
        }
        let mut longer = blob.clone();
        longer.push(0);
        assert!(protector.unprotect(&longer).is_err());
        let error = protector.unprotect(&blob[..blob.len() / 2]).unwrap_err();
        assert!(!error.detail.contains("0123456789"), "{error}");
        assert_eq!(protector.unprotect(&blob).unwrap().expose(), SECRET);
    }

    #[test]
    fn another_account_cannot_open_the_blob() {
        let blob = protector(&Store::default()).protect(SECRET).unwrap();
        // no key there, and no key is made by trying
        let empty = Store::default();
        assert!(protector(&empty).unprotect(&blob).is_err());
        assert_eq!(empty.0.lock().unwrap().adds, 0);
        // a key of its own
        let other = Store::default();
        let mut theirs = protector(&other);
        theirs.protect(b"theirs").unwrap();
        assert!(theirs.unprotect(&blob).is_err());
    }

    #[test]
    fn a_file_that_is_not_ours_never_reaches_the_keychain() {
        let store = Store::default();
        let mut protector = protector(&store);
        assert!(protector.unprotect(&[]).is_err());
        assert!(protector.unprotect(b"not a blob at all").is_err());
        assert!(protector.unprotect(&[0; 400]).is_err());
        // the start of a blob of Windows
        assert!(
            protector
                .unprotect(&[1, 0, 0, 0, 0xd0, 0x8c, 0x9d, 0xdf])
                .is_err()
        );
        assert!(protector.protect(&[]).is_err());
        assert_eq!(store.0.lock().unwrap().loads, 0);
    }

    #[test]
    fn the_keychain_is_asked_once_per_run() {
        let store = Store::default();
        let blob = protector(&store).protect(SECRET).unwrap();
        store.0.lock().unwrap().loads = 0;
        let mut next_run = protector(&store);
        for _ in 0..3 {
            assert_eq!(next_run.unprotect(&blob).unwrap().expose(), SECRET);
            next_run.protect(SECRET).unwrap();
        }
        assert_eq!(store.0.lock().unwrap().loads, 1);
        // what is kept in memory is not the key as it is
        let key = store.0.lock().unwrap().key.clone().unwrap();
        assert_ne!(next_run.held.as_deref(), Some(key.as_slice()));
    }

    #[test]
    fn a_refusal_is_an_error_and_never_replaces_the_key() {
        let store = Store::default();
        let blob = protector(&store).protect(SECRET).unwrap();
        store.0.lock().unwrap().refuses = true;
        let mut refused = protector(&store);
        assert!(refused.unprotect(&blob).is_err());
        assert!(refused.protect(SECRET).is_err());
        assert_eq!(store.0.lock().unwrap().adds, 1);
        // the user says yes the next time: the blob is still good
        store.0.lock().unwrap().refuses = false;
        assert_eq!(refused.unprotect(&blob).unwrap().expose(), SECRET);
    }

    #[test]
    fn two_programs_that_make_the_key_together_end_with_the_same_one() {
        let store = Store::default();
        let rival = vec![7_u8; STORED_LEN];
        store.0.lock().unwrap().rival = Some(rival.clone());
        let blob = protector(&store).protect(SECRET).unwrap();
        assert_eq!(store.0.lock().unwrap().key, Some(rival));
        assert_eq!(protector(&store).unprotect(&blob).unwrap().expose(), SECRET);
    }

    #[test]
    fn a_key_of_the_wrong_length_is_an_error() {
        let store = Store::default();
        store.0.lock().unwrap().key = Some(vec![1; 10]);
        assert!(protector(&store).protect(SECRET).is_err());
        assert_eq!(store.0.lock().unwrap().key, Some(vec![1; 10]));
    }

    #[test]
    fn a_data_folder_of_its_own_has_a_key_of_its_own() {
        let users = Keychain::of(None);
        let trial = Keychain::of(Some(Path::new("/tmp/trial")));
        assert_eq!(users.account, "key custody");
        assert_eq!(trial.account, "key custody: /tmp/trial");
        assert_eq!(users.service, trial.service);
        let again = Keychain::of(Some(Path::new("/tmp/./trial/")));
        assert_eq!(again.account.trim_end_matches('/'), trial.account);
    }

    #[test]
    fn nothing_of_the_key_is_printed() {
        let store = Store::default();
        let mut protector = protector(&store);
        protector.protect(SECRET).unwrap();
        assert_eq!(
            format!("{protector:?}"),
            "MacKeyProtector { held: true, .. }"
        );
    }

    /// The real login Keychain, with an item of its own that is taken away at the end. Not part of
    /// the suite, which must not write in the Keychain of whoever runs it:
    /// `cargo test -p aegis-platform --lib -- --ignored the_login_keychain`
    #[test]
    #[ignore = "writes an item in the login Keychain of the user"]
    fn the_login_keychain_keeps_the_key() {
        struct Removed(Keychain);
        impl Drop for Removed {
            fn drop(&mut self) {
                self.0.remove().unwrap();
            }
        }
        let keychain = || Keychain {
            service: format!("{SERVICE}.test-{}", std::process::id()),
            account: ACCOUNT.to_owned(),
        };
        let item = Removed(keychain());
        assert!(item.0.load().unwrap().is_none());
        let blob = MacKeyProtector::with_store(Box::new(keychain()))
            .protect(SECRET)
            .unwrap();
        assert_eq!(item.0.load().unwrap().unwrap().0.len(), STORED_LEN);
        assert_eq!(item.0.add(&[0; STORED_LEN]).unwrap(), Added::AlreadyThere);
        let back = MacKeyProtector::with_store(Box::new(keychain()))
            .unprotect(&blob)
            .unwrap();
        assert_eq!(back.expose(), SECRET);
        item.0.remove().unwrap();
        assert!(item.0.load().unwrap().is_none());
        // once more: nothing to take away is not an error
        item.0.remove().unwrap();
    }
}
