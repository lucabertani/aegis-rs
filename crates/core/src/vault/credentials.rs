//! The master key of a database: a password, a key file, or both.

use std::{
    fmt,
    fs::File,
    io::{self, Read},
    path::Path,
};

use zeroize::Zeroizing;

/// Size of the first read buffer when the length of a key file is not known in advance.
const KEY_FILE_INITIAL_CAPACITY: usize = 1024;

/// Password and/or key file contents that unlock a database.
///
/// Both parts are kept in buffers that are wiped when the value is dropped, and `Debug` only
/// shows which parts are present. An empty password (`Some("")`) is a valid password, distinct
/// from no password, as in KeePass.
///
/// The key file is held as its raw contents; how they are turned into key material (KeePass XML
/// key file v1/v2, 32-byte binary, 64-character hex, or a hash of any other file) is decided
/// when the database is opened or saved. A version 2.0 XML key file carries a check code (the
/// `Hash` attribute, the first 4 bytes of the key's SHA-256); one that is missing or wrong makes
/// the open or save fail with [`Error::CorruptKeyFile`](super::Error::CorruptKeyFile), as
/// KeePassXC refuses such a file.
#[derive(Default)]
pub struct Credentials {
    password: Option<Zeroizing<String>>,
    key_file: Option<Zeroizing<Vec<u8>>>,
}

impl Credentials {
    /// Credentials with neither a password nor a key file. Opening a database with them fails
    /// with [`Error::NoCredentials`](super::Error::NoCredentials).
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the password, replacing any previous one. The text is copied into a wiped-on-drop
    /// buffer; the caller remains responsible for wiping its own copy.
    pub fn with_password(mut self, password: &str) -> Self {
        let mut owned = String::with_capacity(password.len());
        owned.push_str(password);
        self.password = Some(Zeroizing::new(owned));
        self
    }

    /// Sets the key file from its contents, replacing any previous one. The bytes are copied
    /// into a wiped-on-drop buffer; the caller remains responsible for wiping its own copy.
    pub fn with_key_file(mut self, contents: &[u8]) -> Self {
        let mut owned = Vec::with_capacity(contents.len());
        owned.extend_from_slice(contents);
        self.key_file = Some(Zeroizing::new(owned));
        self
    }

    /// Sets the key file by reading `source` to the end. Every buffer the contents pass through
    /// is wiped.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of `source`.
    pub fn with_key_file_from(mut self, source: &mut dyn Read) -> io::Result<Self> {
        self.key_file = Some(read_secret(source, KEY_FILE_INITIAL_CAPACITY)?);
        Ok(self)
    }

    /// Sets the key file by reading the file at `path`.
    ///
    /// # Errors
    ///
    /// Returns the I/O error of opening or reading the file.
    pub fn with_key_file_path(mut self, path: &Path) -> io::Result<Self> {
        let mut file = File::open(path)?;
        let hint = file
            .metadata()
            .ok()
            .and_then(|m| usize::try_from(m.len()).ok())
            .unwrap_or(KEY_FILE_INITIAL_CAPACITY);
        self.key_file = Some(read_secret(&mut file, hint)?);
        Ok(self)
    }

    /// Sets the key file from a [`KeyFile`] (read earlier, or [generated](KeyFile::generate)),
    /// replacing any previous one. The contents move over without a copy.
    pub fn with_key(mut self, key_file: KeyFile) -> Self {
        self.key_file = Some(key_file.0);
        self
    }

    /// Replaces or removes the password; the old one is wiped.
    pub(crate) fn replace_password(&mut self, password: Option<&str>) {
        self.password = password.map(|text| {
            let mut owned = String::with_capacity(text.len());
            owned.push_str(text);
            Zeroizing::new(owned)
        });
    }

    /// Replaces or removes the key file; the old one is wiped.
    pub(crate) fn replace_key_file(&mut self, key_file: Option<KeyFile>) {
        self.key_file = key_file.map(|key| key.0);
    }

    /// The password, for [`ParkedKey`](super::ParkedKey); never shown or logged.
    pub(crate) fn password_text(&self) -> Option<&str> {
        self.password.as_ref().map(|text| text.as_str())
    }

    /// The contents of the key file, for [`ParkedKey`](super::ParkedKey).
    pub(crate) fn key_file_bytes(&self) -> Option<&[u8]> {
        self.key_file.as_ref().map(|bytes| bytes.as_slice())
    }

    /// True when a password is set.
    pub fn has_password(&self) -> bool {
        self.password.is_some()
    }

    /// True when a key file is set.
    pub fn has_key_file(&self) -> bool {
        self.key_file.is_some()
    }

    /// True when neither a password nor a key file is set.
    pub fn is_empty(&self) -> bool {
        self.password.is_none() && self.key_file.is_none()
    }

    /// The key in the form the KDBX backend takes. The backend copies both parts into its own
    /// wiped-on-drop key, which is consumed (and wiped) by the open or save call.
    pub(crate) fn database_key(&self) -> io::Result<keepass::DatabaseKey> {
        let mut key = keepass::DatabaseKey::new();
        if let Some(password) = &self.password {
            key = key.with_password(password);
        }
        if let Some(key_file) = &self.key_file {
            key = key.with_keyfile(&mut key_file.as_slice())?;
        }
        Ok(key)
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = |present: bool| if present { "<redacted>" } else { "<none>" };
        f.debug_struct("Credentials")
            .field(
                "password",
                &format_args!("{}", redacted(self.has_password())),
            )
            .field(
                "key_file",
                &format_args!("{}", redacted(self.has_key_file())),
            )
            .finish()
    }
}

/// The contents of a key file, wiped when dropped. `Debug` never shows them.
///
/// Used to change the key file of an open database ([`Vault::set_key_file`]) and to make a new
/// one ([`KeyFile::generate`]); [`Credentials::with_key`] puts it into credentials.
///
/// [`Vault::set_key_file`]: super::Vault::set_key_file
pub struct KeyFile(Zeroizing<Vec<u8>>);

/// Number of random bytes in a generated key file (the key itself).
const GENERATED_KEY_LEN: usize = 32;

impl KeyFile {
    /// The key file with these contents (copied into a wiped-on-drop buffer).
    pub fn from_bytes(contents: &[u8]) -> Self {
        let mut owned = Vec::with_capacity(contents.len());
        owned.extend_from_slice(contents);
        Self(Zeroizing::new(owned))
    }

    /// Reads a key file from `source` to the end; every buffer the contents pass through is
    /// wiped.
    ///
    /// # Errors
    ///
    /// The I/O error of `source`.
    pub fn from_reader(source: &mut dyn Read) -> io::Result<Self> {
        read_secret(source, KEY_FILE_INITIAL_CAPACITY).map(Self)
    }

    /// Reads the key file at `path`.
    ///
    /// # Errors
    ///
    /// The I/O error of opening or reading the file.
    pub fn from_path(path: &Path) -> io::Result<Self> {
        Credentials::new()
            .with_key_file_path(path)
            .map(|mut credentials| match credentials.key_file.take() {
                Some(contents) => Self(contents),
                None => unreachable!("with_key_file_path sets the key file"),
            })
    }

    /// A new random key file in the format KeePassXC 2.8 writes (`db-create --set-key-file`,
    /// "Generate" in its key file dialog): KeePass XML key file version 2.0, a 256-bit key from
    /// the system's random source, written as 64 upper-case hex digits in groups of 8, with the
    /// `Hash` attribute KeePass and KeePassXC check (first 4 bytes of the key's SHA-256).
    ///
    /// The key file is not written anywhere: save it with [`write_new`](Self::write_new) (or
    /// [`as_bytes`](Self::as_bytes)) before saving a database that uses it.
    ///
    /// # Errors
    ///
    /// The system's random source failed.
    pub fn generate() -> io::Result<Self> {
        let mut key = Zeroizing::new([0u8; GENERATED_KEY_LEN]);
        getrandom::fill(key.as_mut_slice()).map_err(io::Error::other)?;
        Ok(Self::v2_xml(&key))
    }

    /// The KeePass 2.0 XML key file holding `key`.
    fn v2_xml(key: &[u8; GENERATED_KEY_LEN]) -> Self {
        use sha2::{Digest, Sha256};

        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<KeyFile>\n    <Meta>\n        <Version>2.0</Version>\n    </Meta>\n    <Key>\n        <Data Hash=\"";
        const TAIL: &str = "        </Data>\n    </Key>\n</KeyFile>\n";
        // 4 lines of 4 groups: "            XXXXXXXX XXXXXXXX XXXXXXXX XXXXXXXX\n"
        const LINE_LEN: usize = 12 + 4 * 8 + 3 + 1;

        let mut digest = Sha256::digest(key);
        let capacity = HEAD.len() + 8 + 3 + 2 * LINE_LEN + TAIL.len();
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        let hex = |out: &mut Vec<u8>, byte: u8| {
            out.push(HEX[usize::from(byte >> 4)]);
            out.push(HEX[usize::from(byte & 0x0f)]);
        };
        out.extend_from_slice(HEAD.as_bytes());
        for &byte in &digest[..4] {
            hex(&mut out, byte);
        }
        out.extend_from_slice(b"\">\n");
        for line in key.chunks(16) {
            out.extend_from_slice(b"            ");
            for (i, group) in line.chunks(4).enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                for &byte in group {
                    hex(&mut out, byte);
                }
            }
            out.push(b'\n');
        }
        out.extend_from_slice(TAIL.as_bytes());
        zeroize::Zeroize::zeroize(digest.as_mut_slice());
        debug_assert_eq!(out.len(), capacity, "no reallocation");
        Self(out)
    }

    /// The contents of the key file, e.g. to write it to disk.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Writes the key file to a new file at `path`, flushed to disk. Never replaces an existing
    /// file.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::AlreadyExists`] when something is at `path`, or the error of creating,
    /// writing or syncing the file (a partly written file is removed).
    pub fn write_new(&self, path: &Path) -> io::Result<()> {
        use std::io::Write;

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        let written = file.write_all(&self.0).and_then(|()| file.sync_all());
        if written.is_err() {
            drop(file);
            let _ = std::fs::remove_file(path);
        }
        written
    }
}

impl fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyFile(<redacted>)")
    }
}

/// Reads `source` to the end into a wiped-on-drop buffer. The buffer grows by copying into a
/// new zeroed buffer and wiping the old one, so no unwiped copy of the contents is left in freed
/// memory (unlike `Read::read_to_end`, whose reallocations free the old block as is).
fn read_secret(source: &mut dyn Read, capacity_hint: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    // one byte more than the hint, so that reading a file of exactly the hinted size sees EOF
    // without growing
    let mut buf = Zeroizing::new(vec![0u8; capacity_hint.saturating_add(1).max(64)]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            let mut bigger = Zeroizing::new(vec![0u8; buf.len().saturating_mul(2)]);
            bigger[..len].copy_from_slice(&buf[..len]);
            buf = bigger;
        }
        match source.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    // the bytes past `len` stay in the capacity, which `Zeroizing<Vec<u8>>` wipes as a whole
    buf.truncate(len);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader that returns its data a few bytes at a time, with an interruption.
    struct Trickle<'a> {
        data: &'a [u8],
        interrupted: bool,
    }

    impl Read for Trickle<'_> {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let n = self.data.len().min(out.len()).min(7);
            out[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    #[test]
    fn read_secret_reads_everything_and_grows() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut source = Trickle {
            data: &data,
            interrupted: false,
        };
        let read = read_secret(&mut source, 10).expect("read succeeds");
        assert_eq!(read.as_slice(), data.as_slice());
    }

    #[test]
    fn read_secret_with_exact_hint_does_not_grow() {
        let data = [7u8; 300];
        let read = read_secret(&mut &data[..], 300).expect("read succeeds");
        assert_eq!(read.len(), 300);
        assert_eq!(read.capacity(), 301);
    }

    #[test]
    fn read_secret_reports_errors() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("boom"))
            }
        }
        let err = read_secret(&mut Failing, 10).expect_err("read fails");
        assert_eq!(err.to_string(), "boom");
    }

    #[test]
    fn builder_sets_parts() {
        let none = Credentials::new();
        assert!(none.is_empty() && !none.has_password() && !none.has_key_file());

        let pw = Credentials::new().with_password("");
        assert!(pw.has_password() && !pw.has_key_file() && !pw.is_empty());

        let kf = Credentials::new()
            .with_key_file_from(&mut &b"key file"[..])
            .expect("read succeeds");
        assert!(kf.has_key_file() && !kf.has_password());
        assert_eq!(
            kf.key_file.as_deref().map(Vec::as_slice),
            Some(&b"key file"[..])
        );

        let both = Credentials::new().with_password("pw").with_key_file(b"kf");
        assert!(both.has_password() && both.has_key_file());
    }

    #[test]
    fn missing_key_file_path_is_an_io_error() {
        let err = Credentials::new()
            .with_key_file_path(Path::new("this/file/does/not/exist.keyx"))
            .expect_err("no such file");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
    }

    /// KeePassXC 2.8 wrote `testdata/spike.keyx` (`db-create --set-key-file`); the same key
    /// gives the same file byte for byte.
    #[test]
    fn generated_key_file_matches_keepassxc_format() {
        let path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/spike.keyx");
        let keepassxc = std::fs::read(path).expect("spike.keyx");
        let key: [u8; 32] = [
            0x7C, 0x9B, 0x88, 0xDF, 0xD7, 0x1B, 0xE0, 0x7A, 0x69, 0x01, 0xA4, 0x05, 0xDC, 0x39,
            0x26, 0x13, 0xEB, 0x2E, 0x74, 0x84, 0x07, 0xE7, 0x6F, 0x9C, 0xFC, 0x14, 0x7B, 0x94,
            0xE5, 0x9D, 0xB8, 0x66,
        ];
        assert_eq!(
            String::from_utf8_lossy(KeyFile::v2_xml(&key).as_bytes()),
            String::from_utf8_lossy(&keepassxc)
        );
    }

    #[test]
    fn generated_key_files_differ_and_parse() {
        let a = KeyFile::generate().expect("random");
        let b = KeyFile::generate().expect("random");
        assert_ne!(a.as_bytes(), b.as_bytes());
        let text = std::str::from_utf8(a.as_bytes()).expect("utf-8");
        assert!(text.contains("<Version>2.0</Version>"));
        assert_eq!(a.as_bytes().len(), b.as_bytes().len());
        assert_eq!(a.0.capacity(), a.0.len(), "built without reallocating");
        assert_eq!(format!("{a:?}"), "KeyFile(<redacted>)");
        let creds = Credentials::new().with_key(a);
        assert!(creds.has_key_file() && !creds.has_password());
    }

    #[test]
    fn key_file_constructors_and_write_new() {
        let dir = std::env::temp_dir().join(format!("aegis-core-keyfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("new.keyx");
        let key = KeyFile::generate().expect("random");
        key.write_new(&path).expect("written");
        assert_eq!(
            key.write_new(&path).expect_err("exists").kind(),
            io::ErrorKind::AlreadyExists
        );
        let read = KeyFile::from_path(&path).expect("read");
        assert_eq!(read.as_bytes(), key.as_bytes());
        let from_reader = KeyFile::from_reader(&mut key.as_bytes()).expect("read");
        assert_eq!(from_reader.as_bytes(), key.as_bytes());
        assert_eq!(KeyFile::from_bytes(b"abc").as_bytes(), b"abc");
        assert_eq!(
            KeyFile::from_path(&dir.join("missing"))
                .expect_err("missing")
                .kind(),
            io::ErrorKind::NotFound
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn replacing_parts() {
        let mut creds = Credentials::new().with_password("a").with_key_file(b"k");
        creds.replace_password(None);
        assert!(!creds.has_password() && creds.has_key_file());
        creds.replace_key_file(None);
        assert!(creds.is_empty());
        creds.replace_password(Some("b"));
        creds.replace_key_file(Some(KeyFile::from_bytes(b"k2")));
        assert_eq!(creds.password.as_deref().map(String::as_str), Some("b"));
        assert_eq!(
            creds.key_file.as_deref().map(Vec::as_slice),
            Some(&b"k2"[..])
        );
    }

    #[test]
    fn debug_output_does_not_leak_secrets() {
        let creds = Credentials::new()
            .with_password("hunter2")
            .with_key_file(b"key-file-bytes");
        let shown = format!("{creds:?}");
        assert!(!shown.contains("hunter2"));
        assert!(!shown.contains("key-file-bytes"));
        assert!(!shown.contains("107")); // not even as byte values
        assert_eq!(
            shown,
            "Credentials { password: <redacted>, key_file: <redacted> }"
        );
        assert_eq!(
            format!("{:?}", Credentials::new()),
            "Credentials { password: <none>, key_file: <none> }"
        );
    }
}
