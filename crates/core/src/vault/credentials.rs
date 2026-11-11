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
/// when the database is opened.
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
