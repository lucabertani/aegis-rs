//! Tests of `VaultFile`: atomic save with fault injection, change detection, refusal to
//! overwrite external changes. Every test works on copies of `testdata/` files in its own
//! directory under the system temp directory; nothing is ever written inside `testdata/`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    cell::{Cell, RefCell},
    ffi::OsString,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use super::*;
use crate::vault::{FileFormat, KdbxVersion, atomic::FsFile, detect_format};

// ---- helpers --------------------------------------------------------------------------------

pub(crate) fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

/// `aegis-unknown.kdbx` is the fastest file to decrypt (AES-KDF, 10,000 rounds).
pub(crate) const FAST: &str = "aegis-unknown.kdbx";
pub(crate) const FAST_PW: &str = "aegis-unknown-pw";
pub(crate) const XC_PW: &str = "spike-ref-pw";
const SPIKE_PW: &str = "spike-test-pw-1";

pub(crate) fn password(pw: &str) -> Credentials {
    Credentials::new().with_password(pw)
}

/// Credentials of a `testdata/` file (see `testdata/README.md`).
pub(crate) fn credentials_for(name: &str) -> Credentials {
    match name {
        FAST => password(FAST_PW),
        "small-keyfile.kdbx" => password("spike-test-pw-keyfile")
            .with_key_file_path(&testdata("spike.keyx"))
            .expect("key file"),
        n if n.starts_with("xc-ref-") => password(XC_PW),
        _ => password(SPIKE_PW),
    }
}

/// A fresh directory under the system temp directory, removed (with its content) on drop.
pub(crate) struct TestDir(pub(crate) PathBuf);

impl TestDir {
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aegis-core-test-{}-{n}-{label}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    /// Copies `testdata/<name>` into the directory.
    pub(crate) fn copy(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::copy(testdata(name), &path).unwrap();
        path
    }

    /// Sorted names of the files in the directory.
    pub(crate) fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.0) {
            for entry in entries.flatten() {
                set_readonly(&entry.path(), false);
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn set_readonly(path: &Path, readonly: bool) {
    if let Ok(meta) = fs::metadata(path) {
        let mut permissions = meta.permissions();
        #[allow(clippy::permissions_set_readonly_false)] // test cleanup of our own files
        permissions.set_readonly(readonly);
        let _ = fs::set_permissions(path, permissions);
    }
}

/// Overwrites `path` in place (same file, not a rename) with `data`.
fn overwrite_in_place(path: &Path, data: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(path)
        .unwrap();
    file.write_all(data).unwrap();
}

fn mtime(path: &Path) -> std::time::SystemTime {
    fs::metadata(path).unwrap().modified().unwrap()
}

fn set_mtime(path: &Path, time: std::time::SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

/// The backend databases of two vaults are equal, ignoring the format version and the generator
/// (every save sets it to `Aegis`; see `generator_is_written_at_every_save`).
pub(crate) fn same_content(a: &Vault, b: &Vault) -> bool {
    let mut b_db = b.db.clone();
    b_db.config.version = a.db.config.version.clone();
    b_db.meta.generator = a.db.meta.generator.clone();
    a.db == b_db
}

// ---- fault injection ------------------------------------------------------------------------

fn injected(what: &str) -> io::Error {
    io::Error::other(format!("injected: {what}"))
}

fn is_temp(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.contains(".aegis-") && n.ends_with(".tmp"))
}

/// The real filesystem, with failures switched on per step. Counts reads, to tell cheap checks
/// from hashing ones.
#[derive(Default)]
pub(crate) struct FaultyFs {
    pub(crate) fail_create: bool,
    /// The temporary file accepts this many bytes, then every write fails.
    pub(crate) write_limit: Option<Limit>,
    pub(crate) fail_flush: bool,
    pub(crate) fail_sync: bool,
    pub(crate) fail_read_back: bool,
    /// Flip one byte of the temporary file when it is read back.
    pub(crate) corrupt_read_back: bool,
    pub(crate) fail_temp_stat: bool,
    pub(crate) fail_rename: bool,
    pub(crate) fail_remove: bool,
    /// Runs when the temporary file is stat-ed, i.e. after it was written and verified and
    /// right before the final check and the rename.
    pub(crate) on_temp_stat: RefCell<Option<Box<dyn FnOnce()>>>,
    pub(crate) reads: Cell<usize>,
}

/// Where a write is cut.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Limit {
    /// After this many bytes.
    Bytes(usize),
    /// This many bytes before the end. The size of a saved file varies by a few bytes between
    /// saves (the compressed size of freshly encrypted protected values), so the end is only
    /// known at the first write, which `write_all` makes with the whole file.
    BeforeEnd(usize),
}

struct FaultyFile {
    inner: Box<dyn FsFile>,
    written: usize,
    limit: Option<Limit>,
    fail_flush: bool,
    fail_sync: bool,
}

impl Write for FaultyFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some(Limit::BeforeEnd(k)) = self.limit {
            assert_eq!(self.written, 0, "the whole file comes in the first call");
            assert!(k > 0 && k <= buf.len());
            self.limit = Some(Limit::Bytes(buf.len() - k));
        }
        let limit = match self.limit {
            Some(Limit::Bytes(limit)) => Some(limit),
            _ => None,
        };
        let allowed = match limit {
            Some(limit) if self.written >= limit => return Err(injected("write")),
            Some(limit) => buf.len().min(limit - self.written),
            None => buf.len(),
        };
        let n = self.inner.write(&buf[..allowed])?;
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.fail_flush {
            return Err(injected("flush"));
        }
        self.inner.flush()
    }
}

impl FsFile for FaultyFile {
    fn sync_all(&mut self) -> io::Result<()> {
        if self.fail_sync {
            return Err(injected("sync"));
        }
        self.inner.sync_all()
    }
}

impl Fs for FaultyFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        self.reads.set(self.reads.get() + 1);
        if is_temp(path) && self.fail_read_back {
            return Err(injected("read back"));
        }
        let mut data = StdFs.read(path)?;
        if is_temp(path) && self.corrupt_read_back {
            let middle = data.len() / 2;
            data[middle] ^= 0x40;
        }
        Ok(data)
    }

    fn read_with_stat(&self, path: &Path) -> io::Result<(Vec<u8>, Stat)> {
        self.reads.set(self.reads.get() + 1);
        StdFs.read_with_stat(path)
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        if is_temp(path) {
            if let Some(hook) = self.on_temp_stat.borrow_mut().take() {
                hook();
            }
            if self.fail_temp_stat {
                return Err(injected("stat"));
            }
        }
        StdFs.stat(path)
    }

    fn create_new(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        if self.fail_create {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected: create",
            ));
        }
        Ok(Box::new(FaultyFile {
            inner: StdFs.create_new(path)?,
            written: 0,
            limit: self.write_limit,
            fail_flush: self.fail_flush,
            fail_sync: self.fail_sync,
        }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        if self.fail_rename {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "injected: rename",
            ));
        }
        StdFs.rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        if self.fail_remove {
            return Err(injected("remove"));
        }
        StdFs.remove_file(path)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        StdFs.list_dir(dir)
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        StdFs.sync_dir(dir)
    }

    fn read_link(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        StdFs.read_link(path)
    }

    fn exists_no_follow(&self, path: &Path) -> io::Result<bool> {
        StdFs.exists_no_follow(path)
    }
}

/// A target file in its own directory, with its original bytes, for checking that a failed
/// save left it alone.
struct Target {
    dir: TestDir,
    path: PathBuf,
    original: Vec<u8>,
    name: &'static str,
}

impl Target {
    fn new(label: &str, name: &'static str) -> Self {
        let dir = TestDir::new(label);
        let path = dir.copy(name);
        let original = fs::read(&path).unwrap();
        Self {
            dir,
            path,
            original,
            name,
        }
    }

    fn open(&self) -> VaultFile {
        VaultFile::open(&self.path, credentials_for(self.name)).expect("target opens")
    }

    /// The target is byte for byte the original, still opens, and no temporary file is left.
    fn assert_intact(&self, what: &str) {
        assert_eq!(
            fs::read(&self.path).unwrap(),
            self.original,
            "{what}: target changed"
        );
        assert_eq!(
            self.dir.names(),
            [self.name],
            "{what}: files left in the directory"
        );
        Vault::open_path(&self.path, credentials_for(self.name))
            .unwrap_or_else(|e| panic!("{what}: target no longer opens: {e:?}"));
    }
}

// ---- round trip and format ------------------------------------------------------------------

/// Open -> save (with verification) -> reopen: same content, KDBX 4.1, no temporary file left.
fn round_trip(name: &'static str) {
    let target = Target::new("roundtrip", name);
    let mut file = target.open();
    let mut before = file.vault().db.clone();
    file.save(SaveOptions::default())
        .unwrap_or_else(|e| panic!("{name}: save: {e:?}"));
    // the only difference a save makes to the content: the generator is Aegis from now on
    before.meta.generator = Some("Aegis".to_owned());
    let saved = fs::read(&target.path).unwrap();
    assert_ne!(saved, target.original, "{name}: new seeds and IVs");
    assert_eq!(
        detect_format(&saved).unwrap(),
        FileFormat::Kdbx(KdbxVersion::V4_1),
        "{name}"
    );
    let mut reopened = Vault::open(&saved, credentials_for(name)).unwrap();
    reopened.db.config.version = before.config.version.clone();
    assert!(reopened.db == before, "{name}: content changed");
    assert_eq!(target.dir.names(), [name], "{name}: no temporary file left");
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged, "{name}");
}

macro_rules! round_trip_tests {
    ($($test:ident => $name:expr,)*) => {
        $(
            #[test]
            fn $test() {
                round_trip($name);
            }
        )*
    };
}

round_trip_tests! {
    round_trip_aegis_unknown => FAST,
    round_trip_xc_ref_aes => "xc-ref-aes.kdbx",
    round_trip_xc_ref_argon2 => "xc-ref-argon2.kdbx",
    round_trip_xc_ref_shared => "xc-ref-shared.kdbx",
    round_trip_xc_ref_v40 => "xc-ref-v40.kdbx",
    round_trip_small_keyfile => "small-keyfile.kdbx",
    round_trip_medium_aes => "medium-aes.kdbx",
}

#[test]
fn saving_a_4_0_file_upgrades_it_to_4_1() {
    let target = Target::new("upgrade", "xc-ref-v40.kdbx");
    let mut file = target.open();
    assert_eq!(file.vault().format_version(), KdbxVersion::V4_0);
    assert!(file.vault().save_upgrades_format());
    file.save(SaveOptions::default()).unwrap();
    assert_eq!(file.vault().format_version(), KdbxVersion::V4_1);
    assert!(!file.vault().save_upgrades_format());
    let reopened = Vault::open_path(&target.path, password(XC_PW)).unwrap();
    assert_eq!(reopened.format_version(), KdbxVersion::V4_1);
    assert!(!reopened.save_upgrades_format());
    // a second save keeps 4.1
    file.save(SaveOptions::default()).unwrap();
    assert_eq!(file.vault().format_version(), KdbxVersion::V4_1);
}

#[test]
fn save_to_a_writer() {
    let data = fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    let mut vault = Vault::open(&data, password(XC_PW)).unwrap();

    // a failing writer: error, and the vault is unchanged
    struct Failing(usize);
    impl Write for Failing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.0 == 0 {
                return Err(io::Error::other("full"));
            }
            let n = buf.len().min(self.0);
            self.0 -= n;
            Ok(n)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for limit in [0, 100, data.len() / 2] {
        assert!(matches!(
            vault.save_to(&mut Failing(limit)),
            Err(Error::Write(_))
        ));
        assert_eq!(vault.format_version(), KdbxVersion::V4_0);
        assert!(vault.save_upgrades_format());
    }

    let mut out = Vec::new();
    vault.save_to(&mut out).unwrap();
    assert_eq!(vault.format_version(), KdbxVersion::V4_1);
    assert!(!vault.save_upgrades_format());
    let reopened = Vault::open(&out, password(XC_PW)).unwrap();
    assert!(same_content(&vault, &reopened));
}

#[test]
fn unknown_elements_survive_a_save() {
    let target = Target::new("unknown", FAST);
    let mut file = target.open();
    file.save(SaveOptions::default()).unwrap();
    let saved = fs::read(&target.path).unwrap();
    // the backend's equality covers the unknown XML and header fields it keeps
    let original = Vault::open(&target.original, password(FAST_PW)).unwrap();
    let reopened = Vault::open(&saved, password(FAST_PW)).unwrap();
    assert!(same_content(&original, &reopened));
    let xml = keepass::Database::get_xml(
        &mut saved.as_slice(),
        keepass::DatabaseKey::new().with_password(FAST_PW),
    )
    .unwrap();
    let xml = String::from_utf8(xml).unwrap();
    let count = xml.matches("<Future").count();
    let original_xml = keepass::Database::get_xml(
        &mut target.original.as_slice(),
        keepass::DatabaseKey::new().with_password(FAST_PW),
    )
    .unwrap();
    let original_count = String::from_utf8(original_xml)
        .unwrap()
        .matches("<Future")
        .count();
    assert!(count > 0, "unknown elements written back");
    assert_eq!(count, original_count);
    // the unknown outer header field (id 0x7e) is in the plaintext header
    assert!(
        outer_header_ids(&saved).contains(&0x7e),
        "unknown header field written back: {:?}",
        outer_header_ids(&saved)
    );
    assert!(outer_header_ids(&target.original).contains(&0x7e));
}

/// The field ids of a KDBX 4 outer header (type-length-value after the 12-byte version).
fn outer_header_ids(file: &[u8]) -> Vec<u8> {
    let mut ids = Vec::new();
    let mut at = 12;
    loop {
        let id = file[at];
        let len = u32::from_le_bytes(file[at + 1..at + 5].try_into().unwrap()) as usize;
        ids.push(id);
        at += 5 + len;
        if id == 0 {
            return ids;
        }
    }
}

#[test]
fn verification_rejects_a_file_that_does_not_read_back() {
    let data = fs::read(testdata(FAST)).unwrap();
    let vault = Vault::open(&data, password(FAST_PW)).unwrap();
    let mut good = Vec::new();
    vault.write_to(&mut good).unwrap();
    vault.verify_written(&good).expect("its own file verifies");

    // damaged payload: HMAC check fails
    let mut damaged = good.clone();
    let at = damaged.len() - 40;
    damaged[at] ^= 1;
    assert!(matches!(
        vault.verify_written(&damaged),
        Err(Error::Verify(_))
    ));
    // truncated, and not a KeePass file at all
    assert!(matches!(
        vault.verify_written(&good[..good.len() / 2]),
        Err(Error::Verify(_))
    ));
    assert!(matches!(
        vault.verify_written(b"nothing"),
        Err(Error::Verify(_))
    ));
    // a 4.0 file is not what the backend writes
    let v40 = fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    assert!(matches!(vault.verify_written(&v40), Err(Error::Verify(_))));

    // a valid file with the same credentials but other content
    let mut other = Vault::open(&data, password(FAST_PW)).unwrap();
    other.db.meta.database_name = Some("something else".into());
    let mut other_file = Vec::new();
    other.write_to(&mut other_file).unwrap();
    match vault.verify_written(&other_file) {
        Err(Error::Verify(detail)) => assert!(detail.to_string().contains("does not read back")),
        other => panic!("expected Verify, got {other:?}"),
    }
}

// ---- fault injection: the target is never damaged -------------------------------------------

/// Tells whether a save error is the expected one.
type ErrorCheck = fn(&Error) -> bool;

/// Saves `target` through `fs`, expects an error matching `expected`, and checks the target.
fn expect_failure(
    target: &Target,
    fs: &FaultyFs,
    options: SaveOptions,
    what: &str,
    expected: ErrorCheck,
) {
    let mut file = target.open();
    let before = file.vault().format_version();
    match file.save_with(fs, options) {
        Err(err) if expected(&err) => {}
        other => panic!("{what}: unexpected result {other:?}"),
    }
    assert_eq!(file.path(), target.path);
    assert_eq!(
        file.vault().format_version(),
        before,
        "{what}: vault unchanged"
    );
    assert_eq!(
        file.disk_state(Check::Full),
        DiskState::Unchanged,
        "{what}: handle still matches the untouched file"
    );
    target.assert_intact(what);
}

#[test]
fn interrupted_write_never_damages_the_target() {
    let target = Target::new("cut", FAST);
    // the approximate size of a saved file (it varies by a few bytes, see `Limit`)
    let mut sample = Vec::new();
    target.open().vault().write_to(&mut sample).unwrap();
    let len = sample.len();
    // 0, inside the version/outer header (about 250 bytes here), at the header hash and HMAC,
    // then through the payload (HMAC block stream); the last bytes are cut from the real end
    let mut cuts: Vec<Limit> = [0, 1, 4, 11, 12, 13, 50, 100, 150, 200, 230, 250, 280, 300]
        .into_iter()
        .chain((1..40).map(|i| i * (len - 64) / 40))
        .map(Limit::Bytes)
        .collect();
    cuts.extend([64, 33, 32, 31, 2, 1].map(Limit::BeforeEnd));
    for verify in [true, false] {
        for &cut in &cuts {
            let fs = FaultyFs {
                write_limit: Some(cut),
                ..FaultyFs::default()
            };
            let options = SaveOptions {
                verify,
                ..SaveOptions::default()
            };
            expect_failure(
                &target,
                &fs,
                options,
                &format!("write cut at {cut:?} (file about {len} bytes)"),
                |e| matches!(e, Error::Write(_)),
            );
        }
    }
    // the same filesystem without a limit saves
    let mut file = target.open();
    file.save_with(&FaultyFs::default(), SaveOptions::default())
        .unwrap();
    Vault::open_path(&target.path, password(FAST_PW)).unwrap();
}

#[test]
fn failures_at_every_other_step_never_damage_the_target() {
    let target = Target::new("steps", FAST);
    let write = |e: &Error| matches!(e, Error::Write(_));
    let cases: Vec<(&str, FaultyFs, ErrorCheck)> = vec![
        (
            "create temp (directory not writable)",
            FaultyFs {
                fail_create: true,
                ..FaultyFs::default()
            },
            write,
        ),
        (
            "flush",
            FaultyFs {
                fail_flush: true,
                ..FaultyFs::default()
            },
            write,
        ),
        (
            "sync_all",
            FaultyFs {
                fail_sync: true,
                ..FaultyFs::default()
            },
            write,
        ),
        (
            "read back",
            FaultyFs {
                fail_read_back: true,
                ..FaultyFs::default()
            },
            write,
        ),
        (
            "read back corrupted",
            FaultyFs {
                corrupt_read_back: true,
                ..FaultyFs::default()
            },
            |e| matches!(e, Error::Verify(_)),
        ),
        (
            "stat of temp",
            FaultyFs {
                fail_temp_stat: true,
                ..FaultyFs::default()
            },
            write,
        ),
        (
            "rename",
            FaultyFs {
                fail_rename: true,
                ..FaultyFs::default()
            },
            |e| matches!(e, Error::Replace(err) if err.kind() == io::ErrorKind::PermissionDenied),
        ),
    ];
    for (what, fs, expected) in cases {
        for verify in [true, false] {
            let options = SaveOptions {
                verify,
                ..SaveOptions::default()
            };
            expect_failure(&target, &fs, options, what, expected);
        }
    }
}

#[test]
fn leftover_temp_file_is_harmless_and_removed_by_the_next_save() {
    let target = Target::new("leftover", FAST);
    // a save that fails at the rename and cannot remove its temporary file either: what a crash
    // after writing would leave behind
    let fs = FaultyFs {
        fail_rename: true,
        fail_remove: true,
        ..FaultyFs::default()
    };
    let mut file = target.open();
    assert!(matches!(
        file.save_with(&fs, SaveOptions::default()),
        Err(Error::Replace(_))
    ));
    assert_eq!(fs::read(&target.path).unwrap(), target.original);
    let names = target.dir.names();
    assert_eq!(names.len(), 2, "{names:?}");
    // and a partial one, as a crash in the middle of the write would leave
    let partial = target
        .dir
        .0
        .join(format!(".{FAST}.aegis-00112233445566ff.tmp"));
    fs::write(&partial, &target.original[..target.original.len() / 2]).unwrap();
    // files that only look similar are not ours and must survive
    let foreign = [
        format!(".{FAST}.aegis-0011223344556677.tmp.keep"),
        ".other.kdbx.aegis-0011223344556677.tmp".to_owned(),
        format!(".{FAST}.aegis-notrandom.tmp"),
        "notes.tmp".to_owned(),
    ];
    for name in &foreign {
        fs::write(target.dir.0.join(name), b"not ours").unwrap();
    }

    // the target still opens and is unchanged
    let reopened = VaultFile::open(&target.path, password(FAST_PW)).unwrap();
    assert!(same_content(file.vault(), reopened.vault()));
    drop(reopened);

    // the next save removes both leftovers, and only them
    file.save(SaveOptions::default()).unwrap();
    let mut expected: Vec<String> = foreign.to_vec();
    expected.push(FAST.to_owned());
    expected.sort();
    assert_eq!(target.dir.names(), expected);
    Vault::open_path(&target.path, password(FAST_PW)).unwrap();
}

#[test]
fn read_only_target_is_refused_and_untouched() {
    let target = Target::new("readonly", FAST);
    set_readonly(&target.path, true);
    for overwrite in [false, true] {
        let options = SaveOptions {
            overwrite_external_changes: overwrite,
            ..SaveOptions::default()
        };
        let mut file = target.open();
        match file.save(options) {
            Err(Error::Replace(err)) => assert_eq!(err.kind(), io::ErrorKind::PermissionDenied),
            other => panic!("expected Replace, got {other:?}"),
        }
        target.assert_intact("read-only target");
        assert!(fs::metadata(&target.path).unwrap().permissions().readonly());
    }
    set_readonly(&target.path, false);
}

#[test]
fn missing_directory_is_a_write_error() {
    let dir = TestDir::new("nodir");
    let vault = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
    let mut file = VaultFile::new(vault, &dir.0.join("missing").join("db.kdbx"));
    match file.save(SaveOptions::default()) {
        Err(Error::Write(err)) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
        other => panic!("expected Write, got {other:?}"),
    }
    assert!(dir.names().is_empty());
}

/// On Windows, another program holding the file: a sync client or another password manager
/// that opened it without allowing deletion (`FILE_SHARE_DELETE`).
#[cfg(windows)]
#[test]
fn file_held_open_by_another_program() {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    const FILE_SHARE_WRITE: u32 = 2;
    const FILE_SHARE_DELETE: u32 = 4;

    let target = Target::new("locked", FAST);
    let hold = |share: u32| {
        fs::OpenOptions::new()
            .read(true)
            .share_mode(share)
            .open(&target.path)
            .unwrap()
    };

    // shared for reading (and writing), not for deletion: checks pass, the replace is refused
    for share in [FILE_SHARE_READ, FILE_SHARE_READ | FILE_SHARE_WRITE] {
        let holder = hold(share);
        let mut file = target.open();
        match file.save(SaveOptions::default()) {
            Err(Error::Replace(err)) => assert_eq!(err.kind(), io::ErrorKind::PermissionDenied),
            other => panic!("share {share}: expected Replace, got {other:?}"),
        }
        drop(holder);
        target.assert_intact("held without FILE_SHARE_DELETE");
    }

    // not shared at all: the file cannot even be read to check it
    let mut file = target.open();
    let holder = hold(0);
    match file.save(SaveOptions::default()) {
        Err(Error::ChangedOnDisk(DiskState::Unreadable(_))) => {}
        other => panic!("expected ChangedOnDisk(Unreadable), got {other:?}"),
    }
    let forced = SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    };
    assert!(matches!(file.save(forced), Err(Error::Replace(_))));
    assert!(matches!(
        file.disk_state(Check::Full),
        DiskState::Unreadable(_)
    ));
    assert_eq!(file.disk_state(Check::Quick), DiskState::Unchanged);
    drop(holder);
    target.assert_intact("held exclusively");

    // shared for deletion too: the replace goes through, the holder keeps the old content
    let mut holder = hold(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    let mut file = target.open();
    file.save(SaveOptions::default()).unwrap();
    let mut seen = Vec::new();
    io::Read::read_to_end(&mut holder, &mut seen).unwrap();
    assert_eq!(seen, target.original, "the holder still reads the old file");
    drop(holder);
    Vault::open_path(&target.path, password(FAST_PW)).unwrap();
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
}

/// What `std::fs::rename` does on this OS, which the save relies on.
#[test]
fn rename_behaviour_on_this_os() {
    let dir = TestDir::new("rename");
    let target = dir.0.join("target");
    let source = dir.0.join("source");
    let reset = || {
        set_readonly(&target, false);
        fs::write(&target, b"old").unwrap();
        fs::write(&source, b"new").unwrap();
    };

    reset();
    let source_mtime = mtime(&source) - Duration::from_secs(3600);
    set_mtime(&source, source_mtime);
    fs::rename(&source, &target).unwrap();
    assert_eq!(
        fs::read(&target).unwrap(),
        b"new",
        "replaces an existing file"
    );
    assert_eq!(mtime(&target), source_mtime, "keeps the source's mtime");

    reset();
    set_readonly(&target, true);
    let result = fs::rename(&source, &target);
    if cfg!(windows) {
        assert_eq!(
            result.unwrap_err().kind(),
            io::ErrorKind::PermissionDenied,
            "a read-only target is not replaced"
        );
        assert_eq!(fs::read(&target).unwrap(), b"old");
    }
    set_readonly(&target, false);
}

// ---- change detection -----------------------------------------------------------------------

#[test]
fn change_detection() {
    let target = Target::new("detect", FAST);
    let fs_counting = FaultyFs::default();
    let mut file = VaultFile::open_with(&fs_counting, &target.path, password(FAST_PW)).unwrap();
    let state = |file: &mut VaultFile, check| {
        disk_state(&fs_counting, &file.path, file.baseline.as_mut(), check)
    };

    // unchanged after open; the quick check reads nothing
    let reads = fs_counting.reads.get();
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(fs_counting.reads.get(), reads, "quick check does not read");
    assert_eq!(state(&mut file, Check::Full), DiskState::Unchanged);
    assert_eq!(fs_counting.reads.get(), reads + 1, "full check reads");

    // only the modification time moved (a sync tool touching the file): unchanged, and the new
    // time is remembered so that the next quick check is cheap again
    let original_mtime = mtime(&target.path);
    set_mtime(&target.path, original_mtime + Duration::from_secs(5));
    let reads = fs_counting.reads.get();
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(fs_counting.reads.get(), reads + 1, "hashed once");
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(fs_counting.reads.get(), reads + 1, "then cheap again");

    // modified, same size
    let mut same_size = target.original.clone();
    let middle = same_size.len() / 2;
    same_size[middle] ^= 0xff;
    overwrite_in_place(&target.path, &same_size);
    set_mtime(&target.path, original_mtime + Duration::from_secs(10));
    assert_eq!(state(&mut file, Check::Quick), DiskState::Changed);
    assert_eq!(state(&mut file, Check::Full), DiskState::Changed);
    // ... with the modification time put back: only the full check sees it (documented limit)
    set_mtime(&target.path, original_mtime + Duration::from_secs(5));
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(state(&mut file, Check::Full), DiskState::Changed);

    // back to the original bytes: unchanged again
    overwrite_in_place(&target.path, &target.original);
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(state(&mut file, Check::Full), DiskState::Unchanged);

    // modified, different size
    overwrite_in_place(&target.path, &target.original[..target.original.len() - 1]);
    assert_eq!(state(&mut file, Check::Quick), DiskState::Changed);
    assert_eq!(state(&mut file, Check::Full), DiskState::Changed);

    // deleted
    fs::remove_file(&target.path).unwrap();
    assert_eq!(state(&mut file, Check::Quick), DiskState::Missing);
    assert_eq!(state(&mut file, Check::Full), DiskState::Missing);

    // replaced (renamed over) by another database
    let other = target.dir.copy("xc-ref-v40.kdbx");
    fs::rename(&other, &target.path).unwrap();
    assert_eq!(state(&mut file, Check::Quick), DiskState::Changed);
    assert_eq!(state(&mut file, Check::Full), DiskState::Changed);

    // a directory in its place
    fs::remove_file(&target.path).unwrap();
    fs::create_dir(&target.path).unwrap();
    assert_eq!(state(&mut file, Check::Full), DiskState::Changed);
    fs::remove_dir(&target.path).unwrap();

    // after our own save: unchanged, and the quick check is cheap
    let forced = SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    };
    file.save_with(&fs_counting, forced).unwrap();
    let reads = fs_counting.reads.get();
    assert_eq!(state(&mut file, Check::Quick), DiskState::Unchanged);
    assert_eq!(
        fs_counting.reads.get(),
        reads,
        "no hash needed after our own save"
    );
    assert_eq!(state(&mut file, Check::Full), DiskState::Unchanged);
    // and through the public method
    assert_eq!(file.disk_state(Check::Quick), DiskState::Unchanged);
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
}

#[test]
fn a_handle_that_has_not_written_its_path() {
    let dir = TestDir::new("new");
    let path = dir.0.join("new.kdbx");
    let vault = Vault::open_path(&testdata(FAST), password(FAST_PW)).unwrap();
    let mut file = VaultFile::new(vault, &path);
    assert_eq!(file.disk_state(Check::Full), DiskState::Missing);
    file.save(SaveOptions::default()).unwrap();
    assert_eq!(file.disk_state(Check::Quick), DiskState::Unchanged);
    Vault::open_path(&path, password(FAST_PW)).unwrap();

    // a new handle on an existing file: refused unless forced
    let vault = file.into_vault();
    let mut file = VaultFile::new(vault, &path);
    assert_eq!(file.disk_state(Check::Full), DiskState::Changed);
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        file.save(SaveOptions::default()),
        Err(Error::ChangedOnDisk(DiskState::Changed))
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    let forced = SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    };
    file.save(forced).unwrap();
    assert_ne!(fs::read(&path).unwrap(), before);
    assert_eq!(dir.names(), ["new.kdbx"]);
    file.lock();
}

// ---- refusing to overwrite external changes -------------------------------------------------

#[test]
fn save_refuses_to_overwrite_an_external_change() {
    let forced = SaveOptions {
        overwrite_external_changes: true,
        ..SaveOptions::default()
    };
    let target = Target::new("refuse", FAST);
    let mut file = target.open();

    // another program rewrote the file
    let external = fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    fs::write(&target.path, &external).unwrap();
    match file.save(SaveOptions::default()) {
        Err(Error::ChangedOnDisk(DiskState::Changed)) => {}
        other => panic!("expected ChangedOnDisk(Changed), got {other:?}"),
    }
    assert_eq!(fs::read(&target.path).unwrap(), external, "not overwritten");
    assert_eq!(
        target.dir.names(),
        [FAST],
        "refused before creating a temp file"
    );
    assert_eq!(file.disk_state(Check::Full), DiskState::Changed);

    // forced: our version wins, and the handle follows it
    file.save(forced).unwrap();
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
    let ours = Vault::open_path(&target.path, password(FAST_PW)).unwrap();
    assert!(same_content(file.vault(), &ours));
    // a normal save works again
    file.save(SaveOptions::default()).unwrap();

    // deleted by another program
    fs::remove_file(&target.path).unwrap();
    assert!(matches!(
        file.save(SaveOptions::default()),
        Err(Error::ChangedOnDisk(DiskState::Missing))
    ));
    assert!(!target.path.exists());
    file.save(forced).unwrap();
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
}

#[test]
fn change_made_during_the_save_is_not_overwritten() {
    let target = Target::new("race", FAST);
    let external = fs::read(testdata("xc-ref-v40.kdbx")).unwrap();
    let path = target.path.clone();
    let write_external = external.clone();
    let fs = FaultyFs {
        on_temp_stat: RefCell::new(Some(Box::new(move || {
            fs::write(&path, &write_external).unwrap();
        }))),
        ..FaultyFs::default()
    };
    let mut file = target.open();
    assert!(matches!(
        file.save_with(&fs, SaveOptions::default()),
        Err(Error::ChangedOnDisk(DiskState::Changed))
    ));
    assert_eq!(fs::read(&target.path).unwrap(), external);
    assert_eq!(target.dir.names(), [FAST], "temporary file removed");
}

#[test]
fn save_as_binds_the_new_path_only_on_success() {
    let target = Target::new("saveas", FAST);
    let mut file = target.open();
    let copy = target.dir.0.join("copy.kdbx");

    // an existing file at the new path is not overwritten without being forced
    fs::write(&copy, b"someone else's file").unwrap();
    assert!(matches!(
        file.save_as(&copy, SaveOptions::default()),
        Err(Error::ChangedOnDisk(DiskState::Changed))
    ));
    assert_eq!(file.path(), target.path);
    assert_eq!(fs::read(&copy).unwrap(), b"someone else's file");
    fs::remove_file(&copy).unwrap();

    file.save_as(&copy, SaveOptions::default()).unwrap();
    assert_eq!(file.path(), copy);
    assert_eq!(file.disk_state(Check::Full), DiskState::Unchanged);
    assert_eq!(
        fs::read(&target.path).unwrap(),
        target.original,
        "old file untouched"
    );
    Vault::open_path(&copy, password(FAST_PW)).unwrap();

    // a failed save-as keeps the old binding
    let missing = target.dir.0.join("missing").join("x.kdbx");
    assert!(matches!(
        file.save_as(&missing, SaveOptions::default()),
        Err(Error::Write(_))
    ));
    assert_eq!(file.path(), copy);
    // save-as to the current path is a plain save
    file.save_as(&copy, SaveOptions::default()).unwrap();
    assert_eq!(target.dir.names(), [FAST, "copy.kdbx"]);
}

#[test]
fn open_errors_are_reported() {
    let dir = TestDir::new("openerr");
    match VaultFile::open(&dir.0.join("none.kdbx"), password("x")) {
        Err(Error::Io(err)) => assert_eq!(err.kind(), io::ErrorKind::NotFound),
        other => panic!("expected Io, got {other:?}"),
    }
    let path = dir.copy(FAST);
    assert!(matches!(
        VaultFile::open(&path, password("wrong")),
        Err(Error::InvalidCredentials)
    ));
    let file = VaultFile::open(&path, password(FAST_PW)).unwrap();
    let shown = format!("{file:?}");
    assert!(
        !shown.contains(FAST_PW) && shown.contains("VaultFile"),
        "{shown}"
    );
}

// ---- interoperability and timings -----------------------------------------------------------

/// `keepassxc-cli`, if installed: `AEGIS_KEEPASSXC_CLI`, then the PATH, then the default
/// Windows install location.
pub(crate) fn keepassxc_cli() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(path) = std::env::var_os("AEGIS_KEEPASSXC_CLI") {
        candidates.push(path.into());
    }
    candidates.push("keepassxc-cli".into());
    if cfg!(windows) {
        candidates.push(r"C:\Program Files\KeePassXC\keepassxc-cli.exe".into());
    }
    candidates.into_iter().find(|cli| {
        std::process::Command::new(cli)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Runs `keepassxc-cli <args>` with the password on stdin; returns stdout.
pub(crate) fn run_cli(cli: &Path, args: &[&std::ffi::OsStr], password: &str) -> String {
    let mut child = std::process::Command::new(cli)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{password}\n").as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "keepassxc-cli {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn keepassxc_cli_opens_saved_files() {
    let Some(cli) = keepassxc_cli() else {
        println!("keepassxc-cli not found: skipped");
        return;
    };
    for (name, pw) in [
        ("xc-ref-v40.kdbx", XC_PW),
        ("xc-ref-aes.kdbx", XC_PW),
        (FAST, FAST_PW),
    ] {
        let target = Target::new("xc", name);
        let list = |path: &Path| {
            run_cli(
                &cli,
                &[
                    "ls".as_ref(),
                    "-R".as_ref(),
                    "-q".as_ref(),
                    path.as_os_str(),
                ],
                pw,
            )
        };
        let show = |path: &Path, entry: &str| {
            run_cli(
                &cli,
                &[
                    "show".as_ref(),
                    "-q".as_ref(),
                    "-s".as_ref(),
                    "--all".as_ref(),
                    path.as_os_str(),
                    entry.as_ref(),
                ],
                pw,
            )
        };
        let entry = if name == FAST { "e1" } else { "TOTP entry" };
        let before = (list(&target.path), show(&target.path, entry));
        let mut file = target.open();
        file.save(SaveOptions::default()).unwrap();
        let after = (list(&target.path), show(&target.path, entry));
        assert_eq!(
            before, after,
            "{name}: keepassxc-cli sees the same database"
        );
        println!("{name}: keepassxc-cli output identical after save");
    }
}

/// Save time with and without verification on files with real key derivation.
/// `cargo test -p aegis-core --release -- --ignored save_timings --nocapture`
#[test]
#[ignore = "timing report"]
fn save_timings() {
    for name in [
        "xc-ref-aes.kdbx",
        "xc-ref-argon2.kdbx",
        "medium-argon2id.kdbx",
        "large-argon2id.kdbx",
    ] {
        let target = Target::new("timing", name);
        let t = Instant::now();
        let mut file = target.open();
        let open = t.elapsed();
        let mut time = |verify| {
            let options = SaveOptions {
                verify,
                ..SaveOptions::default()
            };
            let runs = 3;
            let t = Instant::now();
            for _ in 0..runs {
                file.save(options).unwrap();
            }
            t.elapsed() / runs
        };
        let without = time(false);
        let with = time(true);
        println!(
            "{name}: {} bytes, open {open:?}, save without verify {without:?}, with verify {with:?}",
            target.original.len()
        );
    }
}
