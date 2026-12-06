//! Replacing a file atomically, through a small filesystem interface that tests can fail at any
//! step.
//!
//! The new content goes to a temporary file in the target's directory (same volume, so the
//! final rename never turns into a copy). It is written in full, flushed, `sync_all`ed and
//! closed, then read back, and only then renamed over the target. Until the rename the target
//! is never opened for writing; if anything fails before it, the temporary file is removed and
//! the target is exactly as it was. The rename is the only step that touches the target.
//!
//! # The rename, per OS
//!
//! [`std::fs::rename`] is the replace primitive:
//!
//! - **Windows** (std 1.99): `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`; if that is refused with
//!   `ERROR_ACCESS_DENIED`, std retries with `SetFileInformationByHandle(FileRenameInfoEx,
//!   REPLACE_IF_EXISTS | POSIX_SEMANTICS)`. Within one NTFS directory both are a single
//!   metadata operation: a reader sees the old file or the new one, never a mix. It fails (the
//!   target stays as it was) when the target is read-only, or when another process has it open
//!   without `FILE_SHARE_DELETE` (both: `ERROR_ACCESS_DENIED`, `io::ErrorKind::PermissionDenied`).
//!   A process holding the target open *with* `FILE_SHARE_DELETE` does not stop the replace; it
//!   keeps reading the old content through its handle. Verified on this machine by
//!   `rename_behaviour_on_this_os` in the tests.
//! - **Unix**: `rename(2)`, atomic by POSIX; afterwards the directory is `fsync`ed so that the
//!   rename itself is durable. Windows has no std way to flush a directory (NTFS journals the
//!   rename); that step is skipped there.
//!
//! # Symbolic links
//!
//! A target that is a symbolic link is resolved before anything is written ([`resolve_link`]):
//! the temporary file goes next to the file the link points to, and the rename replaces that
//! file, so the link itself stays a link to the same place. (Renaming over the link would swap
//! the link for a regular file and leave the old destination behind, unchanged.) A link chain is
//! followed to its end; a relative link is relative to the directory of the link. A dangling
//! link resolves to a file that does not exist yet, which the save then creates. Only the last
//! component of the path is looked at: a symbolic link in a directory name needs no help, the
//! operating system follows it.
//!
//! # What the new file does not inherit
//!
//! Nothing of the old file's metadata is copied. The new file gets the permissions any new file
//! in that directory gets: on Windows the directory's inheritable ACL entries (explicit ACL
//! entries on the old file are lost, and so are its hidden/read-only attributes and creation
//! time); on Unix mode `0600` (owner only), whatever the old file's mode was.
//!
//! # Temporary files
//!
//! Named `.<target file name>.aegis-<16 hex digits>.tmp` next to the target. A crash between
//! creating and renaming leaves one behind; the next save to the same target removes every file
//! with that exact pattern ([`remove_stale`]), and nothing else. Removing the temporary file of
//! another process that is saving the same target at the same moment only makes that save fail
//! (its rename finds no source), it cannot corrupt the target. The temporary file only ever
//! holds the encrypted database, never plaintext.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Marker between the target's name and the random part of a temporary file's name.
const TEMP_MARKER: &str = ".aegis-";
/// Extension of temporary files.
const TEMP_SUFFIX: &str = ".tmp";
/// Number of random bytes in a temporary file name (printed as twice as many hex digits).
const TEMP_RANDOM_BYTES: usize = 8;

/// What the change detection needs to know about a file without reading it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stat {
    pub(crate) len: u64,
    /// `None` where the platform or file system does not report it.
    pub(crate) modified: Option<SystemTime>,
    pub(crate) is_file: bool,
    pub(crate) readonly: bool,
}

impl Stat {
    fn of(meta: &fs::Metadata) -> Self {
        Self {
            len: meta.len(),
            modified: meta.modified().ok(),
            is_file: meta.is_file(),
            readonly: meta.permissions().readonly(),
        }
    }
}

/// A file opened for writing by [`Fs::create_new`].
pub(crate) trait FsFile: Write {
    /// Flushes the content and metadata to the storage device (`File::sync_all`).
    fn sync_all(&mut self) -> io::Result<()>;
}

/// The filesystem operations the save path uses. [`StdFs`] is the real one; tests wrap it to
/// fail at chosen steps.
pub(crate) trait Fs {
    /// Reads a whole file.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// Reads a whole file and describes the file it read (from the same open handle).
    fn read_with_stat(&self, path: &Path) -> io::Result<(Vec<u8>, Stat)>;
    /// Describes the file at `path`, following symbolic links.
    fn stat(&self, path: &Path) -> io::Result<Stat>;
    /// Creates a new file for writing; fails if it exists.
    fn create_new(&self, path: &Path) -> io::Result<Box<dyn FsFile>>;
    /// Renames `from` to `to`, replacing `to` atomically if it exists.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;
    /// Removes a file.
    fn remove_file(&self, path: &Path) -> io::Result<()>;
    /// Names of the entries of a directory.
    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>>;
    /// Makes a rename inside `dir` durable (Unix: `fsync` of the directory; elsewhere nothing).
    fn sync_dir(&self, dir: &Path) -> io::Result<()>;
    /// Where the symbolic link at `path` points, as the link stores it (so possibly relative);
    /// `None` when `path` is not a symbolic link or nothing is there.
    fn read_link(&self, path: &Path) -> io::Result<Option<PathBuf>>;
    /// True when anything is at `path`, a dangling symbolic link included (which `stat`, following
    /// links, would not see).
    fn exists_no_follow(&self, path: &Path) -> io::Result<bool>;
}

/// The real filesystem, through `std::fs`.
pub(crate) struct StdFs;

impl FsFile for File {
    fn sync_all(&mut self) -> io::Result<()> {
        File::sync_all(self)
    }
}

impl Fs for StdFs {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        fs::read(path)
    }

    fn read_with_stat(&self, path: &Path) -> io::Result<(Vec<u8>, Stat)> {
        let mut file = File::open(path)?;
        // the file is ciphertext: no need to wipe this buffer
        let mut data = Vec::new();
        if let Ok(meta) = file.metadata()
            && let Ok(len) = usize::try_from(meta.len())
        {
            let _ = data.try_reserve_exact(len.saturating_add(1));
        }
        file.read_to_end(&mut data)?;
        let stat = Stat::of(&file.metadata()?);
        Ok((data, stat))
    }

    fn stat(&self, path: &Path) -> io::Result<Stat> {
        fs::metadata(path).map(|meta| Stat::of(&meta))
    }

    fn create_new(&self, path: &Path) -> io::Result<Box<dyn FsFile>> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        Ok(Box::new(options.open(path)?))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn list_dir(&self, dir: &Path) -> io::Result<Vec<OsString>> {
        fs::read_dir(dir)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect()
    }

    fn sync_dir(&self, dir: &Path) -> io::Result<()> {
        #[cfg(unix)]
        {
            File::open(dir)?.sync_all()
        }
        #[cfg(not(unix))]
        {
            let _ = dir;
            Ok(())
        }
    }

    fn read_link(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => fs::read_link(path).map(Some),
            Ok(_) => Ok(None),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn exists_no_follow(&self, path: &Path) -> io::Result<bool> {
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err),
        }
    }
}

/// Most symbolic links followed before giving up (Linux stops at 40).
const MAX_LINKS: usize = 40;

/// The path a save has to replace: `path` itself, or the end of the chain of symbolic links that
/// starts at `path` (see the module documentation). The result is not a symbolic link; it may
/// not exist (a dangling link).
///
/// # Errors
///
/// The error of reading a link, or [`io::ErrorKind::InvalidInput`] when the chain is longer than
/// [`MAX_LINKS`] (a loop).
pub(crate) fn resolve_link(fs: &dyn Fs, path: &Path) -> io::Result<PathBuf> {
    let mut current = path.to_path_buf();
    for _ in 0..=MAX_LINKS {
        let Some(link) = fs.read_link(&current)? else {
            return Ok(current);
        };
        current = match current.parent() {
            // `join` keeps an absolute target as it is and appends a relative one to the
            // directory of the link
            Some(dir) => dir.join(link),
            None => link,
        };
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "too many levels of symbolic links",
    ))
}

/// The directory and file name of `target`.
fn split(target: &Path) -> io::Result<(PathBuf, OsString)> {
    let name = target.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the database path does not name a file",
        )
    })?;
    let dir = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    Ok((dir, name.to_os_string()))
}

/// `.<name>.aegis-`: the start of every temporary file name for target `name`.
fn temp_prefix(name: &OsStr) -> OsString {
    let mut prefix = OsString::from(".");
    prefix.push(name);
    prefix.push(TEMP_MARKER);
    prefix
}

/// True when `candidate` is a temporary file name made by [`temp_name`] for target `name`.
pub(crate) fn is_temp_name(candidate: &OsStr, name: &OsStr) -> bool {
    let prefix = temp_prefix(name);
    let Some(rest) = candidate
        .as_encoded_bytes()
        .strip_prefix(prefix.as_encoded_bytes())
    else {
        return false;
    };
    let Some(random) = rest.strip_suffix(TEMP_SUFFIX.as_bytes()) else {
        return false;
    };
    random.len() == TEMP_RANDOM_BYTES * 2
        && random
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// A fresh temporary file name for target `name`.
pub(crate) fn temp_name(name: &OsStr) -> io::Result<OsString> {
    let mut random = [0u8; TEMP_RANDOM_BYTES];
    getrandom::fill(&mut random).map_err(io::Error::other)?;
    let mut temp = temp_prefix(name);
    for byte in random {
        temp.push(format!("{byte:02x}"));
    }
    temp.push(TEMP_SUFFIX);
    Ok(temp)
}

/// Removes leftover temporary files of earlier saves to `name` in `dir` (see the module
/// documentation). Best effort: errors are ignored, a file that cannot be removed now is tried
/// again on the next save. Returns how many were removed.
pub(crate) fn remove_stale(fs: &dyn Fs, dir: &Path, name: &OsStr) -> usize {
    let Ok(entries) = fs.list_dir(dir) else {
        return 0;
    };
    entries
        .iter()
        .filter(|entry| is_temp_name(entry, name))
        .filter(|entry| fs.remove_file(&dir.join(entry)).is_ok())
        .count()
}

/// A temporary file next to the target, removed on drop unless it was renamed over the target
/// by [`TempFile::commit`].
pub(crate) struct TempFile<'a> {
    fs: &'a dyn Fs,
    dir: PathBuf,
    path: PathBuf,
    file: Option<Box<dyn FsFile>>,
    committed: bool,
}

impl<'a> TempFile<'a> {
    /// Removes stale temporary files of `target`, then creates a new one.
    pub(crate) fn create(fs: &'a dyn Fs, target: &Path) -> io::Result<Self> {
        let (dir, name) = split(target)?;
        remove_stale(fs, &dir, &name);
        let path = dir.join(temp_name(&name)?);
        let file = fs.create_new(&path)?;
        Ok(Self {
            fs,
            dir,
            path,
            file: Some(file),
            committed: false,
        })
    }

    /// Writes all of `data`, flushes, syncs to the device and closes the file.
    pub(crate) fn write_synced(&mut self, data: &[u8]) -> io::Result<()> {
        let mut file = self
            .file
            .take()
            .ok_or_else(|| io::Error::other("temporary file already closed"))?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()
        // `file` is closed here, before the read-back, the stat and the rename
    }

    /// Reads the closed file back.
    pub(crate) fn read_back(&self) -> io::Result<Vec<u8>> {
        self.fs.read(&self.path)
    }

    /// Describes the closed file (its size and modification time carry over to the target
    /// through the rename).
    pub(crate) fn stat(&self) -> io::Result<Stat> {
        self.fs.stat(&self.path)
    }

    /// Renames the file over `target`. On error the file is still removed on drop and the
    /// target is untouched.
    pub(crate) fn commit(mut self, target: &Path) -> io::Result<()> {
        self.fs.rename(&self.path, target)?;
        self.committed = true;
        // the target already holds the new file; a failed directory sync cannot be undone and
        // does not make the replace any less complete, so it is not reported
        let _ = self.fs.sync_dir(&self.dir);
        Ok(())
    }
}

impl Drop for TempFile<'_> {
    fn drop(&mut self) {
        // close before removing (Windows refuses to delete a file opened without sharing)
        drop(self.file.take());
        if !self.committed {
            let _ = self.fs.remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn temp_names_are_recognised() {
        let name = OsStr::new("Passwords.kdbx");
        let temp = temp_name(name).unwrap();
        let text = temp.to_str().unwrap();
        assert!(text.starts_with(".Passwords.kdbx.aegis-") && text.ends_with(".tmp"));
        assert_eq!(text.len(), ".Passwords.kdbx.aegis-".len() + 16 + 4);
        assert!(is_temp_name(&temp, name));
        assert_ne!(temp, temp_name(name).unwrap(), "random part");
        for other in [
            ".Passwords.kdbx.aegis-0123456789abcdef.tmp.bak",
            ".Passwords.kdbx.aegis-0123456789ABCDEF.tmp",
            ".Passwords.kdbx.aegis-0123456789abcde.tmp",
            ".Other.kdbx.aegis-0123456789abcdef.tmp",
            "Passwords.kdbx.aegis-0123456789abcdef.tmp",
            ".Passwords.kdbx.tmp",
            "Passwords.kdbx",
        ] {
            assert!(!is_temp_name(OsStr::new(other), name), "{other}");
        }
        assert!(is_temp_name(
            OsStr::new(".Passwords.kdbx.aegis-0123456789abcdef.tmp"),
            name
        ));
    }

    /// A filesystem that knows only symbolic links, given as a map.
    struct Links(std::collections::HashMap<PathBuf, PathBuf>);

    impl Fs for Links {
        fn read(&self, _: &Path) -> io::Result<Vec<u8>> {
            unimplemented!()
        }
        fn read_with_stat(&self, _: &Path) -> io::Result<(Vec<u8>, Stat)> {
            unimplemented!()
        }
        fn stat(&self, _: &Path) -> io::Result<Stat> {
            unimplemented!()
        }
        fn create_new(&self, _: &Path) -> io::Result<Box<dyn FsFile>> {
            unimplemented!()
        }
        fn rename(&self, _: &Path, _: &Path) -> io::Result<()> {
            unimplemented!()
        }
        fn remove_file(&self, _: &Path) -> io::Result<()> {
            unimplemented!()
        }
        fn list_dir(&self, _: &Path) -> io::Result<Vec<OsString>> {
            unimplemented!()
        }
        fn sync_dir(&self, _: &Path) -> io::Result<()> {
            unimplemented!()
        }
        fn read_link(&self, path: &Path) -> io::Result<Option<PathBuf>> {
            Ok(self.0.get(path).cloned())
        }
        fn exists_no_follow(&self, path: &Path) -> io::Result<bool> {
            Ok(self.0.contains_key(path))
        }
    }

    fn links(pairs: &[(&str, &str)]) -> Links {
        Links(
            pairs
                .iter()
                .map(|(from, to)| (PathBuf::from(from), PathBuf::from(to)))
                .collect(),
        )
    }

    #[test]
    fn links_are_followed_to_their_end() {
        let resolve = |fs: &Links, path: &str| resolve_link(fs, Path::new(path)).unwrap();
        // not a link: unchanged, also when nothing is there
        assert_eq!(
            resolve(&links(&[]), "dir/db.kdbx"),
            PathBuf::from("dir/db.kdbx")
        );
        // relative target: relative to the directory of the link
        let fs = links(&[("dir/link.kdbx", "../real/db.kdbx")]);
        assert_eq!(
            resolve(&fs, "dir/link.kdbx"),
            Path::new("dir").join("../real/db.kdbx")
        );
        // bare name
        let fs = links(&[("link.kdbx", "db.kdbx")]);
        assert_eq!(resolve(&fs, "link.kdbx"), PathBuf::from("db.kdbx"));
        // a chain is followed to its end; an absolute target replaces the path
        let abs = std::env::temp_dir().join("elsewhere").join("db.kdbx");
        let mid = std::env::temp_dir().join("mid.kdbx");
        let fs = Links(
            [(PathBuf::from("a/link"), mid.clone()), (mid, abs.clone())]
                .into_iter()
                .collect(),
        );
        assert_eq!(resolve(&fs, "a/link"), abs);
    }

    #[test]
    fn a_loop_of_links_is_an_error() {
        for fs in [links(&[("a", "b"), ("b", "a")]), links(&[("a", "a")])] {
            let err = resolve_link(&fs, Path::new("a")).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn split_handles_bare_names() {
        let (dir, name) = split(Path::new("db.kdbx")).unwrap();
        assert_eq!((dir, name), (PathBuf::from("."), OsString::from("db.kdbx")));
        let (dir, name) = split(Path::new("a/b/db.kdbx")).unwrap();
        assert_eq!(
            (dir, name),
            (PathBuf::from("a/b"), OsString::from("db.kdbx"))
        );
        assert_eq!(
            split(Path::new("/")).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
}
