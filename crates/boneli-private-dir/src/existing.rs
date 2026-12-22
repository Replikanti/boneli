//! A private directory the operator made and names, under the
//! out-directory rules of ADR-078 D8, which ADR-100 D11 uses for a case
//! set and its work directory: [`open_existing`] checks it, creating
//! nothing, and [`Existing::take_lock`] takes its lock.
//!
//! No error of this module holds a path: the operator's directories may
//! have names that must not be printed (ADR-100, D11), so the caller names
//! the input its own way.
//!
//! These are not the rules of a store root ([`crate::prepare_root`]): the
//! mode is exactly 0700, a symbolic link is refused rather than resolved,
//! and the ancestors are not judged.

use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::lock::{FileLock, Kind, TakeError};

/// The longest path a variable may name: `PATH_MAX` (4,096) less its NUL,
/// the longest path the kernel resolves in one call (ADR-100, D11).
pub const MAX_PATH_BYTES: usize = 4_095;

/// Why a directory, or its lock, was refused. No variant holds a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExistingError {
    /// Not an absolute path.
    NotAbsolute,
    /// Longer than [`MAX_PATH_BYTES`].
    TooLong,
    /// A symbolic link, not a directory, of another owner or not of mode
    /// 0700: the rule's text, which begins with "is".
    Rule(&'static str),
    /// Resolved, it is the directory at this index of `outside` or lies
    /// beneath it.
    Inside(usize),
    /// A symbolic link stands where the lock belongs.
    LockIsSymlink,
    /// Someone else holds the lock.
    Locked,
    /// The directory or its lock could not be read.
    Io(ErrorKind),
}

impl fmt::Display for ExistingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExistingError::NotAbsolute => f.write_str("is not an absolute path"),
            ExistingError::TooLong => write!(f, "is longer than {MAX_PATH_BYTES} bytes"),
            ExistingError::Rule(why) => f.write_str(why),
            ExistingError::Inside(_) => {
                f.write_str("lies inside a directory it must be outside of")
            }
            ExistingError::LockIsSymlink => f.write_str("holds a symlink where its lock belongs"),
            ExistingError::Locked => f.write_str("is locked by someone else"),
            ExistingError::Io(kind) => write!(f, "cannot be read: {kind}"),
        }
    }
}

impl std::error::Error for ExistingError {}

/// What the out directory's rules read of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirFacts {
    symlink: bool,
    directory: bool,
    uid: u32,
    mode: u32,
}

/// The rule the facts break, if any: a directory, not a symlink, owned by
/// `uid`, of mode 0700.
fn out_dir_problem(facts: DirFacts, uid: u32) -> Option<&'static str> {
    if facts.symlink {
        Some("is a symlink")
    } else if !facts.directory {
        Some("is not a directory")
    } else if facts.uid != uid {
        Some("is owned by another user")
    } else if facts.mode & 0o7777 != 0o700 {
        Some("is not of mode 0700")
    } else {
        None
    }
}

/// A directory that passed [`open_existing`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Existing {
    path: PathBuf,
}

/// Opens `path` under the rules: absolute, at most [`MAX_PATH_BYTES`]
/// bytes, a directory of mode 0700 owned by this user, not a symlink, and
/// after canonicalization outside every directory of `outside`, each
/// resolved too. One of `outside` that does not resolve holds nothing and
/// is skipped.
pub fn open_existing(path: &Path, outside: &[&Path]) -> Result<Existing, ExistingError> {
    if !path.is_absolute() {
        return Err(ExistingError::NotAbsolute);
    }
    if path.as_os_str().as_encoded_bytes().len() > MAX_PATH_BYTES {
        return Err(ExistingError::TooLong);
    }
    let meta = fs::symlink_metadata(path).map_err(failed)?;
    let facts = DirFacts {
        symlink: meta.file_type().is_symlink(),
        directory: meta.is_dir(),
        uid: meta.uid(),
        mode: meta.mode(),
    };
    let uid = fs::metadata("/proc/self").map_err(failed)?.uid();
    if let Some(why) = out_dir_problem(facts, uid) {
        return Err(ExistingError::Rule(why));
    }
    let resolved = path.canonicalize().map_err(failed)?;
    for (n, outside) in outside.iter().enumerate() {
        if let Ok(outside) = outside.canonicalize()
            && resolved.starts_with(&outside)
        {
            return Err(ExistingError::Inside(n));
        }
    }
    Ok(Existing { path: resolved })
}

impl Existing {
    /// The directory, resolved.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Takes the exclusive lock on `<path>/lock`, a file of mode 0600 made
    /// where it is missing, never through a symlink (the directory is the
    /// user's alone, mode 0700, so only the user can plant one). The lock
    /// lasts until the returned value drops.
    pub fn take_lock(&self) -> Result<FileLock, ExistingError> {
        let path = self.path.join("lock");
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(ExistingError::LockIsSymlink);
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
            .map_err(failed)?;
        FileLock::try_take(file, Kind::Exclusive).map_err(|e| match e {
            TakeError::Busy => ExistingError::Locked,
            TakeError::Io(e) => failed(e),
        })
    }
}

/// An I/O error by its kind alone, without a path.
fn failed(error: io::Error) -> ExistingError {
    ExistingError::Io(error.kind())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The rules on facts, another owner among them, which a test without
    /// root cannot make on disk.
    #[test]
    fn out_dir_problem_table() {
        let good = DirFacts {
            symlink: false,
            directory: true,
            uid: 1,
            mode: 0o40700,
        };
        assert_eq!(out_dir_problem(good, 1), None);
        assert_eq!(out_dir_problem(good, 2), Some("is owned by another user"));
        for mode in [0o40755, 0o40750, 0o40701, 0o40600, 0o41700, 0o42700] {
            assert_eq!(
                out_dir_problem(DirFacts { mode, ..good }, 1),
                Some("is not of mode 0700"),
                "{mode:o}"
            );
        }
        let file = DirFacts {
            directory: false,
            ..good
        };
        assert_eq!(out_dir_problem(file, 1), Some("is not a directory"));
        let link = DirFacts {
            symlink: true,
            ..file
        };
        assert_eq!(out_dir_problem(link, 1), Some("is a symlink"));
    }
}
