//! The one reader of secret files (ADR-102, D4): the forge's App key
//! (ADR-014, D6), the subscription token of `boneli run` and of the live
//! tests (ADR-053), each under the same rules, so ADR-039 D3's "no third
//! copy" holds.
//!
//! A secret comes from a file, never from an environment variable, which
//! every child process would inherit. The file must be named by an
//! absolute path, be a regular file and not a symlink, be owned by the
//! process's uid and have mode 0600 or 0400 exactly: the ssh client's
//! rule for private keys, without an execute, set-id or sticky bit.
//! Disclosure is the threat, so no ancestor directory is checked: a
//! swapped file only gives a credential the far side refuses. `lstat`
//! comes first, then the file is opened and its `fstat` must name the
//! same device and inode and pass the rules again. At most `max` bytes
//! and one newline are read; one trailing `\n` is removed (the form a
//! token takes when saved with `echo`) and nothing else; what is left
//! must have `min` bytes or more. The buffer is wiped on every path, and
//! no error carries a byte of the file.

use std::fmt;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// What [`secret_file_problem`] reads from a file's metadata. Public so
/// the rules can be tested with facts no test user can produce (another
/// owner).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretFacts {
    /// `lstat` saw a symlink.
    pub symlink: bool,
    /// A regular file (not a directory, FIFO, socket or device).
    pub regular: bool,
    /// The owner's uid.
    pub uid: u32,
    /// `st_mode`, type bits included.
    pub mode: u32,
}

impl SecretFacts {
    /// The facts of `meta`.
    pub fn of(meta: &Metadata) -> SecretFacts {
        let kind = meta.file_type();
        SecretFacts {
            symlink: kind.is_symlink(),
            // False for directories, FIFOs, sockets and devices.
            regular: kind.is_file(),
            uid: meta.uid(),
            mode: meta.mode(),
        }
    }
}

/// Why a secret file was refused. No variant carries a byte of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFileError {
    /// The path is relative (`~` is not expanded).
    NotAbsolute,
    /// The file could not be inspected, opened or read.
    Io(io::ErrorKind),
    /// The process's uid could not be read from `/proc/self`.
    OwnUid(io::ErrorKind),
    /// The path is a symlink.
    Symlink,
    /// Not a regular file.
    NotRegular,
    /// Another user owns it.
    Owner {
        /// The file's owner.
        owner: u32,
        /// This process's uid.
        process: u32,
    },
    /// The mode (permission bits only) is neither 0600 nor 0400.
    Mode(u32),
    /// The file opened is not the file inspected: it was replaced between
    /// the two.
    Replaced,
    /// Fewer bytes than the bound, after the newline.
    TooShort {
        /// The bound.
        min: usize,
    },
    /// More bytes than the bound, after the newline.
    TooLarge {
        /// The bound.
        max: usize,
    },
}

impl fmt::Display for SecretFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretFileError::NotAbsolute => {
                f.write_str("the path must be absolute ('~' is not expanded)")
            }
            SecretFileError::Io(kind) => write!(f, "the file cannot be read: {kind}"),
            SecretFileError::OwnUid(kind) => write!(f, "cannot read the process's uid: {kind}"),
            SecretFileError::Symlink => f.write_str("it is a symlink"),
            SecretFileError::NotRegular => f.write_str("it is not a regular file"),
            SecretFileError::Owner { owner, process } => write!(
                f,
                "it is owned by uid {owner}, not by this process's uid {process}"
            ),
            SecretFileError::Mode(mode) => write!(
                f,
                "it has mode {mode:04o}; it must be 0600 or 0400, so no one else has access"
            ),
            SecretFileError::Replaced => f.write_str("it was replaced while it was being opened"),
            SecretFileError::TooShort { min } => {
                write!(f, "it holds fewer than {min} bytes after one newline")
            }
            SecretFileError::TooLarge { max } => {
                write!(f, "it holds more than {max} bytes and one newline")
            }
        }
    }
}

impl std::error::Error for SecretFileError {}

/// The first rule `facts` break for a process running as `process_uid`.
pub fn secret_file_problem(facts: &SecretFacts, process_uid: u32) -> Option<SecretFileError> {
    let mode = facts.mode & 0o7777;
    if facts.symlink {
        Some(SecretFileError::Symlink)
    } else if !facts.regular {
        Some(SecretFileError::NotRegular)
    } else if facts.uid != process_uid {
        Some(SecretFileError::Owner {
            owner: facts.uid,
            process: process_uid,
        })
    } else if mode != 0o600 && mode != 0o400 {
        Some(SecretFileError::Mode(mode))
    } else {
        None
    }
}

/// A secret's bytes, wiped when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The bytes, taken out: wiping them is the caller's from here on.
    pub fn take(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes)", self.0.len())
    }
}

/// Opens `path` under the rules of this module, without reading it; for
/// files that hold more than one secret line (the live tests' private
/// playbooks and run files).
pub fn open_secret_file(path: &Path) -> Result<File, SecretFileError> {
    if !path.is_absolute() {
        return Err(SecretFileError::NotAbsolute);
    }
    let uid = fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| SecretFileError::OwnUid(e.kind()))?;
    let before = fs::symlink_metadata(path).map_err(|e| SecretFileError::Io(e.kind()))?;
    if let Some(problem) = secret_file_problem(&SecretFacts::of(&before), uid) {
        return Err(problem);
    }
    let file = File::open(path).map_err(|e| SecretFileError::Io(e.kind()))?;
    let opened = file.metadata().map_err(|e| SecretFileError::Io(e.kind()))?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(SecretFileError::Replaced);
    }
    if let Some(problem) = secret_file_problem(&SecretFacts::of(&opened), uid) {
        return Err(problem);
    }
    Ok(file)
}

/// Reads the secret at `path` (see the module): between `min` and `max`
/// bytes once one trailing `\n` is removed.
pub fn read_secret_file(path: &Path, min: usize, max: usize) -> Result<Secret, SecretFileError> {
    let file = open_secret_file(path)?;
    // One more than a secret and its newline tells a file that is too
    // long from one at the bound.
    let cap = max.saturating_add(2);
    let mut bytes = Secret(Vec::with_capacity(cap));
    file.take(cap as u64)
        .read_to_end(&mut bytes.0)
        .map_err(|e| SecretFileError::Io(e.kind()))?;
    if bytes.0.last() == Some(&b'\n') {
        bytes.0.pop();
    }
    if bytes.0.len() > max {
        return Err(SecretFileError::TooLarge { max });
    }
    if bytes.0.len() < min {
        return Err(SecretFileError::TooShort { min });
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
