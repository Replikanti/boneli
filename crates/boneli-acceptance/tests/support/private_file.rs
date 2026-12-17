//! The private-file rules of the live tests: the subscription token, the
//! env builder's playbook and the onboarding benchmark's run file and list
//! (#15, ADR-078) are each opened under them. Shared by both pod targets,
//! since the benchmark's scripted row reads a run file in the sandbox
//! target too.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use boneli_agent_claude_code::{MAX_TOKEN_BYTES, TokenProblem};
use boneli_forge_github::{KeyFileFacts, KeyFileProblem, key_file_problem};

/// Why the token file was refused. No variant carries a byte of the file.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenFileError {
    /// The path is relative (`~` is not expanded).
    NotAbsolute,
    /// The file could not be inspected, opened or read.
    Io(io::ErrorKind),
    /// The process's uid could not be read from `/proc/self`.
    OwnUid(io::ErrorKind),
    /// A rule of `boneli-forge-github`'s key file is broken (a symlink,
    /// not a regular file, another owner, a group or other bit).
    Problem(KeyFileProblem),
    /// The mode is neither 0600 nor 0400.
    Mode(u32),
    /// The file opened is not the file inspected.
    Replaced,
    /// Longer than a token and its newline.
    TooLarge,
    /// The content is no token [`OauthToken::new`] accepts.
    Token(TokenProblem),
}

impl std::fmt::Display for TokenFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenFileError::NotAbsolute => f.write_str("the path must be absolute"),
            TokenFileError::Io(kind) => write!(f, "the file cannot be read: {kind}"),
            TokenFileError::OwnUid(kind) => write!(f, "cannot read the process's uid: {kind}"),
            TokenFileError::Problem(KeyFileProblem::Symlink) => f.write_str("a symlink"),
            TokenFileError::Problem(KeyFileProblem::NotRegular) => {
                f.write_str("not a regular file")
            }
            TokenFileError::Problem(KeyFileProblem::Owner { owner, process }) => {
                write!(
                    f,
                    "owned by uid {owner}, not by this process's uid {process}"
                )
            }
            TokenFileError::Problem(KeyFileProblem::Mode(mode)) | TokenFileError::Mode(mode) => {
                write!(f, "mode {mode:04o}, not 0600 or 0400")
            }
            TokenFileError::Replaced => f.write_str("replaced while it was being opened"),
            TokenFileError::TooLarge => {
                write!(f, "larger than {MAX_TOKEN_BYTES} bytes and one newline")
            }
            TokenFileError::Token(problem) => write!(f, "no token: {problem}"),
        }
    }
}

/// The file's facts in `boneli-forge-github`'s terms.
fn facts(meta: &fs::Metadata) -> KeyFileFacts {
    let kind = meta.file_type();
    KeyFileFacts {
        symlink: kind.is_symlink(),
        // `is_file` is false for directories, FIFOs, sockets and devices.
        regular: kind.is_file(),
        uid: meta.uid(),
        mode: meta.mode(),
    }
}

/// The rules: the forge's key-file rules, then the mode exactly 0600 or
/// 0400 (no execute bit, no set-id or sticky bit).
fn file_problem(meta: &fs::Metadata, uid: u32) -> Option<TokenFileError> {
    if let Some(problem) = key_file_problem(&facts(meta), uid) {
        return Some(TokenFileError::Problem(problem));
    }
    let mode = meta.mode() & 0o7777;
    (mode != 0o600 && mode != 0o400).then_some(TokenFileError::Mode(mode))
}

/// Opens `path` under the token file's rules: absolute; `lstat`, open,
/// `fstat` naming the same device and inode, the rules on both. The env
/// builder's playbook files are opened the same way (`env_builder`).
pub fn open_private(path: &Path) -> Result<File, TokenFileError> {
    if !path.is_absolute() {
        return Err(TokenFileError::NotAbsolute);
    }
    let uid = fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|e| TokenFileError::OwnUid(e.kind()))?;
    let before = fs::symlink_metadata(path).map_err(|e| TokenFileError::Io(e.kind()))?;
    if let Some(problem) = file_problem(&before, uid) {
        return Err(problem);
    }
    let file = File::open(path).map_err(|e| TokenFileError::Io(e.kind()))?;
    let opened = file.metadata().map_err(|e| TokenFileError::Io(e.kind()))?;
    if opened.dev() != before.dev() || opened.ino() != before.ino() {
        return Err(TokenFileError::Replaced);
    }
    if let Some(problem) = file_problem(&opened, uid) {
        return Err(problem);
    }
    Ok(file)
}
