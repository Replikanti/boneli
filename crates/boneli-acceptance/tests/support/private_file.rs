//! The private-file rules of the live tests: the subscription token, the
//! env builder's playbook and the onboarding benchmark's run file and list
//! (#15, ADR-078) are each opened under them. They are
//! `boneli_private_dir::secret`'s, the one copy of the secret-file rules
//! (ADR-102, D4). Shared by both pod targets, since the benchmark's
//! scripted row reads a run file in the sandbox target too.

use std::fs::File;
use std::path::Path;

use boneli_agent_claude_code::TokenProblem;
use boneli_private_dir::secret::{SecretFileError, open_secret_file};

/// Why the token file was refused. No variant carries a byte of the file.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenFileError {
    /// A rule of secret files is broken, or the file could not be read.
    File(SecretFileError),
    /// The content is no token `OauthToken::new` accepts.
    Token(TokenProblem),
}

impl std::fmt::Display for TokenFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TokenFileError::File(e) => e.fmt(f),
            TokenFileError::Token(problem) => write!(f, "no token: {problem}"),
        }
    }
}

/// Opens `path` under the secret-file rules, without reading it.
pub fn open_private(path: &Path) -> Result<File, TokenFileError> {
    open_secret_file(path).map_err(TokenFileError::File)
}
